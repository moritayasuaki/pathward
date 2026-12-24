//! Stable listeners, with optional same-port Linux QUIC datagram routing.
//! The supervisor never opens TLS keys or parses application traffic.
//! stdin carries a duplicate of the listening socket, stdout a private socketpair.
#[cfg(target_os = "linux")]
use pathward_server::quic_handoff::router::{Lane, Router};
use pathward_server::{Server, control};
use std::{
    ffi::OsString,
    fs::File,
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener},
    os::{
        fd::{AsFd, OwnedFd},
        unix::{fs::MetadataExt, net::UnixStream},
    },
    path::Path,
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
// Keep the PID and newline together when workers share the same log pipe.
fn event(kind: &str, pid: u32) {
    let record = format!("{kind} {pid}\n");
    let _ = io::stderr().lock().write_all(record.as_bytes());
}
fn invalid() -> io::Error {
    io::Error::other("worker handoff failed")
}

#[cfg(target_os = "linux")]
pub(super) mod bundle;
type Identities = [[u8; 16]; 3];
#[derive(Default)]
pub(super) struct Auxiliary {
    identities: Option<Identities>,
    monitored: bool,
    pub(super) monitor_turn: AtomicBool,
    pub(super) monitor_finished: AtomicBool,
    #[cfg(target_os = "linux")]
    control: Option<pathward_server::deployment::ControlWriter>,
}
impl Auxiliary {
    fn report(&self, channel: &mut UnixStream, server: &Server) -> io::Result<()> {
        let (generation, revision) = server.status();
        if self.identities.is_some() {
            channel.write_all(&generation.to_be_bytes())?;
        }
        channel.write_all(revision.as_bytes())
    }
}

fn cookie(listener: &impl AsFd) -> io::Result<[u8; 16]> {
    let m = File::from(listener.as_fd().try_clone_to_owned()?).metadata()?;
    let mut value = [0; 16];
    value[..8].copy_from_slice(&m.dev().to_le_bytes());
    value[8..].copy_from_slice(&m.ino().to_le_bytes());
    Ok(value)
}
pub fn listener(addr: SocketAddr, worker: bool) -> io::Result<TcpListener> {
    if !worker {
        return TcpListener::bind(addr);
    }
    let listener = TcpListener::from(io::stdin().as_fd().try_clone_to_owned()?);
    #[cfg(target_os = "linux")]
    if !rustix::net::sockopt::socket_acceptconn(&listener)? {
        return Err(invalid());
    }
    if listener.local_addr()? != addr {
        return Err(invalid());
    }
    Ok(listener)
}
fn wait_for(signals: &control::Signals, test: impl Fn() -> bool) -> io::Result<()> {
    let until = Instant::now() + Duration::from_secs(30);
    while !test() {
        if signals.shutdown.load(Ordering::Acquire) || Instant::now() >= until {
            return Err(invalid());
        }
        thread::sleep(Duration::from_millis(2));
    }
    Ok(())
}
pub fn worker(
    server: &Server,
    signals: &control::Signals,
    path: &Path,
    listen: &TcpListener,
    extra: &Auxiliary,
    monitor_done: &AtomicBool,
) -> io::Result<()> {
    let mut channel = UnixStream::from(io::stdout().as_fd().try_clone_to_owned()?);
    channel.set_write_timeout(Some(Duration::from_secs(5)))?;
    channel.set_read_timeout(Some(Duration::from_millis(200)))?;
    wait_for(signals, || server.worker_ready())?;
    channel.write_all(&cookie(listen)?)?;
    if let Some(ids) = extra.identities {
        channel.write_all(ids.as_flattened())?;
    }
    extra.report(&mut channel, server)?;
    let mut active = false;
    while !signals.shutdown.load(Ordering::Acquire) {
        let mut command = [0u8];
        if let Err(e) = channel.read_exact(&mut command) {
            if matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) {
                continue;
            }
            return Err(e);
        }
        match command[0] {
            b'A' if !active => {
                server.release_worker();
                wait_for(signals, || server.worker_accepting())?;
                active = true;
                channel.write_all(b"A")?;
            }
            b'R' if active => {
                let _ = server.reload_file(path, &signals.shutdown);
                extra.report(&mut channel, server)?;
            }
            b'M' if active
                && extra.monitored
                && !extra.monitor_turn.swap(true, Ordering::AcqRel) =>
            {
                channel.write_all(b"M")?;
            }
            #[cfg(target_os = "linux")]
            b'C' if active && server.worker_accepting() => {
                let writer = extra.control.as_ref().ok_or_else(invalid)?;
                channel.set_read_timeout(Some(Duration::from_secs(5)))?;
                let client = UnixStream::from(bundle::recv_fd(&channel, b'c')?);
                channel.set_read_timeout(Some(Duration::from_millis(200)))?;
                writer.handle(server, &signals.shutdown, client);
                extra.report(&mut channel, server)?;
            }
            // D relinquishes the monitor to a successor. S retains it
            // through a final shutdown so readiness can report draining.
            b'D' | b'S' if command == *b"D" || extra.identities.is_some() => {
                let replacing = command == *b"D";
                if replacing {
                    monitor_done.store(true, Ordering::Release);
                }
                signals.shutdown.store(true, Ordering::Release);
                let deadline = Instant::now() + Duration::from_secs(5);
                while server.worker_accepting()
                    || (replacing
                        && extra.monitored
                        && !extra.monitor_finished.load(Ordering::Acquire))
                {
                    if Instant::now() >= deadline {
                        return Err(invalid());
                    }
                    thread::sleep(Duration::from_millis(2));
                }
                channel.write_all(&command)?;
                return Ok(());
            }
            _ => return Err(invalid()),
        }
    }
    Ok(())
}

// A package manager may atomically replace the executable during startup.
// On Linux validate and execute the very same descriptor. Parents and the
// signer of a release are still trusted operator inputs.
#[cfg(target_os = "linux")]
fn executable(program: &Path) -> io::Result<(std::path::PathBuf, File)> {
    use rustix::fs::{Mode, OFlags, open};
    use std::os::fd::AsRawFd;
    if !program.is_absolute() {
        return Err(invalid());
    }
    let pin = File::from(open(
        program,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    let meta = pin.metadata()?;
    if !meta.is_file()
        || meta.mode() & 0o6022 != 0
        || (meta.uid() != 0 && meta.uid() != rustix::process::geteuid().as_raw())
    {
        return Err(invalid());
    }
    Ok((format!("/proc/self/fd/{}", pin.as_raw_fd()).into(), pin))
}

struct Listeners {
    primary: TcpListener,
    http3: bool,
    #[cfg(target_os = "linux")]
    bundle: Option<bundle::Bundle>,
}
impl Listeners {
    fn bind(args: &[OsString]) -> io::Result<Self> {
        let (addr, options, cache) = match args.get(1).and_then(|s| s.to_str()) {
            Some("serve-http") => {
                let (addr, options) = crate::parse_http(&args[1..]).map_err(|_| invalid())?;
                (addr, options, None)
            }
            Some("serve-tls") => {
                let tls = crate::parse_tls(&args[1..]).map_err(|_| invalid())?;
                (tls.address, tls.options, Some(tls.cache))
            }
            _ => return Err(invalid()),
        };
        if addr.port() == 0 || !cfg!(target_os = "linux") && (options.extended() || options.http3) {
            return Err(invalid());
        }
        #[cfg(not(target_os = "linux"))]
        let _ = cache;
        Ok(Self {
            primary: TcpListener::bind(addr)?,
            http3: options.http3,
            #[cfg(target_os = "linux")]
            bundle: options
                .extended()
                .then(|| bundle::Bundle::bind(&options, Path::new(&args[2]), cache.as_deref()))
                .transpose()?,
        })
    }
    fn extended(&self) -> bool {
        #[cfg(target_os = "linux")]
        return self.bundle.is_some();
        #[cfg(not(target_os = "linux"))]
        false
    }
}

struct Worker {
    child: Child,
    channel: UnixStream,
    revision: [u8; 64],
    generation: u64,
    extended: bool,
    accepting: bool,
    #[cfg(target_os = "linux")]
    lane: Option<Lane>,
}
impl Drop for Worker {
    fn drop(&mut self) {
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}
impl Worker {
    fn start(
        args: &[OsString],
        listeners: &Listeners,
        old: Option<&Self>,
        signals: &control::Signals,
    ) -> io::Result<Self> {
        let program = Path::new(&args[0]);
        #[cfg(target_os = "linux")]
        let (program, _pin) = executable(program)?;
        #[cfg(not(target_os = "linux"))]
        {
            let meta = program.symlink_metadata()?;
            if !program.is_absolute() || !meta.is_file() || meta.mode() & 0o6022 != 0 {
                return Err(invalid());
            }
        }
        let (channel, ipc) = UnixStream::pair()?;
        channel.set_read_timeout(Some(Duration::from_secs(30)))?;
        channel.set_write_timeout(Some(Duration::from_secs(5)))?;
        let listener = &listeners.primary;
        let http3 = listeners.http3;
        let extended = listeners.extended();
        let generation = old.map_or(1, |w| w.generation);
        let child = Command::new(program)
            .arg(if extended {
                if old.is_some() {
                    "__bundle1standby"
                } else {
                    "__bundle1initial"
                }
            } else {
                match (http3, old.is_some()) {
                    (true, false) => "__h3v1initial",
                    (true, true) => "__h3v1standby",
                    (false, false) => "__initial",
                    (false, true) => "__standby",
                }
            })
            .args(&args[1..])
            .stdin(Stdio::from(OwnedFd::from(listener.try_clone()?)))
            .stdout(Stdio::from(OwnedFd::from(ipc)))
            .spawn()?;
        let mut next = Self {
            child,
            channel,
            revision: [0; 64],
            generation,
            extended,
            accepting: false,
            #[cfg(target_os = "linux")]
            lane: None,
        };
        #[cfg(target_os = "linux")]
        let expected = listeners
            .bundle
            .as_ref()
            .map(|bundle| bundle.offer(&mut next.channel, generation))
            .transpose()?
            .unwrap_or_default();
        #[cfg(not(target_os = "linux"))]
        let expected = Identities::default();
        #[cfg(target_os = "linux")]
        if http3 {
            next.lane = Some(Lane::offer(&mut next.channel)?);
        }
        let mut observed = [0; 16];
        next.channel.read_exact(&mut observed)?;
        let mut ids = Identities::default();
        if extended {
            next.channel.read_exact(ids.as_flattened_mut())?;
        }
        next.read_status()?;
        let same_revision = old.is_none_or(|active| active.revision == next.revision);
        let same_listener = pathward::release::handoff_bundle(
            observed == cookie(listener)?,
            ids[0] == expected[0],
            ids[1] == expected[1],
            ids[2] == expected[2],
            same_revision,
            generation,
            next.generation,
        );
        let ready = next.child.try_wait()?.is_none();
        if !same_listener || !same_revision || !ready || signals.shutdown.load(Ordering::Acquire) {
            return Err(invalid());
        }
        next.channel.write_all(b"A")?;
        let mut response = [0];
        next.channel.read_exact(&mut response)?;
        let accepting = response == *b"A" && next.child.try_wait()?.is_none();
        if !pathward::release::drain_incumbent(
            same_listener,
            same_revision,
            ready,
            accepting,
            signals.shutdown.load(Ordering::Acquire),
        ) {
            return Err(invalid());
        }
        next.accepting = true;
        Ok(next)
    }

    /// R and C complete in order. Each may commit at most one generation.
    fn read_status(&mut self) -> io::Result<()> {
        let mut generation = self.generation;
        if self.extended {
            let mut bytes = [0; 8];
            self.channel.read_exact(&mut bytes)?;
            let next = u64::from_be_bytes(bytes);
            if next != self.generation && Some(next) != self.generation.checked_add(1) {
                return Err(invalid());
            }
            generation = next;
        }
        let mut revision = [0; 64];
        self.channel.read_exact(&mut revision)?;
        if !revision.iter().all(u8::is_ascii_hexdigit)
            || (self.extended
                && self.accepting
                && generation == self.generation
                && revision != self.revision)
        {
            return Err(invalid());
        }
        self.generation = generation;
        self.revision = revision;
        Ok(())
    }
    fn announce(&mut self, _listeners: &Listeners) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        if _listeners
            .bundle
            .as_ref()
            .is_some_and(|b| b.monitor.is_some())
        {
            self.channel.write_all(b"M")?;
            let mut ack = [0];
            self.channel.read_exact(&mut ack)?;
            if ack != *b"M" {
                return Err(invalid());
            }
        }
        event("WORKER_ACTIVE", self.child.id());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn dispatch(
        &mut self,
        listeners: &Listeners,
        replacing: bool,
        stopping: bool,
    ) -> io::Result<()> {
        let control = listeners.bundle.as_ref().and_then(|b| b.control.as_ref());
        if pathward::release::control_dispatch(
            control.is_some(),
            self.accepting,
            replacing,
            stopping,
        ) && let Some(client) = control.ok_or_else(invalid)?.accept()?
        {
            // Never re-dispatch a stream after an uncertain write or lost reply.
            self.channel.write_all(b"C")?;
            bundle::send_fd(&self.channel, b'c', &client)?;
            drop(client);
            self.read_status()?;
        }
        Ok(())
    }

    fn stop_accepting(&mut self, replacing: bool) -> io::Result<()> {
        self.accepting = false;
        self.channel
            .set_read_timeout(Some(Duration::from_secs(6)))?;
        let command = if self.extended && !replacing {
            b"S"
        } else {
            b"D"
        };
        self.channel.write_all(command)?;
        let mut ack = [0];
        self.channel.read_exact(&mut ack)?;
        if ack != *command {
            return Err(invalid());
        }
        Ok(())
    }
}

/// Poll exit separately from the worker's five-second request drain.
/// The active worker can serve the private control socket during retirement.
struct Retiring {
    worker: Worker,
    until: Instant,
}
impl Retiring {
    fn new(worker: Worker) -> Self {
        Self {
            worker,
            until: Instant::now() + Duration::from_secs(15),
        }
    }
    fn finished(&mut self) -> io::Result<bool> {
        match self.worker.child.try_wait()? {
            Some(status) if status.success() => Ok(true),
            None if Instant::now() < self.until => Ok(false),
            _ => Err(invalid()),
        }
    }
    fn wait(mut self) -> io::Result<()> {
        while !self.finished()? {
            thread::sleep(Duration::from_millis(10));
        }
        Ok(())
    }
}

pub fn supervise(args: &[OsString]) -> io::Result<()> {
    let listeners = Listeners::bind(args)?;
    let signals = control::Signals::install()?;
    let replace = Arc::new(AtomicBool::new(false));
    let _id = signal_hook::flag::register(signal_hook::consts::SIGUSR2, replace.clone())?;
    #[cfg(target_os = "linux")]
    let router = if listeners.http3 {
        Some(Router::bind(listeners.primary.local_addr()?)?)
    } else {
        None
    };
    let mut current = Worker::start(args, &listeners, None, &signals)?;
    #[cfg(target_os = "linux")]
    if let Some(router) = &router {
        router.activate(current.lane.take().ok_or_else(invalid)?)?;
    }
    current.announce(&listeners)?;
    let mut retiring: Option<Retiring> = None;
    while !signals.shutdown.load(Ordering::Acquire) {
        #[cfg(target_os = "linux")]
        if router.as_ref().is_some_and(Router::failed) {
            return Err(io::Error::other("QUIC router stopped"));
        }
        if current.child.try_wait()?.is_some() {
            return Err(invalid());
        }
        if let Some(old) = &mut retiring {
            let result = old.finished();
            if !matches!(result, Ok(false)) {
                let pid = old.worker.child.id();
                drop(retiring.take());
                #[cfg(target_os = "linux")]
                if let Some(router) = &router {
                    router.finish_drain()?;
                }
                event(
                    if result.is_ok() {
                        "WORKER_DRAINED"
                    } else {
                        "WORKER_DRAIN_FAILED"
                    },
                    pid,
                );
            }
        }
        if signals.reload.swap(false, Ordering::AcqRel) {
            current.channel.write_all(b"R")?;
            current.read_status()?;
        }
        if retiring.is_none() && replace.swap(false, Ordering::AcqRel) {
            match Worker::start(args, &listeners, Some(&current), &signals) {
                Ok(next) => {
                    let mut old = std::mem::replace(&mut current, next);
                    #[cfg(target_os = "linux")]
                    if let Some(router) = &router {
                        router.activate(current.lane.take().ok_or_else(invalid)?)?;
                    }
                    let pid = old.child.id();
                    if old.stop_accepting(true).is_ok() {
                        retiring = Some(Retiring::new(old));
                        current.announce(&listeners)?;
                    } else {
                        // Reap before granting the monitor turn if acknowledgements fail.
                        drop(old);
                        #[cfg(target_os = "linux")]
                        if let Some(router) = &router {
                            router.finish_drain()?;
                        }
                        current.announce(&listeners)?;
                        event("WORKER_DRAIN_FAILED", pid);
                    }
                }
                Err(_) => eprintln!("WORKER_REJECTED"),
            }
        }
        #[cfg(target_os = "linux")]
        current.dispatch(
            &listeners,
            replace.load(Ordering::Acquire),
            signals.shutdown.load(Ordering::Acquire),
        )?;
        thread::sleep(Duration::from_millis(10));
    }
    current.stop_accepting(false)?;
    drop(listeners);
    let last = Retiring::new(current);
    if let Some(old) = retiring {
        old.wait()?;
    }
    last.wait()
}
