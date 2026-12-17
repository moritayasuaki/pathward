//! Stable TCP listener, with optional same-port Linux QUIC datagram routing.
//! The supervisor handles only ciphertext and never opens TLS keys.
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
fn cookie(listener: &TcpListener) -> io::Result<[u8; 16]> {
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
) -> io::Result<()> {
    let mut channel = UnixStream::from(io::stdout().as_fd().try_clone_to_owned()?);
    channel.set_write_timeout(Some(Duration::from_secs(5)))?;
    channel.set_read_timeout(Some(Duration::from_millis(200)))?;
    wait_for(signals, || server.worker_ready())?;
    channel.write_all(&cookie(listen)?)?;
    channel.write_all(server.revision().as_bytes())?;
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
                channel.write_all(server.revision().as_bytes())?;
            }
            b'D' => {
                signals.shutdown.store(true, Ordering::Release);
                let deadline = Instant::now() + Duration::from_secs(5);
                while server.worker_accepting() {
                    if Instant::now() >= deadline {
                        return Err(invalid());
                    }
                    thread::sleep(Duration::from_millis(2));
                }
                channel.write_all(b"D")?;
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

struct Worker {
    child: Child,
    channel: UnixStream,
    revision: [u8; 64],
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
        listener: &TcpListener,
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
        let http3 = args.iter().any(|v| v == "--experimental-http3");
        let child = Command::new(program)
            .arg(match (http3, old.is_some()) {
                (true, false) => "__h3v1initial",
                (true, true) => "__h3v1standby",
                (false, false) => "__initial",
                (false, true) => "__standby",
            })
            .args(&args[1..])
            .stdin(Stdio::from(OwnedFd::from(listener.try_clone()?)))
            .stdout(Stdio::from(OwnedFd::from(ipc)))
            .spawn()?;
        let mut next = Self {
            child,
            channel,
            revision: [0; 64],
            #[cfg(target_os = "linux")]
            lane: None,
        };
        #[cfg(target_os = "linux")]
        if http3 {
            next.lane = Some(Lane::offer(&mut next.channel)?);
        }
        let mut observed = [0; 16];
        next.channel.read_exact(&mut observed)?;
        next.channel.read_exact(&mut next.revision)?;
        let same_listener = observed == cookie(listener)?;
        let same_revision = old.is_none_or(|active| active.revision == next.revision);
        let ready =
            next.revision.iter().all(u8::is_ascii_hexdigit) && next.child.try_wait()?.is_none();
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
        Ok(next)
    }
    fn drain(mut self, successor: Option<u32>) -> io::Result<()> {
        let stopped = (|| {
            self.channel
                .set_read_timeout(Some(Duration::from_secs(6)))?;
            self.channel.write_all(b"D")?;
            let mut ack = [0];
            self.channel.read_exact(&mut ack)?;
            if ack != *b"D" {
                return Err(invalid());
            }
            Ok(())
        })();
        if let Some(pid) = successor {
            event("WORKER_ACTIVE", pid);
        }
        stopped?;
        let until = Instant::now() + Duration::from_secs(15);
        loop {
            if let Some(status) = self.child.try_wait()? {
                return if status.success() {
                    Ok(())
                } else {
                    Err(invalid())
                };
            }
            if Instant::now() >= until {
                return Err(invalid());
            }
            thread::sleep(Duration::from_millis(10));
        }
    }
}
pub fn supervise(args: &[OsString]) -> io::Result<()> {
    let Some(command) = args.get(1).and_then(|v| v.to_str()) else {
        return Err(invalid());
    };
    let addr: SocketAddr = match command {
        "serve-http" => args
            .get(3)
            .and_then(|w| w.to_str())
            .unwrap_or("127.0.0.1:8080"),
        "serve-tls" => args
            .windows(2)
            .find(|pair| pair[0] == "--listen")
            .and_then(|v| v[1].to_str())
            .unwrap_or("0.0.0.0:443"),
        _ => return Err(invalid()),
    }
    .parse()
    .map_err(|_| invalid())?;
    let http3 = args.iter().any(|v| v == "--experimental-http3");
    if addr.port() == 0
        || http3 && (command != "serve-tls" || !cfg!(target_os = "linux"))
        || command == "serve-http" && !addr.ip().is_loopback()
        || args.iter().any(|v| {
            matches!(
                v.to_str(),
                Some("--monitor" | "--control-dir" | "--http-listen")
            )
        })
    {
        return Err(io::Error::other(
            "supervise requires one fixed TCP listener with optional same-port Linux HTTP/3",
        ));
    }
    let signals = control::Signals::install()?;
    let replace = Arc::new(AtomicBool::new(false));
    let _id = signal_hook::flag::register(signal_hook::consts::SIGUSR2, replace.clone())?;
    let listener = TcpListener::bind(addr)?;
    #[cfg(target_os = "linux")]
    let router = http3.then(|| Router::bind(addr)).transpose()?;
    let mut current = Worker::start(args, &listener, None, &signals)?;
    #[cfg(target_os = "linux")]
    if let Some(router) = &router {
        router.activate(current.lane.take().ok_or_else(invalid)?)?;
    }
    event("WORKER_ACTIVE", current.child.id());
    while !signals.shutdown.load(Ordering::Acquire) {
        #[cfg(target_os = "linux")]
        if router.as_ref().is_some_and(Router::failed) {
            return Err(io::Error::other("QUIC router stopped"));
        }
        if current.child.try_wait()?.is_some() {
            return Err(invalid());
        }
        if signals.reload.swap(false, Ordering::AcqRel) {
            current.channel.write_all(b"R")?;
            current.channel.read_exact(&mut current.revision)?;
        }
        if replace.swap(false, Ordering::AcqRel) {
            match Worker::start(args, &listener, Some(&current), &signals) {
                Ok(next) => {
                    let old = std::mem::replace(&mut current, next);
                    let pid = old.child.id();
                    #[cfg(target_os = "linux")]
                    if let Some(router) = &router {
                        router.activate(current.lane.take().ok_or_else(invalid)?)?;
                    }
                    let drained = old.drain(Some(current.child.id())).is_ok();
                    // Report retirement only after the old UDP lane is gone.
                    #[cfg(target_os = "linux")]
                    if let Some(router) = &router {
                        router.finish_drain()?;
                    }
                    if drained {
                        event("WORKER_DRAINED", pid);
                    } else {
                        event("WORKER_DRAIN_FAILED", pid);
                    }
                }
                Err(_) => eprintln!("WORKER_REJECTED"),
            }
        }
        thread::sleep(Duration::from_millis(20));
    }
    drop(listener);
    current.drain(None)
}
