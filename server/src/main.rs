#![forbid(unsafe_code)]
mod cutover_policy;
mod supervisor;
use pathward_server::{Server, acme, control, deployment, tls};
use std::{
    env,
    net::{SocketAddr, TcpListener},
    path::{Path, PathBuf},
    process::ExitCode,
    sync::atomic::{AtomicBool, Ordering},
    thread,
};
const HELP: &str = "pathward-server supervise ABSOLUTE_WORKER serve-http|serve-tls ARGS... (Linux supports redirect, loopback monitor, managed control and same-port HTTP/3, SIGUSR2 to replace)\npathward-server serve-http CONFIG [127.0.0.1:8080] [--monitor 127.0.0.1:9090]\npathward-server serve-tls CONFIG CACHE_DIRECTORY --accept-terms [--http-listen 0.0.0.0:80] [--experimental-http3] [--http3-send-window 128KiB|256KiB|512KiB] [--acme staging|production] [--listen 0.0.0.0:443] [--contact mailto:admin@example.com] [--acme-group HOST[,HOST...] ...] [--dynamic-hosts] [--monitor 127.0.0.1:9090]\npathward-server check CONFIG [--cache DIR]\npathward-server generate BASE SITE ROOT MANIFEST [--index FILE]\npathward-server init CONTROL_DIR CONFIG\npathward-server status --control-dir DIR\npathward-server activate --control-dir DIR --expect GENERATION:SHA256 CONFIG\npathward-server rollback --control-dir DIR --expect GENERATION:SHA256\npathward-server cutover-policy OP ARGS... (read-only; see docs/cutover-policy.md)\nServing modes accept --control-dir DIR with CONFIG=DIR/.config.\nSIGHUP reloads roots/publications; SIGTERM/SIGINT drain active connections. Monitor is opt-in and loopback-only.\nLinux 5.6+ and trusted procfs required. TLS-ALPN-01 requires public TCP/443 forwarding.\nACME defaults to staging. --accept-terms accepts the selected CA's subscriber terms.";
#[derive(Default)]
struct ServiceOptions {
    monitor: Option<SocketAddr>,
    http3: bool,
    dynamic_hosts: bool,
    worker: Option<bool>,
    send_window: Option<tls::QuicSendWindow>,
    http_listen: Option<SocketAddr>,
    control_dir: Option<PathBuf>,
}
impl ServiceOptions {
    fn extended(&self) -> bool {
        self.monitor.is_some() || self.control_dir.is_some() || self.http_listen.is_some()
    }
    fn set_role(
        &mut self,
        worker: Option<bool>,
        bundled: bool,
        routed: bool,
    ) -> Result<(), Box<dyn std::error::Error>> {
        if worker.is_some()
            && (self.extended() != bundled
                || !bundled && self.http3 != routed
                || !cfg!(target_os = "linux") && (bundled || self.http3))
        {
            return Err("incompatible worker transport".into());
        }
        self.worker = worker;
        Ok(())
    }
}
struct TlsOptions {
    address: SocketAddr,
    options: ServiceOptions,
    cache: PathBuf,
    directory: &'static str,
    contact: Vec<String>,
    groups: Vec<Vec<String>>,
}
// The parent and worker must interpret flags and positional arguments identically.
fn parse_http(
    args: &[std::ffi::OsString],
) -> Result<(SocketAddr, ServiceOptions), Box<dyn std::error::Error>> {
    if args.len() < 2 {
        return Err(HELP.into());
    }
    let mut address: SocketAddr = "127.0.0.1:8080".parse()?;
    let mut options = ServiceOptions::default();
    let mut position = 2;
    if let Some(value) = args.get(position).and_then(|s| s.to_str())
        && !value.starts_with("--")
    {
        address = value.parse()?;
        position += 1;
    }
    let mut seen = std::collections::BTreeSet::new();
    while position < args.len() {
        let flag = args[position].to_str().ok_or(HELP)?;
        if !seen.insert(flag) {
            return Err("duplicate CLI option".into());
        }
        let value = args
            .get(position + 1)
            .and_then(|s| s.to_str())
            .ok_or(HELP)?;
        match flag {
            "--monitor" => options.monitor = Some(value.parse()?),
            "--control-dir" => options.control_dir = Some(value.into()),
            _ => return Err(HELP.into()),
        }
        position += 2;
    }
    if !address.ip().is_loopback() {
        return Err("HTTP-only mode requires loopback".into());
    }

    Ok((address, options))
}
fn parse_tls(args: &[std::ffi::OsString]) -> Result<TlsOptions, Box<dyn std::error::Error>> {
    if args.len() < 4 {
        return Err(HELP.into());
    }
    let cache = PathBuf::from(&args[2]);
    let mut accept = false;
    let mut address = "0.0.0.0:443";
    let mut directory = acme::STAGING;
    let mut contact = Vec::new();
    let mut groups: Vec<Vec<String>> = Vec::new();
    let mut options = ServiceOptions::default();
    let mut seen = std::collections::BTreeSet::new();
    let mut i = 3;
    while i < args.len() {
        let flag = args[i].to_str().ok_or(HELP)?;
        if flag != "--acme-group" && !seen.insert(flag) {
            return Err("duplicate CLI option".into());
        }
        if flag == "--dynamic-hosts" {
            options.dynamic_hosts = true;
            i += 1;
            continue;
        }
        if flag == "--experimental-http3" {
            options.http3 = true;
            i += 1;
            continue;
        }
        if flag == "--accept-terms" {
            accept = true;
            i += 1;
            continue;
        }
        let value = args.get(i + 1).and_then(|s| s.to_str()).ok_or(HELP)?;
        match flag {
            "--acme" => {
                directory = match value {
                    "staging" => acme::STAGING,
                    "production" => acme::PRODUCTION,
                    _ => return Err("ACME must be staging or production".into()),
                }
            }
            "--listen" => address = value,
            "--monitor" => options.monitor = Some(value.parse()?),
            "--http-listen" => options.http_listen = Some(value.parse()?),
            "--control-dir" => options.control_dir = Some(value.into()),
            "--contact" => contact.push(value.to_owned()),
            "--acme-group" => groups.push(value.split(',').map(str::to_owned).collect()),
            "--http3-send-window" => options.send_window = Some(tls::QuicSendWindow::parse(value)?),
            _ => return Err(HELP.into()),
        }
        i += 2;
    }
    if !accept {
        return Err("--accept-terms is required before contacting the selected CA".into());
    }
    if options.send_window.is_some() && !options.http3 {
        return Err("--http3-send-window requires --experimental-http3".into());
    }
    let address: SocketAddr = address.parse()?;

    Ok(TlsOptions {
        address,
        options,
        cache,
        directory,
        contact,
        groups,
    })
}
fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut args: Vec<_> = env::args_os().skip(1).collect();
    let bundled = matches!(
        args.first().and_then(|a| a.to_str()),
        Some("__bundle1initial" | "__bundle1standby")
    );
    let routed = matches!(
        args.first().and_then(|a| a.to_str()),
        Some("__h3v1initial" | "__h3v1standby")
    );
    let worker = match args.first().and_then(|a| a.to_str()) {
        Some("supervise") => return Ok(supervisor::supervise(&args[1..])?),
        Some(
            "__initial" | "__standby" | "__h3v1initial" | "__h3v1standby" | "__bundle1initial"
            | "__bundle1standby",
        ) => {
            let standby = matches!(
                args.remove(0).to_str(),
                Some("__standby" | "__h3v1standby" | "__bundle1standby")
            );
            if routed
                && (!cfg!(target_os = "linux") || args.first().is_none_or(|a| a != "serve-tls"))
            {
                return Err(HELP.into());
            }
            if !matches!(
                args.first().and_then(|v| v.to_str()),
                Some("serve-http" | "serve-tls")
            ) {
                return Err(HELP.into());
            }
            Some(standby)
        }
        _ => None,
    };
    if args.len() == 1 && (args[0] == "--help" || args[0] == "-h") {
        println!("{HELP}");
        #[cfg(target_os = "linux")]
        println!(
            "pathward-server pool-preflight CONFIG [--control-dir DIR | --service-stdin]\npathward-server pool-fence-witness\npathward-server recover-pool-fence --control-dir DIR\npathward-server sleep-delegate init-local|enroll|enroll-recoverable|status|service-start|service-check|hypervisor-begin|hypervisor-confirm ..."
        );
        return Ok(());
    }
    let command = args.first().and_then(|s| s.to_str()).ok_or(HELP)?;
    match command {
        #[cfg(target_os = "linux")]
        "sleep-delegate" => {
            let words: Option<Vec<_>> = args[1..].iter().map(|v| v.to_str()).collect();
            println!(
                "{}",
                pathward_server::sleep_delegates::command(&words.ok_or(HELP)?)?
            );
        }
        #[cfg(target_os = "linux")]
        "pool-fence-witness" if args.len() == 1 => {
            println!("{}", pathward_server::pool_preflight::witness()?)
        }
        #[cfg(target_os = "linux")]
        "pool-preflight" => {
            use pathward_server::pool_preflight::{self, ServiceView};
            let view = match &args[1..] {
                [_] => ServiceView::Unobserved,
                [_, flag] if flag == "--service-stdin" => ServiceView::Stdin,
                [_, flag, dir] if flag == "--control-dir" => ServiceView::Control(Path::new(dir)),
                _ => return Err(HELP.into()),
            };
            pool_preflight::run(Path::new(&args[1]), view)?;
        }
        #[cfg(target_os = "linux")]
        "coordinated-sleep" if args.len() == 2 => {
            pathward_server::sleep_fence::coordinated_sleep(args[1].to_str().ok_or(HELP)?)?;
        }
        #[cfg(target_os = "linux")]
        "recover-pool-fence" if args.len() == 3 && args[1] == "--control-dir" => {
            println!(
                "{}",
                pathward_server::pool_recovery::recover(Path::new(&args[2]))?
            );
        }
        "cutover-policy" => {
            let allowed = cutover_policy::evaluate(&args[1..])?;
            println!("{}", if allowed { "ALLOW" } else { "DENY" });
        }
        "check" => {
            if args.len() != 2 && args.len() != 4 {
                return Err(HELP.into());
            }
            let cache = if args.len() == 4 {
                if args[2] != "--cache" {
                    return Err(HELP.into());
                }
                Some(Path::new(&args[3]))
            } else {
                None
            };
            let (revision, files) = deployment::check(Path::new(&args[1]), cache)?;
            println!("OK {revision} files={files}");
        }
        "generate" => {
            if args.len() != 5 && args.len() != 7 {
                return Err(HELP.into());
            }
            let parsed = control::read_config(Path::new(&args[1]))?;
            let config = parsed.compile()?;
            let host = args[2].to_str().ok_or(HELP)?;
            let root = args[3].to_str().ok_or(HELP)?;
            let manifest = bounded_text(Path::new(&args[4]))?;
            let index = if args.len() == 7 {
                if args[5] != "--index" {
                    return Err(HELP.into());
                }
                Some(args[6].to_str().ok_or(HELP)?)
            } else {
                None
            };
            print!(
                "{}",
                deployment::generate(&config, host, root, &manifest, index)?
            );
        }
        "init" => {
            if args.len() != 3 {
                return Err(HELP.into());
            }
            let parsed = control::read_config(Path::new(&args[2]))?;
            deployment::initialize(Path::new(&args[1]), &parsed.compile()?)?;
            println!("initialized");
        }
        "status" | "activate" | "rollback" => {
            let expected_len = match command {
                "status" => 3,
                "activate" => 6,
                _ => 5,
            };
            if args.len() != expected_len || args[1] != "--control-dir" {
                return Err(HELP.into());
            }
            let expected = if command != "status" {
                if args[3] != "--expect" {
                    return Err(HELP.into());
                }
                Some(args[4].to_str().ok_or(HELP)?)
            } else {
                None
            };
            let bytes = if command == "activate" {
                bounded_text(Path::new(&args[5]))?.into_bytes()
            } else {
                Vec::new()
            };
            let reply = deployment::command(
                Path::new(&args[2]),
                match command {
                    "status" => "STATUS",
                    "activate" => "APPLY",
                    _ => "ROLLBACK",
                },
                expected,
                &bytes,
            )?;
            let fields: Vec<_> = reply.split(' ').collect();
            if fields.len() != 3 {
                return Err("invalid control reply".into());
            }
            println!("{}:{}", fields[1], fields[2]);
        }
        "serve-http" => {
            let (address, mut options) = parse_http(&args)?;
            options.set_role(worker, bundled, routed)?;
            let parsed = control::read_config(Path::new(&args[1]))?;
            let config = parsed.compile()?;
            let mut server = Server::new(&config)?;
            let listener = supervisor::listener(address, worker.is_some())?;
            let signals = control::Signals::install()?;
            run_service(
                &mut server,
                listener,
                Path::new(&args[1]),
                &signals,
                None,
                options,
            )?;
        }
        "serve-tls" => {
            let TlsOptions {
                address,
                mut options,
                cache,
                directory,
                contact,
                groups,
            } = parse_tls(&args)?;
            options.set_role(worker, bundled, routed)?;
            let parsed = control::read_config(Path::new(&args[1]))?;
            let config = parsed.compile()?;
            let mut server = Server::new_with_cache(&config, Some(&cache))?;
            let mut domains: Vec<_> = config.sites().iter().map(|s| s.host().to_owned()).collect();
            if options.dynamic_hosts {
                let reserved: Vec<String> = groups.iter().flatten().cloned().collect();
                if reserved.is_empty() || domains.iter().any(|name| !reserved.contains(name)) {
                    return Err(
                        "dynamic hosts require explicit ACME groups covering every site".into(),
                    );
                }
                domains = reserved;
            }
            let roots: Vec<_> = config.sites().iter().filter_map(|s| s.root()).collect();
            #[cfg(target_os = "linux")]
            {
                rustix::process::set_dumpable_behavior(
                    rustix::process::DumpableBehavior::NotDumpable,
                )?;
                rustix::process::setrlimit(
                    rustix::process::Resource::Core,
                    rustix::process::Rlimit {
                        current: Some(0),
                        maximum: Some(0),
                    },
                )?;
            }
            if options
                .control_dir
                .as_ref()
                .is_some_and(|d| d.starts_with(&cache) || cache.starts_with(d))
            {
                return Err("control and ACME storage must be disjoint".into());
            }
            let signals = control::Signals::install()?;
            let mut manager = acme::Groups::prepare(
                domains,
                groups,
                &roots,
                &cache,
                directory,
                contact,
                acme::public_client_config()?,
                worker == Some(true),
            )?;
            manager.set_observability(server.observability());
            let listener = supervisor::listener(address, worker.is_some())?;
            run_service(
                &mut server,
                listener,
                Path::new(&args[1]),
                &signals,
                Some(&manager),
                options,
            )?;
        }
        _ => return Err(HELP.into()),
    }
    Ok(())
}
struct StopWorker<'a>(&'a AtomicBool);
impl Drop for StopWorker<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}
fn run_service(
    server: &mut Server,
    listener: TcpListener,
    path: &Path,
    signals: &control::Signals,
    manager: Option<&acme::Groups>,
    options: ServiceOptions,
) -> std::io::Result<()> {
    let inherited = if options.worker.is_some() {
        server.check_files()?;
        server.pause_worker();
        Some(listener.try_clone()?)
    } else {
        None
    };
    let supervised = options.worker.is_some();
    #[cfg(target_os = "linux")]
    let (extra, mut monitor, mut redirect) = if supervised && options.extended() {
        supervisor::bundle::receive(&options, server, path)?
    } else {
        (supervisor::Auxiliary::default(), None, None)
    };
    #[cfg(not(target_os = "linux"))]
    let (extra, mut monitor, mut redirect) = (supervisor::Auxiliary::default(), None, None);
    #[cfg(target_os = "linux")]
    let routed = if options.worker.is_some() && options.http3 {
        Some(pathward_server::quic_handoff::WorkerSocket::receive(
            std::os::unix::net::UnixStream::from(
                std::os::fd::AsFd::as_fd(&std::io::stdout()).try_clone_to_owned()?,
            ),
            listener.local_addr()?,
        )?)
    } else {
        None
    };
    let managed = if let Some(directory) = &options.control_dir {
        if path != directory.join(".config") {
            return Err(std::io::Error::other(
                "managed config must be CONTROL_DIR/.config",
            ));
        }
        server.protect_directory(directory)?;
        server.check_files()?;
        let parsed = control::read_config(path)?;
        if server.revision()
            != deployment::revision(
                parsed
                    .compile()
                    .map_err(|_| std::io::Error::other("config"))?
                    .source()
                    .as_bytes(),
            )
        {
            return Err(std::io::Error::other(
                "configuration changed during startup",
            ));
        }
        if supervised {
            None
        } else {
            Some(deployment::Managed::open(
                directory,
                &parsed
                    .compile()
                    .map_err(|_| std::io::Error::other("config"))?,
                server.cache_path(),
            )?)
        }
    } else {
        None
    };
    if !supervised {
        monitor = options
            .monitor
            .map(|addr| {
                if !addr.ip().is_loopback() {
                    return Err(std::io::Error::other("monitor requires loopback"));
                }
                TcpListener::bind(addr)
            })
            .transpose()?;
        redirect = options.http_listen.map(TcpListener::bind).transpose()?;
    }
    let identity = manager
        .map(|m| {
            let set =
                tls::IdentitySet::new(m.workers().iter().map(acme::Manager::identity).collect())?;
            if options.dynamic_hosts {
                set.bind_sites(server)
            } else {
                Ok(std::sync::Arc::new(set))
            }
        })
        .transpose()?;
    let mut tls = identity
        .as_ref()
        .map(|identity| tls::TlsServer::for_groups(identity.clone()))
        .transpose()?;
    if let (Some(tls), Some(window)) = (&mut tls, options.send_window) {
        tls.set_quic_send_window(window);
    }
    server.observability().enable_stderr()?;
    server.observability().listening(
        listener.local_addr()?.port(),
        monitor
            .as_ref()
            .map(|l| l.local_addr().map(|a| a.port()))
            .transpose()?,
        tls.is_some(),
    );
    let done = AtomicBool::new(false);
    let claimed = std::sync::OnceLock::new();
    let standby = options.worker == Some(true);
    let groups = manager;
    thread::scope(|scope| {
        // Set both flags on every exit, including thread-spawn errors and panics,
        // before scope waits for background workers.
        struct Stop<'a>(&'a AtomicBool, &'a AtomicBool);
        impl Drop for Stop<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
                self.1.store(true, Ordering::Release);
            }
        }
        let _stop = Stop(&signals.shutdown, &done);
        let reload = thread::Builder::new()
            .name("pathward-reload".into())
            .spawn_scoped(scope, || {
                let _stop = StopWorker(&signals.shutdown);
                if let Some(listen) = inherited.as_ref() {
                    if supervisor::worker(server, signals, path, listen, &extra, &done).is_err() {
                        signals.shutdown.store(true, Ordering::Release);
                    }
                } else {
                    control::reload_loop(server, path, signals)
                }
            })?;
        let deployment_worker = managed
            .as_ref()
            .map(|managed| {
                thread::Builder::new()
                    .name("pathward-deploy".into())
                    .spawn_scoped(scope, || {
                        let _stop = StopWorker(&signals.shutdown);
                        managed.run(server, &signals.shutdown)
                    })
            })
            .transpose()?;
        let monitor_worker = monitor
            .map(|listener| {
                thread::Builder::new()
                    .name("pathward-monitor".into())
                    .spawn_scoped(scope, || {
                        let _stop = StopWorker(&signals.shutdown);
                        // The old monitor relinquishes accept before the new one starts.
                        let _finished = StopWorker(&extra.monitor_finished);
                        if supervised {
                            while !extra.monitor_turn.load(Ordering::Acquire) {
                                if signals.shutdown.load(Ordering::Acquire) {
                                    return Ok(());
                                }
                                thread::sleep(std::time::Duration::from_millis(2));
                            }
                        }
                        let result = control::monitor_groups(
                            listener,
                            server,
                            identity.as_deref(),
                            &signals.shutdown,
                            &done,
                        );
                        if result.is_err() {
                            signals.shutdown.store(true, Ordering::Release);
                        }
                        result
                    })
            })
            .transpose()?;
        let mut acme_workers = Vec::new();
        for manager in manager.into_iter().flat_map(acme::Groups::workers) {
            acme_workers.push(
                thread::Builder::new()
                    .name("pathward-acme".into())
                    .spawn_scoped(scope, || {
                        struct Stop<'a>(&'a AtomicBool);
                        impl Drop for Stop<'_> {
                            fn drop(&mut self) {
                                self.0.store(true, Ordering::Release);
                            }
                        }
                        let _stop = Stop(&signals.shutdown);
                        if standby
                            && !*claimed.get_or_init(|| {
                                while !server.worker_accepting() {
                                    if signals.shutdown.load(Ordering::Acquire) {
                                        return false;
                                    }
                                    thread::sleep(std::time::Duration::from_millis(10));
                                }
                                groups.is_some_and(|g| g.claim_renewal(&signals.shutdown).is_ok())
                            })
                        {
                            eprintln!("ACME_OWNERSHIP_FAILED");
                            return;
                        }
                        manager.run(&signals.shutdown);
                    })?,
            );
        }
        let result = match tls.as_ref() {
            #[cfg(target_os = "linux")]
            Some(tls) if options.http3 && options.worker.is_some() => {
                let udp = routed.ok_or_else(|| std::io::Error::other("missing worker socket"))?;
                server.serve_tls_http3_worker(listener, redirect, udp, &signals.shutdown, tls)
            }
            Some(tls) if options.http3 => {
                let udp = std::net::UdpSocket::bind(listener.local_addr()?)?;
                server.serve_tls_http3(listener, redirect, udp, &signals.shutdown, tls)
            }
            Some(tls) => match redirect {
                Some(redirect) => {
                    server.serve_tls_with_redirect(listener, redirect, &signals.shutdown, tls)
                }
                None => server.serve_tls(listener, &signals.shutdown, tls),
            },
            None => server.serve(listener, &signals.shutdown),
        };
        signals.shutdown.store(true, Ordering::Release);
        done.store(true, Ordering::Release);
        reload
            .join()
            .map_err(|_| std::io::Error::other("reload worker failed"))?;
        if let Some(worker) = deployment_worker {
            worker
                .join()
                .map_err(|_| std::io::Error::other("deployment worker failed"))??;
        }
        for worker in acme_workers {
            worker
                .join()
                .map_err(|_| std::io::Error::other("ACME worker failed"))?;
        }
        if let Some(worker) = monitor_worker {
            worker
                .join()
                .map_err(|_| std::io::Error::other("monitor worker failed"))??;
        }
        result
    })
}
fn bounded_text(path: &Path) -> std::io::Result<String> {
    let bytes = control::read_bytes(path)?;
    String::from_utf8(bytes).map_err(|_| std::io::Error::other("input must be UTF-8"))
}
fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
