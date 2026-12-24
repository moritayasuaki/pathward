//! Exercise redirects, the loopback monitor and the private release socket with
//! real TLS and HTTP/3 requests while a retiring worker still has a live POST.
use super::*;
use pathward_server::deployment::{command, initialize, revision};
use std::io::Read;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;

struct ManagedSite {
    directory: PathBuf,
    redirect: SocketAddr,
    monitor: SocketAddr,
    address: SocketAddr,
}

impl ManagedSite {
    fn start(source: &Path, dir: &Scratch, tls: &CachedTls, config: &str) -> (Self, Supervisor) {
        let directory = dir.0.join("control");
        let parsed = pathward_config::ParsedConfig::parse(config).unwrap();
        initialize(&directory, &parsed.compile().unwrap()).unwrap();
        let port = || TcpListener::bind("127.0.0.1:0").unwrap();
        let main = port();
        let address = main.local_addr().unwrap();
        let redirect = port();
        let monitor = port();
        let site = Self {
            directory,
            redirect: redirect.local_addr().unwrap(),
            monitor: monitor.local_addr().unwrap(),
            address,
        };
        let mut cmd = Command::new(source);
        cmd.arg("supervise")
            .arg(dir.0.join("worker"))
            .arg("serve-tls")
            .arg(site.directory.join(".config"))
            .arg(&tls.cache)
            .args(["--accept-terms", "--acme", "staging", "--listen"])
            .arg(address.to_string())
            .arg("--experimental-http3")
            .arg("--http-listen")
            .arg(site.redirect.to_string())
            .arg("--monitor")
            .arg(site.monitor.to_string())
            .arg("--control-dir")
            .arg(&site.directory);
        drop((main, redirect, monitor));
        (site, Supervisor::spawn(cmd))
    }

    fn socket(&self) -> u64 {
        let meta = fs::symlink_metadata(self.directory.join("control.sock")).unwrap();
        assert!(meta.file_type().is_socket());
        assert_eq!(meta.mode() & 0o7777, 0o600);
        meta.ino()
    }

    fn check(&self, inode: u64, generation: u64, config: &str) {
        assert_eq!(self.socket(), inode);
        let digest = revision(config.as_bytes());
        assert_eq!(
            command(&self.directory, "STATUS", None, &[]).unwrap(),
            format!("OK {generation} {digest}")
        );
        assert_eq!(
            fs::read(self.directory.join(".config")).unwrap(),
            config.as_bytes()
        );
        let redirect = get(connect(self.redirect), "/read?q=ok", 308);
        assert!(redirect.contains("\r\nLocation: https://app.example/read?q=ok\r\n"));
        assert!(get(connect(self.monitor), "/readyz", 200).ends_with("\r\n\r\nready\n"));
        let metrics = get(connect(self.monitor), "/metrics", 200);
        for entry in [
            format!("pathward_config_generation {generation}"),
            "pathward_ready 1".into(),
            "pathward_draining 0".into(),
        ] {
            assert!(metrics.lines().any(|s| s == entry), "missing {entry}");
        }
        get(connect(self.monitor), "/read", 404);
    }

    fn published(&self, tls: &CachedTls, value: &str) {
        let name = ServerName::try_from("app.example").unwrap();
        let conn = ClientConnection::new(Arc::new(tls.client(b"http/1.1")), name).unwrap();
        let body = get(StreamOwned::new(conn, connect(self.address)), "/read", 200);
        assert!(body.ends_with(&format!("\r\n\r\n{value}")), "{body}");
    }

    fn competing_changes(&self, generation: u64, current: &str, next: &str, rollback: bool) {
        let digest = revision(current.as_bytes());
        let (action, data) = if rollback {
            ("ROLLBACK", &[][..])
        } else {
            ("APPLY", next.as_bytes())
        };
        // Queue two publishers with the same compare-and-swap condition.
        // Require an explicit rejection. A lost socket must not count as a denial.
        let open = || {
            let stream = UnixStream::connect(self.directory.join("control.sock")).unwrap();
            stream.set_read_timeout(Some(WAIT)).unwrap();
            stream.set_write_timeout(Some(WAIT)).unwrap();
            stream
        };
        let mut peers = [open(), open()];
        for peer in &mut peers {
            writeln!(peer, "{action} {generation} {digest} {}", data.len()).unwrap();
            peer.write_all(data).unwrap();
        }
        let mut replies = peers.map(|peer| {
            let mut response = String::new();
            BufReader::new(peer.take(161))
                .read_line(&mut response)
                .unwrap();
            response
        });
        replies.sort();
        assert_eq!(
            replies,
            [
                String::from("ERR\n"),
                format!("OK {} {}\n", generation + 1, revision(next.as_bytes())),
            ]
        );
    }
}

fn get(mut stream: impl Read + Write, target: &str, expected: u16) -> String {
    write!(
        stream,
        "GET {target} HTTP/1.1\r\nHost: app.example\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    stream.flush().unwrap();
    let mut text = String::new();
    stream.take(131072).read_to_string(&mut text).unwrap();
    assert!(
        text.starts_with(&format!("HTTP/1.1 {expected} ")),
        "{target}: {text}"
    );
    text
}

#[test]
fn managed_handoff_keeps_one_publication_owner_through_upgrade_and_rollback() {
    run_http3(async {
        let (source, origin, dir, _, _) = fixture();
        let root = dir.0.join("public");
        fs::create_dir(&root).unwrap();
        let config = |name: &str| {
            fs::write(root.join(name), name).unwrap();
            format!(
                "capacity \"shared-nat\"\nsite \"app.example\" {{\n tls \"auto\"\n root \"{}\"\n publish \"/read\" \"{name}\"\n deny \"/private\"\n reverse-proxy \"{}\"\n proxy-path \"/api\"\n}}\n",
                root.display(),
                origin.local_addr().unwrap()
            )
        };
        let a = config("first");
        let b = config("second");
        let tls = CachedTls::new(&dir);
        let incumbent = if std::env::var_os("PATHWARD_MANAGED_COMPAT_BIN").is_some() {
            let bin = binary("PATHWARD_MANAGED_COMPAT_BIN");
            distinct(&bin, &source);
            bin
        } else {
            source.clone()
        };
        dir.install(&incumbent);
        let (site, mut parent) = ManagedSite::start(&source, &dir, &tls, &a);
        let address = site.address;
        let mut worker = parent.event("WORKER_ACTIVE").unwrap();
        let inode = site.socket();
        site.check(inode, 1, &a);
        site.published(&tls, "first");
        site.competing_changes(1, &a, &b, false);
        site.check(inode, 2, &b);

        // A missing or incompatible worker must fail without touching the
        // live Unix socket or accepting any of the public work.
        if std::env::var_os("PATHWARD_LEGACY_BIN").is_some() {
            let legacy = binary("PATHWARD_LEGACY_BIN");
            distinct(&legacy, &source);
            dir.install(&legacy);
        } else {
            fs::remove_file(dir.0.join("worker")).unwrap();
        }
        parent.signal(Signal::USR2);
        assert!(parent.event("WORKER_REJECTED").is_none());
        site.check(inode, 2, &b);
        site.published(&tls, "second");

        for (direction, generation, previous, next, value, installed) in [
            ("upgrade", 2, &b, &a, "first", &source),
            ("rollback", 3, &a, &b, "second", &incumbent),
        ] {
            dir.install(installed);
            let mut prior = Http3::connect(address, &tls).await;
            let pending = prior.pending(&origin, "api/inflight").await;
            let began = Instant::now();
            parent.signal(Signal::USR2);
            let (active, successor) = parent.while_serving("WORKER_ACTIVE").await;
            let successor = successor.unwrap();
            assert_ne!(worker, successor);
            prior.goaway().await;
            // The old worker still owns the outstanding POST. Only the new
            // one should serve redirected requests, metrics and control.
            site.check(inode, generation, previous);
            site.competing_changes(generation, previous, next, direction == "upgrade");
            site.check(inode, generation + 1, next);
            site.published(&tls, value);
            answer(pending, "once").await;
            prior.endpoint.close(0u32.into(), b"drained");
            let (drained, retired) = active.while_serving("WORKER_DRAINED").await;
            assert_eq!(retired, Some(worker));
            parent = drained;
            drop(prior);
            tls.wait_for_writer();
            site.check(inode, generation + 1, next);
            let stale = format!("{}:{}", generation - 1, revision(next.as_bytes()));
            assert!(command(&site.directory, "APPLY", Some(&stale), previous.as_bytes()).is_err());
            site.check(inode, generation + 1, next);
            worker = successor;
            eprintln!(
                "MANAGED_HANDOFF_CONFIRMED direction={direction} generation={} elapsed_ms={}",
                generation + 1,
                began.elapsed().as_millis()
            );
        }
        for change_ip in [false, true] {
            step(
                "strict managed Retry",
                changed_address(address, &tls, change_ip),
            )
            .await;
        }
        // Final shutdown has no successor. Keep the monitor answering
        // until active requests finish, with readiness explicitly withdrawn.
        let mut closing = Http3::connect(address, &tls).await;
        let pending = closing.pending(&origin, "api/shutdown").await;
        let stop = tokio::spawn(parent.stop_serving());
        closing.goaway().await;
        assert!(get(connect(site.monitor), "/readyz", 503).ends_with("\r\n\r\nunavailable\n"));
        assert!(get(connect(site.monitor), "/healthz", 200).ends_with("\r\n\r\nok\n"));
        let metrics = get(connect(site.monitor), "/metrics", 200);
        for entry in ["pathward_ready 0", "pathward_draining 1"] {
            assert!(metrics.lines().any(|s| s == entry), "missing {entry}");
        }
        answer(pending, "shutdown").await;
        drop(closing);
        stop.await.unwrap();
        assert_eq!(
            origin.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert!(!site.directory.join("control.sock").exists());
        tls.unchanged();
    });
}
