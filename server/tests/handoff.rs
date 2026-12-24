//! Linux process integration. Every network endpoint is scoped to loopback.
#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]
use pathward_server::{acme, secrets::SecretStore, tls};
use rustix::process::{Pid, Signal, kill_process};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned, pki_types::ServerName};
use std::{
    fs,
    io::{self, BufRead, BufReader, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc::{Receiver, channel},
    },
    thread,
    time::{Duration, Instant},
};

#[path = "handoff/managed.rs"]
mod managed;

const WAIT: Duration = Duration::from_secs(20);
static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "pathward-handoff-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }

    fn configure(&self, contents: &str) {
        let staged = self.0.join("staged.kdl");
        fs::write(&staged, contents).unwrap();
        fs::rename(staged, self.0.join("live.kdl")).unwrap();
    }

    fn install(&self, source: &Path) {
        let staged = self.0.join("staged-worker");
        fs::copy(source, &staged).unwrap();
        fs::set_permissions(&staged, fs::Permissions::from_mode(0o700)).unwrap();
        fs::rename(staged, self.0.join("worker")).unwrap();
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Launch {
    Tcp,
    SupervisedH3,
    StandaloneH3,
}

struct Supervisor {
    process: Child,
    logs: Receiver<String>,
}
impl Supervisor {
    fn start(source: &Path, dir: &Scratch, addr: SocketAddr, cache: Option<&Path>) -> Self {
        Self::launch(source, dir, addr, cache, Launch::Tcp)
    }

    fn launch(
        source: &Path,
        dir: &Scratch,
        addr: SocketAddr,
        cache: Option<&Path>,
        mode: Launch,
    ) -> Self {
        let mut command = Command::new(source);
        if mode != Launch::StandaloneH3 {
            command.arg("supervise").arg(dir.0.join("worker"));
        }
        let config = dir.0.join("live.kdl");
        if let Some(cache) = cache {
            command.arg("serve-tls").arg(config).arg(cache).args([
                "--accept-terms",
                "--acme",
                "staging",
                "--listen",
            ]);
        } else {
            command.arg("serve-http").arg(config);
        }
        command.arg(addr.to_string());
        if mode != Launch::Tcp {
            command.arg("--experimental-http3");
        }
        Self::spawn(command)
    }

    fn spawn(mut command: Command) -> Self {
        let mut process = command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let pipe = process.stderr.take().unwrap();
        let (send, logs) = channel();
        thread::spawn(move || {
            for line in BufReader::new(pipe).lines().map_while(Result::ok) {
                if send.send(line).is_err() {
                    break;
                }
            }
        });
        Self { process, logs }
    }

    fn signal(&mut self, signal: Signal) {
        assert!(self.process.try_wait().unwrap().is_none());
        kill_process(Pid::from_child(&self.process), signal).unwrap();
    }

    fn event(&self, expected: &str) -> Option<u32> {
        let end = Instant::now() + WAIT;
        loop {
            let line = self
                .logs
                .recv_timeout(end.saturating_duration_since(Instant::now()))
                .unwrap_or_else(|e| panic!("waiting for {expected} failed with {e}"));
            eprintln!("{line}");
            if matches!(expected, "reload_committed" | "listening")
                && line.contains(&format!("\"event\":\"{expected}\""))
            {
                return None;
            }
            // The previous binary wrote its JSON and newline separately.
            // A complete worker event can follow a complete JSON record.
            let event = line
                .rsplit_once('}')
                .map_or(line.as_str(), |(_, suffix)| suffix);
            let mut words = event.split_ascii_whitespace();
            if let Some(name) = words.next()
                && name.starts_with("WORKER_")
            {
                assert_eq!(name, expected);
                return words.next().and_then(|p| p.parse().ok());
            }
        }
    }

    // Synchronous waits on the log pipe must not stall the current-thread
    // runtime handling QUIC ACKs and control streams during a replacement.
    async fn while_serving(self, name: &'static str) -> (Self, Option<u32>) {
        tokio::task::spawn_blocking(move || {
            let pid = self.event(name);
            (self, pid)
        })
        .await
        .unwrap()
    }

    // Endpoint::close queues a datagram. Keep polling the client runtime
    // while the supervisor waits for its worker to exit.
    async fn stop_serving(mut self) {
        tokio::task::spawn_blocking(move || self.stop())
            .await
            .unwrap();
    }

    fn stop(&mut self) {
        self.signal(Signal::TERM);
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(status) = self.process.try_wait().unwrap() {
                assert!(status.success(), "{status:?}");
                return;
            }
            assert!(Instant::now() < deadline, "supervisor failed to stop");
            thread::sleep(Duration::from_millis(10));
        }
    }
}
impl Drop for Supervisor {
    fn drop(&mut self) {
        if matches!(self.process.try_wait(), Ok(None)) {
            let _ = kill_process(Pid::from_child(&self.process), Signal::TERM);
            let end = Instant::now() + WAIT;
            while matches!(self.process.try_wait(), Ok(None)) {
                if Instant::now() >= end {
                    let _ = self.process.kill();
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
        }
        let _ = self.process.wait();
    }
}

/// Wait until the application has received a complete request, then hold its reply.
fn pending(frontend: SocketAddr, origin: &TcpListener, path: &str) -> (TcpStream, TcpStream) {
    pending_on(connect(frontend), origin, path)
}

fn connect(frontend: SocketAddr) -> TcpStream {
    let client = TcpStream::connect_timeout(&frontend, WAIT).unwrap();
    client.set_read_timeout(Some(WAIT)).unwrap();
    client.set_write_timeout(Some(WAIT)).unwrap();
    client
}

fn pending_on<C: Write>(mut client: C, origin: &TcpListener, path: &str) -> (C, TcpStream) {
    write!(
        client,
        "GET /{path} HTTP/1.1\r\nHost: app.example\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    client.flush().unwrap();
    let upstream = accept_origin(origin);
    let mut input = BufReader::new(&upstream);
    let mut line = String::new();
    input.read_line(&mut line).unwrap();
    assert_eq!(line, format!("GET /{path} HTTP/1.1\r\n"));
    loop {
        line.clear();
        assert!(input.read_line(&mut line).unwrap() > 0);
        if line == "\r\n" {
            break;
        }
    }
    (client, upstream)
}

fn accept_origin(origin: &TcpListener) -> TcpStream {
    let end = Instant::now() + WAIT;
    let upstream = loop {
        match origin.accept() {
            Ok((s, _)) => break s,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < end => {
                thread::sleep(Duration::from_millis(5))
            }
            other => panic!("origin did not receive the request ({other:?})"),
        }
    };
    upstream.set_nonblocking(false).unwrap();
    upstream.set_read_timeout(Some(WAIT)).unwrap();
    upstream.set_write_timeout(Some(WAIT)).unwrap();
    upstream
}

fn complete((client, mut upstream): (impl io::Read, TcpStream), body: &str) {
    use std::io::Read;
    write!(
        upstream,
        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    drop(upstream);
    let mut reply = String::new();
    client.take(32768).read_to_string(&mut reply).unwrap();
    assert!(reply.starts_with("HTTP/1.1 200 "), "{reply}");
    assert!(reply.ends_with(&format!("\r\n\r\n{body}")), "{reply}");
}

fn candidate() -> PathBuf {
    PathBuf::from(
        std::env::var_os("PATHWARD_TEST_BIN")
            .unwrap_or_else(|| env!("CARGO_BIN_EXE_pathward-server").into()),
    )
}

fn fixture() -> (PathBuf, TcpListener, Scratch, String, SocketAddr) {
    let source = candidate();
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    origin.set_nonblocking(true).unwrap();
    let dir = Scratch::new();
    dir.install(&source);
    let config = format!(
        "site \"app.example\" {{\n tls \"auto\"\n reverse-proxy \"{}\"\n proxy-limit \"connections\" \"1\"\n}}\n",
        origin.local_addr().unwrap()
    );
    dir.configure(&config);
    let address = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    (source, origin, dir, config, address)
}

#[test]
fn supervisor_rejects_drift_and_hands_off_the_listener_before_draining() {
    let (source, origin, dir, config, address) = fixture();
    let mut supervisor = Supervisor::start(&source, &dir, address, None);
    let original = supervisor.event("WORKER_ACTIVE").unwrap();
    assert_ne!(original, supervisor.process.id());

    // A parse failure and a valid but different generation both retain the incumbent.
    for text in [
        "invalid".to_owned(),
        config.replace("app.example", "other.example"),
    ] {
        dir.configure(&text);
        supervisor.signal(Signal::USR2);
        supervisor.event("WORKER_REJECTED");
        complete(pending(address, &origin, "unchanged"), "incumbent");
    }
    dir.configure(&config);
    // Atomic replacement gives the successor a different executable inode.
    dir.install(&source);
    let old_request = pending(address, &origin, "inflight");
    supervisor.signal(Signal::USR2);
    let successor = supervisor.event("WORKER_ACTIVE").unwrap();
    assert_ne!(original, successor);
    // Each process allows one exchange on this service. The incumbent's
    // only slot is occupied until we release the older request below.
    complete(pending(address, &origin, "next"), "successor");
    complete(old_request, "inflight");
    assert_eq!(supervisor.event("WORKER_DRAINED"), Some(original));
    complete(pending(address, &origin, "after"), "after");
    assert_eq!(
        origin.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    supervisor.stop();
}

fn local_reply(address: SocketAddr, method: &str, path: &str, status: u16, text: Option<&str>) {
    use std::io::Read;
    let start = Instant::now();
    let mut stream = connect(address);
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: app.example\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).unwrap();
    let mut reply = String::new();
    stream.take(32768).read_to_string(&mut reply).unwrap();
    assert!(
        reply.starts_with(&format!("HTTP/1.1 {status} ")),
        "{method} {path} after {:?}, expected {status}, got {reply}",
        start.elapsed()
    );
    if let Some(body) = text {
        assert!(reply.ends_with(&format!("\r\n\r\n{body}")), "{reply}");
    }
}

#[test]
fn reload_then_replace_keeps_denials_and_does_not_resubmit_a_lost_post() {
    use std::io::Read;
    let (source, origin, dir, _, address) = fixture();
    let root = dir.0.join("public");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("old.txt"), "first").unwrap();
    fs::write(root.join("new.txt"), "second").unwrap();
    fs::write(root.join("private.txt"), "unpublished").unwrap();
    let rules = |file: &str, deny: &str| {
        format!(
            "site \"app.example\" {{\n tls \"auto\"\n root \"{}\"\n publish \"/read\" \"{file}\"\n deny \"{deny}\"\n reverse-proxy \"{}\"\n proxy-path \"/api\"\n proxy-timeout \"response-head\" \"20s\"\n proxy-timeout \"total\" \"30s\"\n}}\n",
            root.display(),
            origin.local_addr().unwrap()
        )
    };
    let old = rules("old.txt", "/api/private");
    let current = rules("new.txt", "/api");
    dir.configure(&old);
    let mut supervisor = Supervisor::start(&source, &dir, address, None);
    let first = supervisor.event("WORKER_ACTIVE").unwrap();
    local_reply(address, "GET", "/read", 200, Some("first"));
    local_reply(address, "GET", "/private.txt", 404, None);
    local_reply(address, "GET", "/api/private", 404, None);

    // The application has already processed the body when the policy is tightened.
    let mut client = connect(address);
    client.write_all(b"POST /api/write HTTP/1.1\r\nHost: app.example\r\nContent-Length: 4\r\nConnection: close\r\n\r\nonce").unwrap();
    let mut upstream = BufReader::new(accept_origin(&origin));
    let mut line = String::new();
    upstream.read_line(&mut line).unwrap();
    assert_eq!(line, "POST /api/write HTTP/1.1\r\n");
    loop {
        line.clear();
        assert!(upstream.read_line(&mut line).unwrap() > 0);
        if line == "\r\n" {
            break;
        }
    }
    let mut body = [0u8; 4];
    upstream.read_exact(&mut body).unwrap();
    assert_eq!(&body, b"once");
    assert!(upstream.buffer().is_empty());

    dir.configure(&current);
    supervisor.signal(Signal::HUP);
    supervisor.event("reload_committed");
    let restricted = || {
        local_reply(address, "GET", "/read", 200, Some("second"));
        local_reply(address, "GET", "/old.txt", 404, None);
        local_reply(address, "POST", "/api/write", 404, None);
    };
    restricted();
    // A valid worker with the earlier, wider policy must be refused.
    dir.configure(&old);
    supervisor.signal(Signal::USR2);
    supervisor.event("WORKER_REJECTED");
    dir.configure(&current);
    dir.install(&source);
    supervisor.signal(Signal::USR2);
    assert_ne!(supervisor.event("WORKER_ACTIVE").unwrap(), first);
    // Lose the reply while draining the old process. There is no new owner
    // for this request, even though the new process is already accepting.
    upstream
        .get_ref()
        .shutdown(std::net::Shutdown::Write)
        .unwrap();
    // Also rule out a second request on this same upstream socket.
    assert_eq!(upstream.read(&mut [0; 1]).unwrap(), 0);
    let mut reply = String::new();
    client.take(32768).read_to_string(&mut reply).unwrap();
    assert!(
        reply.is_empty() || reply.starts_with("HTTP/1.1 502 "),
        "{reply}"
    );
    assert_eq!(supervisor.event("WORKER_DRAINED"), Some(first));
    restricted();
    supervisor.stop();
    assert_eq!(
        origin.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

fn groups(cache: &Path) -> acme::Groups {
    acme::Groups::new(
        vec!["app.example".to_owned()],
        vec![],
        &[],
        cache,
        acme::STAGING,
        vec![],
        acme::public_client_config().unwrap(),
    )
    .unwrap()
}

fn writer_locked(cache: &Path) -> bool {
    // An exclusive directory lock must block even a shared reader. Never
    // acquire a writer lock in the interval between the two processes.
    let directory = fs::File::open(cache).unwrap();
    match rustix::fs::flock(
        &directory,
        rustix::fs::FlockOperation::NonBlockingLockShared,
    ) {
        Ok(()) => false,
        Err(rustix::io::Errno::AGAIN) => true,
        Err(e) => panic!("cannot check cache ownership ({e})"),
    }
}

struct CachedTls {
    cache: PathBuf,
    account: Vec<u8>,
    pem: String,
    cert: rustls::pki_types::CertificateDer<'static>,
}

impl CachedTls {
    fn new(dir: &Scratch) -> Self {
        let cache = dir.0.join("cache");
        // Initialize the real account binding, without running an ACME worker.
        drop(groups(&cache));
        let pair = rcgen::generate_simple_self_signed(vec!["app.example".to_owned()]).unwrap();
        let pem = format!("{}{}", pair.key_pair.serialize_pem(), pair.cert.pem());
        let account = {
            let store = SecretStore::open(&cache, &[]).unwrap();
            store.store_certificate(pem.as_bytes()).unwrap();
            store.load_account().unwrap().unwrap()
        };
        // Fail before launching a network-capable worker if the fixture is due.
        let (start, end) = groups(&cache).workers()[0]
            .identity()
            .certificate_times()
            .unwrap();
        assert!(!pathward::tls::renewal_due(
            start,
            end,
            tls::unix_now().unwrap()
        ));

        Self {
            cache,
            account,
            pem,
            cert: pair.cert.der().clone(),
        }
    }

    fn client(&self, alpn: &[u8]) -> ClientConfig {
        let mut roots = RootCertStore::empty();
        roots.add(self.cert.clone()).unwrap();
        let mut client =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();

        client.alpn_protocols = vec![alpn.to_vec()];
        client
    }

    fn quic(&self) -> quinn::ClientConfig {
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(self.client(b"h3")).unwrap();
        quinn::ClientConfig::new(Arc::new(crypto))
    }

    fn unchanged(&self) {
        let store = SecretStore::open(&self.cache, &[]).unwrap();
        assert!(store.load_certificate().unwrap().unwrap() == self.pem.as_bytes());
        assert!(store.load_account().unwrap().unwrap() == self.account);
    }

    fn wait_for_writer(&self) {
        let end = Instant::now() + WAIT;
        while !writer_locked(&self.cache) {
            assert!(Instant::now() < end, "replacement has no ACME writer lock");
            thread::sleep(Duration::from_millis(20));
        }
    }
}

#[test]
fn supervisor_serves_cached_tls_and_transfers_the_exclusive_acme_writer() {
    tls_handoff(None);
}

fn tls_handoff(previous: Option<&Path>) {
    let (source, origin, dir, _, address) = fixture();
    let tls = CachedTls::new(&dir);
    let client = Arc::new(tls.client(b"http/1.1"));
    let request = |path: &str| {
        let name = ServerName::try_from("app.example").unwrap();
        let connection = ClientConnection::new(client.clone(), name).unwrap();
        let (stream, upstream) = pending_on(
            StreamOwned::new(connection, connect(address)),
            &origin,
            path,
        );
        assert_eq!(stream.conn.alpn_protocol(), Some(&b"http/1.1"[..]));
        assert_eq!(stream.conn.peer_certificates().unwrap()[0], tls.cert);
        (stream, upstream)
    };

    let incumbent = previous.unwrap_or(&source);
    dir.install(incumbent);
    let mut supervisor = Supervisor::start(incumbent, &dir, address, Some(&tls.cache));
    let mut original = supervisor.event("WORKER_ACTIVE").unwrap();
    assert!(writer_locked(&tls.cache));
    complete(request("before"), "before");
    for worker in std::iter::once(source.as_path()).chain(previous) {
        dir.install(worker);
        let existing = request("old");
        supervisor.signal(Signal::USR2);
        let successor = supervisor.event("WORKER_ACTIVE").unwrap();
        assert_ne!(original, successor);
        assert!(writer_locked(&tls.cache));
        complete(request("new"), "new");
        complete(existing, "old");
        assert_eq!(supervisor.event("WORKER_DRAINED"), Some(original));
        tls.wait_for_writer();
        complete(request("after"), "after");
        original = successor;
    }
    supervisor.stop();
    tls.unchanged();
}

fn binary(name: &str) -> PathBuf {
    let path = PathBuf::from(std::env::var_os(name).unwrap_or_else(|| panic!("missing {name}")));
    assert!(path.is_absolute() && path.is_file(), "{name}");
    path
}

fn distinct(path: &Path, other: &Path) {
    assert!(
        fs::read(path).unwrap() != fs::read(other).unwrap(),
        "expected different executable versions"
    );
}

#[test]
#[ignore = "requires PATHWARD_PREVIOUS_BIN with the TCP supervisor protocol"]
fn cross_version_tcp_supervisor_upgrades_then_rolls_back_on_the_same_listener() {
    let previous = binary("PATHWARD_PREVIOUS_BIN");
    distinct(&previous, &candidate());
    tls_handoff(Some(&previous));
}

type Response = h3::client::RequestStream<h3_quinn::BidiStream<bytes::Bytes>, bytes::Bytes>;

struct Http3 {
    endpoint: quinn::Endpoint,
    client: h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>,
    _driver: h3::client::Connection<h3_quinn::Connection, bytes::Bytes>,
    control: quinn::RecvStream,
}

// A stalled operation should identify the phase before the whole test times out.
// This bounds only the test client. The worker's drain budget is independent.
async fn step<T>(phase: &str, task: impl Future<Output = T>) -> T {
    tokio::time::timeout(WAIT, task)
        .await
        .unwrap_or_else(|_| panic!("HTTP/3 {phase} timed out after {WAIT:?}"))
}

impl Http3 {
    async fn connect(address: SocketAddr, tls: &CachedTls) -> Self {
        step("handshake and SETTINGS", Self::open(address, tls)).await
    }

    async fn open(address: SocketAddr, tls: &CachedTls) -> Self {
        // Use a different peer IP to detect a relay substituting its own address.
        let mut endpoint = quinn::Endpoint::client("127.0.0.2:0".parse().unwrap()).unwrap();
        endpoint.set_default_client_config(tls.quic());
        let quic = endpoint
            .connect(address, "app.example")
            .unwrap()
            .await
            .unwrap();
        let (driver, client) = h3::client::new(h3_quinn::Connection::new(quic.clone()))
            .await
            .unwrap();
        // Drive the pinned server's control stream directly. Checking the
        // client driver's closing flag races delivery and hides the GOAWAY ID.
        let mut control = quic.accept_uni().await.unwrap();
        let mut prelude = [0; 3];
        control.read_exact(&mut prelude).await.unwrap();
        assert_eq!(&prelude[..2], &[0, 4]); // Control stream and SETTINGS.
        assert!(prelude[2] < 64);
        control
            .read_exact(&mut vec![0; prelude[2] as usize])
            .await
            .unwrap();
        let mut session = Self {
            endpoint,
            client,
            _driver: driver,
            control,
        };
        session.denied().await;
        session
    }

    fn private() -> http_types::Request<()> {
        http_types::Request::builder()
            .uri("https://app.example/private")
            .body(())
            .unwrap()
    }

    async fn denied(&mut self) {
        let mut stream = self.client.send_request(Self::private()).await.unwrap();
        stream.finish().await.unwrap();
        assert_eq!(
            step("private response", stream.recv_response())
                .await
                .unwrap()
                .status(),
            404
        );
    }

    async fn goaway(&mut self) {
        // Requests 0 (denied) and 4 (pending POST) were accepted.
        // Neither may be marked safe to repeat on the successor.
        let mut goaway = [0; 3];
        tokio::time::timeout(Duration::from_secs(4), self.control.read_exact(&mut goaway))
            .await
            .expect("missing HTTP/3 GOAWAY during drain")
            .unwrap();
        assert_eq!(goaway, [7, 1, 8]);
    }

    async fn pending(
        &mut self,
        origin: &TcpListener,
        path: &str,
    ) -> (Response, tokio::net::TcpStream) {
        step(path, self.post(origin, path))
            .await
            .unwrap_or_else(|status| {
                panic!("POST /{path} returned {status} before origin dispatch")
            })
    }

    async fn post(
        &mut self,
        origin: &TcpListener,
        path: &str,
    ) -> Result<(Response, tokio::net::TcpStream), http_types::StatusCode> {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt};
        let request = http_types::Request::builder()
            .method("POST")
            .uri(format!("https://app.example/{path}"))
            .header("content-length", "4")
            .body(())
            .unwrap();
        let mut stream = self.client.send_request(request).await.unwrap();
        stream
            .send_data(bytes::Bytes::from_static(b"once"))
            .await
            .unwrap();
        stream.finish().await.unwrap();

        let listener = tokio::net::TcpListener::from_std(origin.try_clone().unwrap()).unwrap();
        // A local denial or failure cannot wake accept(). Observe the client
        // concurrently so that the actual status or transport error is visible.
        let upstream =
            futures_lite::future::or(async { Ok(listener.accept().await.unwrap().0) }, async {
                let reply = stream
                    .recv_response()
                    .await
                    .unwrap_or_else(|e| panic!("POST /{path} failed before origin dispatch: {e}"));
                Err(reply.status())
            })
            .await?;
        let mut input = tokio::io::BufReader::new(upstream);
        let mut line = String::new();
        input.read_line(&mut line).await.unwrap();
        assert_eq!(line, format!("POST /{path} HTTP/1.1\r\n"));
        let mut forwarded = false;
        loop {
            line.clear();
            assert!(input.read_line(&mut line).await.unwrap() > 0);
            if line == "\r\n" {
                break;
            }
            forwarded |= line.eq_ignore_ascii_case("X-Forwarded-For: 127.0.0.2\r\n");
        }
        assert!(forwarded, "HTTP/3 worker lost the original client address");
        let mut body = [0; 4];
        input.read_exact(&mut body).await.unwrap();
        assert_eq!(&body, b"once");
        assert!(input.buffer().is_empty());
        Ok((stream, input.into_inner()))
    }
}

impl Drop for Http3 {
    fn drop(&mut self) {
        self.endpoint.close(0u32.into(), b"done");
    }
}

async fn answer(exchange: (Response, tokio::net::TcpStream), label: &str) {
    step(label, finish_reply(exchange, label)).await;
}

async fn finish_reply((mut stream, mut upstream): (Response, tokio::net::TcpStream), label: &str) {
    use bytes::Buf;
    use tokio::io::AsyncWriteExt;
    // More than one datagram, so the retiring worker must still process ACKs.
    let body = label.repeat(4096);
    let reply = format!(
        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    upstream.write_all(reply.as_bytes()).await.unwrap();
    drop(upstream);
    assert_eq!(stream.recv_response().await.unwrap().status(), 200);
    let mut received = Vec::new();
    while let Some(mut data) = stream.recv_data().await.unwrap() {
        received.extend_from_slice(&data.copy_to_bytes(data.remaining()));
    }
    assert_eq!(received.len(), body.len());
    assert!(received == body.as_bytes());
}

fn run_http3(test: impl Future<Output = ()>) {
    // Only one test in this process should be selecting a joint TCP/UDP
    // port at a time, even if the test runner is parallel.
    static H3: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = H3.lock().unwrap_or_else(|poison| poison.into_inner());
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            tokio::time::timeout(WAIT * 6, test)
                .await
                .expect("HTTP/3 handoff timed out")
        });
}

fn h3_site(dir: &Scratch, config: &str) -> CachedTls {
    dir.configure(&config.replace(" reverse-proxy", " deny \"/private\"\n reverse-proxy"));
    CachedTls::new(dir)
}

#[test]
fn http3_replacement_drains_an_open_stream_while_the_successor_serves_then_rolls_back() {
    run_http3(async {
        let (source, origin, dir, config, address) = fixture();
        let tls = h3_site(&dir, &config);
        let incumbent = if std::env::var_os("PATHWARD_COMPAT_BIN").is_some() {
            let bin = binary("PATHWARD_COMPAT_BIN");
            distinct(&bin, &source);
            bin
        } else {
            source.clone()
        };
        dir.install(&incumbent);
        let mut parent = Supervisor::launch(
            &source,
            &dir,
            address,
            Some(&tls.cache),
            Launch::SupervisedH3,
        );
        let mut worker = parent.event("WORKER_ACTIVE").unwrap();
        for (direction, installed) in [("upgrade", &source), ("rollback", &incumbent)] {
            dir.install(installed);
            let mut prior = Http3::connect(address, &tls).await;
            let pending = prior.pending(&origin, "inflight").await;
            parent.signal(Signal::USR2);
            let started = Instant::now();
            let (active, successor) = parent.while_serving("WORKER_ACTIVE").await;
            let successor = successor.unwrap();
            assert_ne!(worker, successor);
            prior.goaway().await;

            // The old process's single application slot is still held. A fresh
            // QUIC connection must reach the successor on the very same port.
            let mut next = Http3::connect(address, &tls).await;
            answer(next.pending(&origin, "new").await, "fresh").await;
            answer(pending, "inflight").await;
            prior.endpoint.close(0u32.into(), b"drained");
            // The actual worker exit, not the local client's unrelated
            // retransmission timeout, defines the end of the overlap.
            let (drained, retired) = active.while_serving("WORKER_DRAINED").await;
            assert_eq!(retired, Some(worker));
            parent = drained;
            next.denied().await;
            drop(prior);
            drop(next);
            step("ACME writer transfer", async {
                while !writer_locked(&tls.cache) {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await;
            eprintln!(
                "HTTP3_OVERLAP_CONFIRMED elapsed_ms={} direction={direction}",
                started.elapsed().as_millis()
            );
            worker = successor;
        }
        parent.stop_serving().await;
        assert_eq!(
            origin.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        tls.unchanged();
    });
}

#[test]
fn http3_worker_drain_expires_a_held_post_without_replaying_it() {
    run_http3(async {
        use tokio::io::AsyncReadExt;
        let (source, origin, dir, config, address) = fixture();
        let tls = h3_site(&dir, &config);
        let mut parent = Supervisor::launch(
            &source,
            &dir,
            address,
            Some(&tls.cache),
            Launch::SupervisedH3,
        );
        let old = parent.event("WORKER_ACTIVE").unwrap();
        let mut prior = Http3::connect(address, &tls).await;
        let (_stream, mut held) = prior.pending(&origin, "held").await;
        parent.signal(Signal::USR2);
        let (active, successor) = parent.while_serving("WORKER_ACTIVE").await;
        let began = Instant::now();
        assert_ne!(old, successor.unwrap());
        // Observe EOF concurrently so a slow successor cannot mask an early
        // close. The origin head budget is ten seconds. Only the worker drain
        // should close this socket around five seconds after WORKER_ACTIVE.
        let (elapsed, served) = futures_lite::future::zip(
            async {
                let mut byte = [0];
                assert_eq!(
                    step("held origin EOF", held.read(&mut byte)).await.unwrap(),
                    0
                );
                began.elapsed()
            },
            async {
                prior.goaway().await;
                let mut fresh = Http3::connect(address, &tls).await;
                answer(fresh.pending(&origin, "during").await, "during").await;
                began.elapsed()
            },
        )
        .await;
        assert!(
            served < elapsed,
            "successor served at {served:?}, held origin closed at {elapsed:?}"
        );
        assert!(
            (Duration::from_secs(4)..Duration::from_secs(6)).contains(&elapsed),
            "held origin closed after {elapsed:?}"
        );
        let (retired, pid) = active.while_serving("WORKER_DRAINED").await;
        assert_eq!(pid, Some(old));
        drop(prior);
        let mut after = Http3::connect(address, &tls).await;
        answer(after.pending(&origin, "after").await, "after").await;
        drop(after);
        retired.stop_serving().await;
        assert_eq!(
            origin.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        tls.unchanged();
        eprintln!(
            "HTTP3_HELD_POST_CLOSED elapsed_ms={} successor_ms={}",
            elapsed.as_millis(),
            served.as_millis()
        );
    });
}

#[test]
#[ignore = "requires PATHWARD_RELEASE_BIN from before worker supervision"]
fn cross_version_http3_restart_and_rollback_keep_cache_and_reject_incompatible_worker() {
    run_http3(async {
        let (source, origin, dir, config, address) = fixture();
        let release = binary("PATHWARD_RELEASE_BIN");
        distinct(&release, &source);
        let tls = h3_site(&dir, &config);
        // The earlier release exclusively binds UDP itself. Moving into or
        // out of supervised mode requires a planned stop, including rollback.
        for (program, mode) in [
            (&release, Launch::StandaloneH3),
            (&source, Launch::SupervisedH3),
            (&release, Launch::StandaloneH3),
        ] {
            let mut server = Supervisor::launch(program, &dir, address, Some(&tls.cache), mode);
            if mode == Launch::StandaloneH3 {
                server.event("listening");
            } else {
                server.event("WORKER_ACTIVE").unwrap();
                dir.install(&release);
            }
            let mut client = Http3::connect(address, &tls).await;
            if mode == Launch::SupervisedH3 {
                server.signal(Signal::USR2);
                let (unchanged, pid) = server.while_serving("WORKER_REJECTED").await;
                assert!(pid.is_none());
                server = unchanged;
                // Both the original connection and fresh arrivals must work.
                client.denied().await;
                drop(Http3::connect(address, &tls).await);
            }
            answer(client.pending(&origin, "version").await, "checked").await;
            drop(client);
            server.stop_serving().await;
            tls.unchanged();
        }
        assert_eq!(
            origin.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    });
}

// Pause reads on the original client socket until a real Retry has arrived.
// The single-threaded runtime cannot poll between opening the gate and
// rebind(), which wakes Quinn and retains the original receive socket.
#[derive(Debug)]
struct Paused {
    socket: Arc<dyn quinn::AsyncUdpSocket>,
    open: AtomicBool,
}

impl quinn::AsyncUdpSocket for Paused {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }
    fn create_io_poller(self: Arc<Self>) -> std::pin::Pin<Box<dyn quinn::UdpPoller>> {
        self.socket.clone().create_io_poller()
    }
    fn try_send(&self, tx: &quinn::udp::Transmit<'_>) -> io::Result<()> {
        self.socket.try_send(tx)
    }
    fn poll_recv(
        &self,
        cx: &mut std::task::Context<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> std::task::Poll<io::Result<usize>> {
        if !self.open.load(Ordering::Acquire) {
            return std::task::Poll::Pending;
        }
        self.socket.poll_recv(cx, bufs, meta)
    }
}

async fn changed_address(address: SocketAddr, tls: &CachedTls, change_ip: bool) {
    use std::net::UdpSocket;
    let udp = UdpSocket::bind("127.0.0.2:0").unwrap();
    udp.set_nonblocking(true).unwrap();
    let gate = Arc::new(Paused {
        socket: quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, udp.try_clone().unwrap())
            .unwrap(),
        open: AtomicBool::new(false),
    });
    let mut endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        gate.clone(),
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();
    endpoint.set_default_client_config(tls.quic());
    let pending = endpoint.connect(address, "app.example").unwrap();
    let mut header = [0; 5];
    loop {
        match udp.peek_from(&mut header) {
            Ok((5, peer)) if peer == address => break,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                tokio::time::sleep(Duration::from_millis(2)).await
            }
            other => panic!("expected a Retry on the original socket: {other:?}"),
        }
    }
    assert_eq!(header[0] & 0xb0, 0xb0);
    assert_eq!(header[1..], 1u32.to_be_bytes());
    let before = endpoint.local_addr().unwrap();
    let next = if change_ip {
        UdpSocket::bind(("127.0.0.3", before.port())).unwrap()
    } else {
        UdpSocket::bind((before.ip(), 0)).unwrap()
    };
    gate.open.store(true, Ordering::Release);
    endpoint.rebind(next).unwrap();
    let after = endpoint.local_addr().unwrap();
    assert_eq!(before.ip() != after.ip(), change_ip);
    assert_eq!(before.port() == after.port(), change_ip);
    assert!(
        matches!(pending.await, Err(quinn::ConnectionError::ConnectionClosed(close))
        if close.error_code == quinn::TransportErrorCode::INVALID_TOKEN)
    );
}

#[test]
fn http3_supervision_preserves_strict_retry_ip_and_port_checks() {
    run_http3(async {
        let (source, origin, dir, config, address) = fixture();
        let tls = h3_site(&dir, &config);
        let parent = Supervisor::launch(
            &source,
            &dir,
            address,
            Some(&tls.cache),
            Launch::SupervisedH3,
        );
        parent.event("WORKER_ACTIVE").unwrap();
        for change_ip in [false, true] {
            tokio::time::timeout(WAIT, changed_address(address, &tls, change_ip))
                .await
                .unwrap();
        }
        let mut fresh = Http3::connect(address, &tls).await;
        // GET /private already returned 404. A nonempty POST to the same
        // non-proxy route exceeds its zero body limit during header parsing.
        let rejected = step("denied POST", fresh.post(&origin, "private")).await;
        assert_eq!(rejected.err(), Some(http_types::StatusCode::BAD_REQUEST));
        drop(fresh);
        parent.stop_serving().await;
        assert_eq!(
            origin.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    });
}
