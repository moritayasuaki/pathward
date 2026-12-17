//! Real loopback TLS order, private cache and local CA. No public CA traffic.
use super::*;
use rustls::{ServerConfig, ServerConnection, StreamOwned, pki_types::PrivatePkcs8KeyDer};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    os::unix::fs::DirBuilderExt,
    path::PathBuf,
    thread,
};

struct Temp(PathBuf);
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn certificate_for(domains: &[String]) -> (String, Vec<u8>) {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(domains.to_vec()).unwrap();
    params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    let cert = params.self_signed(&key).unwrap();
    (
        format!("{}\n{}", key.serialize_pem(), cert.pem()),
        cert.der().to_vec(),
    )
}

#[test]
fn standby_is_read_only_and_claim_loads_a_renewal_committed_during_handoff() {
    let dir = std::env::temp_dir().join(format!("pathward-standby-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let dir = Temp(dir);
    let domains = vec!["app.test".to_owned()];
    let open = |standby| {
        Groups::prepare(
            domains.clone(),
            vec![],
            &[],
            &dir.0,
            STAGING,
            vec![],
            public_client_config().unwrap(),
            standby,
        )
    };
    assert!(open(true).is_err());
    assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 0);
    let active = open(false).unwrap();
    // An account exists but there is no usable certificate yet.
    assert!(open(true).is_err());
    let (old, old_der) = certificate_for(&domains);
    active.workers()[0]
        .cache
        .store_certificate(old.as_bytes())
        .unwrap();
    let standby = open(true).unwrap();
    let manager = &standby.workers()[0];
    let cert = || {
        manager
            .identity
            .certificate
            .read()
            .unwrap()
            .as_ref()
            .unwrap()
            .key
            .cert[0]
            .as_ref()
            .to_vec()
    };
    assert_eq!(cert(), old_der);
    assert!(!manager.cache.writable());
    assert!(manager.cache.store_certificate(b"no").is_err());
    assert_eq!(
        manager.cache.promote().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert!(!manager.cache.writable());
    assert!(standby.claim_renewal(&AtomicBool::new(true)).is_err());
    let (latest, latest_der) = certificate_for(&domains);
    active.workers()[0]
        .cache
        .store_certificate(latest.as_bytes())
        .unwrap();
    assert_eq!(cert(), old_der);
    drop(active);
    standby.claim_renewal(&AtomicBool::new(false)).unwrap();
    assert!(manager.cache.writable());
    assert!(open(false).is_err());
    assert_eq!(cert(), latest_der);
    assert!(manager.cache.load_certificate().unwrap().unwrap() == latest.as_bytes());
}

#[test]
fn deferred_finalize_is_polled_without_resubmission_or_certificate_replacement() {
    let dir = std::env::temp_dir().join(format!("pathward-renewal-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let dir = Temp(dir);
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["127.0.0.1".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let ca = Arc::new(
        ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .unwrap(),
    );
    let mut roots = RootCertStore::empty();
    roots.add(cert.der().clone()).unwrap();
    let client = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let base = format!("https://{}", listener.local_addr().unwrap());
    let domains = vec!["app.test".to_owned()];
    let manager = Manager::new(
        domains.clone(),
        &[],
        &dir.0,
        &format!("{base}/directory"),
        vec![],
        Arc::new(client),
    )
    .unwrap();
    let (pem, _) = certificate_for(&domains);
    manager.cache.store_certificate(pem.as_bytes()).unwrap();
    manager
        .identity
        .install(Certificate::parse(pem.as_bytes(), &domains).unwrap(), true)
        .unwrap();
    let before = manager
        .identity
        .certificate
        .read()
        .unwrap()
        .clone()
        .unwrap();

    let worker = thread::spawn(move || {
        let directory = format!(
            r#"{{"newNonce":"{base}/nonce","newAccount":"{base}/account","newOrder":"{base}/order"}}"#
        );
        let ready =
            format!(r#"{{"status":"ready","authorizations":[],"finalize":"{base}/finalize"}}"#);
        // A server can return ready again after accepting the CSR. It can
        // also defer the next GET beyond our remaining order budget.
        for (request, fields, body) in [
            ("GET /directory", String::new(), directory.as_str()),
            ("HEAD /nonce", "Replay-Nonce: YQ\r\n".into(), ""),
            (
                "POST /account",
                format!("Location: {base}/account/1\r\n"),
                "{}",
            ),
            ("HEAD /nonce", "Replay-Nonce: Yg\r\n".into(), ""),
            (
                "POST /order",
                format!("Location: {base}/order/1\r\n"),
                ready.as_str(),
            ),
            ("HEAD /nonce", "Replay-Nonce: Yw\r\n".into(), ""),
            (
                "POST /finalize",
                "Retry-After: 7200\r\n".into(),
                ready.as_str(),
            ),
        ] {
            let deadline = Instant::now() + Duration::from_secs(10);
            let socket = loop {
                match listener.accept() {
                    Ok((socket, _)) => break socket,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < deadline, "missing {request}");
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => panic!("{e}"),
                }
            };
            socket.set_nonblocking(false).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            socket
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let conn = ServerConnection::new(ca.clone()).unwrap();
            let mut stream = BufReader::new(StreamOwned::new(conn, socket));
            let mut line = String::new();
            stream.read_line(&mut line).unwrap();
            assert_eq!(line, format!("{request} HTTP/1.1\r\n"));
            let mut size = None;
            loop {
                line.clear();
                assert!(stream.read_line(&mut line).unwrap() > 0);
                if line == "\r\n" {
                    break;
                }
                if let Some(value) = line.strip_prefix("Content-Length: ") {
                    size = Some(value.trim().parse::<usize>().unwrap());
                }
            }
            let mut input = vec![0; size.unwrap()];
            stream.read_exact(&mut input).unwrap();
            write!(
                stream.get_mut(),
                "HTTP/1.1 200 OK\r\n{fields}Content-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
            stream.get_mut().flush().unwrap();
        }
    });
    let error = future::block_on(manager.order(Instant::now() + ORDER_BUDGET)).unwrap_err();
    worker.join().unwrap();
    let failure = error.get_ref().unwrap().downcast_ref::<Failure>().unwrap();
    assert_eq!(failure.stage, "order_poll");
    assert_eq!(failure.reason, "poll_deferred");
    assert_eq!(RenewalBackoff::new().failed(failure.retry_after), 7200);
    assert!(Arc::ptr_eq(
        &before,
        manager
            .identity
            .certificate
            .read()
            .unwrap()
            .as_ref()
            .unwrap()
    ));
    assert!(manager.cache.load_certificate().unwrap().unwrap() == pem.as_bytes());
}
