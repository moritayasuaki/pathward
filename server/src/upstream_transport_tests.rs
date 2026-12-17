use super::*;
use pathward_config::{ParsedConfig, ProxyLimits};
use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};
use std::{net::TcpListener, thread};

fn origin(address: SocketAddr) -> Upstream {
    let text = format!(
        "site \"app.example\" {{\ntls \"auto\"\nreverse-proxy-https \"origin.example\" \"{address}\"\nproxy-keepalive \"on\"\n}}\n"
    );
    let parsed = ParsedConfig::parse(&text).unwrap();
    Upstream::from_site(&parsed.compile().unwrap().sites()[0])
        .unwrap()
        .unwrap()
}

fn certificate(name: &str) -> (Arc<ServerConfig>, Arc<ClientConfig>) {
    let pair = rcgen::generate_simple_self_signed(vec![name.to_string()]).unwrap();
    let der = pair.cert.der().clone();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(pair.key_pair.serialize_der());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut server = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der.clone()], key.into())
        .unwrap();
    server.alpn_protocols = vec![b"http/1.1".to_vec()];
    server.send_tls13_tickets = 0;
    let mut roots = RootCertStore::empty();
    roots.add(der).unwrap();
    let mut client = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.alpn_protocols = vec![b"http/1.1".to_vec()];
    (Arc::new(server), Arc::new(client))
}

fn forward(backend: &Upstream) -> Result<super::super::Response, Rejection> {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let _peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut client, _) = listener.accept().unwrap();
    let req = http::parse_framed(
        b"POST /api/item?x=y HTTP/1.1\r\nHost: app.example\r\nX-Forwarded-Host: untrusted.example\r\nContent-Length: 4\r\n\r\n",
        443,
    ).unwrap();
    futures_lite::future::block_on(super::super::forward_async(
        Some(backend),
        &req,
        b"test",
        &mut client,
        Instant::now(),
        true,
        443,
        ProxyLimits::default(),
        &[],
        &[],
        None,
    ))
}

fn accepted(
    listener: &TcpListener,
    config: Arc<ServerConfig>,
) -> StreamOwned<ServerConnection, TcpStream> {
    let tcp = super::super::tests::bounded_accept(listener);
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    StreamOwned::new(ServerConnection::new(config).unwrap(), tcp)
}

#[test]
fn verifies_sni_and_uses_the_configured_authority_over_one_tls_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let mut upstream = origin(address);
    assert!(!upstream.allowed(address.port()));
    let (server, trust) = certificate("origin.example");
    upstream.tls.as_mut().unwrap().trust = trust;
    thread::scope(|scope| {
        let task = scope.spawn(|| {
            let mut socket = accepted(&listener, server);
            for value in *b"ab" {
                let mut input = Vec::new();
                while !input.ends_with(b"\r\n\r\ntest") {
                    assert!(input.len() < 16384);
                    let mut chunk = [0; 512];
                    let n = socket.read(&mut chunk).unwrap();
                    assert!(n != 0);
                    input.extend_from_slice(&chunk[..n]);
                }
                let input = String::from_utf8(input).unwrap();
                assert!(input.starts_with(&format!(
                    "POST /api/item?x=y HTTP/1.1\r\nHost: origin.example:{}\r\n",
                    address.port()
                )));
                assert!(input.contains("\r\nX-Forwarded-Host: app.example\r\n"));
                assert!(!input.contains("untrusted.example"));
                assert_eq!(socket.conn.server_name(), Some("origin.example"));
                assert_eq!(socket.conn.alpn_protocol(), Some(&b"http/1.1"[..]));
                socket
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 24576\r\n\r\n")
                    .unwrap();
                socket.write_all(&[value; 24576]).unwrap();
                socket.flush().unwrap();
            }
        });
        for value in *b"ab" {
            let response = forward(&upstream).unwrap();
            assert_eq!(response.status, 200);
            assert_eq!(response.body, vec![value; 24576]);
        }
        task.join().unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    });
}

#[test]
fn untrusted_or_wrong_name_certificates_never_receive_http_or_plaintext_fallback() {
    for name in ["origin.example", "other.example"] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut upstream = origin(listener.local_addr().unwrap());
        let (server, trust) = certificate(name);
        if name != "origin.example" {
            upstream.tls.as_mut().unwrap().trust = trust;
        }
        thread::scope(|scope| {
            let task = scope.spawn(|| {
                let mut socket = accepted(&listener, server);
                assert!(!matches!(socket.read(&mut [0; 256]), Ok(n) if n > 0));
            });
            assert!(matches!(forward(&upstream), Err(Rejection(502))));
            task.join().unwrap();
            assert_eq!(
                listener.accept().unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        });
    }
}

#[test]
fn partial_tls_records_never_mark_an_idle_socket_quiet() {
    let records = [23, 3, 3, 0, 3, 1, 2, 3, 23, 3, 3, 0, 2, 4, 5];
    for i in 0..=records.len() {
        let mut boundary = RecordBoundary::default();
        boundary.account(&records[..i]);
        assert_eq!(boundary.complete(), i == 0 || i == 8 || i == records.len());
        boundary.account(&records[i..]);
        assert!(boundary.complete());
    }
}

#[test]
fn checkout_discards_readable_exhausted_and_stale_sockets() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let upstream = origin(address);
    for i in 0..4 {
        let tcp = TcpStream::connect(address).unwrap();
        let (mut peer, _) = listener.accept().unwrap();
        tcp.set_nonblocking(true).unwrap();
        let mut idle = Idle {
            socket: Socket::local(tcp),
            since: Instant::now(),
        };
        match i {
            0 => idle.since -= IDLE_TIME,
            1 => idle.socket.opened -= MAX_AGE,
            2 => idle.socket.uses = MAX_USES,
            _ => {
                peer.write_all(b"unexpected").unwrap();
                idle.socket.tcp.set_nonblocking(false).unwrap();
                idle.socket
                    .tcp
                    .set_read_timeout(Some(Duration::from_secs(1)))
                    .unwrap();
                assert_eq!(idle.socket.tcp.peek(&mut [0]).unwrap(), 1);
                idle.socket.tcp.set_nonblocking(true).unwrap();
            }
        }
        upstream.live.lock().unwrap().as_mut().unwrap().push(idle);
        upstream.expire();
        assert!(upstream.take(true).unwrap().is_none());
    }
}
