//! Loopback TLS and QUIC clients talking to a real HTTP/1 WebSocket backend.
use super::*;
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
};

const GREETING: &[u8] = b"\x81\x02hi";
const UPLOAD: &[u8] = b"\x81\x82\x01\x23\x45\x67\x6e\x48"; // masked "ok"
const REPLY: &[u8] = b"\x81\x02ok";
const CASES: [u16; 4] = [403, 425, 400, 200];

fn request(case: u16) -> http_types::Request<()> {
    let origin = if case == 403 {
        "https://other.example"
    } else {
        "https://app.example"
    };
    let path = if case == 200 { "chat" } else { "refused" };
    let mut req = http_types::Request::builder()
        .method("CONNECT")
        .uri(format!("https://app.example/{path}"))
        .header("origin", origin)
        .header("sec-websocket-version", "13")
        .header("sec-websocket-protocol", "chat");
    if case == 425 {
        req = req.header("early-data", "1");
    }
    if case == 400 {
        req = req.header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==");
    }
    req.body(()).unwrap()
}

fn check_head<T>(response: &http_types::Response<T>, expected: u16) {
    assert_eq!(response.status(), expected);
    for name in [
        "upgrade",
        "connection",
        "sec-websocket-accept",
        "sec-websocket-key",
    ] {
        assert!(!response.headers().contains_key(name), "{name}");
    }
    if expected == 200 {
        assert!(!response.headers().contains_key("content-length"));
        assert_eq!(response.headers()["sec-websocket-protocol"], "chat");
    }
}

fn origin(listener: &TcpListener) {
    let mut socket = tests::accept(listener);
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    socket
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let raw = http::read_head(&mut socket, Instant::now() + Duration::from_secs(3)).unwrap();
    let head = std::str::from_utf8(&raw).unwrap();
    assert!(head.starts_with("GET /chat HTTP/1.1\r\n"));
    assert!(head.contains("\r\nUpgrade: websocket\r\n"));
    assert!(head.contains("\r\nSec-WebSocket-Protocol: chat\r\n"));
    let nonce = head
        .lines()
        .find_map(|line| line.strip_prefix("Sec-WebSocket-Key: "))
        .unwrap();
    assert_eq!(nonce.len(), 24);
    let challenge = format!("{nonce}258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let digest = ring::digest::digest(
        &ring::digest::SHA1_FOR_LEGACY_USE_ONLY,
        challenge.as_bytes(),
    );
    let accept = crate::streaming::base64(digest.as_ref());
    let mut head=format!("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Protocol: chat\r\n\r\n").into_bytes();
    head.extend_from_slice(GREETING);
    socket.write_all(&head).unwrap();
    let mut received = [0u8; UPLOAD.len()];
    socket.read_exact(&mut received).unwrap();
    assert_eq!(received, UPLOAD);
    socket.write_all(REPLY).unwrap();
}

fn exchange(identity: Arc<tls::Identity>, run: impl FnOnce(SocketAddr, &Server)) {
    let backend = TcpListener::bind("127.0.0.1:0").unwrap();
    let parsed=pathward_config::ParsedConfig::parse(&format!(
        "capacity \"shared-nat\"\nsite \"app.example\" {{\ntls \"auto\"\nreverse-proxy \"{}\"\nproxy-stream \"websocket\"\n}}",
        backend.local_addr().unwrap()
    )).unwrap();
    let server = Server::new(&parsed.compile().unwrap()).unwrap();
    let tls = tls::TlsServer::new(identity).unwrap();
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = tcp.local_addr().unwrap();
    let udp = UdpSocket::bind(address).unwrap();
    let stop = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let serving = scope.spawn(|| server.serve_tls_http3(tcp, None, udp, &stop, &tls));
        let backend_thread = scope.spawn(|| origin(&backend));
        let result =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(address, &server)));
        stop.store(true, Ordering::Release);
        serving.join().unwrap().unwrap();
        if let Err(err) = result {
            std::panic::resume_unwind(err);
        }
        backend_thread.join().unwrap();
        assert_eq!(
            backend.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    });
}

#[test]
fn h2_only_approved_connect_reaches_backend_and_relays_both_directions() {
    let (identity, mut client) = tests::tls_pair();
    client.alpn_protocols = vec![b"h2".to_vec()];
    exchange(identity, |address, _| {
        let socket = TcpStream::connect(address).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(8)))
            .unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(8)))
            .unwrap();
        let connection = rustls::ClientConnection::new(
            Arc::new(client),
            rustls::pki_types::ServerName::try_from("app.example").unwrap(),
        )
        .unwrap();
        let mut socket = rustls::StreamOwned::new(connection, socket);
        while socket.conn.is_handshaking() {
            socket.conn.complete_io(&mut socket.sock).unwrap();
        }
        assert_eq!(socket.conn.alpn_protocol(), Some(&b"h2"[..]));
        socket.sock.set_nonblocking(true).unwrap();
        futures_lite::future::block_on(multiplex::bounded(
            Instant::now() + Duration::from_secs(12),
            async {
                let (mut client, driver) = h2::client::handshake(multiplex::Io::new(socket))
                    .await
                    .unwrap();
                futures_lite::future::race(
                    async { panic!("unexpected H2 close: {:?}", driver.await) },
                    async {
                        while !client.is_extended_connect_protocol_enabled() {
                            async_http::pause().await;
                        }
                        for case in CASES {
                            let mut req = request(case);
                            req.extensions_mut()
                                .insert(h2::ext::Protocol::from_static("websocket"));
                            client = client.ready().await.unwrap();
                            let (reply, mut tx) = client.send_request(req, false).unwrap();
                            let response = reply.await.unwrap();
                            check_head(&response, case);
                            if case != 200 {
                                continue;
                            }
                            let mut rx = response.into_body();
                            for expected in [GREETING, REPLY] {
                                let mut got = Vec::new();
                                while got.len() < expected.len() {
                                    let chunk = rx.data().await.unwrap().unwrap();
                                    rx.flow_control().release_capacity(chunk.len()).unwrap();
                                    got.extend_from_slice(&chunk);
                                }
                                assert_eq!(got, expected);
                                if expected == GREETING {
                                    tx.send_data(Bytes::from_static(UPLOAD), false).unwrap();
                                }
                            }
                        }
                    },
                )
                .await;
            },
        ))
        .unwrap();
    });
}

#[test]
fn h3_only_approved_connect_reaches_backend_and_relays_both_directions() {
    let (identity, client) = tests::configs();
    exchange(identity, |address, server| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(multiplex::bounded(
                Instant::now() + Duration::from_secs(12),
                async {
                    let mut endpoint =
                        quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
                    endpoint.set_default_client_config(client);
                    let conn = endpoint
                        .connect(address, "app.example")
                        .unwrap()
                        .await
                        .unwrap();
                    let (mut driver, mut client) =
                        h3::client::new(h3_quinn::Connection::new(conn.clone()))
                            .await
                            .unwrap();
                    futures_lite::future::race(
                        async { panic!("unexpected H3 close: {}", driver.wait_idle().await) },
                        async {
                            while !server.observe.metrics(1, true, false, true, None).contains(
                                "pathward_quic_handshakes_total{outcome=\"confirmed\"} 1\n",
                            ) {
                                async_http::pause().await;
                            }
                            for case in CASES {
                                let mut req = request(case);
                                req.extensions_mut().insert(h3::ext::Protocol::WEBSOCKET);
                                let mut stream = client.send_request(req).await.unwrap();
                                let response = stream.recv_response().await.unwrap();
                                check_head(&response, case);
                                if case != 200 {
                                    continue;
                                }
                                for expected in [GREETING, REPLY] {
                                    let mut got = Vec::new();
                                    while got.len() < expected.len() {
                                        let mut data = stream.recv_data().await.unwrap().unwrap();
                                        got.extend_from_slice(
                                            &data.copy_to_bytes(data.remaining()),
                                        );
                                    }
                                    assert_eq!(got, expected);
                                    if expected == GREETING {
                                        stream.send_data(Bytes::from_static(UPLOAD)).await.unwrap();
                                    }
                                }
                            }
                        },
                    )
                    .await;
                },
            ))
            .unwrap();
    });
}
