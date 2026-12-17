//! Transport-only comparison. Everything here uses private loopback sockets.
//! The server deliberately offers a bounded synthetic 0.5-RTT flight to
//! measure Quinn's credit. PathWard's HTTP responder is not invoked.

use super::*;
use std::sync::Mutex;

// Remember exactly the first token even if the server supplies another.
// This lets the test exercise the server's replay check with the same token.
#[derive(Default)]
struct FirstToken(Mutex<Option<Bytes>>);

impl quinn::TokenStore for FirstToken {
    fn insert(&self, _: &str, token: Bytes) {
        self.0.lock().unwrap().get_or_insert(token);
    }
    fn take(&self, _: &str) -> Option<Bytes> {
        self.0.lock().unwrap().clone()
    }
}

// Test-only log with capacity one and no eviction. A fresh token can skip
// Retry at most once for the entire endpoint. Check the nonce on replay.
#[derive(Default)]
struct SingleUse {
    spent: Mutex<Option<u128>>,
    replay: AtomicBool,
}

impl quinn::TokenLog for SingleUse {
    fn check_and_insert(
        &self,
        nonce: u128,
        _: std::time::SystemTime,
        _: Duration,
    ) -> Result<(), quinn::TokenReuseError> {
        let mut spent = self.spent.lock().unwrap();
        if let Some(first) = *spent {
            self.replay.store(first == nonce, Ordering::Release);
            return Err(quinn::TokenReuseError);
        }
        *spent = Some(nonce);
        Ok(())
    }
}

async fn challenge(server: &quinn::Endpoint) -> quinn::Connection {
    let first = server.accept().await.unwrap();
    assert!(!first.remote_address_validated());
    let peer = first.remote_address();
    first.retry().unwrap();
    let returned = server.accept().await.unwrap();
    assert_eq!(returned.remote_address(), peer);
    assert!(returned.remote_address_validated() && !returned.may_retry());
    returned.await.unwrap()
}

fn run(test: impl Future<Output = ()>) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(12), test)
                .await
                .unwrap();
        });
}

#[test]
fn last_challenge_can_complete_and_excess_initial_gets_no_reply() {
    run(async {
        let (identity, config) = configs();
        let tls = tls::TlsServer::new(identity).unwrap();
        let local = "127.0.0.1:0".parse().unwrap();
        let server = quinn::Endpoint::server(tls.quic_config().unwrap(), local).unwrap();
        let addr = server.local_addr().unwrap();
        let mut client = quinn::Endpoint::client(local).unwrap();
        client.set_default_client_config(config);
        let mut budget = admission::Admission::new(false).retry_budget();
        let observe = crate::observe::Observability::default();
        let now = Instant::now();
        for _ in 1..pathward::release::capacity_burst(false, true) {
            assert!(budget.take(addr.ip(), now));
        }
        let client_conn = client.connect(addr, "app.example").unwrap();
        let fresh = server.accept().await.unwrap();
        assert!(check_address(fresh, &mut budget, &observe, now).is_none());
        assert!(!budget.take(addr.ip(), now));
        let returned = server.accept().await.unwrap();
        let accepted = check_address(returned, &mut budget, &observe, now).unwrap();
        let _confirmed = accepted.await.unwrap();
        let _connected = client_conn.await.unwrap();

        let gate = Gate::new(addr);
        let _other = client.connect(gate.addr, "app.example").unwrap();
        let excess = server.accept().await.unwrap();
        assert_eq!(excess.remote_address(), gate.addr);
        assert!(check_address(excess, &mut budget, &observe, now).is_none());
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(gate.traffic.to_client.load(Ordering::Relaxed), 0);
        let metrics = observe.metrics(1, true, false, false, None);
        assert!(metrics.contains("pathward_quic_retry_challenges_total 1\n"));
        assert!(metrics.contains("pathward_quic_retry_dropped_total 1\n"));
        assert!(metrics.contains("pathward_quic_address_validated_total 1\n"));
        assert!(metrics.contains("pathward_quic_invalid_token_observed_total 0\n"));
    });
}

#[test]
fn port_change_during_retry_stays_unvalidated() {
    run(async {
        let observe = Arc::new(crate::observe::Observability::default());
        let _events = token::observe_invalid_tokens(&observe);
        let (identity, config) = configs();
        let tls = tls::TlsServer::new(identity).unwrap();
        let local = "127.0.0.1:0".parse().unwrap();
        let (server, socket) = observed_endpoint(&tls, local);
        let mut client = quinn::Endpoint::client(local).unwrap();
        client.set_default_client_config(config);
        let pending = client
            .connect(server.local_addr().unwrap(), "app.example")
            .unwrap();
        let first = server.accept().await.unwrap();
        let original = first.remote_address();
        // Quinn keeps the previous receive socket during rebinding. The
        // challenge reaches the original port and the reply uses the new one.
        client.rebind(UdpSocket::bind(local).unwrap()).unwrap();
        let changed = client.local_addr().unwrap();
        assert_eq!(changed.ip(), original.ip());
        assert_ne!(changed.port(), original.port());
        let mut budget = admission::Admission::new(false).retry_budget();
        assert_eq!(
            observe.quic_invalid_token_observed.load(Ordering::Relaxed),
            0
        );
        assert!(check_address(first, &mut budget, &observe, Instant::now()).is_none());
        assert!(matches!(
            pending.await,
            Err(quinn::ConnectionError::ConnectionClosed(close))
                if close.error_code == quinn::TransportErrorCode::INVALID_TOKEN
        ));
        // Rebinding can also schedule a fresh Initial on the new socket.
        // No such attempt may inherit the old path's address proof.
        while let Some(Some(extra)) = futures_lite::future::poll_once(server.accept()).await {
            assert!(!extra.remote_address_validated() && extra.may_retry());
            extra.ignore();
        }
        assert_eq!(observe.quic_retries.load(Ordering::Relaxed), 1);
        let log = socket.log.lock().unwrap();
        assert_eq!(log.paths.len(), 2);
        assert_eq!(log.paths[&original].retries, 1);
        assert!(log.paths[&changed].attempted > 0);
        assert_eq!(log.paths[&changed].retries, 0);
        println!("QUIC_TRACE rebind {:?}", log.events);
        // Quinn may reject multiple Initial packets for one connection.
        assert!(observe.quic_invalid_token_observed.load(Ordering::Relaxed) >= 1);
        let metrics = observe.metrics(1, true, false, true, None);
        for name in [
            "retry_dropped",
            "address_validated",
            "admission_rejected",
            "handshakes_started",
        ] {
            assert!(metrics.contains(&format!("pathward_quic_{name}_total 0\n")));
        }
    });
}

#[test]
fn quic_diagnostics_separate_admission_bad_identity_and_withheld_finished() {
    run(async {
        let config = pathward_config::ParsedConfig::parse(
            "site \"app.example\" {\ntls \"auto\"\nreverse-proxy \"127.0.0.1:8080\"\n}",
        )
        .unwrap();
        let server = Server::new(&config.compile().unwrap()).unwrap();
        let (identity, config) = configs();
        let tls = tls::TlsServer::new(identity).unwrap();
        let local: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let socket = UdpSocket::bind(local).unwrap();
        let addr = socket.local_addr().unwrap();
        let slots = Arc::new(admission::Admission::new(false));
        let full: Vec<_> = (0..pathward::release::capacity_peer(false))
            .map(|_| slots.acquire(addr.ip(), false).unwrap())
            .collect();
        let stop = AtomicBool::new(false);
        let bytes = delivery::Budget::default();
        let (ready, started) = std::sync::mpsc::sync_channel(1);
        let listen = serve(
            &server,
            Socket::Direct(socket),
            &tls,
            &slots,
            &bytes,
            &stop,
            ready,
        );
        let exercise = async {
            let mut client = quinn::Endpoint::client(local).unwrap();
            client.set_default_client_config(config);
            // Address proof succeeds, but a full peer must not start TLS.
            assert!(client.connect(addr, "app.example").unwrap().await.is_err());
            drop(full);
            // The peer is now admitted, but this SNI is not served.
            assert!(
                client
                    .connect(addr, "unknown.example")
                    .unwrap()
                    .await
                    .is_err()
            );
            // The client sees the server flight, but the server will never
            // see the client's Finished. Do not classify this as success.
            let gate = Gate::new(addr);
            gate.hold.store(true, Ordering::Release);
            let _pending = client
                .connect(gate.addr, "app.example")
                .unwrap()
                .await
                .unwrap();
            loop {
                let metrics = server.observe.metrics(1, true, false, true, None);
                if metrics.contains("pathward_quic_handshakes_total{outcome=\"timeout\"} 1\n") {
                    assert!(gate.held.load(Ordering::Relaxed) > 0);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            stop.store(true, Ordering::Release);
        };
        let (result, ()) = futures_lite::future::zip(listen, exercise).await;
        result.unwrap();
        started.try_recv().unwrap();
        let metrics = server.observe.metrics(1, true, false, true, None);
        assert!(metrics.contains("pathward_quic_address_validated_total 3\n"));
        assert!(metrics.contains("pathward_quic_admission_rejected_total 1\n"));
        assert!(metrics.contains("pathward_quic_handshakes_started_total 2\n"));
        assert!(metrics.contains("pathward_quic_handshakes_total{outcome=\"failed\"} 1\n"));
        assert!(metrics.contains("pathward_quic_handshakes_total{outcome=\"confirmed\"} 0\n"));
        assert!(metrics.contains("pathward_quic_handshakes_total{outcome=\"abandoned\"} 0\n"));
        assert!(metrics.contains("pathward_quic_invalid_token_observed_total 0\n"));
        assert!(!metrics.contains("unknown.example") && !metrics.contains("127.0.0.1"));
    });
}

#[test]
fn shared_nat_allows_24_fresh_handshakes_in_one_burst() {
    run(async {
        let (identity, config) = configs();
        let tls = tls::TlsServer::new(identity).unwrap();
        let local = "127.0.0.1:0".parse().unwrap();
        let server = quinn::Endpoint::server(tls.quic_config().unwrap(), local).unwrap();
        let addr = server.local_addr().unwrap();
        let mut budget = admission::Admission::new(true).retry_budget();
        let observe = crate::observe::Observability::default();
        let now = Instant::now();
        // Use independent UDP ports behind the same IP. Freeze refill time.
        let mut clients = Vec::new();
        for _ in 0..24 {
            let mut client = quinn::Endpoint::client(local).unwrap();
            client.set_default_client_config(config.clone());
            clients.push((client.connect(addr, "app.example").unwrap(), client));
        }
        let mut accepted = Vec::new();
        while accepted.len() < clients.len() {
            let initial = server.accept().await.unwrap();
            if let Some(peer) = check_address(initial, &mut budget, &observe, now) {
                accepted.push(peer.accept().unwrap());
            }
        }
        for connection in accepted {
            assert!(connection.await.is_ok());
        }
        for (connection, _endpoint) in clients {
            assert!(connection.await.is_ok());
        }
        assert!(observe.quic_retries.load(Ordering::Relaxed) >= 24);
        assert_eq!(observe.quic_retry_dropped.load(Ordering::Relaxed), 0);
    });
}

// Observe one server endpoint on the single-threaded runtime. There is
// no connection promotion on these paths. Count every datagram Quinn tries
// to send, even if the socket reports an error. A successful retry() alone
// does not imply delivery, so the test also checks each receiving socket.
#[derive(Debug, Default)]
struct PathCredit {
    received: usize,
    attempted: usize,
    retries: usize,
    tag: usize,
}

#[derive(Debug, Default)]
struct Observation {
    paths: std::collections::HashMap<SocketAddr, PathCredit>,
    // One IP and one unvalidated epoch per endpoint. Use opaque port tags
    // in global socket order, then direction (1 = receive), bytes and stride.
    events: Vec<[usize; 4]>,
}

#[derive(Debug)]
struct ObservedSocket {
    inner: Arc<dyn quinn::AsyncUdpSocket>,
    log: Mutex<Observation>,
}

fn observed_endpoint(
    tls: &tls::TlsServer,
    local: SocketAddr,
) -> (quinn::Endpoint, Arc<ObservedSocket>) {
    let socket = Arc::new(ObservedSocket {
        inner: quinn::Runtime::wrap_udp_socket(
            &quinn::TokioRuntime,
            UdpSocket::bind(local).unwrap(),
        )
        .unwrap(),
        log: Mutex::default(),
    });
    let server = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        Some(tls.quic_config().unwrap()),
        socket.clone(),
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();
    (server, socket)
}

impl quinn::AsyncUdpSocket for ObservedSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        self.inner.clone().create_io_poller()
    }
    fn poll_recv(
        &self,
        cx: &mut std::task::Context<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> std::task::Poll<io::Result<usize>> {
        let n = std::task::ready!(self.inner.poll_recv(cx, bufs, meta))?;
        let mut log = self.log.lock().unwrap();
        for (m, buf) in meta[..n].iter().zip(bufs) {
            assert_eq!(m.addr.ip(), self.local_addr().unwrap().ip());
            // These two closed fixtures only send genuine QUIC v1 Initials.
            // Count the UDP payload once, including any coalesced packets.
            for packet in buf[..m.len].chunks(m.stride) {
                assert!(packet.len() >= 1200 && packet[0] & 0xb0 == 0x80);
                assert_eq!(packet[1..5], 1u32.to_be_bytes());
            }
            let next = log.paths.len();
            let path = log.paths.entry(m.addr).or_insert_with(|| PathCredit {
                tag: next,
                ..PathCredit::default()
            });
            path.received += m.len;
            let tag = path.tag;
            log.events.push([tag, 1, m.len, m.stride]);
        }
        std::task::Poll::Ready(Ok(n))
    }
    fn try_send(&self, tx: &quinn::udp::Transmit<'_>) -> io::Result<()> {
        let mut log = self.log.lock().unwrap();
        let path = log
            .paths
            .get_mut(&tx.destination)
            .expect("send on unknown path");
        let size = tx.contents.len();
        let stride = tx.segment_size.unwrap_or(size);
        path.attempted += size;
        assert!(path.attempted <= 3 * path.received, "over budget: {path:?}");
        path.retries += tx.contents.chunks(stride).filter(|p| is_retry(p)).count();
        let tag = path.tag;
        // Charge every attempt before the call, even if it fails or blocks.
        log.events.push([tag, 0, size, stride]);
        drop(log);
        self.inner.try_send(tx)
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }
    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }
    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

#[test]
fn unvalidated_retry_prefixes_are_bounded_per_udp_path() {
    run(async {
        let (identity, config) = configs();
        let tls = tls::TlsServer::new(identity).unwrap();
        let local: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let (server, socket) = observed_endpoint(&tls, local);
        let mut client = quinn::Endpoint::client(local).unwrap();
        client.set_default_client_config(config);
        let mut buf = vec![0; 65536];
        let mut ports = Vec::new();
        // Isolate each genuine, distinct Initial from automatic retransmits.
        // Never return the Retry challenge to the client.
        for _ in 0..4 {
            let capture = tokio::net::UdpSocket::bind(local).await.unwrap();
            let _pending = client
                .connect(capture.local_addr().unwrap(), "app.example")
                .unwrap();
            let (n, from) = capture.recv_from(&mut buf).await.unwrap();
            assert_eq!(from, client.local_addr().unwrap());
            assert!(n >= 1200);
            let relay = tokio::net::UdpSocket::bind(local).await.unwrap();
            relay.connect(server.local_addr().unwrap()).await.unwrap();
            ports.push((relay, buf[..n].to_vec(), 0usize));
        }
        let mut budget = admission::Admission::new(false).retry_budget();
        let observe = crate::observe::Observability::default();
        let start = Instant::now() + Duration::from_secs(1);
        let mut replies = 0;
        // Four ports, one IP slot. Exhaust its 16 tokens, check denial,
        // then advance only the budget clock to refill exactly four tokens.
        for round in 0..7 {
            let now = if round < 5 {
                start
            } else {
                start + Duration::from_millis(500)
            };
            let reply = round < 4 || round == 5;
            for (relay, packet, _) in &ports {
                assert_eq!(relay.send(packet).await.unwrap(), packet.len());
            }
            for _ in 0..ports.len() {
                let first = server.accept().await.unwrap();
                assert!(!first.remote_address_validated() && first.may_retry());
                assert!(check_address(first, &mut budget, &observe, now).is_none());
            }
            replies += usize::from(reply);
            for (relay, packet, delivered) in &mut ports {
                if reply {
                    let n = relay.recv(&mut buf).await.unwrap();
                    assert!(is_retry(&buf[..n]));
                    *delivered += n;
                }
                let log = socket.log.lock().unwrap();
                let path = &log.paths[&relay.local_addr().unwrap()];
                assert_eq!(path.received, (round + 1) * packet.len());
                assert_eq!(path.retries, replies);
                assert_eq!(path.attempted, *delivered);
            }
        }
        assert_eq!(observe.quic_retries.load(Ordering::Relaxed), 20);
        assert_eq!(observe.quic_retry_dropped.load(Ordering::Relaxed), 8);
        let log = socket.log.lock().unwrap();
        assert_eq!(log.paths.len(), ports.len());
        println!("QUIC_TRACE retry {:?}", log.events);
    });
}

#[test]
fn compare_retry_with_single_use_ip_token_on_another_port() {
    run(compare());
}

async fn compare() {
    let (identity, mut client_config) = configs();
    let tls = tls::TlsServer::new(identity).unwrap();
    let strict = tls.quic_config().unwrap();
    let mut experimental = strict.clone();
    let log = Arc::new(SingleUse::default());
    experimental
        .validation_token
        .sent(1)
        .lifetime(Duration::from_secs(30))
        .log(log.clone());
    let local = "127.0.0.1:0".parse().unwrap();
    let server = quinn::Endpoint::server(experimental, local).unwrap();
    let addr = server.local_addr().unwrap();
    let mut client = quinn::Endpoint::client(local).unwrap();
    let token = Arc::new(FirstToken::default());
    client_config.token_store(token.clone());
    client.set_default_client_config(client_config);

    // No previous address proof. Complete a real Retry and handshake, then
    // wait for a NEW_TOKEN independently of TLS session ticket delivery.
    let seed = client.connect(addr, "app.example").unwrap();
    let first = challenge(&server).await;
    let original = first.remote_address();
    let seed = seed.await.unwrap();
    while token.0.lock().unwrap().is_none() {
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert!(seed.stats().frame_rx.new_token > 0);
    seed.close(0u32.into(), b"seed");

    // Keep the same IP and change the UDP port. The gate holds every client
    // Handshake and 1-RTT datagram, including the client's Finished.
    let gate = Gate::new(addr);
    assert_eq!(gate.addr.ip(), original.ip());
    assert_ne!(gate.addr.port(), original.port());
    gate.hold.store(true, Ordering::Release);
    let next = client.connect(gate.addr, "app.example").unwrap();
    let incoming = server.accept().await.unwrap();
    assert_eq!(incoming.remote_address(), gate.addr);
    assert!(incoming.remote_address_validated() && incoming.may_retry());
    let (outgoing, mut confirmed) = incoming.accept().unwrap().into_0rtt().unwrap();
    let mut send = outgoing.open_uni().await.unwrap();
    let payload = [0x5a; 8192];
    send.write_all(&payload).await.unwrap();
    send.finish().unwrap();
    let next = next.await.unwrap();
    let mut receive = next.accept_uni().await.unwrap();
    assert_eq!(receive.read_to_end(payload.len()).await.unwrap(), payload);
    while gate.held.load(Ordering::Acquire) == 0 {
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert!(
        futures_lite::future::poll_once(&mut confirmed)
            .await
            .is_none()
    );
    let rx = gate.traffic.to_server.load(Ordering::Relaxed);
    let tx = gate.traffic.to_client.load(Ordering::Relaxed);
    assert_eq!(gate.traffic.retries.load(Ordering::Relaxed), 0);
    assert!(rx >= 1200 && tx >= payload.len());
    eprintln!(
        "single-use IP token: {rx} B in, {tx} B out before Finished, 3x = {} B",
        3 * rx
    );
    gate.hold.store(false, Ordering::Release);
    confirmed.await;
    assert!(outgoing.close_reason().is_none());
    next.close(0u32.into(), b"end");

    // The test client reuses the exact same token. It must now complete
    // Retry, even though it uses the IP for which the token was issued.
    let replay = client.connect(addr, "app.example").unwrap();
    let _replayed = challenge(&server).await;
    assert!(log.replay.load(Ordering::Acquire));
    replay.await.unwrap().close(0u32.into(), b"replay");

    let mut budget = admission::Admission::new(false).retry_budget();
    let observe = crate::observe::Observability::default();
    // Even if NEW_TOKEN were accidentally enabled, the application gate
    // must challenge a token accepted by Quinn on an unproven port.
    let mut enabled = strict.clone();
    enabled.validation_token.log(Arc::new(SingleUse::default()));
    server.set_server_config(Some(enabled));
    let path = Gate::new(addr);
    let guarded = client.connect(path.addr, "app.example").unwrap();
    let initial = server.accept().await.unwrap();
    assert!(initial.remote_address_validated() && initial.may_retry());
    assert!(check_address(initial, &mut budget, &observe, Instant::now()).is_none());
    let returned = server.accept().await.unwrap();
    let proven = check_address(returned, &mut budget, &observe, Instant::now()).unwrap();
    let _accepted = proven.await.unwrap();
    guarded.await.unwrap().close(0u32.into(), b"guarded");
    assert!(path.traffic.retries.load(Ordering::Relaxed) > 0);

    // Restore the real policy, keeping the token key. A known-key token
    // from the lab policy must not make the port check optional.
    server.set_server_config(Some(strict));
    let (control, rx, first, _pending) = one_initial(&client, &server, original).await;
    assert!(check_address(first, &mut budget, &observe, Instant::now()).is_none());
    let mut packet = vec![0; 65536];
    let tx = control.recv(&mut packet).await.unwrap();
    assert!(is_retry(&packet[..tx]));
    assert!(tx <= 3 * rx);
    eprintln!("strict Retry: {rx} B in, {tx} B out");

    // Counterfactual: ask Quinn to start TLS without proof of reachability.
    // Keep all replies in the relay so only one Initial contributes credit.
    let (probe, rx, initial, _pending) = one_initial(&client, &server, original).await;
    let (conn, mut confirmation) = initial.accept().unwrap().into_0rtt().unwrap();
    let mut send = conn.open_uni().await.unwrap();
    send.write_all(&payload).await.unwrap();
    send.finish().unwrap();
    let mut tx = probe.recv(&mut packet).await.unwrap();
    while let Ok(n) =
        tokio::time::timeout(Duration::from_millis(100), probe.recv(&mut packet)).await
    {
        tx += n.unwrap();
    }
    assert!(
        futures_lite::future::poll_once(&mut confirmation)
            .await
            .is_none()
    );
    assert!(
        tx < payload.len(),
        "unvalidated handshake must stop sending"
    );
    eprintln!("no Retry, unvalidated: {rx} B in, {tx} B out during first flight");
}

async fn one_initial(
    client: &quinn::Endpoint,
    server: &quinn::Endpoint,
    original: SocketAddr,
) -> (
    tokio::net::UdpSocket,
    usize,
    quinn::Incoming,
    quinn::Connecting,
) {
    let addr = server.local_addr().unwrap();
    let local = "127.0.0.1:0";
    let control = tokio::net::UdpSocket::bind(local).await.unwrap();
    let peer = control.local_addr().unwrap();
    assert_eq!(peer.ip(), original.ip());
    assert_ne!(peer.port(), original.port());
    let attempt = client.connect(peer, "app.example").unwrap();
    let mut packet = vec![0; 65536];
    let (rx, from) = control.recv_from(&mut packet).await.unwrap();
    assert_eq!(from, original);
    assert!(rx >= 1200);
    control.connect(addr).await.unwrap();
    assert_eq!(control.send(&packet[..rx]).await.unwrap(), rx);
    let first = server.accept().await.unwrap();
    assert_eq!(first.remote_address(), peer);
    assert!(!first.remote_address_validated());
    (control, rx, first, attempt)
}
