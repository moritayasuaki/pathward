//! Explicit HTTP/3 transport, QUIC migration and replay-safe early responses.
use crate::{Server, admission, async_http, delivery, http, multiplex, tls};
use bytes::{Buf, Bytes};
use pathward::release::{RetryGate, retry_gate};
#[path = "http3_token.rs"]
mod token;
use std::{
    cell::Cell,
    future::Future,
    io,
    net::UdpSocket,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
fn error<E>(_: E) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "HTTP/3 transport")
}
fn handshake_error(cause: quinn::ConnectionError) -> io::Error {
    match cause {
        quinn::ConnectionError::TimedOut => io::ErrorKind::TimedOut.into(),
        _ => error(cause),
    }
}
type Stream = h3::server::RequestStream<crate::quic_bounds::Bidi, Bytes>;
type Resolver = h3::server::RequestResolver<crate::quic_bounds::Connection, Bytes>;
impl multiplex::extended::Client for Stream {
    async fn receive(&mut self) -> io::Result<Option<Bytes>> {
        Ok(self
            .recv_data()
            .await
            .map_err(error)?
            .map(|mut b| b.copy_to_bytes(b.remaining())))
    }
    async fn send(&mut self, data: Bytes) -> io::Result<()> {
        self.send_data(data).await.map_err(error)
    }
}
#[allow(clippy::too_many_arguments)]
async fn exchange(
    server: &Server,
    resolver: Resolver,
    sni: &str,
    port: u16,
    peer: std::net::IpAddr,
    budget: &delivery::Budget,
    shutdown: &AtomicBool,
    waiting: multiplex::Pending<'_>,
    admission: &Arc<admission::Admission>,
    confirmed: &Cell<bool>,
    wire: &crate::quic_bounds::Budgets,
) {
    let began = Instant::now();
    let mut generation = server.generation();
    let result = async {
        let (req, mut stream) =
            multiplex::bounded(began + Duration::from_secs(5), resolver.resolve_request())
                .await?
                .map_err(error)?;
        let early = !confirmed.get();
        let marked = req.headers().contains_key("early-data");
        let _permit = match multiplex::admit(
            admission,
            peer,
            shutdown,
            began + delivery::QUEUE_BUDGET,
            waiting,
        )
        .await
        {
            Ok(p) => p,
            Err(reason) => {
                server.observe.admission_rejected(reason);
                stream.stop_stream(h3::error::Code::H3_REQUEST_REJECTED);
                stream.stop_sending(h3::error::Code::H3_REQUEST_REJECTED);
                return Err(io::ErrorKind::WouldBlock.into());
            }
        };
        let stream_id = stream.id();
        let result = async {
            let parts = req.into_parts().0;
            let protocol = parts.extensions.get::<h3::ext::Protocol>().copied();
            if parts.method == http_types::Method::CONNECT || protocol.is_some() {
                let ws = protocol == Some(h3::ext::Protocol::WEBSOCKET);
                let head = match multiplex::extended::translate(server, parts, sni, port, ws, early)
                {
                    Ok(head) => head,
                    Err(status) => return send(multiplex::rejection(status), &mut stream).await,
                };
                if !wire.body(stream_id, head.limit.min(67_108_864)) {
                    return send(multiplex::rejection(431), &mut stream).await;
                }
                let tunnel = match multiplex::extended::open(
                    server, head, sni, port, peer, budget, shutdown,
                )
                .await
                {
                    Ok(t) => t,
                    Err(status) => return send(multiplex::rejection(status), &mut stream).await,
                };
                generation = tunnel.generation;
                multiplex::bounded(
                    Instant::now() + Duration::from_secs(5),
                    stream.send_response(tunnel.head),
                )
                .await?
                .map_err(error)?;
                let out =
                    multiplex::extended::relay(tunnel.prepared, &mut stream, shutdown).await?;
                multiplex::bounded(Instant::now() + Duration::from_secs(5), stream.finish())
                    .await?
                    .map_err(error)?;
                return Ok(out);
            }
            let request = match multiplex::request_head(server, parts, sni, port) {
                Ok(r) => r,
                Err(status) => return send(multiplex::rejection(status), &mut stream).await,
            };
            generation = request.generation;
            if !wire.body(stream_id, request.length.unwrap_or(request.limit)) {
                return send(multiplex::rejection(431), &mut stream).await;
            }
            let Some(_input) = multiplex::input_lease(
                budget,
                peer,
                3 * request.length.unwrap_or(request.limit) + delivery::HEAD_BYTES as u64,
                shutdown,
                began + delivery::QUEUE_BUDGET,
            )
            .await
            else {
                return send(multiplex::rejection(503), &mut stream).await;
            };
            let mut body = Vec::with_capacity(request.length.unwrap_or(request.limit) as usize);
            let deadline = began + Duration::from_millis(request.body_ms);
            loop {
                let next = multiplex::bounded(deadline, stream.recv_data())
                    .await?
                    .map_err(error)?;
                let Some(mut chunk) = next else { break };
                if !pathward::routing::chunk_fits(
                    body.len() as u64,
                    chunk.remaining() as u64,
                    request.length.unwrap_or(request.limit),
                ) {
                    return send(multiplex::rejection(413), &mut stream).await;
                }
                body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
            }
            let trailers = multiplex::bounded(deadline, stream.recv_trailers())
                .await?
                .map_err(error)?
                .is_some();
            if !pathward::delivery::multiplex_body_allowed(
                body.len() as u64,
                request.length,
                trailers,
            ) {
                return send(multiplex::rejection(400), &mut stream).await;
            }
            let preparing = Instant::now();
            let response = multiplex::respond(
                server, request, body, sni, port, peer, budget, shutdown, early,
            )
            .await?;
            let finite = !matches!(response.body, multiplex::Body::Events { .. });
            let submitting = Instant::now();
            if finite {
                server.observe.response_time(
                    crate::observe::Protocol::H3,
                    crate::observe::ResponsePhase::Prepare,
                    submitting - preparing,
                );
            }
            let result = send(response, &mut stream).await;
            if finite && result.is_ok() {
                server.observe.response_time(
                    crate::observe::Protocol::H3,
                    crate::observe::ResponsePhase::Submit,
                    submitting.elapsed(),
                );
            }
            result
        }
        .await;
        wire.release(stream_id);
        if (early || marked)
            && let Ok((status, _)) = result
        {
            if status == 425 {
                server
                    .observe
                    .early_rejected
                    .fetch_add(1, Ordering::Relaxed);
            } else if matches!(status, 200 | 206 | 304) {
                server.observe.early_static.fetch_add(1, Ordering::Relaxed);
            }
        }
        if result.is_err() {
            stream.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
            stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
        }
        result
    }
    .await;
    server.observe.request(generation, began.elapsed(), &result);
}
async fn send(mut response: multiplex::Response, stream: &mut Stream) -> io::Result<(u16, u64)> {
    multiplex::bounded(
        Instant::now() + Duration::from_secs(5),
        stream.send_response(response.head),
    )
    .await?
    .map_err(error)?;
    let mut total = 0;
    while let Some(bytes) = response.body.next().await? {
        let count = bytes.len();
        let deadline = response
            .body
            .deadline()
            .min(Instant::now() + Duration::from_secs(5));
        multiplex::bounded(deadline, stream.send_data(Bytes::from(bytes)))
            .await?
            .map_err(error)?;
        total += count as u64;
        response.body.sent();
    }
    multiplex::bounded(Instant::now() + Duration::from_secs(5), stream.finish())
        .await?
        .map_err(error)?;
    Ok((response.status, total))
}
#[allow(clippy::too_many_arguments)]
async fn connection(
    server: &Server,
    incoming: quinn::Incoming,
    port: u16,
    tls: &tls::TlsServer,
    admission: &Arc<admission::Admission>,
    budget: &delivery::Budget,
    shutdown: &AtomicBool,
    permit: admission::Permit,
    handshake: &mut crate::observe::QuicHandshake<'_>,
) -> io::Result<()> {
    let accepted = Instant::now();
    let _active = server.observe.connection();
    // Admission ownership is immutable across migration: changing UDP paths
    // cannot reset rate credits or shed leases charged to the initial peer.
    let peer = permit.peer();
    let mut connecting = incoming.accept().map_err(handshake_error)?;
    let data = multiplex::bounded(
        accepted + tls::HANDSHAKE_BUDGET,
        connecting.handshake_data(),
    )
    .await?
    .map_err(handshake_error)?;
    let data = data
        .downcast::<quinn::crypto::rustls::HandshakeData>()
        .map_err(error)?;
    let sni = data.server_name.ok_or_else(|| error(()))?;
    if data.protocol.as_deref() != Some(b"h3") || !tls.current_identity(&sni) {
        return Err(error(()));
    }
    let (quic, mut confirmation) = connecting.into_0rtt().map_err(error)?;
    let confirmed = Cell::new(false);
    let mut address = quic.remote_address();
    let wire = crate::quic_bounds::Budgets::default();
    let mut h3 = multiplex::bounded(
        accepted + tls::HANDSHAKE_BUDGET,
        h3::server::builder()
            .max_field_section_size(http::MAX_HEAD_BYTES as u64)
            .send_grease(false)
            .enable_extended_connect(true)
            .enable_datagram(false)
            .enable_webtransport(false)
            .build(crate::quic_bounds::Connection::new(
                quic.clone(),
                wire.clone(),
            )),
    )
    .await?
    .map_err(error)?;
    let mut tasks: Vec<Pin<Box<dyn Future<Output = ()> + '_>>> = Vec::new();
    let mut seen = 0;
    let mut retirement = multiplex::Retirement::default();
    let mut idle = Instant::now();
    loop {
        if !confirmed.get() {
            if futures_lite::future::poll_once(&mut confirmation)
                .await
                .is_some()
            {
                // Quinn 0.11.12 forwards accepted_0rtt (a client-only flag),
                // which is false for successful server handshakes. Completion
                // is the signal; termination records close_reason before it.
                if let Some(reason) = quic.close_reason() {
                    return Err(handshake_error(reason));
                }
                confirmed.set(true);
                handshake.confirmed();
            }
            if !confirmed.get() && accepted.elapsed() >= tls::HANDSHAKE_BUDGET {
                return Err(io::ErrorKind::TimedOut.into());
            }
        }
        if quic.remote_address() != address {
            address = quic.remote_address();
            server
                .observe
                .quic_migrations
                .fetch_add(1, Ordering::Relaxed);
        }
        if quic.close_reason().is_some() {
            return Ok(());
        }
        if accepted.elapsed() >= multiplex::CONNECTION_CEILING {
            quic.close(0u32.into(), b"lifetime");
            return Err(io::ErrorKind::TimedOut.into());
        }
        let stopping =
            shutdown.load(Ordering::Acquire) || server.is_draining() || !tls.current_identity(&sni);
        if stopping {
            retirement.stopping();
        }
        if !retirement.retiring()
            && (stopping
                || seen >= 100
                || accepted.elapsed() >= Duration::from_secs(120)
                || (tasks.is_empty() && idle.elapsed() >= Duration::from_secs(5)))
        {
            // h3 0.0.8 adds the argument to the last accepted stream index,
            // or uses FIRST_REQUEST if none ran. GOAWAY identifies the first
            // unprocessed request. Never mark an admitted write retryable.
            retirement.begin();
            let _ =
                multiplex::bounded(Instant::now() + Duration::from_secs(1), h3.shutdown(1)).await;
        }
        if retirement.close(tasks.len(), false, idle) {
            quic.close(0u32.into(), b"draining");
            return Ok(());
        }
        // Keep Quinn and existing exchanges running during the bounded
        // grace. Polling accept again could admit the boundary stream.
        let incoming = if retirement.retiring() {
            None
        } else {
            futures_lite::future::poll_once(h3.accept()).await
        };
        match incoming {
            Some(Ok(Some(resolver))) => {
                let slot = pathward::delivery::multiplex_slot(
                    tasks.len() as u64,
                    seen,
                    accepted.elapsed().as_millis().min(u64::MAX as u128) as u64,
                    retirement.retiring(),
                );
                seen += 1;
                idle = Instant::now();
                let p = if slot {
                    multiplex::pending(server)
                } else {
                    None
                };
                match p {
                    Some(p) => tasks.push(Box::pin(exchange(
                        server, resolver, &sni, port, peer, budget, shutdown, p, admission,
                        &confirmed, &wire,
                    ))),
                    None => {
                        server
                            .observe
                            .admission_rejected(admission::Rejection::GlobalActive);
                        quic.close(
                            h3::error::Code::H3_EXCESSIVE_LOAD
                                .value()
                                .try_into()
                                .map_err(error)?,
                            b"capacity",
                        );
                        return Ok(());
                    }
                }
            }
            Some(Ok(None)) => {
                retirement.begin();
            }
            Some(Err(e)) => return Err(error(e)),
            None => {}
        }
        let mut i = 0;
        while i < tasks.len() {
            if futures_lite::future::poll_once(tasks[i].as_mut())
                .await
                .is_some()
            {
                drop(tasks.swap_remove(i));
                idle = Instant::now();
            } else {
                i += 1;
            }
        }
        async_http::pause().await;
    }
}
// Only a returned Retry binds both IP and port in the pinned Quinn version.
// A validated but retryable Initial can carry just an IP-bound NEW_TOKEN.
fn check_address(
    incoming: quinn::Incoming,
    budget: &mut admission::RetryBudget,
    observe: &crate::observe::Observability,
    now: Instant,
) -> Option<quinn::Incoming> {
    match retry_gate(incoming.remote_address_validated(), incoming.may_retry()) {
        RetryGate::CheckLimits => {
            observe
                .quic_address_validated
                .fetch_add(1, Ordering::Relaxed);
            return Some(incoming);
        }
        RetryGate::CheckBudget if budget.take(incoming.remote_address().ip(), now) => {
            match incoming.retry() {
                Ok(()) => {
                    observe.quic_retries.fetch_add(1, Ordering::Relaxed);
                    return None;
                }
                Err(e) => e.into_incoming().ignore(),
            }
        }
        // Dropping Incoming or calling refuse() would still send a response.
        RetryGate::CheckBudget | RetryGate::Ignore => incoming.ignore(),
    }
    observe.quic_retry_dropped.fetch_add(1, Ordering::Relaxed);
    None
}

pub(crate) enum Socket {
    Direct(UdpSocket),
    #[cfg(target_os = "linux")]
    Worker(crate::quic_handoff::WorkerSocket),
}

impl Socket {
    pub(crate) fn local_addr(&self) -> io::Result<std::net::SocketAddr> {
        match self {
            Self::Direct(socket) => socket.local_addr(),
            #[cfg(target_os = "linux")]
            Self::Worker(socket) => socket.local_addr(),
        }
    }
}

pub async fn serve(
    server: &Server,
    socket: Socket,
    tls: &tls::TlsServer,
    admission: &Arc<admission::Admission>,
    budget: &delivery::Budget,
    shutdown: &AtomicBool,
    ready: std::sync::mpsc::SyncSender<()>,
) -> io::Result<()> {
    let port = socket.local_addr()?.port();
    let _retry_events = token::observe_invalid_tokens(&server.observe);
    let config = quinn::EndpointConfig::default();
    let transport = tls.quic_config()?;
    let endpoint = match socket {
        Socket::Direct(socket) => quinn::Endpoint::new(
            config,
            Some(transport),
            socket,
            Arc::new(quinn::TokioRuntime),
        )?,
        #[cfg(target_os = "linux")]
        Socket::Worker(socket) => socket.endpoint(config, transport)?,
    };
    ready.send(()).map_err(error)?;
    let mut tasks: Vec<Pin<Box<dyn Future<Output = ()> + '_>>> = Vec::new();
    let mut drain = None;
    let mut retries = admission.retry_budget();
    'serving: loop {
        if shutdown.load(Ordering::Acquire) && drain.is_none() {
            drain = Some(Instant::now() + Duration::from_secs(5));
        }
        if drain.is_some_and(|d| Instant::now() >= d) || (drain.is_some() && tasks.is_empty()) {
            break;
        }
        // Drain a small burst of Initials without starving established streams.
        // Retain the one-new-connection-per-poll limit for validated peers.
        for _ in 0..8 {
            if drain.is_some()
                || shutdown.load(Ordering::Acquire)
                || server.worker_paused.load(Ordering::Acquire)
            {
                break;
            }
            let Some(Some(incoming)) = futures_lite::future::poll_once(endpoint.accept()).await
            else {
                break;
            };
            let Some(incoming) =
                check_address(incoming, &mut retries, &server.observe, Instant::now())
            else {
                continue;
            };
            // A stop can arrive while polling the endpoint or checking Retry.
            let stopping = shutdown.load(Ordering::Acquire) || server.is_draining();
            match admission.acquire(incoming.remote_address().ip(), stopping) {
                Ok(permit) => {
                    server.observe.accepted.fetch_add(1, Ordering::Relaxed);
                    let mut handshake = server.observe.quic_handshake();
                    tasks.push(Box::pin(async move {
                        if let Err(e) = connection(
                            server,
                            incoming,
                            port,
                            tls,
                            admission,
                            budget,
                            shutdown,
                            permit,
                            &mut handshake,
                        )
                        .await
                        {
                            handshake.failed(&e);
                            server
                                .observe
                                .request(server.generation(), Duration::ZERO, &Err(e));
                        }
                    }));
                }
                Err(reason) => {
                    server
                        .observe
                        .quic_admission_rejected
                        .fetch_add(1, Ordering::Relaxed);
                    server.observe.admission_rejected(reason);
                    incoming.refuse();
                }
            }
            break;
        }
        let mut i = 0;
        while i < tasks.len() {
            // A batch can straddle the deadline if the process was descheduled.
            if drain.is_some_and(|end| Instant::now() >= end) {
                break 'serving;
            }
            if futures_lite::future::poll_once(tasks[i].as_mut())
                .await
                .is_some()
            {
                drop(tasks.swap_remove(i));
            } else {
                i += 1;
            }
        }
        async_http::pause().await;
    }
    endpoint.close(0u32.into(), b"shutdown");
    // Release pending exchanges, origin sockets and permits at the cutoff.
    // The final transport flush must not keep application work alive.
    drop(tasks);
    // Give the endpoint driver a bounded opportunity to send final closes
    // before its dedicated runtime is dropped.
    let _ = tokio::time::timeout(Duration::from_millis(250), endpoint.wait_idle()).await;
    Ok(())
}

#[cfg(test)]
#[path = "extended_tests.rs"]
mod extended_websocket;

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::Write,
        net::{TcpListener, TcpStream},
    };
    pub(super) fn tls_pair() -> (Arc<tls::Identity>, rustls::ClientConfig) {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["app.example".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let bytes = format!("{}{}", key.serialize_pem(), cert.pem());
        let identity = Arc::new(tls::Identity::new(
            vec!["app.example".into()],
            Some(tls::Certificate::parse(bytes.as_bytes(), &["app.example".into()]).unwrap()),
        ));
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();
        let client = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        (identity, client)
    }
    pub(super) fn configs() -> (Arc<tls::Identity>, quinn::ClientConfig) {
        let (identity, mut client) = tls_pair();
        client.alpn_protocols = vec![b"h3".to_vec()];
        client.enable_early_data = true;
        let quic = quinn::crypto::rustls::QuicClientConfig::try_from(client).unwrap();
        (identity, quinn::ClientConfig::new(Arc::new(quic)))
    }
    pub(super) fn accept(listener: &TcpListener) -> TcpStream {
        listener.set_nonblocking(true).unwrap();
        let until = Instant::now() + Duration::from_secs(8);
        loop {
            match listener.accept() {
                Ok((s, _)) => {
                    s.set_nonblocking(false).unwrap();
                    return s;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < until, "missing backend request");
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(e) => panic!("{e}"),
            }
        }
    }
    #[test]
    fn goaway_excludes_an_in_flight_post_and_preserves_its_response() {
        check_goaway(CloseBy::Worker);
    }

    #[test]
    fn goaway_reply_to_client_excludes_the_completed_post() {
        check_goaway(CloseBy::Client);
    }

    #[derive(Clone, Copy)]
    enum CloseBy {
        Worker,
        Client,
    }

    async fn expect_goaway(control: &mut quinn::RecvStream) {
        let mut goaway = [0; 3];
        control.read_exact(&mut goaway).await.unwrap();
        // Type 7, one payload byte, first unprocessed stream 4.
        assert_eq!(goaway, [7, 1, 4]);
    }

    fn check_goaway(initiator: CloseBy) {
        let backend = TcpListener::bind("127.0.0.1:0").unwrap();
        let config = pathward_config::ParsedConfig::parse(&format!(
            "site \"app.example\" {{\ntls \"auto\"\nreverse-proxy \"{}\"\n}}",
            backend.local_addr().unwrap()
        ))
        .unwrap();
        let server = Server::new(&config.compile().unwrap()).unwrap();
        let (identity, client) = configs();
        let tls = tls::TlsServer::new(identity).unwrap();
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = tcp.local_addr().unwrap();
        let udp = UdpSocket::bind(address).unwrap();
        let stop = AtomicBool::new(false);
        server.pause_worker();
        std::thread::scope(|scope| {
            let serving = scope.spawn(|| server.serve_tls_http3(tcp, None, udp, &stop, &tls));
            let _stop = crate::StopOnExit(&stop);
            let (resume, held) = std::sync::mpsc::sync_channel(1);
            let stop_ref = &stop;
            let origin = scope.spawn(move || {
                let mut socket = accept(&backend);
                let head =
                    http::read_head(&mut socket, Instant::now() + Duration::from_secs(4)).unwrap();
                assert!(head.starts_with(b"POST /write HTTP/1.1\r\n"));
                if matches!(initiator, CloseBy::Worker) {
                    stop_ref.store(true, Ordering::Release);
                    held.recv_timeout(Duration::from_secs(5)).unwrap();
                }
                socket
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone")
                    .unwrap();
                backend
            });
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    tokio::time::timeout(Duration::from_secs(12), async {
                        while !server.worker_ready() {
                            tokio::time::sleep(Duration::from_millis(2)).await;
                        }
                        assert!(!server.worker_accepting());
                        server.release_worker();
                        let endpoint =
                            quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
                        let quic = endpoint
                            .connect_with(client, address, "app.example")
                            .unwrap()
                            .await
                            .unwrap();
                        // Read the server's control stream directly so the client's
                        // driver cannot hide the GOAWAY stream ID from the test.
                        let (mut driver, mut requests) =
                            h3::client::new(h3_quinn::Connection::new(quic.clone()))
                                .await
                                .unwrap();
                        let mut control = quic.accept_uni().await.unwrap();
                        let mut prelude = [0; 3];
                        control.read_exact(&mut prelude).await.unwrap();
                        assert_eq!(&prelude[..2], &[0, 4]); // control, SETTINGS
                        assert!(prelude[2] < 64);
                        control
                            .read_exact(&mut vec![0; prelude[2] as usize])
                            .await
                            .unwrap();

                        let post = || {
                            http_types::Request::builder()
                                .method("POST")
                                .uri("https://app.example/write")
                                .body(())
                                .unwrap()
                        };
                        let mut first = requests.send_request(post()).await.unwrap();
                        first.finish().await.unwrap();
                        let _late = if matches!(initiator, CloseBy::Worker) {
                            expect_goaway(&mut control).await;
                            let mut late = requests.send_request(post()).await.unwrap();
                            late.finish().await.unwrap();
                            resume.send(()).unwrap();
                            Some(late)
                        } else {
                            None
                        };
                        assert_eq!(first.recv_response().await.unwrap().status(), 200);
                        let mut body = Vec::new();
                        while let Some(mut bytes) = first.recv_data().await.unwrap() {
                            body.extend_from_slice(&bytes.copy_to_bytes(bytes.remaining()));
                        }
                        assert_eq!(body, b"done");
                        if matches!(initiator, CloseBy::Client) {
                            driver.shutdown(0).await.unwrap();
                            expect_goaway(&mut control).await;
                            assert!(!stop.load(Ordering::Acquire));
                        }
                        quic.close(0u32.into(), b"test complete");
                        endpoint.wait_idle().await;
                    })
                    .await
                    .unwrap();
                });
            stop.store(true, Ordering::Release);
            serving.join().unwrap().unwrap();
            let backend = origin.join().unwrap();
            assert_eq!(
                backend.accept().unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        });
    }

    #[test]
    fn real_quic_migration_zstd_and_early_proxy_rejection() {
        let backend = TcpListener::bind("127.0.0.1:0").unwrap();
        let config_for = |advertise: &str| {
            pathward_config::ParsedConfig::parse(&format!(
                "capacity \"shared-nat\"\nsite \"app.example\" {{\ntls \"auto\"\nreverse-proxy \"{}\"\n\
                 proxy-timeout \"request-body\" \"500ms\"\nencode \"gzip,zstd\"\n{advertise}\n}}",
                backend.local_addr().unwrap()
            )).unwrap()
        };
        let config = config_for("");
        let server = Server::new(&config.compile().unwrap()).unwrap();
        let (identity, client) = configs();
        let tls = tls::TlsServer::new(identity).unwrap();
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = tcp.local_addr().unwrap();
        let udp = UdpSocket::bind(address).unwrap();
        let stop = AtomicBool::new(false);
        std::thread::scope(|scope| {
            let serving = scope.spawn(|| server.serve_tls_http3(tcp, None, udp, &stop, &tls));
            let origin=scope.spawn(||{for _ in 0..2 {let mut s=accept(&backend);let head=http::read_head(&mut s,Instant::now()+Duration::from_secs(3)).unwrap();assert!(String::from_utf8_lossy(&head).contains("X-Forwarded-For: 127.0.0.1\r\n"));assert!(!String::from_utf8_lossy(&head).to_ascii_lowercase().contains("\r\nte:"));assert!(head.starts_with(b"GET / "));s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 8192\r\nAlt-Svc: h3=\":9\"\r\n\r\n").unwrap();s.write_all(&[b'z';8192]).unwrap();}});
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(async {
                        multiplex::bounded(Instant::now() + Duration::from_secs(15), async {
                            let mut endpoint =
                                quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
                            endpoint.set_default_client_config(client);
                            let quic = endpoint
                                .connect(address, "app.example")
                                .unwrap()
                                .await
                                .unwrap();
                            let (mut driver, mut client) =
                                h3::client::new(h3_quinn::Connection::new(quic.clone()))
                                    .await
                                    .unwrap();
                            futures_lite::future::race(
                                async { panic!("early h3 close: {}", driver.wait_idle().await) },
                                async {
                                    for i in 0..2 {
                                        if i == 1 {
                                            // Withdrawal is per request. It neither disconnects an
                                            // established client nor disables path validation.
                                            let off = config_for("http3-advertise \"off\"");
                                            server.reload(&off.compile().unwrap(), &stop).unwrap();
                                            #[cfg(target_os = "linux")]
                                            let moved = "127.0.0.2:0";
                                            #[cfg(not(target_os = "linux"))]
                                            let moved = "127.0.0.1:0";
                                            endpoint
                                                .rebind(UdpSocket::bind(moved).unwrap())
                                                .unwrap();
                                        }
                                        let mut stream = client
                                            .send_request(
                                                http_types::Request::builder()
                                                    .uri("https://app.example/")
                                                    .header("accept-encoding", "zstd")
                                                    .header("te", "trailers")
                                                    .body(())
                                                    .unwrap(),
                                            )
                                            .await
                                            .unwrap();
                                        stream.finish().await.unwrap();
                                        let response = stream.recv_response().await.unwrap();
                                        assert_eq!(response.status(), 200);
                                        let alt = response.headers().get_all("alt-svc");
                                        assert_eq!(alt.iter().count(), 1);
                                        if i == 0 {
                                            assert_eq!(
                                                response.headers()["alt-svc"],
                                                format!("h3=\":{}\"; ma=60", address.port())
                                            );
                                        } else {
                                            assert_eq!(response.headers()["alt-svc"], "clear");
                                        }
                                        assert_eq!(response.headers()["content-encoding"], "zstd");
                                        let mut data = Vec::new();
                                        while let Some(mut bytes) =
                                            stream.recv_data().await.unwrap()
                                        {
                                            data.extend_from_slice(
                                                &bytes.copy_to_bytes(bytes.remaining()),
                                            );
                                        }
                                        assert_eq!(
                                            zstd::stream::decode_all(data.as_slice()).unwrap(),
                                            vec![b'z'; 8192]
                                        );
                                    }
                                    let mut stream = client
                                        .send_request(
                                            http_types::Request::builder()
                                                .method("POST")
                                                .uri("https://app.example/must-not-dispatch")
                                                .header("te", "trailers")
                                                .header("content-length", "0")
                                                .body(())
                                                .unwrap(),
                                        )
                                        .await
                                        .unwrap();
                                    let mut trailers = http_types::HeaderMap::new();
                                    trailers.insert(
                                        "x-untrusted",
                                        http_types::HeaderValue::from_static("refuse"),
                                    );
                                    stream.send_trailers(trailers).await.unwrap();
                                    stream.finish().await.unwrap();
                                    assert_eq!(stream.recv_response().await.unwrap().status(), 400);
                                    // An interrupted request may send trailers but never FIN.
                                    // Its body deadline must cancel only this stream, not panic
                                    // the QUIC worker or prevent another request on the connection.
                                    let mut interrupted = client
                                        .send_request(
                                            http_types::Request::builder()
                                                .method("POST")
                                                .uri("https://app.example/incomplete")
                                                .header("te", "trailers")
                                                .body(())
                                                .unwrap(),
                                        )
                                        .await
                                        .unwrap();
                                    let mut trailers = http_types::HeaderMap::new();
                                    trailers.insert(
                                        "x-untrusted",
                                        http_types::HeaderValue::from_static("incomplete"),
                                    );
                                    interrupted.send_trailers(trailers).await.unwrap();
                                    assert!(interrupted.recv_response().await.is_err());
                                    drop(interrupted);
                                    let mut stream = client
                                        .send_request(
                                            http_types::Request::builder()
                                                .method("POST")
                                                .uri("https://app.example/create")
                                                .header("early-data", "1")
                                                .body(())
                                                .unwrap(),
                                        )
                                        .await
                                        .unwrap();
                                    stream.finish().await.unwrap();
                                    assert_eq!(stream.recv_response().await.unwrap().status(), 425);
                                },
                            )
                            .await;
                            quic.close(0u32.into(), b"test complete");
                            endpoint.close(0u32.into(), b"test complete");
                        })
                        .await
                        .unwrap();
                    });
            }));
            stop.store(true, Ordering::Release);
            serving.join().unwrap().unwrap();
            origin.join().unwrap();
            if let Err(p) = result {
                std::panic::resume_unwind(p);
            }
            assert!(server.observe.quic_migrations.load(Ordering::Relaxed) >= 1);
            assert_eq!(server.observe.early_rejected.load(Ordering::Relaxed), 1);
            let metrics = server.observe.metrics(1, true, false, true, None);
            assert!(metrics.contains("pathward_quic_address_validated_total 1\n"));
            assert!(metrics.contains("pathward_quic_handshakes_started_total 1\n"));
            assert!(metrics.contains("pathward_quic_handshakes_total{outcome=\"confirmed\"} 1\n"));
            assert!(metrics.contains("pathward_quic_handshakes_total{outcome=\"failed\"} 0\n"));
            assert!(metrics.contains("pathward_quic_invalid_token_observed_total 0\n"));
            backend.set_nonblocking(true).unwrap();
            assert!(backend.accept().is_err());
        });
    }
}

#[cfg(test)]
#[path = "http3_early_tests.rs"]
mod early_tests;
