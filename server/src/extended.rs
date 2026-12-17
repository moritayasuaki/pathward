//! RFC 8441 / RFC 9220. No generic CONNECT forwarding or caller-provided nonce.
use super::*;
use crate::stream_pool;
use ring::rand::{SecureRandom, SystemRandom};

pub(crate) trait Client {
    async fn receive(&mut self) -> io::Result<Option<Bytes>>;
    async fn send(&mut self, bytes: Bytes) -> io::Result<()>;
}

struct H2<'a> {
    recv: &'a mut h2::RecvStream,
    send: h2::SendStream<Bytes>,
}
impl Client for H2<'_> {
    async fn receive(&mut self) -> io::Result<Option<Bytes>> {
        let frame = self.recv.data().await.transpose().map_err(h2_error)?;
        if let Some(chunk) = &frame {
            self.recv
                .flow_control()
                .release_capacity(chunk.len())
                .map_err(h2_error)?;
        }
        Ok(frame)
    }
    async fn send(&mut self, mut bytes: Bytes) -> io::Result<()> {
        while !bytes.is_empty() {
            self.send.reserve_capacity(bytes.len());
            let n = futures_lite::future::poll_fn(|cx| self.send.poll_capacity(cx))
                .await
                .ok_or_else(failure)?
                .map_err(h2_error)?
                .min(bytes.len());
            if n != 0 {
                self.send
                    .send_data(bytes.split_to(n), false)
                    .map_err(h2_error)?;
            } else {
                crate::async_http::pause().await;
            }
        }
        Ok(())
    }
}

pub(crate) struct Tunnel {
    pub(crate) head: http_types::Response<()>,
    pub(crate) prepared: stream_pool::Prepared,
    pub(crate) generation: u64,
    _lease: delivery::Lease,
}

pub(crate) fn translate(
    server: &Server,
    mut parts: http_types::request::Parts,
    sni: &str,
    port: u16,
    websocket: bool,
    early: bool,
) -> Result<RequestHead, u16> {
    let connect = parts.method == http_types::Method::CONNECT;
    if early || parts.headers.contains_key("early-data") {
        return Err(425);
    }
    if !connect || !websocket {
        return Err(405);
    }
    let framed = [
        "content-length",
        "sec-websocket-key",
        "sec-websocket-accept",
        "te",
    ]
    .iter()
    .any(|name| parts.headers.contains_key(*name));
    parts.method = http_types::Method::GET;
    let mut head = request_head(server, parts, sni, port)?;
    let req = http::parse_framed(&head.wire, 443).map_err(|e| e.0)?;
    let site = head
        .snapshot
        .sites
        .iter()
        .find(|s| s.host == req.host)
        .ok_or(421u16)?;
    if !pathward::streaming::extended_connect(
        connect,
        websocket,
        early,
        framed,
        site.route(req.target) == pathward::routing::Route::Proxy,
        site.limits.websocket,
    ) {
        return Err(if framed { 400 } else { 403 });
    }
    head.limit = site.limits.stream_upload_bytes;
    let mut nonce = [0u8; 16];
    SystemRandom::new().fill(&mut nonce).map_err(|_| 503u16)?;
    head.wire.truncate(head.wire.len() - 2);
    head.wire.extend_from_slice(
        format!(
            "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: {}\r\n\r\n",
            streaming::base64(&nonce)
        )
        .as_bytes(),
    );
    if head.wire.len() > http::MAX_HEAD_BYTES {
        return Err(431);
    }
    Ok(head)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn open(
    server: &Server,
    request: RequestHead,
    sni: &str,
    port: u16,
    peer: IpAddr,
    budget: &delivery::Budget,
    shutdown: &AtomicBool,
) -> Result<Tunnel, u16> {
    let lease = input_lease(
        budget,
        peer,
        delivery::HEAD_BYTES as u64 + 65536,
        shutdown,
        request.started + delivery::QUEUE_BUDGET,
    )
    .await
    .ok_or(503u16)?;
    let mut memory = Memory {
        input: io::Cursor::new(request.wire),
        output: Vec::new(),
        port,
        peer,
    };
    let mut handoff = ResponseHandoff {
        prepared: None,
        budget,
        peer,
        reuse: false,
        head_validated: true,
        early: false,
        http3_port: 0,
    };
    let (status, _) = Server::respond_async(
        &request.snapshot,
        &mut memory,
        request.started,
        Some(sni),
        false,
        &server.stream_quota,
        &|| shutdown.load(Ordering::Acquire) || server.is_draining(),
        Some(&mut handoff),
    )
    .await
    .map_err(|_| 502u16)?;
    let Some(Handoff::Stream(prepared)) = handoff.prepared else {
        return Err(if (400..=599).contains(&status) {
            status
        } else {
            502
        });
    };
    if status != 101 || !matches!(prepared.live.mode, streaming::Mode::WebSocket { .. }) {
        return Err(502);
    }
    let mut head = response_head(&memory.output).map_err(|_| 502u16)?;
    *head.status_mut() = http_types::StatusCode::OK;
    head.headers_mut().remove("sec-websocket-accept");
    head.headers_mut().remove("content-length");
    Ok(Tunnel {
        head,
        prepared,
        generation: request.generation,
        _lease: lease,
    })
}

pub(crate) async fn relay(
    prepared: stream_pool::Prepared,
    client: &mut impl Client,
    shutdown: &AtomicBool,
) -> io::Result<(u16, u64)> {
    let limits = prepared.limits;
    let (mut socket, mut prefix, start) = prepared.live.into_tunnel();
    socket.set_nonblocking(true)?;
    let mut progress = start;
    let (mut up, mut down) = (0u64, 0u64);
    let mut buf = [0u8; 16384];
    let total = start + Duration::from_millis(limits.stream_total_ms);
    loop {
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        let deadline = total.min(progress + Duration::from_millis(limits.stream_idle_ms));
        http::remaining(deadline)?;
        let write_deadline = deadline.min(Instant::now() + Duration::from_secs(5));
        let mut busy = false;
        let chunk = if !prefix.is_empty() {
            Some(Bytes::from(std::mem::take(&mut prefix)))
        } else {
            match socket.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => Some(Bytes::copy_from_slice(&buf[..n])),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    None
                }
                Err(e) => return Err(e),
            }
        };
        if let Some(chunk) = chunk {
            let n = chunk.len() as u64;
            if !pathward::streaming::bytes_fit(down, n, limits.stream_download_bytes) {
                return Err(failure());
            }
            bounded(write_deadline, client.send(chunk)).await??;
            down += n;
            busy = true;
        }
        if let Some(frame) = futures_lite::future::poll_once(client.receive()).await {
            let Some(bytes) = frame? else { break };
            let n = bytes.len() as u64;
            if !pathward::streaming::bytes_fit(up, n, limits.stream_upload_bytes) {
                return Err(failure());
            }
            if n != 0 {
                crate::async_http::write_all(&mut socket, &bytes, write_deadline).await?;
                up += n;
                busy = true;
            }
        }
        if busy {
            progress = Instant::now();
        }
        // Bound work even for a peer flooding empty or tiny DATA frames.
        crate::async_http::pause().await;
    }
    Ok((200, down))
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn h2(
    server: &Server,
    parts: http_types::request::Parts,
    data: &mut h2::RecvStream,
    sender: &mut h2::server::SendResponse<Bytes>,
    sni: &str,
    port: u16,
    peer: IpAddr,
    budget: &delivery::Budget,
    shutdown: &AtomicBool,
    generation: &mut u64,
) -> io::Result<(u16, u64)> {
    let ws = parts
        .extensions
        .get::<h2::ext::Protocol>()
        .is_some_and(|p| p.as_str() == "websocket");
    if data.is_end_stream() {
        return send_h2(rejection(400), sender).await;
    }
    let head = match translate(server, parts, sni, port, ws, false) {
        Ok(r) => r,
        Err(status) => return send_h2(rejection(status), sender).await,
    };
    let tunnel = match while_h2_open(
        sender,
        open(server, head, sni, port, peer, budget, shutdown),
    )
    .await?
    {
        Ok(r) => r,
        Err(status) => return send_h2(rejection(status), sender).await,
    };
    *generation = tunnel.generation;
    let mut client = H2 {
        recv: data,
        send: sender.send_response(tunnel.head, false).map_err(h2_error)?,
    };
    let result = relay(tunnel.prepared, &mut client, shutdown).await?;
    client
        .send
        .send_data(Bytes::new(), true)
        .map_err(h2_error)?;
    Ok(result)
}
