//! Fixed-origin HTTP/1.1 transports. A snapshot owns every idle connection.
//! An exchange owns its socket until its entire response has been validated.
use super::{Rejection, Request, Transport, allowed_endpoint, failure, invalid};
use crate::{async_http, http};
use pathward_config::{CompiledSite, HttpsUpstream};
use rustls::{ClientConfig, ClientConnection, pki_types::ServerName};
use std::{
    io::{self, Read, Write},
    net::{SocketAddr, TcpStream},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

#[cfg(test)]
#[path = "upstream_transport_tests.rs"]
mod upstream_transport;

const MAX_IDLE: u64 = 4;
const IDLE_TIME: Duration = Duration::from_secs(5);
const MAX_AGE: Duration = Duration::from_secs(60);
const MAX_USES: u8 = 32;

// A TLS reader may have consumed part of the *next* record from TCP
// even if both the plaintext queue and kernel receive queue appear empty.
// Track boundaries only. Rustls remains the sole parser and authenticator.
#[derive(Default)]
struct RecordBoundary {
    header: [u8; 5],
    filled: usize,
    remaining: usize,
}

impl RecordBoundary {
    fn account(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            if self.remaining > 0 {
                let n = self.remaining.min(bytes.len());
                self.remaining -= n;
                bytes = &bytes[n..];
                continue;
            }
            let n = (5 - self.filled).min(bytes.len());
            self.header[self.filled..self.filled + n].copy_from_slice(&bytes[..n]);
            self.filled += n;
            bytes = &bytes[n..];
            if self.filled == 5 {
                self.remaining = usize::from(u16::from_be_bytes([self.header[3], self.header[4]]));
                self.filled = 0;
            }
        }
    }

    fn complete(&self) -> bool {
        self.filled == 0 && self.remaining == 0
    }
}

struct EncryptedInput<'a>(&'a mut TcpStream, &'a mut RecordBoundary);

impl Read for EncryptedInput<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = self.0.read(out)?;
        self.1.account(&out[..n]);
        Ok(n)
    }
}

struct Https {
    authority: String,
    name: ServerName<'static>,
    trust: Arc<ClientConfig>,
}

struct Idle {
    socket: Socket,
    since: Instant,
}

impl Idle {
    fn fresh(&self) -> bool {
        self.since.elapsed() < IDLE_TIME && self.socket.fresh()
    }
}

pub(crate) struct Upstream {
    pub(super) address: SocketAddr,
    tls: Option<Https>,
    idle_limit: usize,
    // None is terminal. Reload never transfers idle sockets to the new site.
    live: Mutex<Option<Vec<Idle>>>,
}

impl Upstream {
    pub(crate) fn from_site(site: &CompiledSite<'_>) -> io::Result<Option<Self>> {
        let (address, tls) = match (site.upstream(), site.https_upstream()) {
            (None, None) => return Ok(None),
            (Some(address), None) => (address, None),
            (None, Some(remote)) => {
                let address = remote.address();
                let name = ServerName::try_from(remote.name().to_owned()).map_err(|_| invalid())?;
                if !matches!(name, ServerName::DnsName(_)) {
                    return Err(invalid());
                }
                let authority = if address.port() == 443 {
                    remote.name().to_owned()
                } else {
                    format!("{}:{}", remote.name(), address.port())
                };
                let trust = crate::acme::public_client_config()?;
                (
                    address,
                    Some(Https {
                        authority,
                        name,
                        trust,
                    }),
                )
            }
            (Some(_), Some(_)) => return Err(invalid()),
        };
        let idle_limit = if site.proxy_keepalive() {
            site.proxy_limits().connections.min(MAX_IDLE) as usize
        } else {
            0
        };
        Ok(Some(Self {
            address,
            tls,
            idle_limit,
            live: Mutex::new(Some(Vec::new())),
        }))
    }

    pub(super) fn allowed(&self, local_port: u16) -> bool {
        if self.tls.is_some() {
            HttpsUpstream::address_allowed(self.address)
                && (!self.address.ip().is_loopback() || self.address.port() != local_port)
        } else {
            allowed_endpoint(self.address, local_port)
        }
    }

    pub(super) fn authority(&self) -> Option<&str> {
        self.tls.as_ref().map(|tls| tls.authority.as_str())
    }

    pub(super) fn managed(&self) -> bool {
        self.tls.is_some() || self.idle_limit != 0
    }

    pub(super) fn persistent(&self, request: &Request<'_>) -> bool {
        self.idle_limit != 0
            && !request.upgrade
            && request.method != b"HEAD"
            && !request.headers.iter().any(|h| {
                h.name.eq_ignore_ascii_case("authorization")
                    || h.name.eq_ignore_ascii_case("cookie")
            })
    }

    pub(crate) fn retire(&self) {
        if let Ok(mut state) = self.live.lock() {
            drop(state.take());
        }
    }

    /// The existing health loop also reaps dormant sites. Checkout always
    /// enforces both ages even if the loop is delayed by a busy service.
    pub(crate) fn expire(&self) {
        if self.idle_limit != 0
            && let Ok(mut state) = self.live.lock()
            && let Some(idle) = state.as_mut()
        {
            idle.retain(Idle::fresh);
        }
    }

    fn take(&self, persistent: bool) -> Result<Option<Socket>, Rejection> {
        let mut state = self.live.lock().map_err(|_| Rejection(503))?;
        let idle = state.as_mut().ok_or(Rejection(503))?;
        idle.retain(Idle::fresh);
        if persistent {
            while let Some(mut entry) = idle.pop() {
                if entry.socket.quiet() {
                    return Ok(Some(entry.socket));
                }
            }
        }
        Ok(None)
    }

    pub(super) fn store(
        &self,
        mut socket: Socket,
        http11: bool,
        finite: bool,
        length_framed: bool,
        keep_open: bool,
    ) {
        if pathward::proxy::idle_reuse(
            http11,
            finite,
            length_framed,
            keep_open,
            socket.quiet(),
            socket.fresh(),
        ) && let Ok(mut state) = self.live.lock()
            && let Some(idle) = state.as_mut()
            && idle.len() < self.idle_limit
        {
            idle.push(Idle {
                socket,
                since: Instant::now(),
            });
        }
    }

    pub(super) async fn start(
        &self,
        persistent: bool,
        local_port: u16,
        deadline: Instant,
        timeout: Duration,
        head: &[u8],
        dispatched: &mut bool,
    ) -> Result<(Socket, usize), Rejection> {
        if !self.allowed(local_port) {
            return Err(Rejection(502));
        }
        // A fixed backend has no failover. Spend the request's one attempt
        // before borrowing an idle connection or opening a fresh one. Any
        // subsequent WouldBlock continues on this socket only.
        if !pathward::upstream::begin_dispatch(dispatched) {
            return Err(Rejection(503));
        }
        let mut socket = match self.take(persistent)? {
            Some(socket) => socket,
            None => {
                let until = deadline.min(Instant::now() + timeout);
                let tcp =
                    async_http::connect(self.address, http::remaining(until).map_err(failure)?)
                        .await
                        .map_err(failure)?;
                let mut socket = Socket::local(tcp);
                if let Some(tls) = &self.tls {
                    socket.authenticate(tls, until).await.map_err(failure)?;
                }
                http::remaining(until).map_err(failure)?;
                socket
            }
        };
        // No retry or second connection after this point. Even a failed first
        // write is terminal for the request. Stage TLS records in memory only.
        let encrypted = if let Some(conn) = &mut socket.tls {
            let n = conn.writer().write(head).map_err(failure)?;
            if n == 0 {
                return Err(Rejection(502));
            }
            Some(n)
        } else {
            None
        };
        loop {
            let written = {
                let state = self.live.lock().map_err(|_| Rejection(503))?;
                if state.is_none() {
                    return Err(Rejection(503));
                }
                http::remaining(deadline).map_err(failure)?;
                // One nonblocking first write under the same lock as retire.
                let result = match &mut socket.tls {
                    Some(conn) => conn.write_tls(&mut socket.tcp),
                    None => socket.tcp.write(head),
                };
                async_http::write_report(result).map_err(failure)?
            };
            match written {
                None => async_http::pause().await,
                Some(0) => return Err(Rejection(502)),
                Some(n) => {
                    socket.uses += 1;
                    return Ok((socket, encrypted.unwrap_or(n)));
                }
            }
        }
    }
}

pub(super) struct Socket {
    tcp: TcpStream,
    tls: Option<Box<ClientConnection>>,
    records: RecordBoundary,
    opened: Instant,
    uses: u8,
}

impl Socket {
    pub(super) fn local(tcp: TcpStream) -> Self {
        Self {
            tcp,
            tls: None,
            records: RecordBoundary::default(),
            opened: Instant::now(),
            uses: 0,
        }
    }

    pub(super) fn into_local(self) -> io::Result<TcpStream> {
        if self.tls.is_some() {
            return Err(invalid());
        }
        Ok(self.tcp)
    }

    fn fresh(&self) -> bool {
        self.uses < MAX_USES && self.opened.elapsed() < MAX_AGE
    }

    fn quiet(&mut self) -> bool {
        let blocked = |result: io::Result<usize>| {
            result.is_err_and(|e| e.kind() == io::ErrorKind::WouldBlock)
        };
        if let Some(tls) = &mut self.tls
            && (!self.records.complete()
                || tls.wants_write()
                || !blocked(tls.reader().read(&mut [0])))
        {
            return false;
        }
        blocked(self.tcp.peek(&mut [0]))
    }

    async fn authenticate(&mut self, tls: &Https, deadline: Instant) -> io::Result<()> {
        let mut conn =
            ClientConnection::new(tls.trust.clone(), tls.name.clone()).map_err(|_| invalid())?;
        while conn.is_handshaking() || conn.wants_write() {
            if conn.wants_write() {
                if async_http::operation(deadline, || conn.write_tls(&mut self.tcp)).await? == 0 {
                    return Err(io::ErrorKind::WriteZero.into());
                }
            } else {
                if async_http::operation(deadline, || {
                    conn.read_tls(&mut EncryptedInput(&mut self.tcp, &mut self.records))
                })
                .await?
                    == 0
                {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                conn.process_new_packets().map_err(|_| invalid())?;
            }
        }
        if conn.alpn_protocol().is_some_and(|p| p != b"http/1.1") {
            return Err(invalid());
        }
        // Never interpret plaintext sent during the handshake as our reply.
        if !conn
            .reader()
            .read(&mut [0])
            .is_err_and(|e| e.kind() == io::ErrorKind::WouldBlock)
        {
            return Err(invalid());
        }
        self.tls = Some(Box::new(conn));
        Ok(())
    }
}

impl Transport for Socket {
    fn deadline(&mut self, deadline: Instant) -> io::Result<()> {
        self.tcp.deadline(deadline)
    }
    fn local_port(&self) -> io::Result<u16> {
        self.tcp.local_port()
    }
}

impl Read for Socket {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let Some(conn) = &mut self.tls else {
            return self.tcp.read(out);
        };
        match conn.reader().read(out) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            result => return result,
        }
        // Limit each poll to one TLS read. The common adapter supplies the
        // absolute deadline and yields on WouldBlock, including partial records.
        if conn.wants_write() {
            flush_tls(conn, &mut self.tcp)?;
        }
        conn.read_tls(&mut EncryptedInput(&mut self.tcp, &mut self.records))?;
        conn.process_new_packets().map_err(|_| invalid())?;
        conn.reader().read(out)
    }
}

fn flush_tls(conn: &mut ClientConnection, tcp: &mut TcpStream) -> io::Result<()> {
    if conn.wants_write() && conn.write_tls(tcp)? == 0 {
        return Err(io::ErrorKind::WriteZero.into());
    }
    if conn.wants_write() {
        return Err(io::ErrorKind::WouldBlock.into());
    }
    Ok(())
}

impl Write for Socket {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let Some(conn) = &mut self.tls else {
            return self.tcp.write(bytes);
        };
        flush_tls(conn, &mut self.tcp)?;
        conn.writer().write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        if let Some(conn) = &mut self.tls {
            flush_tls(conn, &mut self.tcp)?;
        }
        self.tcp.flush()
    }
}
