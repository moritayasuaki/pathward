//! Private, versioned datagram transport between a Linux supervisor and Quinn.
//! The routing key is independent of Retry tokens and connection keys. It lets
//! the supervisor recognize a *generation*, never authenticate a client.
pub mod router;

use quinn::{
    AsyncUdpSocket, ConnectionId, ConnectionIdGenerator, UdpPoller,
    udp::{EcnCodepoint, RecvMeta, Transmit},
};
use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, recvmsg};
use std::{
    fmt,
    future::Future,
    io::{self, IoSliceMut, Read, Write},
    mem::MaybeUninit,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6},
    os::unix::net::{UnixDatagram, UnixStream},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, ready},
    time::Duration,
};

const MAGIC: &[u8] = b"PWH3\x01";
const CID: usize = 20;
const NONCE: usize = 12;
const MAX_DGRAM: usize = 65535;
const HEADER: usize = 45;
const CAP: usize = HEADER + MAX_DGRAM;
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid worker datagram protocol",
    )
}

struct Generation(hmac::Key);
impl Generation {
    fn new(key: &[u8; 32]) -> Self {
        Self(hmac::Key::new(hmac::HMAC_SHA256, key))
    }
    fn recognizes(&self, id: &[u8]) -> bool {
        id.len() == CID && hmac::sign(&self.0, &id[..NONCE]).as_ref()[..CID - NONCE] == id[NONCE..]
    }
}
impl ConnectionIdGenerator for Generation {
    fn generate_cid(&mut self) -> ConnectionId {
        let mut id = [0u8; CID];
        let (nonce, tag) = id.split_at_mut(NONCE);
        SystemRandom::new()
            .fill(nonce)
            .expect("QUIC connection randomness");
        tag.copy_from_slice(&hmac::sign(&self.0, nonce).as_ref()[..CID - NONCE]);
        ConnectionId::new(&id)
    }
    fn cid_len(&self) -> usize {
        CID
    }
    fn cid_lifetime(&self) -> Option<Duration> {
        None
    }
}

// Preserve the kernel's original address family, port, IPv6 scope and flow,
// local IP (including wildcard listeners), and ECN on the socketpair. One
// private datagram per public datagram. No client bytes populate this header.
fn encode_ip(dst: &mut [u8], ip: Option<IpAddr>) {
    dst.fill(0);
    match ip {
        Some(IpAddr::V4(v)) => {
            dst[0] = 4;
            dst[1..5].copy_from_slice(&v.octets());
        }
        Some(IpAddr::V6(v)) => {
            dst[0] = 6;
            dst[1..17].copy_from_slice(&v.octets());
        }
        None => {}
    }
}
fn decode_ip(src: &[u8]) -> io::Result<Option<IpAddr>> {
    Ok(match src[0] {
        4 => Some(Ipv4Addr::from(<[u8; 4]>::try_from(&src[1..5]).unwrap()).into()),
        6 => Some(Ipv6Addr::from(<[u8; 16]>::try_from(&src[1..17]).unwrap()).into()),
        0 => None,
        _ => return Err(invalid()),
    })
}
fn encode<'a>(frame: &'a mut [u8], packet: &Transmit<'_>) -> io::Result<&'a [u8]> {
    if packet.contents.is_empty()
        || packet.contents.len() > MAX_DGRAM
        || packet.segment_size.is_some()
    {
        return Err(invalid());
    }
    let dest = packet.destination;
    encode_ip(&mut frame[..17], Some(dest.ip()));
    frame[17..19].copy_from_slice(&dest.port().to_be_bytes());
    frame[19..27].fill(0);
    if let SocketAddr::V6(v) = dest {
        frame[19..23].copy_from_slice(&v.flowinfo().to_be_bytes());
        frame[23..27].copy_from_slice(&v.scope_id().to_be_bytes());
    }
    encode_ip(&mut frame[27..44], packet.src_ip);
    frame[44] = packet.ecn.map_or(0, |v| v as u8);
    let end = HEADER + packet.contents.len();
    frame[HEADER..end].copy_from_slice(packet.contents);
    Ok(&frame[..end])
}
fn decode(frame: &[u8]) -> io::Result<Transmit<'_>> {
    if frame.len() <= HEADER || frame.len() > CAP || frame[44] > 3 {
        return Err(invalid());
    }
    let ip = decode_ip(&frame[..17])?.ok_or_else(invalid)?;
    let port = u16::from_be_bytes(frame[17..19].try_into().unwrap());
    let destination = match ip {
        IpAddr::V4(_) => SocketAddr::new(ip, port),
        IpAddr::V6(ip) => SocketAddrV6::new(
            ip,
            port,
            u32::from_be_bytes(frame[19..23].try_into().unwrap()),
            u32::from_be_bytes(frame[23..27].try_into().unwrap()),
        )
        .into(),
    };
    Ok(Transmit {
        destination,
        src_ip: decode_ip(&frame[27..44])?,
        ecn: EcnCodepoint::from_bits(frame[44]),
        segment_size: None,
        contents: &frame[HEADER..],
    })
}

pub struct WorkerSocket {
    socket: UnixDatagram,
    local: SocketAddr,
    key: [u8; 32],
}
impl WorkerSocket {
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }
    pub fn receive(mut channel: UnixStream, local: SocketAddr) -> io::Result<Self> {
        channel.set_read_timeout(Some(Duration::from_secs(10)))?;
        channel.set_write_timeout(Some(Duration::from_secs(5)))?;
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut control = RecvAncillaryBuffer::new(&mut space);
        let mut byte = [0];
        let msg = recvmsg(
            &channel,
            &mut [IoSliceMut::new(&mut byte)],
            &mut control,
            RecvFlags::CMSG_CLOEXEC,
        )?;
        if msg.bytes != 1
            || byte != *b"U"
            || msg
                .flags
                .intersects(ReturnFlags::CTRUNC | ReturnFlags::TRUNC)
        {
            return Err(invalid());
        }
        let mut rights = control.drain();
        let Some(RecvAncillaryMessage::ScmRights(mut fds)) = rights.next() else {
            return Err(invalid());
        };
        let socket = UnixDatagram::from(fds.next().ok_or_else(invalid)?);
        if fds.next().is_some() || rights.next().is_some() {
            return Err(invalid());
        }
        socket.set_nonblocking(true)?;
        let mut key = [0; 32];
        channel.read_exact(&mut key)?;
        channel.write_all(MAGIC)?;
        Ok(Self { socket, local, key })
    }
    pub fn endpoint(
        self,
        mut config: quinn::EndpointConfig,
        server: quinn::ServerConfig,
    ) -> io::Result<quinn::Endpoint> {
        config.cid_generator(move || Box::new(Generation::new(&self.key)));
        let socket = Transport {
            socket: tokio::net::UnixDatagram::from_std(self.socket)?,
            local: self.local,
            send: Mutex::new(vec![0; CAP]),
            recv: Mutex::new(vec![0; CAP + 1]),
        };
        quinn::Endpoint::new_with_abstract_socket(
            config,
            Some(server),
            Arc::new(socket),
            Arc::new(quinn::TokioRuntime),
        )
    }
}

struct Transport {
    socket: tokio::net::UnixDatagram,
    local: SocketAddr,
    send: Mutex<Vec<u8>>,
    recv: Mutex<Vec<u8>>,
}
impl fmt::Debug for Transport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("QUIC worker socket")
    }
}
// Each sender needs a separate waker. UnixDatagram::poll_send_ready would
// only keep the last one after two connections encounter backpressure.
type Wait = Pin<Box<dyn Future<Output = io::Result<()>> + Send + Sync>>;
struct Writable(Arc<Transport>, Option<Wait>);
impl fmt::Debug for Writable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("QUIC worker poller")
    }
}
impl UdpPoller for Writable {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let wait = this.1.get_or_insert_with(|| {
            let socket = this.0.clone();
            Box::pin(async move { socket.socket.writable().await })
        });
        let result = ready!(wait.as_mut().poll(cx));
        this.1 = None;
        Poll::Ready(result)
    }
}
impl AsyncUdpSocket for Transport {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Writable(self, None))
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }
    fn try_send(&self, tx: &Transmit<'_>) -> io::Result<()> {
        let mut buf = self.send.lock().map_err(|_| invalid())?;
        let frame = encode(&mut buf, tx)?;
        if self.socket.try_send(frame)? != frame.len() {
            return Err(invalid());
        }
        Ok(())
    }
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut buf = self.recv.lock().map_err(|_| invalid())?;
        let mut read = tokio::io::ReadBuf::new(&mut buf);
        ready!(self.socket.poll_recv(cx, &mut read))?;
        let frame = decode(read.filled())?;
        let len = frame.contents.len();
        let Some(dst) = bufs.first_mut().and_then(|b| b.get_mut(..len)) else {
            // A too-large public datagram is a loss, never an endpoint error.
            cx.waker().wake_by_ref();
            return Poll::Pending;
        };
        dst.copy_from_slice(frame.contents);
        meta[0] = RecvMeta {
            addr: frame.destination,
            len,
            stride: len,
            ecn: frame.ecn,
            dst_ip: frame.src_ip,
        };
        Poll::Ready(Ok(1))
    }
}
