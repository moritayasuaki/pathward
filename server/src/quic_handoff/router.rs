//! Single public UDP owner. At most two private lanes, no per-peer table.
//! The switch is linearized under the same lock as inbound routing.
use super::*;
use quinn::udp::UdpSocketState;
use rustix::{
    event::{PollFd, PollFlags, poll},
    net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg},
};
use std::{
    io::IoSlice,
    net::UdpSocket,
    os::fd::AsFd,
    sync::atomic::{AtomicBool, Ordering},
    thread,
};

pub struct Lane {
    socket: UnixDatagram,
    generation: Generation,
}
impl Lane {
    pub fn offer(channel: &mut UnixStream) -> io::Result<Self> {
        let (socket, other) = UnixDatagram::pair()?;
        socket.set_nonblocking(true)?;
        let mut key = [0; 32];
        SystemRandom::new().fill(&mut key).map_err(|_| invalid())?;
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        let fds = [other.as_fd()];
        if !control.push(SendAncillaryMessage::ScmRights(&fds))
            || sendmsg(
                &*channel,
                &[IoSlice::new(b"U")],
                &mut control,
                SendFlags::NOSIGNAL,
            )? != 1
        {
            return Err(invalid());
        }
        channel.write_all(&key)?;
        let mut version = [0; MAGIC.len()];
        channel.read_exact(&mut version)?;
        if version != MAGIC {
            return Err(invalid());
        }
        Ok(Self {
            socket,
            generation: Generation::new(&key),
        })
    }
}

#[derive(Default)]
struct Routes {
    active: Option<Arc<Lane>>,
    draining: Option<Arc<Lane>>,
}
impl Routes {
    fn activate(&mut self, next: Lane) -> io::Result<()> {
        if self.draining.is_some() {
            return Err(invalid());
        }
        self.draining = self.active.replace(Arc::new(next));
        Ok(())
    }
    fn owner(&self, packet: &[u8]) -> Option<&Lane> {
        // QUIC v1 routes a whole datagram on its first DCID. Quinn still
        // parses all packet fields, checks Retry and enforces address proof.
        let first = *packet.first()?;
        let (id, initial) = if first & 0x80 == 0 {
            (packet.get(1..=CID)?, false)
        } else {
            if packet.get(1..5)? != 1u32.to_be_bytes() {
                return None;
            }
            let len = *packet.get(5)? as usize;
            if len > CID {
                return None;
            }
            (packet.get(6..6 + len)?, first & 0x30 == 0)
        };
        let current = self.active.as_deref()?;
        let old = self
            .draining
            .as_deref()
            .filter(|o| o.generation.recognizes(id));
        match (current.generation.recognizes(id), old) {
            (true, Some(_)) => None,
            (false, Some(old)) => Some(old),
            (true, None) => Some(current),
            (false, None) => initial.then_some(current),
        }
    }
}

pub struct Router {
    routes: Arc<Mutex<Routes>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<io::Result<()>>>,
}
impl Router {
    pub fn bind(addr: SocketAddr) -> io::Result<Self> {
        let udp = UdpSocket::bind(addr)?;
        udp.set_nonblocking(true)?;
        let state = UdpSocketState::new((&udp).into())?;
        let routes = Arc::new(Mutex::new(Routes::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let handle = {
            let routes = routes.clone();
            let stop = stop.clone();
            thread::Builder::new()
                .name("pathward-udp".into())
                .spawn(move || run(&udp, &state, &routes, &stop))?
        };
        Ok(Self {
            routes,
            stop,
            handle: Some(handle),
        })
    }
    pub fn failed(&self) -> bool {
        self.handle
            .as_ref()
            .is_none_or(thread::JoinHandle::is_finished)
    }
    pub fn activate(&self, lane: Lane) -> io::Result<()> {
        if self.failed() {
            return Err(invalid());
        }
        self.routes.lock().map_err(|_| invalid())?.activate(lane)
    }
    pub fn finish_drain(&self) -> io::Result<()> {
        self.routes.lock().map_err(|_| invalid())?.draining = None;
        Ok(())
    }
}
impl Drop for Router {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

// Both directions are nonblocking. A full queue loses a UDP datagram, never
// redirects it or retries it on another worker. Cap each batch for fairness.
fn run(
    udp: &UdpSocket,
    state: &UdpSocketState,
    routes: &Mutex<Routes>,
    stop: &AtomicBool,
) -> io::Result<()> {
    let mut buf = vec![0; MAX_DGRAM];
    let mut frame = vec![0; CAP + 1];
    let timeout = rustix::time::Timespec {
        tv_sec: 0,
        tv_nsec: 20_000_000,
    };
    while !stop.load(Ordering::Acquire) {
        let lanes = {
            let table = routes.lock().map_err(|_| invalid())?;
            [table.active.clone(), table.draining.clone()]
        };
        // Snapshot only for polling. Recheck current ownership on delivery.
        let mut fds: [_; 3] = std::array::from_fn(|_| PollFd::new(udp, PollFlags::IN));
        let mut count = 1;
        for lane in lanes.iter().flatten() {
            fds[count] = PollFd::new(&lane.socket, PollFlags::IN);
            count += 1;
        }
        match poll(&mut fds[..count], Some(&timeout)) {
            Ok(0) | Err(rustix::io::Errno::INTR) => continue,
            Err(e) => return Err(e.into()),
            Ok(_) => {}
        }
        if !fds[0].revents().is_empty() {
            for _ in 0..32 {
                let mut meta = [RecvMeta::default()];
                match state.recv(udp.into(), &mut [IoSliceMut::new(&mut buf)], &mut meta) {
                    Ok(0) => break,
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock
                                | io::ErrorKind::Interrupted
                                | io::ErrorKind::ConnectionRefused
                        ) =>
                    {
                        break;
                    }
                    Err(e) => return Err(e),
                    Ok(_) => {}
                }
                let m = meta[0];
                if m.stride == 0 {
                    continue;
                }
                for packet in buf[..m.len].chunks(m.stride) {
                    let table = routes.lock().map_err(|_| invalid())?;
                    let Some(owner) = table.owner(packet) else {
                        continue;
                    };
                    let tx = Transmit {
                        destination: m.addr,
                        ecn: m.ecn,
                        contents: packet,
                        segment_size: None,
                        src_ip: m.dst_ip,
                    };
                    let _ = owner.socket.send(encode(&mut frame, &tx)?);
                }
            }
        }
        for (lane, fd) in lanes.iter().flatten().zip(&fds[1..count]) {
            if fd.revents().is_empty() {
                continue;
            }
            for _ in 0..32 {
                let Ok(n) = lane.socket.recv(&mut frame) else {
                    break;
                };
                let tx = decode(&frame[..n])?;
                let table = routes.lock().map_err(|_| invalid())?;
                if ![&table.active, &table.draining]
                    .into_iter()
                    .flatten()
                    .any(|l| Arc::ptr_eq(l, lane))
                {
                    break;
                }
                let _ = state.send(udp.into(), &tx);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn lane(seed: u8) -> Lane {
        Lane {
            socket: UnixDatagram::unbound().unwrap(),
            generation: Generation::new(&[seed; 32]),
        }
    }
    fn packet(key: u8, first: u8) -> Vec<u8> {
        let id = Generation::new(&[key; 32]).generate_cid();
        let mut p = vec![first];
        if first & 0x80 != 0 {
            p.extend_from_slice(&1u32.to_be_bytes());
            p.push(id.len() as u8);
        }
        p.extend_from_slice(&id);
        p
    }
    fn owner(table: &Routes, buf: &[u8]) -> Option<u8> {
        let lane = table.owner(buf)?;
        if std::ptr::eq(lane, table.active.as_deref()?) {
            return Some(1);
        }
        assert!(std::ptr::eq(lane, table.draining.as_deref().unwrap()));
        Some(2)
    }
    #[test]
    fn dispatch_is_single_owner_through_upgrade_and_rollback() {
        let mut r = Routes::default();
        let fresh = packet(0, 0xc0);
        assert_eq!(owner(&r, &fresh), None);
        r.activate(lane(1)).unwrap();
        for first in [0xc0, 0xd0, 0xe0, 0x40, 0x00] {
            let established = packet(1, first);
            assert_eq!(owner(&r, &established), Some(1));
            for len in 0..established.len() {
                assert_eq!(owner(&r, &established[..len]), None);
            }
        }
        r.activate(lane(2)).unwrap();
        assert!(r.activate(lane(3)).is_err());
        for first in [0xc0, 0xd0, 0xe0, 0x40] {
            assert_eq!(owner(&r, &packet(1, first)), Some(2));
            assert_eq!(owner(&r, &packet(2, first)), Some(1));
            assert_eq!(owner(&r, &packet(3, first)), (first == 0xc0).then_some(1));
        }
        r.draining = None;
        assert_eq!(owner(&r, &packet(1, 0x40)), None);
        // Restoring the old program does not restore the old routing key.
        r.activate(lane(3)).unwrap();
        assert_eq!(owner(&r, &packet(1, 0x40)), None);
        assert_eq!(owner(&r, &packet(2, 0x40)), Some(2));
        assert_eq!(owner(&r, &fresh), Some(1));
    }
    #[test]
    fn ambiguous_and_invalid_routes_do_not_guess() {
        let mut r = Routes::default();
        r.activate(lane(1)).unwrap();
        r.activate(lane(1)).unwrap();
        assert!(r.owner(&packet(1, 0x40)).is_none());
        assert!(r.owner(&packet(1, 0xc0)).is_none());
        let mut other = packet(0, 0xc0);
        other[5] = 21;
        assert!(r.owner(&other).is_none());
        other[5] = 8;
        other[4] = 0;
        assert!(r.owner(&other).is_none());
    }
    #[test]
    fn preserves_peer_local_ip_ecn_and_datagram_boundary() {
        let mut buf = vec![0u8; CAP + 1];
        let v6 = SocketAddrV6::new(Ipv6Addr::LOCALHOST, 443, 7, 23);
        for addr in [
            SocketAddr::V6(v6),
            "192.0.2.1:32001".parse().unwrap(),
            "[::ffff:192.0.2.1]:32001".parse().unwrap(),
        ] {
            let bytes = [0xab; 1200];
            let tx = Transmit {
                destination: addr,
                src_ip: Some(addr.ip()),
                ecn: Some(EcnCodepoint::Ce),
                contents: &bytes,
                segment_size: None,
            };
            let rx = decode(encode(&mut buf, &tx).unwrap()).unwrap();
            assert_eq!(
                (rx.destination, rx.src_ip, rx.ecn, rx.contents),
                (addr, tx.src_ip, tx.ecn, tx.contents)
            );
            for end in 0..=HEADER {
                assert!(decode(&buf[..end]).is_err());
            }
            assert!(decode(&buf).is_err());
        }
    }
}
