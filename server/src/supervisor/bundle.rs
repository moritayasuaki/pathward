//! Linux bundle v1. The supervisor alone owns the Unix listener. Workers
//! receive its locked directory and only individual, already accepted streams.
use super::*;
use pathward_server::deployment::{ControlWriter, Managed};
use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, recvmsg, sendmsg, sockopt,
};
use std::{
    io::{IoSlice, IoSliceMut},
    mem::MaybeUninit,
};

pub(super) fn send_fd(channel: &UnixStream, role: u8, fd: impl AsFd) -> io::Result<()> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    let fds = [fd.as_fd()];
    if !control.push(SendAncillaryMessage::ScmRights(&fds))
        || sendmsg(
            channel,
            &[IoSlice::new(&[role])],
            &mut control,
            SendFlags::NOSIGNAL,
        )? != 1
    {
        return Err(invalid());
    }
    Ok(())
}

pub(super) fn recv_fd(channel: &UnixStream, role: u8) -> io::Result<OwnedFd> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let mut byte = [0];
    let msg = recvmsg(
        channel,
        &mut [IoSliceMut::new(&mut byte)],
        &mut control,
        RecvFlags::CMSG_CLOEXEC,
    )?;
    if msg.bytes != 1
        || byte != [role]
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
    let fd = fds.next().ok_or_else(invalid)?;
    if fds.next().is_some() || rights.next().is_some() {
        return Err(invalid());
    }
    Ok(fd)
}

fn header(options: &crate::ServiceOptions) -> [u8; 8] {
    [
        b'P',
        b'W',
        b'B',
        1,
        options.http_listen.is_some() as u8,
        options.monitor.is_some() as u8,
        options.control_dir.is_some() as u8,
        options.http3 as u8,
    ]
}

pub(super) struct Bundle {
    header: [u8; 8],
    redirect: Option<TcpListener>,
    pub(super) monitor: Option<TcpListener>,
    pub(super) control: Option<Managed>,
}
impl Bundle {
    pub(super) fn bind(
        options: &crate::ServiceOptions,
        path: &Path,
        cache: Option<&Path>,
    ) -> io::Result<Self> {
        if options
            .monitor
            .is_some_and(|a| !a.ip().is_loopback() || a.port() == 0)
            || options.http_listen.is_some_and(|a| a.port() == 0)
        {
            return Err(invalid());
        }
        let redirect = options.http_listen.map(TcpListener::bind).transpose()?;
        let monitor = options.monitor.map(TcpListener::bind).transpose()?;
        let control = if let Some(dir) = &options.control_dir {
            if path != dir.join(".config") {
                return Err(invalid());
            }
            let parsed = control::read_config(path)?;
            let config = parsed.compile().map_err(|_| invalid())?;
            Some(Managed::open(dir, &config, cache)?)
        } else {
            None
        };
        Ok(Self {
            header: header(options),
            redirect,
            monitor,
            control,
        })
    }

    pub(super) fn offer(
        &self,
        channel: &mut UnixStream,
        generation: u64,
    ) -> io::Result<Identities> {
        channel.write_all(&self.header)?;
        channel.write_all(&generation.to_be_bytes())?;
        let mut expected = Identities::default();
        if let Some(socket) = &self.redirect {
            send_fd(channel, b'H', socket)?;
            expected[0] = cookie(socket)?;
        }
        if let Some(socket) = &self.monitor {
            send_fd(channel, b'M', socket)?;
            expected[1] = cookie(socket)?;
        }
        if let Some(control) = &self.control {
            let directory = control.handoff_descriptor()?;
            send_fd(channel, b'L', directory)?;
            expected[2] = cookie(directory)?;
        }
        Ok(expected)
    }
}

fn tcp(channel: &UnixStream, role: u8, addr: SocketAddr) -> io::Result<TcpListener> {
    let socket = TcpListener::from(recv_fd(channel, role)?);
    if addr.port() == 0 || socket.local_addr()? != addr || !sockopt::socket_acceptconn(&socket)? {
        return Err(invalid());
    }
    Ok(socket)
}

pub(crate) fn receive(
    options: &crate::ServiceOptions,
    server: &mut Server,
    path: &Path,
) -> io::Result<(Auxiliary, Option<TcpListener>, Option<TcpListener>)> {
    let mut channel = UnixStream::from(io::stdout().as_fd().try_clone_to_owned()?);
    channel.set_read_timeout(Some(Duration::from_secs(30)))?;
    let mut observed = [0; 8];
    channel.read_exact(&mut observed)?;
    if observed != header(options)
        || !options.extended()
        || options.monitor.is_some_and(|a| !a.ip().is_loopback())
    {
        return Err(invalid());
    }
    let mut generation = [0; 8];
    channel.read_exact(&mut generation)?;
    server.inherit_generation(u64::from_be_bytes(generation))?;
    let redirect = options
        .http_listen
        .map(|a| tcp(&channel, b'H', a))
        .transpose()?;
    let monitor = options
        .monitor
        .map(|a| tcp(&channel, b'M', a))
        .transpose()?;
    let control = if let Some(dir) = &options.control_dir {
        if path != dir.join(".config") {
            return Err(invalid());
        }
        let fd = recv_fd(&channel, b'L')?;
        let parsed = control::read_config(path)?;
        let config = parsed.compile().map_err(|_| invalid())?;
        Some(ControlWriter::inherit(dir, &config, File::from(fd))?)
    } else {
        None
    };
    let identities = [
        redirect
            .as_ref()
            .map(cookie)
            .transpose()?
            .unwrap_or_default(),
        monitor
            .as_ref()
            .map(cookie)
            .transpose()?
            .unwrap_or_default(),
        control
            .as_ref()
            .map(|c| cookie(c.descriptor()))
            .transpose()?
            .unwrap_or_default(),
    ];
    Ok((
        Auxiliary {
            identities: Some(identities),
            monitored: monitor.is_some(),
            control,
            ..Default::default()
        },
        monitor,
        redirect,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_missing_confused_and_duplicate_rights() -> io::Result<()> {
        let (mut tx, rx) = UnixStream::pair()?;
        tx.write_all(b"L")?;
        assert!(recv_fd(&rx, b'L').is_err());
        send_fd(&tx, b'M', &tx)?;
        assert!(recv_fd(&rx, b'H').is_err());
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(2))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        let fds = [tx.as_fd(), tx.as_fd()];
        assert!(control.push(SendAncillaryMessage::ScmRights(&fds)));
        assert_eq!(
            sendmsg(
                &tx,
                &[IoSlice::new(b"c")],
                &mut control,
                SendFlags::NOSIGNAL
            )?,
            1
        );
        assert!(recv_fd(&rx, b'c').is_err());
        Ok(())
    }

    #[test]
    fn requires_exact_listening_endpoint_and_cloexec() -> io::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let (tx, rx) = UnixStream::pair()?;
        send_fd(&tx, b'H', &listener)?;
        let inherited = tcp(&rx, b'H', addr)?;
        assert_eq!(cookie(&listener)?, cookie(&inherited)?);
        assert!(rustix::io::fcntl_getfd(&inherited)?.contains(rustix::io::FdFlags::CLOEXEC));
        send_fd(&tx, b'H', &listener)?;
        let other = TcpListener::bind("127.0.0.1:0")?;
        assert!(tcp(&rx, b'H', other.local_addr()?).is_err());
        let _client = std::net::TcpStream::connect(addr)?;
        let (connected, _) = listener.accept()?;
        send_fd(&tx, b'H', &connected)?;
        assert!(tcp(&rx, b'H', addr).is_err());
        Ok(())
    }

    #[test]
    fn refuses_public_monitor_or_unstable_listener_ports() {
        for address in ["0.0.0.0:8181", "[::]:8181", "127.0.0.1:0"] {
            let options = crate::ServiceOptions {
                monitor: Some(address.parse().unwrap()),
                ..Default::default()
            };
            assert!(Bundle::bind(&options, Path::new("unused"), None).is_err());
        }
        let options = crate::ServiceOptions {
            http_listen: Some("127.0.0.1:0".parse().unwrap()),
            ..Default::default()
        };
        assert!(Bundle::bind(&options, Path::new("unused"), None).is_err());
    }
}
