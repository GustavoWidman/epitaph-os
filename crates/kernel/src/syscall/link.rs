//! The socket calls of the link layer's sockets, `AF_PACKET` and
//! `AF_NETLINK`: addresses, messages, control data and options between
//! user memory and the sockets of `netdev`.

use alloc::sync::Arc;

use abi::{socket::*, Errno, Iovec, Msghdr, SocketOption};
use cred::Capability;
use vfs::OpenFile;

use super::{
    control,
    event::open,
    filter,
    inet::{
        buffer_size, departures_bytes, int, may_mark, rate_bytes, read_departures, read_int,
        read_rate, read_timeval, timeval, Sink, Source, SO_RCVTIMEO, SO_SNDTIMEO,
    },
    net::{low_water, Control, Name, OptionRoom},
    Result,
};
use crate::{
    inet::buffers::{RECEIVE_BUFFER, SEND_BUFFER},
    netdev::{
        netlink::NetlinkSocket,
        packet::{PacketSocket, PACKET_HDRLEN, SOL_PACKET},
        socket::{Extra, LinkSocket, Received, Wishes},
    },
    process::capable,
    stamp::Stamps,
    uaccess,
};

/// The longest message a call gathers from user memory. One so long takes
/// `SO_SNDBUFFORCE`, for a ruleset that goes in one piece.
const MAX_MESSAGE: usize = 128 << 20;

/// `SKF_AD_MAX`: how many kinds of things a filter can ask for besides the
/// bytes of a packet, by which libpcap knows that it gets VLAN tags so.
const BPF_EXTENSIONS: i64 = 64;

pub type Socket = Arc<dyn LinkSocket>;

/// The packet or netlink socket `file` is.
pub fn of(file: &OpenFile) -> Option<Socket> {
    if let Some(socket) = file.ops_as::<PacketSocket>() {
        return Some(socket);
    }
    let socket = file.ops_as::<NetlinkSocket>()?;
    Some(socket)
}

pub fn is_link(domain: u32) -> bool {
    domain == AF_PACKET || domain == AF_NETLINK
}

/// A new socket, open without a descriptor.
pub fn socket(domain: u32, raw_type: u32, protocol: u32) -> Result<Arc<OpenFile>> {
    if raw_type & !(SOCK_TYPE_MASK | SOCK_NONBLOCK | SOCK_CLOEXEC) != 0 {
        return Err(Errno::EINVAL);
    }
    let kind = raw_type & SOCK_TYPE_MASK;
    let nonblocking = raw_type & SOCK_NONBLOCK != 0;
    if domain == AF_PACKET {
        // The protocol is an ethertype in network order.
        let socket = PacketSocket::new(kind, u16::from_be(protocol as u16))?;
        open(socket.clone(), nonblocking).inspect_err(|_| socket.close())
    } else {
        let socket = NetlinkSocket::new(kind, protocol)?;
        open(socket.clone(), nonblocking).inspect_err(|_| socket.close())
    }
}

pub fn bind(socket: &Socket, name: &Name) -> Result {
    socket.bind(name)?;
    Ok(0)
}

pub fn connect(socket: &Socket, name: &Name) -> Result {
    socket.connect(name)?;
    Ok(0)
}

pub fn getsockname(socket: &Socket, address: u64, length: u64) -> Result {
    super::net::put_address(address, length, &socket.local_address())?;
    Ok(0)
}

pub fn getpeername(socket: &Socket, address: u64, length: u64) -> Result {
    super::net::put_address(address, length, &socket.peer_address()?)?;
    Ok(0)
}

pub fn getsockopt(socket: &Socket, level: u32, name: u32, room: OptionRoom) -> Result {
    if level != SocketOption::SOL_SOCKET.0 {
        let most = room.bytes()?;
        if (socket.domain(), level, name) == (AF_PACKET, SOL_PACKET, PACKET_HDRLEN) {
            if most < 4 {
                return Err(Errno::EINVAL);
            }
            let version: i32 = uaccess::read(room.address)?;
            return room.fill(&int(match version {
                0 | 1 => 32,
                2 => 48,
                _ => return Err(Errno::EINVAL),
            }));
        }
        let (bytes, reported) = socket.option(level, name, most)?;
        return room.write(&bytes[..bytes.len().min(most)], reported);
    }
    if let Some(done) = filter::option(name, || socket.filter(), room) {
        return done;
    }
    let settings = socket.settings();
    let bytes = match name {
        SO_RCVTIMEO => timeval(settings.receive_timeout),
        SO_SNDTIMEO => timeval(settings.send_timeout),
        name if Stamps::timestamping(name) => settings.stamps.flags().to_vec(),
        name if Stamps::have(name) => int(settings.stamps.is_on(name).into()),
        name => match SocketOption(name) {
            SocketOption::SO_TYPE => int(socket.kind().into()),
            SocketOption::SO_DOMAIN => int(socket.domain().into()),
            SocketOption::SO_PROTOCOL => int(socket.protocol().into()),
            SocketOption::SO_ERROR => int(socket.take_error().map_or(0, |error| error as i64)),
            SocketOption::SO_SNDBUF => int(settings.send_buffer as i64),
            SocketOption::SO_RCVBUF => int(settings.receive_buffer as i64),
            SocketOption::SO_PEEK_OFF => return Err(Errno::EOPNOTSUPP),
            SocketOption::SO_PASSCRED => int(settings.pass_cred.into()),
            SocketOption::SO_ACCEPTCONN => int(0),
            SocketOption::SO_RCVLOWAT => int(settings.low_water.into()),
            SocketOption::SO_SNDLOWAT => int(1),
            SocketOption::SO_MAX_PACING_RATE => rate_bytes(settings.extra.rate, room)?,
            SocketOption::SO_TXTIME => departures_bytes(settings.extra.departures),
            SocketOption::SO_BPF_EXTENSIONS => int(BPF_EXTENSIONS),
            SocketOption::SO_ZEROCOPY => int(0),
            SocketOption::SO_MEMINFO => socket.memory().map(u32::to_ne_bytes).concat(),
            SocketOption::SO_PEERNAME => {
                let peer = socket.peer_address().map_err(|_| Errno::ENOTCONN)?;
                return room.name(&peer);
            }
            name => int(settings.extra.get(name).ok_or(Errno::ENOPROTOOPT)?.into()),
        },
    };
    room.fill(&bytes)
}

pub fn setsockopt(socket: &Socket, level: u32, name: u32, value: u64, length: u32) -> Result {
    if level != SocketOption::SOL_SOCKET.0 {
        // No option is longer than a page.
        let value = uaccess::read_vec(value, (length as usize).min(4096))?;
        socket.set_option(level, name, &value)?;
        return Ok(0);
    }
    if filter::set_option(name, value, length, |change| socket.change_filter(change))? {
        return Ok(0);
    }
    match name {
        SO_RCVTIMEO => {
            let timeout = read_timeval(value, length)?;
            socket.set_settings(&mut |settings| settings.receive_timeout = timeout);
        }
        SO_SNDTIMEO => {
            let timeout = read_timeval(value, length)?;
            socket.set_settings(&mut |settings| settings.send_timeout = timeout);
        }
        name if Stamps::timestamping(name) => {
            let request = Stamps::request(name, read_int(value, length)?, false)?;
            socket.set_settings(&mut |settings| settings.stamps.configure(request));
        }
        name if Stamps::have(name) => {
            let on = read_int(value, length)? != 0;
            socket.set_settings(&mut |settings| settings.stamps.set(name, on));
        }
        name => match SocketOption(name) {
            SocketOption::SO_SNDBUFFORCE | SocketOption::SO_RCVBUFFORCE
                if !capable(Capability::NetAdmin) =>
            {
                return Err(Errno::EPERM);
            }
            option @ (SocketOption::SO_SNDBUF | SocketOption::SO_SNDBUFFORCE) => {
                let force = option == SocketOption::SO_SNDBUFFORCE;
                let size = buffer_size(read_int(value, length)?, force, &SEND_BUFFER);
                socket.set_settings(&mut |settings| {
                    settings.send_buffer = size;
                    settings.extra.lock(Extra::SEND_LOCK);
                });
            }
            option @ (SocketOption::SO_RCVBUF | SocketOption::SO_RCVBUFFORCE) => {
                let force = option == SocketOption::SO_RCVBUFFORCE;
                let size = buffer_size(read_int(value, length)?, force, &RECEIVE_BUFFER);
                socket.set_settings(&mut |settings| {
                    settings.receive_buffer = size;
                    settings.extra.lock(Extra::RECEIVE_LOCK);
                });
            }
            SocketOption::SO_PEEK_OFF => return Err(Errno::EOPNOTSUPP),
            SocketOption::SO_RCVLOWAT => {
                let low_water = low_water(read_int(value, length)?);
                socket.set_settings(&mut |settings| settings.low_water = low_water);
            }
            SocketOption::SO_PASSCRED => {
                let on = read_int(value, length)? != 0;
                socket.set_settings(&mut |settings| settings.pass_cred = on);
            }
            SocketOption::SO_MAX_PACING_RATE => {
                let rate = read_rate(value, length)?;
                socket.set_settings(&mut |settings| settings.extra.rate = rate);
            }
            SocketOption::SO_TXTIME => {
                let flags = read_departures(value, length)?;
                socket.set_settings(&mut |settings| settings.extra.departures = Some(flags));
            }
            // It asks for another route, of which these have none.
            SocketOption::SO_CNX_ADVICE => {}
            SocketOption::SO_ZEROCOPY => return Err(Errno::EOPNOTSUPP),
            option => set_extra(socket, option, read_int(value, length)?)?,
        },
    }
    Ok(0)
}

/// Sets an option of [`Extra`] if the caller may.
fn set_extra(socket: &Socket, option: SocketOption, value: i32) -> Result<()> {
    let is_reserved = match option {
        SocketOption::SO_MARK => {
            may_mark(socket.net())?;
            false
        }
        SocketOption::SO_PREFER_BUSY_POLL => value != 0,
        SocketOption::SO_BUSY_POLL_BUDGET => value > socket.settings().extra.budget(),
        _ => false,
    };
    if is_reserved && !capable(Capability::NetAdmin) {
        return Err(Errno::EPERM);
    }
    let mut done = Ok(());
    socket.set_settings(&mut |settings| done = settings.extra.set(option, value));
    done
}

/// Sends the bytes of `source`, to `to` when given.
pub fn send(
    file: &OpenFile,
    socket: &Socket,
    source: &Source,
    to: Option<&Name>,
    control: Control,
    mut flags: u32,
) -> Result {
    if file.nonblocking() {
        flags |= MSG_DONTWAIT;
    }
    let wishes = match socket.domain() {
        AF_PACKET => control::wishes(socket.net(), control)?,
        _ => Wishes::default(),
    };
    let length = source.len();
    let mut read = || {
        if length > MAX_MESSAGE {
            return Err(Errno::EMSGSIZE);
        }
        source.gather(0, length)
    };
    let to = to.map(|name| &name[..]);
    socket.send(length, &mut read, to, wishes, flags)?;
    Ok(length as u64)
}

fn receive(
    file: &OpenFile,
    socket: &Socket,
    vectors: &[Iovec],
    flags: u32,
) -> Result<(Received, u64)> {
    let mut sink = Sink::new(vectors, false);
    let room = sink.room();
    let got = socket.recv(room, flags, file.nonblocking(), &mut |bytes| {
        sink.put(bytes)
    })?;
    let length = if flags & MSG_TRUNC != 0 {
        got.length
    } else {
        got.copied
    };
    Ok((got, length as u64))
}

pub fn recvfrom(
    file: &OpenFile,
    socket: &Socket,
    buf: u64,
    length: u64,
    flags: u32,
    address: u64,
    address_length: u64,
) -> Result {
    let vector = Iovec {
        iov_base: buf,
        iov_len: length,
    };
    let (got, length) = receive(file, socket, &[vector], flags)?;
    if address != 0 {
        super::net::put_address(address, address_length, &got.from)?;
    }
    Ok(length)
}

/// Receives one message into `vectors` and the name and control buffer
/// `header` names, and updates `header` for the caller to write back.
pub fn receive_message(
    file: &OpenFile,
    socket: &Socket,
    vectors: &[Iovec],
    header: &mut Msghdr,
    flags: u32,
) -> Result {
    let (got, length) = receive(file, socket, vectors, flags)?;
    header.msg_flags = 0;
    if got.length > got.copied {
        header.msg_flags |= MSG_TRUNC;
    }
    if header.msg_name != 0 {
        let copied = got.from.len().min(header.msg_namelen as usize);
        uaccess::copy_to_user(header.msg_name, &got.from[..copied])?;
        header.msg_namelen = got.from.len() as u32;
    }
    control::write(header, &got.control)?;
    Ok(length)
}
