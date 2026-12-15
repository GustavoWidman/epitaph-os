//! The socket calls of the link layer's sockets, `AF_PACKET` and
//! `AF_NETLINK`: addresses, messages, control data and options between
//! user memory and the sockets of `netdev`.

use alloc::{sync::Arc, vec, vec::Vec};

use abi::{socket::*, Cmsghdr, Errno, Iovec, Msghdr, Pod, SocketOption};
use cred::Capability;
use vfs::OpenFile;

use super::{
    event::install,
    filter,
    inet::{
        buffer_size, int, message_vectors, read_int, read_timeval, set_priority, timeval,
        write_option, Sink, Source,
    },
    Result,
};
use crate::{
    netdev::{
        netlink::NetlinkSocket,
        packet::PacketSocket,
        socket::{LinkSocket, Received},
    },
    process::capable,
    uaccess,
};

/// `sizeof(struct sockaddr_storage)`: the longest address taken.
const SOCKADDR_STORAGE: u32 = 128;
/// The longest message a call gathers from user memory.
const MAX_MESSAGE: usize = 1 << 20;

const SO_PRIORITY: u32 = 12;
const SO_RCVTIMEO: u32 = 20;
const SO_SNDTIMEO: u32 = 21;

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

pub fn socket(domain: u32, raw_type: u32, protocol: u32) -> Result {
    if raw_type & !(SOCK_TYPE_MASK | SOCK_NONBLOCK | SOCK_CLOEXEC) != 0 {
        return Err(Errno::EINVAL);
    }
    let kind = raw_type & SOCK_TYPE_MASK;
    let nonblocking = raw_type & SOCK_NONBLOCK != 0;
    let cloexec = raw_type & SOCK_CLOEXEC != 0;
    if domain == AF_PACKET {
        // The protocol is an ethertype in network order.
        let socket = PacketSocket::new(kind, u16::from_be(protocol as u16))?;
        install(socket.clone(), nonblocking, cloexec).inspect_err(|_| socket.close())
    } else {
        let socket = NetlinkSocket::new(kind, protocol)?;
        install(socket.clone(), nonblocking, cloexec).inspect_err(|_| socket.close())
    }
}

fn read_address(address: u64, length: u32) -> Result<Vec<u8>> {
    if length > SOCKADDR_STORAGE {
        return Err(Errno::EINVAL);
    }
    uaccess::read_vec(address, length as usize)
}

/// Writes `name` to `address`, cut to the length at `length`, and its whole
/// length back to `length`. Nothing for a null `address`.
fn write_address(address: u64, length: u64, name: &[u8]) -> Result<()> {
    if address == 0 {
        return Ok(());
    }
    let room: i32 = uaccess::read(length)?;
    let room = usize::try_from(room).map_err(|_| Errno::EINVAL)?;
    uaccess::copy_to_user(address, &name[..name.len().min(room)])?;
    uaccess::write(length, &(name.len() as u32))
}

pub fn bind(socket: &Socket, address: u64, length: u32) -> Result {
    socket.bind(&read_address(address, length)?)?;
    Ok(0)
}

pub fn connect(socket: &Socket, address: u64, length: u32) -> Result {
    socket.connect(&read_address(address, length)?)?;
    Ok(0)
}

pub fn getsockname(socket: &Socket, address: u64, length: u64) -> Result {
    write_address(address, length, &socket.local_address())?;
    Ok(0)
}

pub fn getpeername(socket: &Socket, address: u64, length: u64) -> Result {
    write_address(address, length, &socket.peer_address()?)?;
    Ok(0)
}

pub fn getsockopt(socket: &Socket, level: u32, name: u32, value: u64, length: u64) -> Result {
    if level != SocketOption::SOL_SOCKET.0 {
        let room: i32 = uaccess::read(length)?;
        let room = usize::try_from(room).map_err(|_| Errno::EINVAL)?;
        let (bytes, reported) = socket.option(level, name, room)?;
        uaccess::copy_to_user(value, &bytes[..bytes.len().min(room)])?;
        uaccess::write(length, &(reported as u32))?;
        return Ok(0);
    }
    if let Some(bytes) = filter::option(name, || socket.filter()) {
        return write_option(value, length, &bytes);
    }
    let settings = socket.settings();
    let bytes = match name {
        SO_RCVTIMEO => timeval(settings.receive_timeout),
        SO_SNDTIMEO => timeval(settings.send_timeout),
        SO_PRIORITY => int(0),
        name => match SocketOption(name) {
            SocketOption::SO_TYPE => int(socket.kind().into()),
            SocketOption::SO_DOMAIN => int(socket.domain().into()),
            SocketOption::SO_PROTOCOL => int(socket.protocol().into()),
            SocketOption::SO_ERROR => int(socket.take_error().map_or(0, |error| error as i64)),
            SocketOption::SO_SNDBUF => int(settings.send_buffer as i64),
            SocketOption::SO_RCVBUF => int(settings.receive_buffer as i64),
            SocketOption::SO_PASSCRED => int(settings.pass_cred.into()),
            SocketOption::SO_REUSEADDR
            | SocketOption::SO_REUSEPORT
            | SocketOption::SO_KEEPALIVE
            | SocketOption::SO_BROADCAST
            | SocketOption::SO_DONTROUTE
            | SocketOption::SO_OOBINLINE
            | SocketOption::SO_ACCEPTCONN => int(0),
            SocketOption::SO_RCVLOWAT | SocketOption::SO_SNDLOWAT => int(1),
            SocketOption::SO_LINGER => vec![0; 8],
            _ => return Err(Errno::ENOPROTOOPT),
        },
    };
    write_option(value, length, &bytes)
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
        SO_PRIORITY => set_priority(socket.net(), value, length)?,
        name => match SocketOption(name) {
            SocketOption::SO_SNDBUFFORCE | SocketOption::SO_RCVBUFFORCE
                if !capable(Capability::NetAdmin) =>
            {
                return Err(Errno::EPERM);
            }
            option @ (SocketOption::SO_SNDBUF | SocketOption::SO_SNDBUFFORCE) => {
                let force = option == SocketOption::SO_SNDBUFFORCE;
                let size = buffer_size(read_int(value, length)?, force, 4608);
                socket.set_settings(&mut |settings| settings.send_buffer = size);
            }
            option @ (SocketOption::SO_RCVBUF | SocketOption::SO_RCVBUFFORCE) => {
                let force = option == SocketOption::SO_RCVBUFFORCE;
                let size = buffer_size(read_int(value, length)?, force, 2304);
                socket.set_settings(&mut |settings| settings.receive_buffer = size);
            }
            SocketOption::SO_PASSCRED => {
                let on = read_int(value, length)? != 0;
                socket.set_settings(&mut |settings| settings.pass_cred = on);
            }
            SocketOption::SO_REUSEADDR
            | SocketOption::SO_REUSEPORT
            | SocketOption::SO_KEEPALIVE
            | SocketOption::SO_BROADCAST
            | SocketOption::SO_DONTROUTE
            | SocketOption::SO_OOBINLINE
            | SocketOption::SO_RCVLOWAT
            | SocketOption::SO_SNDLOWAT => {
                read_int(value, length)?;
            }
            SocketOption::SO_LINGER if length >= 8 => {}
            _ => return Err(Errno::ENOPROTOOPT),
        },
    }
    Ok(0)
}

fn send(socket: &Socket, source: &Source, to: u64, to_length: u32, flags: u32) -> Result {
    let to = match to {
        0 => None,
        to => Some(read_address(to, to_length)?),
    };
    let length = source.len();
    let mut read = || {
        if length > MAX_MESSAGE {
            return Err(Errno::EMSGSIZE);
        }
        source.gather(0, length)
    };
    socket.send(length, &mut read, to.as_deref(), flags)?;
    Ok(length as u64)
}

pub fn sendto(
    socket: &Socket,
    buf: u64,
    length: u64,
    flags: u32,
    address: u64,
    address_length: u32,
) -> Result {
    let source = Source::Buffer(buf, length as usize);
    send(socket, &source, address, address_length, flags)
}

pub fn send_message(socket: &Socket, header: &Msghdr, flags: u32) -> Result {
    let source = Source::Vectors(message_vectors(header)?);
    send(socket, &source, header.msg_name, header.msg_namelen, flags)
}

fn receive(
    file: &OpenFile,
    socket: &Socket,
    vectors: Vec<Iovec>,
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
    let (got, length) = receive(file, socket, vec![vector], flags)?;
    write_address(address, address_length, &got.from)?;
    Ok(length)
}

/// Receives one message into the vectors, name and control buffer `header`
/// names, and updates `header` for the caller to write back.
pub fn receive_message(
    file: &OpenFile,
    socket: &Socket,
    header: &mut Msghdr,
    flags: u32,
) -> Result {
    let (got, length) = receive(file, socket, message_vectors(header)?, flags)?;
    header.msg_flags = 0;
    if got.length > got.copied {
        header.msg_flags |= MSG_TRUNC;
    }
    if header.msg_name != 0 {
        let copied = got.from.len().min(header.msg_namelen as usize);
        uaccess::copy_to_user(header.msg_name, &got.from[..copied])?;
        header.msg_namelen = got.from.len() as u32;
    }
    write_control(header, &got)?;
    Ok(length)
}

/// Writes the control messages of `got`, each cut to the room left as
/// Linux's `put_cmsg` does.
fn write_control(header: &mut Msghdr, got: &Received) -> Result<()> {
    const HEADER: usize = size_of::<Cmsghdr>();
    let room = match header.msg_control {
        0 => 0,
        _ => header.msg_controllen as usize,
    };
    let mut at = 0;
    for control in &got.control {
        let left = room - at;
        let mut length = HEADER + control.data.len();
        if left < length {
            header.msg_flags |= MSG_CTRUNC;
            if left < HEADER {
                break;
            }
            length = left;
        }
        let head = Cmsghdr {
            cmsg_len: length as u64,
            cmsg_level: control.level as i32,
            cmsg_type: control.kind as i32,
        };
        let to = header.msg_control + at as u64;
        uaccess::copy_to_user(to, head.as_bytes())?;
        uaccess::copy_to_user(to + HEADER as u64, &control.data[..length - HEADER])?;
        at = (at + length.next_multiple_of(8)).min(room);
    }
    header.msg_controllen = at as u64;
    Ok(())
}
