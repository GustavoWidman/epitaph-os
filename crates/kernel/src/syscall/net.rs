//! The socket calls. `AF_INET` and `AF_INET6` sockets go to `inet`, and
//! packet and netlink ones to `link`; `AF_UNIX` is here, and other families
//! fail with `EAFNOSUPPORT`. These handlers move addresses, messages and
//! control data between user memory and the canonical types of `unix`.

use alloc::{sync::Arc, vec, vec::Vec};

use abi::{
    socket::*, AtFlags, Cmsghdr, Errno, Mmsghdr, Msghdr, OpenFlags, Pod, SocketOption, Ucred,
    AT_FDCWD,
};
use cred::{Capability, OVERFLOW_ID};
use vfs::{Access, Dev, OpenFile};

use super::{event::install, inet, link, rw::iovecs, with_caller, Result};
use crate::{
    fs::vfs,
    namespace::Net,
    pidfd::{self, PidFd},
    process::{self, current},
    uaccess,
    unix::{self, Address, Ancillary, Flags, Kind, Received, Sender, Socket},
};

/// `offsetof(struct sockaddr_un, sun_path)`.
const PATH_OFFSET: usize = 2;
/// `sizeof(struct sockaddr_un)`.
const SOCKADDR_UN: usize = 110;
/// Linux's `somaxconn`, the longest `listen` backlog.
const MAX_BACKLOG: usize = 4096;
/// Linux's `optmem_max`: the most control data one message takes.
const MAX_CONTROL: usize = 20480;
/// The most bytes a socket call moves through a kernel buffer at a time.
const CHUNK: usize = 1 << 20;
/// `UIO_MAXIOV`, also the most messages `sendmmsg` and `recvmmsg` take.
const MAX_MESSAGES: u32 = 1024;
const S_IFSOCK: u32 = 0o140000;

/// A socket of any family, as the calls that take any find it.
enum AnySocket {
    Inet(crate::inet::Socket),
    Link(link::Socket),
    Unix(Arc<Socket>),
}

fn socket_of(fd: i32) -> Result<(Arc<OpenFile>, AnySocket)> {
    let file = current().thread().files().get(fd)?;
    let socket = if let Some(socket) = crate::inet::Socket::of(&file) {
        AnySocket::Inet(socket)
    } else if let Some(socket) = file.ops_as::<Socket>() {
        AnySocket::Unix(socket)
    } else {
        AnySocket::Link(link::of(&file).ok_or(Errno::ENOTSOCK)?)
    };
    Ok((file, socket))
}

impl AnySocket {
    fn send_message(&self, file: &OpenFile, header: &Msghdr, raw_flags: u32) -> Result {
        match self {
            AnySocket::Inet(socket) => inet::send_message(file, socket, header, raw_flags),
            AnySocket::Link(socket) => link::send_message(socket, header, raw_flags),
            AnySocket::Unix(socket) => send_message(file, socket, header, raw_flags),
        }
    }

    /// Receives one message into the vectors and buffers `header` names,
    /// and updates `header` for the caller to write back.
    fn receive_message(&self, file: &OpenFile, header: &mut Msghdr, raw_flags: u32) -> Result {
        match self {
            AnySocket::Inet(socket) => inet::receive_message(file, socket, header, raw_flags),
            AnySocket::Link(socket) => link::receive_message(file, socket, header, raw_flags),
            AnySocket::Unix(socket) => receive_message(file, socket, header, raw_flags),
        }
    }
}

/// The kind and descriptor flags of `socket`'s type argument.
fn kind_and_flags(raw: u32) -> Result<(Kind, bool, bool)> {
    if raw & !(SOCK_TYPE_MASK | SOCK_NONBLOCK | SOCK_CLOEXEC) != 0 {
        return Err(Errno::EINVAL);
    }
    let kind = match raw & SOCK_TYPE_MASK {
        // Linux makes a raw `AF_UNIX` socket a datagram one.
        SOCK_RAW => Kind::Datagram,
        other => Kind::from_raw(other).ok_or(Errno::ESOCKTNOSUPPORT)?,
    };
    Ok((kind, raw & SOCK_NONBLOCK != 0, raw & SOCK_CLOEXEC != 0))
}

fn check_family(domain: u32, protocol: u32) -> Result<()> {
    if domain != AF_UNIX {
        return Err(Errno::EAFNOSUPPORT);
    }
    if protocol != 0 && protocol != AF_UNIX {
        return Err(Errno::EPROTONOSUPPORT);
    }
    Ok(())
}

pub fn socket(domain: u32, raw_type: u32, protocol: u32) -> Result {
    if inet::is_inet(domain) {
        return inet::socket(domain, raw_type, protocol);
    }
    if link::is_link(domain) {
        return link::socket(domain, raw_type, protocol);
    }
    check_family(domain, protocol)?;
    let (kind, nonblocking, cloexec) = kind_and_flags(raw_type)?;
    let socket = Socket::new(kind, Net::current());
    install(socket, nonblocking, cloexec)
}

pub fn socketpair(domain: u32, raw_type: u32, protocol: u32, fds: u64) -> Result {
    if inet::is_inet(domain) || link::is_link(domain) {
        return Err(Errno::EOPNOTSUPP);
    }
    check_family(domain, protocol)?;
    let (kind, nonblocking, cloexec) = kind_and_flags(raw_type)?;
    let (a, b) = Socket::pair(kind);
    let files = current().thread().files();
    let first = install(a, nonblocking, cloexec)? as i32;
    let second = match install(b, nonblocking, cloexec) {
        Ok(fd) => fd as i32,
        Err(err) => {
            let _ = files.close(first);
            return Err(err);
        }
    };
    if let Err(err) = uaccess::write(fds, &[first, second]) {
        let _ = files.close(first);
        let _ = files.close(second);
        return Err(err);
    }
    Ok(0)
}

/// A `sockaddr_un` from user memory.
fn read_address(address: u64, length: u32) -> Result<Address> {
    let length = length as usize;
    if !(PATH_OFFSET..=SOCKADDR_UN).contains(&length) {
        return Err(Errno::EINVAL);
    }
    let mut bytes = [0u8; SOCKADDR_UN];
    uaccess::copy_from_user(address, &mut bytes[..length])?;
    if u32::from(u16::from_ne_bytes([bytes[0], bytes[1]])) != AF_UNIX {
        return Err(Errno::EINVAL);
    }
    let name = &bytes[PATH_OFFSET..length];
    Ok(match name {
        [] => Address::Unnamed,
        [0, rest @ ..] => Address::Abstract(rest.to_vec()),
        path => {
            let end = path
                .iter()
                .position(|&byte| byte == 0)
                .unwrap_or(path.len());
            Address::Path(path[..end].to_vec())
        }
    })
}

/// Writes `name` as a `sockaddr_un` to `address`, cut to the length at
/// `length`, and the whole length back to `length`. Nothing for a null
/// `address`.
fn write_address(address: u64, length: u64, name: &Address) -> Result<()> {
    if address == 0 {
        return Ok(());
    }
    let room: i32 = uaccess::read(length)?;
    if room < 0 {
        return Err(Errno::EINVAL);
    }
    let mut bytes = [0u8; SOCKADDR_UN];
    let whole = address_bytes(name, &mut bytes);
    uaccess::copy_to_user(address, &bytes[..whole.min(room as usize)])?;
    uaccess::write(length, &(whole as u32))
}

/// The socket bound at `address` for `from`; connecting to a path takes write
/// permission on its socket inode.
fn find(from: &Socket, address: &Address) -> Result<Arc<Socket>> {
    unix::find(from, address, |path| {
        with_caller(|caller| {
            let node = vfs().lookup(caller, AT_FDCWD, path, AtFlags::empty())?;
            node.access(caller.cred, Access::WRITE)?;
            Ok(node)
        })
    })
}

pub fn bind(fd: i32, address: u64, length: u32) -> Result {
    let socket = match socket_of(fd)? {
        (_, AnySocket::Inet(socket)) => return inet::bind(socket, address, length),
        (_, AnySocket::Link(socket)) => return link::bind(&socket, address, length),
        (_, AnySocket::Unix(socket)) => socket,
    };
    let name = read_address(address, length)?;
    socket.bind(name, |path| {
        with_caller(|caller| {
            let mode = S_IFSOCK | 0o777;
            vfs().mknodat(caller, AT_FDCWD, path, mode, Dev::default())?;
            vfs().lookup(caller, AT_FDCWD, path, AtFlags::AT_SYMLINK_NOFOLLOW)
        })
    })?;
    Ok(0)
}

pub fn listen(fd: i32, backlog: i32) -> Result {
    let socket = match socket_of(fd)? {
        (_, AnySocket::Inet(socket)) => return inet::listen(socket, backlog),
        (_, AnySocket::Link(_)) => return Err(Errno::EOPNOTSUPP),
        (_, AnySocket::Unix(socket)) => socket,
    };
    let backlog = usize::try_from(backlog).map_or(MAX_BACKLOG, |b| b.min(MAX_BACKLOG));
    socket.listen(backlog)?;
    Ok(0)
}

pub fn connect(fd: i32, address: u64, length: u32) -> Result {
    let (file, socket) = match socket_of(fd)? {
        (file, AnySocket::Inet(socket)) => return inet::connect(&file, socket, address, length),
        (_, AnySocket::Link(socket)) => return link::connect(&socket, address, length),
        (file, AnySocket::Unix(socket)) => (file, socket),
    };
    if socket.kind() == Kind::Datagram && length as usize >= PATH_OFFSET {
        let family: [u8; PATH_OFFSET] = uaccess::read(address)?;
        if u32::from(u16::from_ne_bytes(family)) == AF_UNSPEC {
            socket.disconnect();
            return Ok(0);
        }
    }
    let name = read_address(address, length)?;
    let target = find(&socket, &name)?;
    socket.connect(target, file.nonblocking())?;
    Ok(0)
}

pub fn accept4(fd: i32, address: u64, length: u64, flags: u32) -> Result {
    if flags & !(SOCK_NONBLOCK | SOCK_CLOEXEC) != 0 {
        return Err(Errno::EINVAL);
    }
    let (file, socket) = match socket_of(fd)? {
        (file, AnySocket::Inet(socket)) => {
            return inet::accept4(&file, socket, address, length, flags)
        }
        (_, AnySocket::Link(_)) => return Err(Errno::EOPNOTSUPP),
        (file, AnySocket::Unix(socket)) => (file, socket),
    };
    let server = socket.accept(file.nonblocking())?;
    let peer = server.peer_address().unwrap_or_default();
    let fd = install(
        server,
        flags & SOCK_NONBLOCK != 0,
        flags & SOCK_CLOEXEC != 0,
    )?;
    if let Err(err) = write_address(address, length, &peer) {
        let _ = current().thread().files().close(fd as i32);
        return Err(err);
    }
    Ok(fd)
}

pub fn getsockname(fd: i32, address: u64, length: u64) -> Result {
    let socket = match socket_of(fd)? {
        (_, AnySocket::Inet(socket)) => return inet::getsockname(socket, address, length),
        (_, AnySocket::Link(socket)) => return link::getsockname(&socket, address, length),
        (_, AnySocket::Unix(socket)) => socket,
    };
    write_address(address, length, &socket.address())?;
    Ok(0)
}

pub fn getpeername(fd: i32, address: u64, length: u64) -> Result {
    let socket = match socket_of(fd)? {
        (_, AnySocket::Inet(socket)) => return inet::getpeername(socket, address, length),
        (_, AnySocket::Link(socket)) => return link::getpeername(&socket, address, length),
        (_, AnySocket::Unix(socket)) => socket,
    };
    write_address(address, length, &socket.peer_address()?)?;
    Ok(0)
}

pub fn shutdown(fd: i32, how: u32) -> Result {
    let socket = match socket_of(fd)? {
        (_, AnySocket::Inet(socket)) => return inet::shutdown(socket, how),
        (_, AnySocket::Link(_)) => return Err(Errno::EOPNOTSUPP),
        (_, AnySocket::Unix(socket)) => socket,
    };
    socket.shutdown(how)?;
    Ok(0)
}

/// Writes an option value cut to the length at `length`, and its whole
/// length back.
fn write_option(value: u64, length: u64, bytes: &[u8]) -> Result {
    let room: i32 = uaccess::read(length)?;
    if room < 0 {
        return Err(Errno::EINVAL);
    }
    let copied = bytes.len().min(room as usize);
    uaccess::copy_to_user(value, &bytes[..copied])?;
    uaccess::write(length, &(copied as u32))?;
    Ok(0)
}

pub fn getsockopt(fd: i32, level: u32, name: u32, value: u64, length: u64) -> Result {
    let socket = match socket_of(fd)? {
        (_, AnySocket::Inet(socket)) => {
            return inet::getsockopt(socket, level, name, value, length)
        }
        (_, AnySocket::Link(socket)) => {
            return link::getsockopt(&socket, level, name, value, length)
        }
        (_, AnySocket::Unix(socket)) => socket,
    };
    if level != SocketOption::SOL_SOCKET.0 {
        return Err(Errno::EOPNOTSUPP);
    }
    let int = |v: usize| (v as i32).to_ne_bytes().to_vec();
    let (send, receive) = socket.buffers();
    let bytes = match SocketOption(name) {
        SocketOption::SO_TYPE => int(socket.kind().raw() as usize),
        SocketOption::SO_DOMAIN => int(AF_UNIX as usize),
        SocketOption::SO_PROTOCOL => int(0),
        SocketOption::SO_ERROR => int(socket.take_error().map_or(0, |err| err as usize)),
        SocketOption::SO_SNDBUF => int(send),
        SocketOption::SO_RCVBUF => int(receive),
        SocketOption::SO_PASSCRED => int(socket.pass_cred().into()),
        SocketOption::SO_ACCEPTCONN => int(socket.listening().into()),
        SocketOption::SO_PEERPIDFD => {
            let process = socket.peer_process().ok_or(Errno::ENODATA)?;
            let fd = pidfd::install(PidFd::of_process(process), OpenFlags::empty())?;
            return write_option(value, length, &fd.to_ne_bytes()).inspect_err(|_| {
                let _ = current().thread().files().close(fd);
            });
        }
        SocketOption::SO_PEERCRED => {
            // Linux reports no peer as pid 0 and the overflow ids.
            let cred = socket.peer_cred().map_or(
                Ucred {
                    pid: 0,
                    uid: OVERFLOW_ID,
                    gid: OVERFLOW_ID,
                },
                |cred| cred.shown(),
            );
            cred.as_bytes().to_vec()
        }
        SocketOption::SO_REUSEADDR
        | SocketOption::SO_KEEPALIVE
        | SocketOption::SO_BROADCAST
        | SocketOption::SO_DONTROUTE
        | SocketOption::SO_OOBINLINE
        | SocketOption::SO_REUSEPORT => int(0),
        SocketOption::SO_RCVLOWAT | SocketOption::SO_SNDLOWAT => int(1),
        SocketOption::SO_LINGER => vec![0; 8],
        _ => return Err(Errno::ENOPROTOOPT),
    };
    write_option(value, length, &bytes)
}

pub fn setsockopt(fd: i32, level: u32, name: u32, value: u64, length: u32) -> Result {
    let socket = match socket_of(fd)? {
        (_, AnySocket::Inet(socket)) => {
            return inet::setsockopt(socket, level, name, value, length)
        }
        (_, AnySocket::Link(socket)) => {
            return link::setsockopt(&socket, level, name, value, length)
        }
        (_, AnySocket::Unix(socket)) => socket,
    };
    if level != SocketOption::SOL_SOCKET.0 {
        return Err(Errno::EOPNOTSUPP);
    }
    let int = || -> Result<i32> {
        if length < 4 {
            return Err(Errno::EINVAL);
        }
        uaccess::read(value)
    };
    match SocketOption(name) {
        SocketOption::SO_SNDBUFFORCE | SocketOption::SO_RCVBUFFORCE
            if !process::capable(Capability::NetAdmin) =>
        {
            return Err(Errno::EPERM);
        }
        SocketOption::SO_SNDBUF | SocketOption::SO_SNDBUFFORCE => {
            socket.set_buffer(true, int()?.max(0) as usize);
        }
        SocketOption::SO_RCVBUF | SocketOption::SO_RCVBUFFORCE => {
            socket.set_buffer(false, int()?.max(0) as usize);
        }
        SocketOption::SO_PASSCRED => socket.set_pass_cred(int()? != 0),
        SocketOption::SO_REUSEADDR
        | SocketOption::SO_KEEPALIVE
        | SocketOption::SO_BROADCAST
        | SocketOption::SO_DONTROUTE
        | SocketOption::SO_OOBINLINE
        | SocketOption::SO_REUSEPORT
        | SocketOption::SO_RCVLOWAT
        | SocketOption::SO_SNDLOWAT => {
            int()?;
        }
        SocketOption::SO_LINGER if length >= 8 => {}
        _ => return Err(Errno::ENOPROTOOPT),
    }
    Ok(0)
}

/// The flags `send` and `recv` take; `MSG_OOB` is not for these sockets.
fn flags(raw: u32) -> Result<Flags> {
    if raw & MSG_OOB != 0 {
        return Err(Errno::EOPNOTSUPP);
    }
    Ok(Flags {
        peek: raw & MSG_PEEK != 0,
        dont_wait: raw & MSG_DONTWAIT != 0,
        no_signal: raw & MSG_NOSIGNAL != 0,
        wait_all: raw & MSG_WAITALL != 0,
    })
}

/// One message to send: its bytes gathered from user memory.
fn send(
    file: &OpenFile,
    socket: &Socket,
    data: &[u8],
    ancillary: Ancillary,
    to: Option<&Address>,
    raw_flags: u32,
) -> Result {
    let flags = flags(raw_flags)?;
    let target = match to {
        Some(address) if socket.kind() == Kind::Datagram => Some(find(socket, address)?),
        Some(_) => return Err(Errno::EISCONN),
        None => None,
    };
    let sent = socket.send(data, ancillary, target, flags, file.nonblocking())?;
    Ok(sent as u64)
}

pub fn sendto(
    fd: i32,
    buf: u64,
    length: u64,
    raw_flags: u32,
    address: u64,
    address_length: u32,
) -> Result {
    let (file, socket) = match socket_of(fd)? {
        (file, AnySocket::Inet(socket)) => {
            return inet::sendto(
                &file,
                socket,
                buf,
                length,
                raw_flags,
                address,
                address_length,
            )
        }
        (_, AnySocket::Link(socket)) => {
            return link::sendto(&socket, buf, length, raw_flags, address, address_length)
        }
        (file, AnySocket::Unix(socket)) => (file, socket),
    };
    let to = match address {
        0 => None,
        address => Some(read_address(address, address_length)?),
    };
    let mut data = vec![0u8; (length as usize).min(CHUNK)];
    uaccess::copy_from_user(buf, &mut data)?;
    send(
        &file,
        &socket,
        &data,
        Ancillary::default(),
        to.as_ref(),
        raw_flags,
    )
}

pub fn recvfrom(
    fd: i32,
    buf: u64,
    length: u64,
    raw_flags: u32,
    address: u64,
    address_length: u64,
) -> Result {
    let (file, socket) = match socket_of(fd)? {
        (file, AnySocket::Inet(socket)) => {
            return inet::recvfrom(
                &file,
                socket,
                buf,
                length,
                raw_flags,
                address,
                address_length,
            )
        }
        (file, AnySocket::Link(socket)) => {
            return link::recvfrom(
                &file,
                &socket,
                buf,
                length,
                raw_flags,
                address,
                address_length,
            )
        }
        (file, AnySocket::Unix(socket)) => (file, socket),
    };
    let mut data = vec![0u8; (length as usize).min(CHUNK)];
    let received = socket.recv(&mut data, flags(raw_flags)?, file.nonblocking())?;
    uaccess::copy_to_user(buf, &data[..received.copied])?;
    write_address(address, address_length, &received.from)?;
    Ok(reported_length(&received, raw_flags))
}

/// What a receive returns: the bytes copied, or with `MSG_TRUNC` the
/// whole message's length.
fn reported_length(received: &Received, raw_flags: u32) -> u64 {
    if raw_flags & MSG_TRUNC != 0 {
        received.length as u64
    } else {
        received.copied as u64
    }
}

/// The 8-byte alignment of control messages, `CMSG_ALIGN`.
const fn cmsg_align(length: usize) -> usize {
    (length + 7) & !7
}

/// The descriptors and credentials in a message's control data.
fn read_control(address: u64, length: u64) -> Result<Ancillary> {
    let mut ancillary = Ancillary::default();
    if address == 0 || length == 0 {
        return Ok(ancillary);
    }
    if length as usize > MAX_CONTROL {
        return Err(Errno::ENOBUFS);
    }
    let mut bytes = vec![0u8; length as usize];
    uaccess::copy_from_user(address, &mut bytes)?;
    let files = current().thread().files();
    let header = size_of::<Cmsghdr>();
    let mut at = 0;
    while at + header <= bytes.len() {
        let cmsg = Cmsghdr::read_from(&bytes[at..]).expect("a whole header");
        let end = at
            .checked_add(cmsg.cmsg_len as usize)
            .ok_or(Errno::EINVAL)?;
        if (cmsg.cmsg_len as usize) < header || end > bytes.len() {
            return Err(Errno::EINVAL);
        }
        let data = &bytes[at + header..end];
        if cmsg.cmsg_level == SocketOption::SOL_SOCKET.0 as i32 {
            match cmsg.cmsg_type {
                SCM_RIGHTS => {
                    let count = data.len() / 4;
                    if count == 0 || ancillary.rights.len() + count > SCM_MAX_FD {
                        return Err(Errno::EINVAL);
                    }
                    for fd in data.chunks_exact(4) {
                        let fd = i32::from_ne_bytes(fd.try_into().expect("4 bytes"));
                        ancillary.rights.push(files.get(fd)?);
                    }
                }
                SCM_CREDENTIALS => {
                    let claimed = Ucred::read_from(data).ok_or(Errno::EINVAL)?;
                    ancillary.cred = Some(claimed_cred(claimed)?);
                }
                _ => return Err(Errno::EINVAL),
            }
        }
        at = cmsg_align(end);
    }
    Ok(ancillary)
}

/// The credentials a sender claims, as the host knows them. It may claim
/// only its own process and ids, and others of its namespaces with the
/// capability to become them.
fn claimed_cred(claimed: Ucred) -> Result<Sender> {
    let cred = process::cred();
    let names = &cred.user_ns;
    let current = current();
    let own = current.process().identity();
    let pid_ok = claimed.pid == own.own();
    if !pid_ok {
        cred.require_in(own.ns().owner(), Capability::SysAdmin)?;
    }
    let process = match pid_ok {
        true => own.clone(),
        false => {
            let process = process::find_here(claimed.pid).ok_or(Errno::ESRCH)?;
            process.identity().clone()
        }
    };
    let claimed = Sender {
        process,
        uid: names.global_uid(claimed.uid).ok_or(Errno::EINVAL)?,
        gid: names.global_gid(claimed.gid).ok_or(Errno::EINVAL)?,
    };
    let uid_ok = [cred.uid, cred.euid, cred.suid].contains(&claimed.uid);
    let gid_ok = [cred.gid, cred.egid, cred.sgid].contains(&claimed.gid);
    if (uid_ok || cred.capable_here(Capability::Setuid))
        && (gid_ok || cred.capable_here(Capability::Setgid))
    {
        Ok(claimed)
    } else {
        Err(Errno::EPERM)
    }
}

/// Gathers a message's vectors into one buffer.
fn gather(header: &Msghdr) -> Result<Vec<u8>> {
    let vectors = iovecs(header.msg_iov, header.msg_iovlen)?;
    let total = vectors.iter().map(|v| v.iov_len).sum::<u64>() as usize;
    let mut data = vec![0u8; total.min(CHUNK)];
    let mut at = 0;
    for vector in vectors {
        if at == data.len() {
            break;
        }
        let take = (vector.iov_len as usize).min(data.len() - at);
        uaccess::copy_from_user(vector.iov_base, &mut data[at..at + take])?;
        at += take;
    }
    Ok(data)
}

fn send_message(file: &OpenFile, socket: &Socket, header: &Msghdr, raw_flags: u32) -> Result {
    let to = match header.msg_name {
        0 => None,
        address => Some(read_address(address, header.msg_namelen)?),
    };
    let ancillary = read_control(header.msg_control, header.msg_controllen)?;
    let data = gather(header)?;
    send(file, socket, &data, ancillary, to.as_ref(), raw_flags)
}

pub fn sendmsg(fd: i32, message: u64, raw_flags: u32) -> Result {
    let (file, socket) = socket_of(fd)?;
    let header: Msghdr = uaccess::read(message)?;
    socket.send_message(&file, &header, raw_flags)
}

pub fn sendmmsg(fd: i32, messages: u64, count: u32, raw_flags: u32) -> Result {
    let (file, socket) = socket_of(fd)?;
    let mut sent = 0;
    for index in 0..count.min(MAX_MESSAGES) {
        let at = messages + u64::from(index) * size_of::<Mmsghdr>() as u64;
        let result = uaccess::read::<Mmsghdr>(at)
            .and_then(|entry| socket.send_message(&file, &entry.msg_hdr, raw_flags));
        match result {
            Ok(length) => {
                uaccess::write(at + size_of::<Msghdr>() as u64, &(length as u32))?;
                sent += 1;
            }
            Err(err) if sent == 0 => return Err(err),
            Err(_) => break,
        }
    }
    Ok(sent)
}

/// Writes the control messages of `received` into the buffer `header`
/// names, installing the descriptors, and returns the bytes used and
/// whether some did not fit.
fn write_control(header: &Msghdr, received: Received, raw_flags: u32) -> Result<(usize, bool)> {
    let room = if header.msg_control == 0 {
        0
    } else {
        header.msg_controllen as usize
    };
    let mut out = Vec::new();
    let mut cut = false;
    let put = |out: &mut Vec<u8>, kind: i32, data: &[u8]| {
        let length = size_of::<Cmsghdr>() + data.len();
        let head = Cmsghdr {
            cmsg_len: length as u64,
            cmsg_level: SocketOption::SOL_SOCKET.0 as i32,
            cmsg_type: kind,
        };
        out.extend_from_slice(head.as_bytes());
        out.extend_from_slice(data);
        out.resize(cmsg_align(out.len()), 0);
    };
    if let Some(cred) = received.cred {
        if out.len() + size_of::<Cmsghdr>() + size_of::<Ucred>() <= room {
            put(&mut out, SCM_CREDENTIALS, cred.shown().as_bytes());
        } else {
            cut = true;
        }
    }
    if !received.rights.is_empty() {
        let fits = room.saturating_sub(out.len() + size_of::<Cmsghdr>()) / 4;
        let files = current().thread().files();
        let cloexec = raw_flags & MSG_CMSG_CLOEXEC != 0;
        let mut fds = Vec::new();
        for file in received.rights {
            if fds.len() == fits {
                cut = true;
                break;
            }
            match files.insert(file, cloexec) {
                Ok(fd) => fds.extend_from_slice(&fd.to_ne_bytes()),
                Err(_) => {
                    cut = true;
                    break;
                }
            }
        }
        if !fds.is_empty() {
            put(&mut out, SCM_RIGHTS, &fds);
        }
    }
    let used = out.len().min(room);
    if used > 0 {
        uaccess::copy_to_user(header.msg_control, &out[..used])?;
    }
    Ok((used, cut))
}

fn receive_message(
    file: &OpenFile,
    socket: &Socket,
    header: &mut Msghdr,
    raw_flags: u32,
) -> Result {
    let flags = flags(raw_flags)?;
    let vectors = iovecs(header.msg_iov, header.msg_iovlen)?;
    let total = vectors.iter().map(|v| v.iov_len).sum::<u64>() as usize;
    let mut data = vec![0u8; total.min(CHUNK)];
    let received = socket.recv(&mut data, flags, file.nonblocking())?;
    let mut rest = &data[..received.copied];
    for vector in vectors {
        if rest.is_empty() {
            break;
        }
        let take = rest.len().min(vector.iov_len as usize);
        uaccess::copy_to_user(vector.iov_base, &rest[..take])?;
        rest = &rest[take..];
    }
    let length = reported_length(&received, raw_flags);
    let mut out_flags = 0;
    if received.length > received.copied {
        out_flags |= MSG_TRUNC;
    }
    if header.msg_name != 0 {
        let mut name = [0u8; SOCKADDR_UN];
        let whole = address_bytes(&received.from, &mut name);
        let copied = whole.min(header.msg_namelen as usize);
        uaccess::copy_to_user(header.msg_name, &name[..copied])?;
        header.msg_namelen = whole as u32;
    }
    let (used, cut) = write_control(header, received, raw_flags)?;
    header.msg_controllen = used as u64;
    if cut {
        out_flags |= MSG_CTRUNC;
    }
    header.msg_flags = out_flags;
    Ok(length)
}

/// Encodes `name` as a `sockaddr_un` into `out` and returns its length.
fn address_bytes(name: &Address, out: &mut [u8; SOCKADDR_UN]) -> usize {
    out[..2].copy_from_slice(&(AF_UNIX as u16).to_ne_bytes());
    let tail = match name {
        Address::Unnamed => return PATH_OFFSET,
        Address::Path(path) => {
            out[2..2 + path.len()].copy_from_slice(path);
            out[2 + path.len()] = 0;
            path.len() + 1
        }
        Address::Abstract(name) => {
            out[2] = 0;
            out[3..3 + name.len()].copy_from_slice(name);
            name.len() + 1
        }
    };
    PATH_OFFSET + tail
}

pub fn recvmsg(fd: i32, message: u64, raw_flags: u32) -> Result {
    let (file, socket) = socket_of(fd)?;
    let mut header: Msghdr = uaccess::read(message)?;
    let length = socket.receive_message(&file, &mut header, raw_flags)?;
    uaccess::write(message, &header)?;
    Ok(length)
}

/// `recvmmsg`. With `MSG_WAITFORONE`, only the first message is waited
/// for. The timeout is checked between messages, as on Linux.
pub fn recvmmsg(fd: i32, messages: u64, count: u32, raw_flags: u32, timeout: u64) -> Result {
    let (file, socket) = socket_of(fd)?;
    let deadline = match timeout {
        0 => None,
        address => Some(super::time::deadline_after(super::time::read_duration(
            address,
        )?)),
    };
    // A flag for this call, which the sockets do not know.
    let wait_for_one = raw_flags & MSG_WAITFORONE != 0;
    let mut raw_flags = raw_flags & !MSG_WAITFORONE;
    let mut received = 0;
    for index in 0..count.min(MAX_MESSAGES) {
        let at = messages + u64::from(index) * size_of::<Mmsghdr>() as u64;
        let result = uaccess::read::<Mmsghdr>(at).and_then(|mut entry| {
            let length = socket.receive_message(&file, &mut entry.msg_hdr, raw_flags)?;
            entry.msg_len = length as u32;
            uaccess::write(at, &entry)?;
            Ok(())
        });
        match result {
            Ok(()) => received += 1,
            Err(err) if received == 0 => return Err(err),
            Err(_) => break,
        }
        if wait_for_one {
            raw_flags |= MSG_DONTWAIT;
        }
        if deadline.is_some_and(|deadline| crate::time::now() >= deadline) {
            break;
        }
    }
    Ok(received)
}
