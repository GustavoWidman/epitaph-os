//! The sockets, FIFOs and special files of socket units.

use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io;
use std::mem;
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{
    symlink, DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt,
};
use std::path::Path;

use unit::config::socket::{Address, Listen, Socket};

use crate::held::{self, Held, Trust};
use crate::sys::{self, c_string, check, set_option};
use crate::users;

pub struct Listener {
    pub fd: OwnedFd,
    pub name: String,
}

/// Opens everything a socket unit listens on, with its names. What is wrong
/// with its links keeps nothing from it and goes to `problems`.
pub fn listen(
    unit: &str,
    socket: &Socket,
    group: Option<&str>,
    problems: &mut Vec<String>,
) -> io::Result<Vec<Listener>> {
    let name = socket.fd_name.as_deref().unwrap_or(unit);
    let mut open = Vec::new();
    for listen in &socket.listen {
        let fd = in_group(group.filter(|_| listen.is_ip()), || one(listen, socket)).map_err(
            |error| io::Error::new(error.kind(), format!("listen on {listen}: {error}")),
        )?;
        open.push(Listener {
            fd,
            name: name.to_string(),
        });
    }
    if let Some(path) = socket.listen.iter().find_map(Listen::path) {
        for link in &socket.symlinks {
            if let Some(parent) = Path::new(link).parent() {
                // The link says it if this fails.
                let _ = make_parents(parent, socket.directory_mode);
            }
            if let Err(error) = make_link(path, link, socket.remove_on_stop) {
                problems.push(format!("cannot make the link {link}: {error}"));
            }
        }
    }
    Ok(open)
}

/// Links to a socket. Another file in the place of the link stays, unless the
/// unit removes its files anyway.
fn make_link(path: &str, link: &str, replace: bool) -> io::Result<()> {
    match symlink(path, link) {
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            if fs::read_link(link).is_ok_and(|found| found == Path::new(path)) {
                return Ok(());
            }
            if !replace {
                return Err(error);
            }
            fs::remove_file(link)?;
            symlink(path, link)
        }
        made => made,
    }
}

/// Drops what waits at a listening socket, a FIFO or a device. Somebody may
/// send faster than this reads, so it stops after a while.
pub fn flush(fd: &OwnedFd) {
    let mut data = [0u8; 4096];
    for _ in 0..1024 {
        if !sys::is_readable(fd) {
            return;
        }
        match sys::accept(fd, 0) {
            Ok(_) => continue,
            Err(error) if sys::is_exhausted(&error) => return,
            Err(_) => {}
        }
        // SAFETY: the kernel writes no more than the buffer holds.
        let read = unsafe { libc::read(fd.as_raw_fd(), data.as_mut_ptr().cast(), data.len()) };
        if read < 0 {
            return;
        }
    }
}

fn one(listen: &Listen, socket: &Socket) -> io::Result<OwnedFd> {
    if let Some(parent) = listen.path().and_then(|path| Path::new(path).parent()) {
        make_parents(parent, socket.directory_mode)?;
    }
    let fd = match listen {
        Listen::Stream(address) => bind(address, libc::SOCK_STREAM, socket)?,
        Listen::Datagram(address) => bind(address, libc::SOCK_DGRAM, socket)?,
        Listen::Sequential(address) => bind(address, libc::SOCK_SEQPACKET, socket)?,
        Listen::Fifo(path) => fifo(path)?,
        Listen::Special(path) => {
            let file = OpenOptions::new()
                .read(true)
                .write(socket.writable)
                .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
                .open(path)?;
            file.into()
        }
        Listen::Netlink { family, groups } => netlink(family, *groups, socket)?,
    };
    let file = match (listen, listen.path()) {
        (Listen::Fifo(_), _) => Some(Held::from(File::from(fd.try_clone()?))),
        (_, Some(path)) => Some(bound(path)?),
        _ => None,
    };
    if let Some(file) = file {
        let missing = |what: &str, name: &str| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("there is no {what} {name}"),
            )
        };
        let user = match &socket.user {
            Some(name) => Some(users::user(name).ok_or_else(|| missing("user", name))?),
            None => None,
        };
        let group = match &socket.group {
            Some(name) => Some(users::group(name).ok_or_else(|| missing("group", name))?),
            None => user.as_ref().map(|user| user.gid),
        };
        fs::set_permissions(file.path(), Permissions::from_mode(socket.mode))?;
        file.chown(user.map(|user| user.uid), group)?;
    }
    Ok(fd)
}

/// Holds the file of the socket that PID 1 has bound to `path`.
fn bound(path: &str) -> io::Result<Held> {
    let path = Path::new(path);
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    let directory = held::reach(parent, None, Trust::Anyone)?;
    let file = Held::open(directory.path().join(name))?;
    let found = file.metadata()?;
    if !found.file_type().is_socket() || found.uid() != 0 {
        let text = "another file is in the place of the socket";
        return Err(io::Error::new(io::ErrorKind::AlreadyExists, text));
    }
    Ok(file)
}

/// Makes the directories that are missing on the way to a socket. One that is
/// there keeps its mode, which whoever made it has chosen.
fn make_parents(path: &Path, mode: u32) -> io::Result<()> {
    // SAFETY: no pointers. The mode is exact.
    let umask = unsafe { libc::umask(0) };
    let made = fs::DirBuilder::new()
        .recursive(true)
        .mode(mode)
        .create(path);
    // SAFETY: no pointers.
    unsafe { libc::umask(umask) };
    made
}

fn fifo(path: &str) -> io::Result<OwnedFd> {
    let name = c_string(path);
    // SAFETY: `name` outlives the call.
    match check(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }) {
        Err(error) if error.kind() != io::ErrorKind::AlreadyExists => return Err(error),
        _ => {}
    }
    // Open for writing too, so that it never reads as at its end.
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path);
    match file {
        Ok(file) if file.metadata()?.file_type().is_fifo() => Ok(file.into()),
        Err(error) if error.raw_os_error() != Some(libc::ELOOP) => Err(error),
        _ => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "another file is in the place of the FIFO",
        )),
    }
}

/// The families `ListenNetlink=` names.
const NETLINK: [(&str, i32); 10] = [
    ("route", libc::NETLINK_ROUTE),
    ("inet-diag", libc::NETLINK_INET_DIAG),
    ("xfrm", libc::NETLINK_XFRM),
    ("audit", libc::NETLINK_AUDIT),
    ("fib-lookup", libc::NETLINK_FIB_LOOKUP),
    ("netfilter", libc::NETLINK_NETFILTER),
    ("dnrtmsg", libc::NETLINK_DNRTMSG),
    ("kobject-uevent", libc::NETLINK_KOBJECT_UEVENT),
    ("generic", libc::NETLINK_GENERIC),
    ("scsitransport", libc::NETLINK_SCSITRANSPORT),
];

fn netlink(family: &str, groups: u32, socket: &Socket) -> io::Result<OwnedFd> {
    let number = NETLINK
        .iter()
        .find(|(name, _)| *name == family)
        .map(|(_, number)| *number)
        .or_else(|| family.parse().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no such netlink family"))?;
    let kind = libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
    // SAFETY: zeroes are a valid address, which outlives the call.
    unsafe {
        let fd = sys::owned(libc::socket(libc::AF_NETLINK, kind, number))?;
        let mut address: libc::sockaddr_nl = mem::zeroed();
        address.nl_family = libc::AF_NETLINK as _;
        address.nl_groups = groups;
        // A program makes room for what its unit asks for and nothing else, and
        // takes a message whose control data did not fit for a broken one.
        if socket.pass_credentials {
            set_option(&fd, libc::SOL_SOCKET, libc::SO_PASSCRED, 1)?;
        }
        if socket.pass_packet_info {
            set_option(&fd, libc::SOL_NETLINK, libc::NETLINK_PKTINFO, 1)?;
        }
        set_buffers(&fd, socket)?;
        let size = mem::size_of_val(&address) as libc::socklen_t;
        check(libc::bind(
            fd.as_raw_fd(),
            (&raw const address).cast(),
            size,
        ))?;
        Ok(fd)
    }
}

fn bind(address: &Address, kind: i32, socket: &Socket) -> io::Result<OwnedFd> {
    let address = match address {
        Address::Unix(path) => return bind_unix(path, kind, socket),
        Address::Ip(address) => *address,
        Address::Any(port) => {
            // Where there is no IPv6, any IPv4 address is what is left.
            let six = bind_ip(SocketAddr::from(([0u16; 8], *port)), kind, socket);
            match six {
                Err(error) if error.raw_os_error() == Some(libc::EAFNOSUPPORT) => {
                    SocketAddr::from(([0, 0, 0, 0], *port))
                }
                result => return result,
            }
        }
    };
    bind_ip(address, kind, socket)
}

fn bind_ip(address: SocketAddr, kind: i32, socket: &Socket) -> io::Result<OwnedFd> {
    let domain = match address {
        SocketAddr::V4(_) => libc::AF_INET,
        SocketAddr::V6(_) => libc::AF_INET6,
    };
    let flags = libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
    // SAFETY: no pointers.
    let fd = sys::owned(unsafe { libc::socket(domain, kind | flags, 0) })?;
    set_option(&fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)?;
    // UDP holds nothing back, and does not know the option.
    let no_delay = socket.no_delay && kind == libc::SOCK_STREAM;
    for (wanted, level, option) in [
        (socket.reuse_port, libc::SOL_SOCKET, libc::SO_REUSEPORT),
        (socket.keep_alive, libc::SOL_SOCKET, libc::SO_KEEPALIVE),
        (no_delay, libc::IPPROTO_TCP, libc::TCP_NODELAY),
        (socket.free_bind, libc::IPPROTO_IP, libc::IP_FREEBIND),
    ] {
        if wanted {
            set_option(&fd, level, option, 1)?;
        }
    }
    if socket.pass_packet_info {
        let (level, option) = match address {
            SocketAddr::V4(_) => (libc::IPPROTO_IP, libc::IP_PKTINFO),
            SocketAddr::V6(_) => (libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO),
        };
        set_option(&fd, level, option, 1)?;
    }
    if let Some(interface) = &socket.interface {
        sys::bind_to_interface(&fd, interface)?;
    }
    if let (SocketAddr::V6(_), Some(only)) = (address, socket.v6_only) {
        let only = i32::from(only);
        set_option(&fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, only)?;
    }
    match address {
        SocketAddr::V4(address) => {
            // SAFETY: zeroes are a valid address.
            let mut raw: libc::sockaddr_in = unsafe { mem::zeroed() };
            raw.sin_family = libc::AF_INET as _;
            raw.sin_port = address.port().to_be();
            raw.sin_addr.s_addr = u32::from_ne_bytes(address.ip().octets());
            bind_raw(&fd, &raw, mem::size_of_val(&raw))?;
        }
        SocketAddr::V6(address) => {
            // SAFETY: zeroes are a valid address.
            let mut raw: libc::sockaddr_in6 = unsafe { mem::zeroed() };
            raw.sin6_family = libc::AF_INET6 as _;
            raw.sin6_port = address.port().to_be();
            raw.sin6_addr.s6_addr = address.ip().octets();
            raw.sin6_scope_id = address.scope_id();
            bind_raw(&fd, &raw, mem::size_of_val(&raw))?;
        }
    }
    ready(fd, kind, socket)
}

fn bind_raw<T>(fd: &OwnedFd, address: &T, size: usize) -> io::Result<()> {
    // SAFETY: `address` is a socket address of at least `size` bytes and
    // outlives the call.
    let result = unsafe { libc::bind(fd.as_raw_fd(), (&raw const *address).cast(), size as _) };
    check(result).map(drop)
}

/// Binds a Unix socket to a path, or to an abstract name after an `@`.
pub fn unix(path: &str, kind: i32) -> io::Result<OwnedFd> {
    // SAFETY: zeroes are a valid address.
    let mut address: libc::sockaddr_un = unsafe { mem::zeroed() };
    address.sun_family = libc::AF_UNIX as _;
    let name = OsStr::new(path).as_bytes();
    if name.len() >= address.sun_path.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the path is too long",
        ));
    }
    for (to, from) in address.sun_path.iter_mut().zip(name) {
        *to = *from as libc::c_char;
    }
    let mut size = mem::offset_of!(libc::sockaddr_un, sun_path) + name.len();
    if path.starts_with('@') {
        address.sun_path[0] = 0;
    } else {
        size += 1;
        // A socket left from before is in the way. Anything else is not ours.
        if fs::symlink_metadata(path).is_ok_and(|found| found.file_type().is_socket()) {
            fs::remove_file(path)?;
        }
    }
    let flags = libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
    // SAFETY: no pointers.
    let fd = sys::owned(unsafe { libc::socket(libc::AF_UNIX, kind | flags, 0) })?;
    bind_raw(&fd, &address, size)?;
    Ok(fd)
}

fn bind_unix(path: &str, kind: i32, socket: &Socket) -> io::Result<OwnedFd> {
    // Nobody else connects before the file has the mode of the unit.
    // SAFETY: no pointers.
    let umask = unsafe { libc::umask(0o177) };
    let fd = unix(path, kind);
    // SAFETY: no pointers.
    unsafe { libc::umask(umask) };
    let fd = fd?;
    if socket.pass_credentials {
        set_option(&fd, libc::SOL_SOCKET, libc::SO_PASSCRED, 1)?;
    }
    ready(fd, kind, socket)
}

/// Gives a socket the buffers its unit asks for.
fn set_buffers(fd: &OwnedFd, socket: &Socket) -> io::Result<()> {
    for (size, beyond_limit, up_to_limit) in [
        (socket.receive_buffer, libc::SO_RCVBUFFORCE, libc::SO_RCVBUF),
        (socket.send_buffer, libc::SO_SNDBUFFORCE, libc::SO_SNDBUF),
    ] {
        if let Some(size) = size {
            let size = i32::try_from(size).unwrap_or(i32::MAX);
            // `net.core.rmem_max` and `wmem_max` limit what programs ask for,
            // not what the system's units do. In a container that may not go
            // beyond the limits, as much as they allow has to do.
            set_option(fd, libc::SOL_SOCKET, beyond_limit, size)
                .or_else(|_| set_option(fd, libc::SOL_SOCKET, up_to_limit, size))?;
        }
    }
    Ok(())
}

fn ready(fd: OwnedFd, kind: i32, socket: &Socket) -> io::Result<OwnedFd> {
    set_buffers(&fd, socket)?;
    if kind != libc::SOCK_DGRAM {
        // SAFETY: no pointers.
        check(unsafe { libc::listen(fd.as_raw_fd(), socket.backlog) })?;
    }
    Ok(fd)
}

/// A Unix peer is identified by the credentials at connect time. For IP,
/// the kernel supplies the address even for a dual-stack listener.
pub fn peer(fd: &OwnedFd) -> io::Result<unit::manager::Peer> {
    use unit::manager::Peer;
    let mut domain = 0i32;
    let mut len = size_of::<i32>() as libc::socklen_t;
    // SAFETY: SO_DOMAIN fills an integer of the supplied size.
    check(unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_DOMAIN,
            (&raw mut domain).cast(),
            &mut len,
        )
    })?;
    match domain {
        libc::AF_UNIX => Ok(Peer::User(sys::peer(fd)?.uid)),
        _ => Ok(Peer::Ip(
            std::net::TcpStream::from(fd.try_clone()?).peer_addr()?.ip(),
        )),
    }
}

/// IP sockets keep the packet filters of the group they were made in, and
/// the connections they accept keep the listener's. A short-lived helper
/// joins the socket unit's group to open a listener, so PID 1 itself never
/// has to move.
pub fn in_group(
    group: Option<&str>,
    open: impl FnOnce() -> io::Result<OwnedFd>,
) -> io::Result<OwnedFd> {
    let Some(group) = group else {
        return open();
    };
    let (parent, child) = sys::socket_pair(libc::SOCK_SEQPACKET)?;
    // SAFETY: PID 1 is single-threaded, and the child exits without unwinding.
    let pid = check(unsafe { libc::fork() })?;
    if pid == 0 {
        let result = fs::write(format!("{group}/cgroup.procs"), "0")
            .and_then(|()| open())
            .and_then(|fd| pass(&child, &fd, &[0]));
        let status = result
            .err()
            .map_or(0, |e| e.raw_os_error().unwrap_or(libc::EIO));
        // SAFETY: do not run the parent's exit handlers.
        unsafe { libc::_exit(status) }
    }
    drop(child);
    let mut status = 0;
    // SAFETY: wait only for our own helper and store its status in a live word.
    sys::retry(|| check(unsafe { libc::waitpid(pid, &mut status, 0) }))?;
    if !libc::WIFEXITED(status) {
        return Err(io::Error::other("socket helper died"));
    }
    if libc::WEXITSTATUS(status) != 0 {
        return Err(io::Error::from_raw_os_error(libc::WEXITSTATUS(status)));
    }
    sys::receive(&parent, &mut [0])?
        .descriptors
        .pop()
        .ok_or_else(|| io::Error::other("missing socket"))
}

pub(super) fn pass(channel: &OwnedFd, fd: &OwnedFd, bytes: &[u8]) -> io::Result<()> {
    let mut data = libc::iovec {
        iov_base: bytes.as_ptr().cast_mut().cast(),
        iov_len: bytes.len(),
    };
    let mut control = [0u64; 3];
    // SAFETY: control has space and alignment for one header and one fd.
    // sendmsg reads both buffers before they go out of scope.
    unsafe {
        let mut header: libc::msghdr = mem::zeroed();
        header.msg_iov = &mut data;
        header.msg_iovlen = 1;
        header.msg_control = control.as_mut_ptr().cast();
        header.msg_controllen = mem::size_of_val(&control) as _;
        let cmsg = libc::CMSG_FIRSTHDR(&header);
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(size_of::<i32>() as u32) as _;
        libc::CMSG_DATA(cmsg)
            .cast::<i32>()
            .write_unaligned(fd.as_raw_fd());
        let sent = check(libc::sendmsg(
            channel.as_raw_fd(),
            &header,
            libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
        ) as i32)?;
        if sent as usize != bytes.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        Ok(())
    }
}
