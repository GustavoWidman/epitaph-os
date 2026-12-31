//! The socket calls. `AF_INET` and `AF_INET6` sockets go to `inet`, and
//! packet and netlink ones to `link`; `AF_UNIX` is here, and other families
//! fail with `EAFNOSUPPORT`. These handlers move addresses, messages and
//! control data between user memory and the canonical types of `unix`.

use alloc::{sync::Arc, vec::Vec};
use core::{
    mem::{self, offset_of},
    ops::Deref,
};

use abi::{
    socket::*, AtFlags, Cmsghdr, Errno, Iovec, Mmsghdr, Msghdr, OpenFlags, Pod, SocketOption,
    Ucred, AT_FDCWD,
};
use buffer::Bytes;
use cred::{Capability, OVERFLOW_ID};
use vfs::{Access, Dev, FileOps, OpenFile, OwnedInode};

use super::{
    between_steps, event, filter,
    inet::{self, Source},
    link,
    rw::CallVectors,
    with_caller, Result,
};
use crate::{
    cgroup::memory,
    fs::vfs,
    inet::buffers::{RECEIVE_BUFFER, SEND_BUFFER},
    mm::asked,
    namespace::Net,
    netdev::socket::Kept,
    pidfd::{self, Known, PidFd},
    process::{
        self, current, pass_gate_first,
        signal::{self, Room},
    },
    stamp::Stamps,
    uaccess,
    unix::{self, Address, Ancillary, Flags, Kind, Received, Sender, Socket},
    uring,
};

/// `offsetof(struct sockaddr_un, sun_path)`.
const PATH_OFFSET: usize = 2;
/// `sizeof(struct sockaddr_un)`.
const SOCKADDR_UN: usize = 110;
/// A pathname filling sun_path gets a trailing zero on output.
const ADDRESS_ROOM: usize = SOCKADDR_UN + 1;
/// Linux's `somaxconn`, the longest `listen` backlog.
const MAX_BACKLOG: usize = 4096;
/// Linux's `optmem_max`: the most control data one message takes.
const MAX_CONTROL: usize = 20480;
/// Room for SCM_CREDENTIALS and a timestamp including both headers.
const SHORT_CONTROL: usize = 64;
/// The most bytes a socket call moves through a kernel buffer at a time.
const CHUNK: usize = 1 << 20;
/// `UIO_MAXIOV`, also the most messages `sendmmsg` and `recvmmsg` take.
const MAX_MESSAGES: u32 = 1024;
const S_IFSOCK: u32 = 0o140000;
/// Who sent a message that came before anyone wanted to know.
const NOBODY: Ucred = Ucred {
    pid: 0,
    uid: OVERFLOW_ID,
    gid: OVERFLOW_ID,
};

/// A `struct sockaddr` copied out of user memory, for the socket it goes to
/// to make sense of.
#[derive(Clone)]
pub(crate) struct Name {
    bytes: [u8; Name::MOST],
    length: usize,
}

impl Name {
    /// `sizeof(struct sockaddr_storage)`.
    const MOST: usize = 128;

    pub fn read(address: u64, length: u32) -> Result<Name> {
        let length = length as usize;
        let mut bytes = [0; Name::MOST];
        let room = bytes.get_mut(..length).ok_or(Errno::EINVAL)?;
        uaccess::copy_from_user(address, room)?;
        Ok(Name { bytes, length })
    }

    /// The one at `address`, unless that is null.
    pub fn read_some(address: u64, length: u32) -> Result<Option<Name>> {
        match address {
            0 => Ok(None),
            address => Name::read(address, length).map(Some),
        }
    }

    /// The `AF_*` it starts with, unless it is too short to have one.
    pub fn family(&self) -> Option<u32> {
        let family = self.first_chunk().copied().map(u16::from_ne_bytes)?;
        Some(u32::from(family))
    }
}

impl Deref for Name {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.bytes[..self.length]
    }
}

/// The control data of a message to send: its address and its length.
#[derive(Clone, Copy, Default)]
pub(crate) struct Control {
    pub address: u64,
    pub length: u64,
}

/// Socket messages have their own error for too many vectors.
fn message_vectors(header: &Msghdr) -> Result<CallVectors> {
    if header.msg_name != 0 && (header.msg_namelen as i32) < 0 {
        return Err(Errno::EINVAL);
    }
    if header.msg_iovlen > u64::from(MAX_MESSAGES) {
        return Err(Errno::EMSGSIZE);
    }
    CallVectors::read(header.msg_iov, header.msg_iovlen)
}

/// A socket of any family, as the calls that take any find it.
pub(crate) enum AnySocket {
    Inet(crate::inet::Socket),
    Link(link::Socket),
    Unix(Arc<Socket>),
}

fn socket_of(fd: i32) -> Result<(Arc<OpenFile>, AnySocket)> {
    let file = super::fs::opened(fd)?;
    let socket = AnySocket::of(&file)?;
    Ok((file, socket))
}

/// The option `name` of `level`, by its older number if it has two: in a
/// 64-bit program the newer ones take the same structure.
fn older(level: u32, name: u32) -> u32 {
    match (SocketOption(level), SocketOption(name)) {
        (SocketOption::SOL_SOCKET, SocketOption::SO_RCVTIMEO_NEW) => SocketOption::SO_RCVTIMEO.0,
        (SocketOption::SOL_SOCKET, SocketOption::SO_SNDTIMEO_NEW) => SocketOption::SO_SNDTIMEO.0,
        _ => name,
    }
}

/// What `SO_RCVLOWAT` set to `value` gives.
pub(super) fn low_water(value: i32) -> i32 {
    match value {
        0 => 1,
        ..0 => i32::MAX,
        value => value,
    }
}

impl AnySocket {
    /// The socket that `file` is.
    pub fn of(file: &Arc<OpenFile>) -> Result<AnySocket> {
        Ok(if let Some(socket) = crate::inet::Socket::of(file) {
            AnySocket::Inet(socket)
        } else if let Some(socket) = file.ops_as::<Socket>() {
            AnySocket::Unix(socket)
        } else {
            AnySocket::Link(link::of(file).ok_or(Errno::ENOTSOCK)?)
        })
    }

    /// How much is in `queue`, which Linux says of the sockets of the network
    /// alone.
    pub fn queued(&self, queue: crate::inet::Held) -> Result {
        match self {
            AnySocket::Inet(socket) => Ok(socket.queued(queue)? as u64),
            _ => Err(Errno::EOPNOTSUPP),
        }
    }

    /// Whether what is sent through it has no bounds between its pieces.
    pub fn is_stream(&self) -> bool {
        match self {
            AnySocket::Inet(socket) => matches!(socket, crate::inet::Socket::Tcp(_)),
            AnySocket::Link(_) => false,
            AnySocket::Unix(socket) => socket.kind() != Kind::Datagram,
        }
    }

    /// Waits for a connection that [`AnySocket::connect`] began, and returns
    /// what became of it.
    pub fn connected(&self) -> Result<()> {
        match self {
            AnySocket::Inet(crate::inet::Socket::Tcp(socket)) => socket.wait_connected(),
            _ => Ok(()),
        }
    }

    pub fn bind(self, name: &Name) -> Result {
        let socket = match self {
            AnySocket::Inet(socket) => return inet::bind(socket, name),
            AnySocket::Link(socket) => return link::bind(&socket, name),
            AnySocket::Unix(socket) => socket,
        };
        socket.bind(address_in(name)?.owned(), |path| {
            with_caller(|caller| {
                // Takes the umask also where a default access control list
                // has its place.
                let mode = S_IFSOCK | socket.perm() & !caller.fs.umask();
                vfs().mknodat(caller, AT_FDCWD, path, mode, Dev::default())?;
                vfs().lookup(caller, AT_FDCWD, path, AtFlags::AT_SYMLINK_NOFOLLOW)
            })
        })?;
        Ok(0)
    }

    pub fn listen(self, backlog: i32) -> Result {
        let socket = match self {
            AnySocket::Inet(socket) => return inet::listen(socket, backlog),
            AnySocket::Link(_) => return Err(Errno::EOPNOTSUPP),
            AnySocket::Unix(socket) => socket,
        };
        let backlog = usize::try_from(backlog).map_or(MAX_BACKLOG, |b| b.min(MAX_BACKLOG));
        socket.listen(backlog)?;
        Ok(0)
    }

    pub fn connect(self, file: &OpenFile, name: &Name) -> Result {
        let socket = match self {
            AnySocket::Inet(socket) => return inet::connect(file, socket, name),
            AnySocket::Link(socket) => return link::connect(&socket, name),
            AnySocket::Unix(socket) => socket,
        };
        if socket.kind() == Kind::Datagram && name.family() == Some(AF_UNSPEC) {
            socket.disconnect();
            return Ok(0);
        }
        let target = find(&socket, address_in(name)?)?;
        socket.connect(target, file.nonblocking())?;
        Ok(0)
    }

    /// Takes the next connection, writes its peer's address to `address`, and
    /// returns it open as the `SOCK_*` in `flags` say, without a descriptor.
    pub fn accept(
        &self,
        file: &OpenFile,
        address: u64,
        length: u64,
        flags: u32,
    ) -> Result<Arc<OpenFile>> {
        if flags & !(SOCK_NONBLOCK | SOCK_CLOEXEC) != 0 {
            return Err(Errno::EINVAL);
        }
        let nonblocking = flags & SOCK_NONBLOCK != 0;
        let socket = match self {
            AnySocket::Inet(socket) => {
                return inet::accept(file, socket, address, length, nonblocking)
            }
            AnySocket::Link(_) => return Err(Errno::EOPNOTSUPP),
            AnySocket::Unix(socket) => socket,
        };
        let server = socket.accept(file.nonblocking())?;
        let peer = server.peer_address().unwrap_or_default();
        let server = event::open(server, nonblocking)?;
        if address != 0 {
            write_address(address, length, &peer)?;
        }
        Ok(server)
    }

    /// Writes the name it is bound to.
    pub fn name(self, address: u64, length: u64) -> Result {
        match self {
            AnySocket::Inet(socket) => inet::getsockname(socket, address, length),
            AnySocket::Link(socket) => link::getsockname(&socket, address, length),
            AnySocket::Unix(socket) => {
                write_address(address, length, &socket.address())?;
                Ok(0)
            }
        }
    }

    /// Writes the name of the socket it is connected to.
    pub fn peer_name(self, address: u64, length: u64) -> Result {
        match self {
            AnySocket::Inet(socket) => inet::getpeername(socket, address, length),
            AnySocket::Link(socket) => link::getpeername(&socket, address, length),
            AnySocket::Unix(socket) => {
                write_address(address, length, &socket.peer_address()?)?;
                Ok(0)
            }
        }
    }

    fn net(&self) -> &Net {
        match self {
            AnySocket::Inet(socket) => socket.net(),
            AnySocket::Link(socket) => socket.net(),
            AnySocket::Unix(socket) => socket.net(),
        }
    }

    fn owned(&self) -> Option<&OwnedInode> {
        match self {
            AnySocket::Inet(socket) => socket.owned(),
            AnySocket::Link(socket) => socket.owned(),
            AnySocket::Unix(socket) => socket.owned(),
        }
    }

    /// What tells the socket, or the network it is in, from all others until
    /// the machine stops: the numbers of their inodes.
    fn cookie(&self, name: SocketOption) -> Option<u64> {
        match name {
            SocketOption::SO_COOKIE => self.owned().map(|inode| inode.ino),
            SocketOption::SO_NETNS_COOKIE => Some(self.net().origin.inode),
            _ => None,
        }
    }

    /// Whether the socket's messages can say who sent them in the way
    /// `option` turns on. Any other option passes.
    fn passes(&self, option: SocketOption) -> bool {
        match option {
            SocketOption::SO_PASSCRED => match self {
                AnySocket::Unix(_) => true,
                AnySocket::Link(socket) => socket.domain() == AF_NETLINK,
                AnySocket::Inet(_) => false,
            },
            SocketOption::SO_PASSPIDFD | SocketOption::SO_PASSRIGHTS => {
                matches!(self, AnySocket::Unix(_))
            }
            SocketOption::SO_PASSSEC => false,
            _ => true,
        }
    }

    /// The options that a socket of no Internet protocol only keeps.
    fn kept(&self) -> Option<Kept> {
        match self {
            AnySocket::Unix(socket) => Some(socket.settings().kept),
            AnySocket::Link(socket) => Some(socket.settings().kept),
            AnySocket::Inet(_) => None,
        }
    }

    /// The index of the interface the socket is bound to, zero for none.
    fn device(&self) -> u32 {
        match self {
            AnySocket::Inet(socket) => inet::device(socket),
            _ => self.kept().map_or(0, |kept| kept.device),
        }
    }

    fn keep(&self, change: impl Fn(&mut Kept)) {
        match self {
            AnySocket::Unix(socket) => socket.set(|settings| change(&mut settings.kept)),
            AnySocket::Link(socket) => {
                socket.set_settings(&mut |settings| change(&mut settings.kept))
            }
            AnySocket::Inet(_) => {}
        }
    }

    /// Sets `option` of `SOL_SOCKET` if the socket would only keep it, or if
    /// it is the same for sockets of every family.
    fn set_general(&self, option: SocketOption, value: u64, length: u32) -> Result<bool> {
        let int = || inet::read_int(value, length);
        let is_inet = matches!(self, AnySocket::Inet(_));
        match option {
            SocketOption::SO_BSDCOMPAT => {}
            SocketOption::SO_RESERVE_MEM if int()? < 0 => return Err(Errno::EINVAL),
            SocketOption::SO_RESERVE_MEM => return Err(Errno::EOPNOTSUPP),
            SocketOption::SO_TXREHASH if !self.is_tcp() => return Err(Errno::EOPNOTSUPP),
            SocketOption::SO_LINGER if length < 8 => return Err(Errno::EINVAL),
            _ if is_inet => return Ok(false),
            SocketOption::SO_LINGER => {
                let linger = uaccess::read(value)?;
                self.keep(|kept| kept.set_linger(linger));
            }
            SocketOption::SO_REUSEPORT if int()? != 0 => return Err(Errno::EOPNOTSUPP),
            SocketOption::SO_REUSEPORT => {}
            SocketOption::SO_DEBUG if int()? != 0 && !process::capable(Capability::NetAdmin) => {
                return Err(Errno::EACCES)
            }
            SocketOption::SO_PRIORITY => {
                let priority = inet::set_priority(self.net(), value, length)?;
                self.keep(|kept| kept.priority = priority);
            }
            _ if inet::binds_device(option.0) => {
                let device = inet::read_device(self.net(), option.0, value, length, self.device())?;
                self.keep(|kept| kept.device = device);
            }
            _ if Kept::is_switch(option) => {
                let on = int()? != 0;
                self.keep(|kept| kept.switch(option, on));
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn is_tcp(&self) -> bool {
        matches!(self, AnySocket::Inet(crate::inet::Socket::Tcp(_)))
    }

    pub fn option(self, level: u32, name: u32, room: OptionRoom) -> Result {
        let name = older(level, name);
        if level == SocketOption::SOL_SOCKET.0 {
            let name = SocketOption(name);
            if !self.passes(name) {
                return Err(Errno::EOPNOTSUPP);
            }
            if let Some(bytes) = self.kept().and_then(|kept| kept.get(name)) {
                return room.fill(&bytes);
            }
            if inet::binds_device(name.0) {
                return inet::tell_device(self.net(), name.0, self.device(), room);
            }
            let has_peer = matches!(self, AnySocket::Unix(_));
            match name {
                SocketOption::SO_BSDCOMPAT
                | SocketOption::SO_INCOMING_NAPI_ID
                | SocketOption::SO_RESERVE_MEM => return room.fill(&0i32.to_ne_bytes()),
                SocketOption::SO_PEERCRED if !has_peer => {
                    return room.fill(&[0i32, -1, -1].map(i32::to_ne_bytes).concat())
                }
                SocketOption::SO_PEERGROUPS | SocketOption::SO_PEERPIDFD if !has_peer => {
                    return Err(Errno::ENODATA)
                }
                SocketOption::SO_TXREHASH if !self.is_tcp() => return Err(Errno::EOPNOTSUPP),
                _ => {}
            }
            if let Some(cookie) = self.cookie(name) {
                let length = room.bytes()?;
                if length < 8 || length > 8 && name == SocketOption::SO_NETNS_COOKIE {
                    return Err(Errno::EINVAL);
                }
                return room.fill(&cookie.to_ne_bytes());
            }
        }
        match self {
            AnySocket::Inet(socket) => inet::getsockopt(socket, level, name, room),
            AnySocket::Link(socket) => link::getsockopt(&socket, level, name, room),
            AnySocket::Unix(socket) => unix_option(&socket, level, name, room),
        }
    }

    pub fn set_option(self, level: u32, name: u32, value: u64, length: u32) -> Result {
        let name = older(level, name);
        if level == SocketOption::SOL_SOCKET.0 {
            if length < 4 && name != inet::SO_BINDTODEVICE {
                return Err(Errno::EINVAL);
            }
            let option = SocketOption(name);
            if !self.passes(option) {
                return Err(Errno::EOPNOTSUPP);
            }
            if self.set_general(option, value, length)? {
                return Ok(0);
            }
        }
        match self {
            AnySocket::Inet(socket) => inet::setsockopt(socket, level, name, value, length),
            AnySocket::Link(socket) => link::setsockopt(&socket, level, name, value, length),
            AnySocket::Unix(socket) => set_unix_option(&socket, level, name, value, length),
        }
    }

    pub fn shutdown(self, how: u32) -> Result {
        let socket = match self {
            AnySocket::Inet(socket) => return inet::shutdown(socket, how),
            AnySocket::Link(_) => return Err(Errno::EOPNOTSUPP),
            AnySocket::Unix(socket) => socket,
        };
        socket.shutdown(how)?;
        Ok(0)
    }

    /// Sends one message: the bytes of `source`, to `to` when given.
    pub fn send(
        &self,
        file: &OpenFile,
        source: Source,
        to: Option<&Name>,
        control: Control,
        raw_flags: u32,
    ) -> Result {
        match self {
            AnySocket::Inet(socket) => inet::send(file, socket, &source, to, control, raw_flags),
            AnySocket::Link(socket) => link::send(file, socket, &source, to, control, raw_flags),
            AnySocket::Unix(socket) => send_local(file, socket, &source, to, control, raw_flags),
        }
    }

    /// Sends the message `header` describes. Returns how many bytes went
    /// and whether a stream took only part of them.
    fn send_message(
        &self,
        file: &OpenFile,
        header: &Msghdr,
        raw_flags: u32,
    ) -> Result<(u64, bool)> {
        let vectors = message_vectors(header)?;
        let to = Name::read_some(header.msg_name, header.msg_namelen)?;
        // It went with the first part.
        let control = match signal::has_moved() {
            0 => Control {
                address: header.msg_control,
                length: header.msg_controllen,
            },
            _ => Control::default(),
        };
        let source = Source::Vectors(&vectors);
        let length = source.len() as u64;
        let sent = self.send(file, source, to.as_ref(), control, raw_flags)?;
        Ok((sent, sent < length))
    }

    /// Receives `length` bytes into the buffer at `buf`, and the sender's
    /// address into the one at `address`.
    pub fn receive(
        &self,
        file: &OpenFile,
        (buf, length): (u64, u64),
        raw_flags: u32,
        (address, address_length): (u64, u64),
    ) -> Result {
        let socket = match self {
            AnySocket::Inet(socket) => {
                return inet::recvfrom(
                    file,
                    socket,
                    buf,
                    length,
                    raw_flags,
                    address,
                    address_length,
                )
            }
            AnySocket::Link(socket) => {
                return link::recvfrom(
                    file,
                    socket,
                    buf,
                    length,
                    raw_flags,
                    address,
                    address_length,
                )
            }
            AnySocket::Unix(socket) => socket,
        };
        let received = socket.recv_to(
            (length as usize).min(super::rw::MAX_COUNT),
            flags(raw_flags)?,
            file.nonblocking(),
            |at, data| uaccess::copy_to_user(buf + at as u64, data),
        )?;
        if address != 0 {
            match socket.sender_name(&received) {
                // Not even the bytes of its family.
                Address::Unnamed => put_address(address, address_length, &[])?,
                name => write_address(address, address_length, &name)?,
            }
        }
        Ok(reported_length(&received, raw_flags))
    }

    /// Receives one message into `vectors` and the name and control buffers
    /// `header` names, and updates `header` for the caller to write back.
    pub fn receive_message(
        &self,
        file: &OpenFile,
        vectors: &[Iovec],
        header: &mut Msghdr,
        raw_flags: u32,
    ) -> Result {
        match self {
            AnySocket::Inet(socket) => {
                inet::receive_message(file, socket, vectors, header, raw_flags)
            }
            AnySocket::Link(socket) => {
                link::receive_message(file, socket, vectors, header, raw_flags)
            }
            AnySocket::Unix(socket) => receive_message(file, socket, vectors, header, raw_flags),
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

/// A new socket, open without a descriptor.
pub(crate) fn open_socket(domain: u32, raw_type: u32, protocol: u32) -> Result<Arc<OpenFile>> {
    if inet::is_inet(domain) {
        return inet::socket(domain, raw_type, protocol);
    }
    if link::is_link(domain) {
        return link::socket(domain, raw_type, protocol);
    }
    check_family(domain, protocol)?;
    let (kind, nonblocking, _) = kind_and_flags(raw_type)?;
    event::open(Socket::new(kind, Net::current()), nonblocking)
}

pub fn socket(domain: u32, raw_type: u32, protocol: u32) -> Result {
    let file = open_socket(domain, raw_type, protocol)?;
    let cloexec = raw_type & SOCK_CLOEXEC != 0;
    Ok(process::install(file, cloexec)? as u64)
}

pub fn socketpair(domain: u32, raw_type: u32, protocol: u32, fds: u64) -> Result {
    if inet::is_inet(domain) {
        inet::socket(domain, raw_type, protocol)?;
        return Err(Errno::EOPNOTSUPP);
    }
    if link::is_link(domain) {
        return Err(Errno::EOPNOTSUPP);
    }
    check_family(domain, protocol)?;
    let (kind, nonblocking, cloexec) = kind_and_flags(raw_type)?;
    let (a, b) = Socket::pair(kind);
    let files = current().thread().files();
    let first = event::install(a, nonblocking, cloexec)? as i32;
    let second = match event::install(b, nonblocking, cloexec) {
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

/// What the `sockaddr_un` in `bytes` names.
fn address_in(bytes: &[u8]) -> Result<Address<&[u8]>> {
    if !(PATH_OFFSET..=SOCKADDR_UN).contains(&bytes.len()) {
        return Err(Errno::EINVAL);
    }
    if u32::from(u16::from_ne_bytes([bytes[0], bytes[1]])) != AF_UNIX {
        return Err(Errno::EINVAL);
    }
    let name = &bytes[PATH_OFFSET..];
    Ok(match name {
        [] => Address::Unnamed,
        [0, rest @ ..] => Address::Abstract(rest),
        path => {
            let end = path
                .iter()
                .position(|&byte| byte == 0)
                .unwrap_or(path.len());
            Address::Path(&path[..end])
        }
    })
}

/// Writes as much of a socket address as fits and returns its full size.
pub(super) fn put_address(address: u64, length: u64, name: &[u8]) -> Result<()> {
    let room: i32 = uaccess::read(length)?;
    let room = usize::try_from(room).map_err(|_| Errno::EINVAL)?;
    uaccess::copy_to_user(address, &name[..name.len().min(room)])?;
    uaccess::write(length, &(name.len() as u32))
}

fn write_address(address: u64, length: u64, name: &Address) -> Result<()> {
    let mut bytes = [0u8; ADDRESS_ROOM];
    let whole = address_bytes(name, &mut bytes);
    put_address(address, length, &bytes[..whole])
}

/// The socket bound at `address` for `from`; connecting to a path takes write
/// permission on its socket inode.
fn find(from: &Socket, address: Address<&[u8]>) -> Result<Arc<Socket>> {
    unix::find(from, address, |path| {
        with_caller(|caller| {
            let node = vfs().lookup(caller, AT_FDCWD, path, AtFlags::empty())?;
            node.access(caller.cred, Access::WRITE)?;
            Ok(node)
        })
    })
}

pub fn bind(fd: i32, address: u64, length: u32) -> Result {
    let (_, socket) = socket_of(fd)?;
    socket.bind(&Name::read(address, length)?)
}

pub fn listen(fd: i32, backlog: i32) -> Result {
    socket_of(fd)?.1.listen(backlog)
}

pub fn connect(fd: i32, address: u64, length: u32) -> Result {
    let (file, socket) = socket_of(fd)?;
    socket.connect(&file, &Name::read(address, length)?)
}

pub fn accept4(fd: i32, address: u64, length: u64, flags: u32) -> Result {
    let (file, socket) = socket_of(fd)?;
    if flags & !(SOCK_NONBLOCK | SOCK_CLOEXEC) != 0 {
        return Err(Errno::EINVAL);
    }
    let cloexec = flags & SOCK_CLOEXEC != 0;
    let accept = || socket.accept(&file, address, length, flags);
    Ok(process::install_with(cloexec, accept)? as u64)
}

pub fn getsockname(fd: i32, address: u64, length: u64) -> Result {
    socket_of(fd)?.1.name(address, length)
}

pub fn getpeername(fd: i32, address: u64, length: u64) -> Result {
    socket_of(fd)?.1.peer_name(address, length)
}

pub fn shutdown(fd: i32, how: u32) -> Result {
    socket_of(fd)?.1.shutdown(how)
}

/// Where the value of an option goes.
#[derive(Clone, Copy)]
pub struct OptionRoom {
    pub address: u64,
    pub length: OptionLength,
}

/// How many bytes there are for it.
#[derive(Clone, Copy)]
pub enum OptionLength {
    /// As an `int` at this address says, where the length of the value goes
    /// in turn.
    At(u64),
    /// So many, and the caller returns the length of the value.
    Given(u32),
}

impl OptionRoom {
    pub fn bytes(self) -> Result<usize> {
        let length = match self.length {
            OptionLength::At(address) => uaccess::read(address)?,
            OptionLength::Given(length) => length as i32,
        };
        usize::try_from(length).map_err(|_| Errno::EINVAL)
    }

    /// Writes `value`, cut to what there is room for, and says that it has
    /// `length` bytes.
    pub fn write(self, value: &[u8], length: usize) -> Result {
        uaccess::copy_to_user(self.address, value)?;
        match self.length {
            OptionLength::At(address) => {
                uaccess::write(address, &(length as u32))?;
                Ok(0)
            }
            OptionLength::Given(_) => Ok(length as u64),
        }
    }

    /// Writes a name, of which a program may ask for less than there is but
    /// not for more.
    pub fn name(self, name: &[u8]) -> Result {
        let length = self.bytes()?;
        self.write(name.get(..length).ok_or(Errno::EINVAL)?, length)
    }

    /// Writes as much of `value` as there is room for.
    pub fn fill(self, value: &[u8]) -> Result {
        let copied = value.len().min(self.bytes()?);
        self.write(&value[..copied], copied)
    }
}

pub fn getsockopt(fd: i32, level: u32, name: u32, value: u64, length: u64) -> Result {
    let room = OptionRoom {
        address: value,
        length: OptionLength::At(length),
    };
    socket_of(fd)?.1.option(level, name, room)
}

fn unix_option(socket: &Socket, level: u32, name: u32, room: OptionRoom) -> Result {
    if level != SocketOption::SOL_SOCKET.0 {
        return Err(Errno::EOPNOTSUPP);
    }
    if let Some(done) = filter::option(name, || socket.filter(), room) {
        return done;
    }
    if SocketOption(name) == SocketOption::SO_PEERNAME {
        let mut bytes = [0u8; ADDRESS_ROOM];
        let length = address_bytes(&socket.peer_address()?, &mut bytes);
        return room.name(&bytes[..length]);
    }
    if SocketOption(name) == SocketOption::SO_PEERGROUPS {
        let names = process::user_ns();
        let groups = socket.peer_groups().ok_or(Errno::ENODATA)?;
        let shown = groups.iter().map(|&gid| names.shown_gid(gid).to_ne_bytes());
        let bytes = shown.collect::<Vec<_>>().concat();
        return match bytes.len() <= room.bytes()? {
            true => room.write(&bytes, bytes.len()),
            false => room.write(&[], bytes.len()).and(Err(Errno::ERANGE)),
        };
    }
    let int = |v: usize| (v as i32).to_ne_bytes().to_vec();
    let settings = socket.settings();
    let bytes = match SocketOption(name) {
        SocketOption::SO_TYPE => int(socket.kind().raw() as usize),
        SocketOption::SO_DOMAIN => int(AF_UNIX as usize),
        SocketOption::SO_PROTOCOL => int(0),
        SocketOption::SO_ERROR => int(socket.take_error().map_or(0, |err| err as usize)),
        SocketOption::SO_SNDBUF => int(settings.send_buffer as usize),
        SocketOption::SO_RCVBUF => int(settings.receive_buffer as usize),
        SocketOption::SO_PASSCRED => int(settings.passes.cred.into()),
        SocketOption::SO_PASSPIDFD => int(settings.passes.pidfd.into()),
        SocketOption::SO_PASSRIGHTS => int(settings.passes.rights.into()),
        SocketOption::SO_PEEK_OFF => settings.peek_offset.to_ne_bytes().to_vec(),
        SocketOption(name) if Stamps::timestamping(name) => settings.stamps.flags().to_vec(),
        SocketOption(name) if Stamps::have(name) => int(settings.stamps.is_on(name).into()),
        SocketOption::SO_ACCEPTCONN => int(socket.listening().into()),
        SocketOption::SO_PEERPIDFD => {
            let peer = socket.peer_cred().ok_or(Errno::ENODATA)?;
            let fd = pidfd::install(PidFd::of_known(peer.process), OpenFlags::empty())?;
            return room.fill(&fd.to_ne_bytes()).inspect_err(|_| {
                let _ = current().thread().files().close(fd);
            });
        }
        SocketOption::SO_PEERCRED => {
            let nobody = Ucred {
                uid: u32::MAX,
                gid: u32::MAX,
                ..NOBODY
            };
            let peer = socket.peer_cred().map_or(nobody, |peer| peer.shown());
            peer.as_bytes().to_vec()
        }
        SocketOption::SO_RCVLOWAT => settings.low_water.to_ne_bytes().to_vec(),
        SocketOption::SO_SNDLOWAT => int(1),
        SocketOption::SO_RCVTIMEO => inet::timeval(settings.receive_timeout),
        SocketOption::SO_SNDTIMEO => inet::timeval(settings.send_timeout),
        _ => return Err(Errno::ENOPROTOOPT),
    };
    room.fill(&bytes)
}

pub fn setsockopt(fd: i32, level: u32, name: u32, value: u64, length: u32) -> Result {
    socket_of(fd)?.1.set_option(level, name, value, length)
}

fn set_unix_option(socket: &Socket, level: u32, name: u32, value: u64, length: u32) -> Result {
    if level != SocketOption::SOL_SOCKET.0 {
        return Err(Errno::EOPNOTSUPP);
    }
    let int = || -> Result<i32> {
        if length < 4 {
            return Err(Errno::EINVAL);
        }
        uaccess::read(value)
    };
    if filter::set_option(name, value, length, |change| socket.change_filter(change))? {
        return Ok(0);
    }
    match SocketOption(name) {
        SocketOption::SO_SNDBUFFORCE | SocketOption::SO_RCVBUFFORCE
            if !process::capable(Capability::NetAdmin) =>
        {
            return Err(Errno::EPERM);
        }
        option @ (SocketOption::SO_SNDBUF | SocketOption::SO_SNDBUFFORCE) => {
            let force = option == SocketOption::SO_SNDBUFFORCE;
            let size = inet::buffer_size(int()?, force, &SEND_BUFFER);
            socket.set(|settings| settings.send_buffer = size as u32);
        }
        option @ (SocketOption::SO_RCVBUF | SocketOption::SO_RCVBUFFORCE) => {
            let force = option == SocketOption::SO_RCVBUFFORCE;
            let size = inet::buffer_size(int()?, force, &RECEIVE_BUFFER);
            socket.set(|settings| settings.receive_buffer = size as u32);
        }
        SocketOption::SO_INQ => {
            if length != 4 {
                return Err(Errno::EINVAL);
            }
            if socket.kind() != Kind::Stream {
                return Err(Errno::ENOPROTOOPT);
            }
            let on = int()?;
            if !(0..=1).contains(&on) {
                return Err(Errno::EINVAL);
            }
            socket.set(|settings| settings.inq = on != 0);
        }
        SocketOption::SO_PASSCRED => {
            let on = int()? != 0;
            socket.set(|settings| settings.passes.cred = on);
        }
        SocketOption::SO_PASSPIDFD => {
            let on = int()? != 0;
            socket.set(|settings| settings.passes.pidfd = on);
        }
        SocketOption::SO_PASSRIGHTS => {
            let on = int()? != 0;
            socket.set(|settings| settings.passes.rights = on);
        }
        // SO_RIGHTS_NOTRUNC substitutes a negative errno for a descriptor
        // a security module refuses at receive time. No module here rejects
        // individual descriptors. A short control buffer still truncates.
        SocketOption::SO_RIGHTS_NOTRUNC => {
            if length != 4 || !matches!(int()?, 0 | 1) {
                return Err(Errno::EINVAL);
            }
        }
        SocketOption::SO_PEEK_OFF => {
            let offset = int()?;
            socket.set(|settings| settings.peek_offset = offset);
        }
        SocketOption(name) if Stamps::timestamping(name) => {
            let request = Stamps::request(name, int()?, false)?;
            socket.set(|settings| settings.stamps.configure(request));
        }
        SocketOption(name) if Stamps::have(name) => {
            let on = int()? != 0;
            socket.set(|settings| settings.stamps.set(name, on));
        }
        SocketOption::SO_RCVLOWAT => {
            let low_water = low_water(int()?);
            socket.set(|settings| settings.low_water = low_water);
        }
        SocketOption::SO_RCVTIMEO => {
            let timeout = inet::read_timeval(value, length)?;
            socket.set(|settings| settings.receive_timeout = timeout);
        }
        SocketOption::SO_SNDTIMEO => {
            let timeout = inet::read_timeval(value, length)?;
            socket.set(|settings| settings.send_timeout = timeout);
        }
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

/// [`AnySocket::send`] to a socket of this machine. Never inlined, as the others
/// go through the network, which needs the room on the stack.
#[inline(never)]
fn send_local(
    file: &OpenFile,
    socket: &Socket,
    source: &Source,
    to: Option<&Name>,
    control: Control,
    raw_flags: u32,
) -> Result {
    let to = match socket.kind() {
        Kind::SeqPacket => None,
        _ => to.map(|name| address_in(name)).transpose()?,
    };
    let ancillary = read_control(control)?;
    let length = source.len().min(CHUNK);
    memory::wait_for_room(length)?;
    let data = source.gather(0, length)?;
    send(file, socket, data, ancillary, to, raw_flags)
}

/// One message to send: its bytes gathered from user memory.
fn send(
    file: &OpenFile,
    socket: &Socket,
    data: Bytes,
    ancillary: Ancillary,
    to: Option<Address<&[u8]>>,
    raw_flags: u32,
) -> Result {
    let flags = flags(raw_flags)?;
    let target = match to {
        Some(address) if socket.kind() == Kind::Datagram => Some(find(socket, address)?),
        Some(_) => return Err(Errno::EISCONN),
        None => None,
    };
    let sent = socket.send_owned(data, ancillary, target, flags, file.nonblocking())?;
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
    let (file, socket) = socket_of(fd)?;
    let to = Name::read_some(address, address_length)?;
    let source = Source::Buffer(buf, length as usize);
    socket.send(&file, source, to.as_ref(), Control::default(), raw_flags)
}

pub fn recvfrom(
    fd: i32,
    buf: u64,
    length: u64,
    raw_flags: u32,
    address: u64,
    address_length: u64,
) -> Result {
    let (file, socket) = socket_of(fd)?;
    let from = (address, address_length);
    socket.receive(&file, (buf, length), raw_flags, from)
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
fn read_control(Control { address, length }: Control) -> Result<Ancillary> {
    let mut ancillary = Ancillary::default();
    if address == 0 || length == 0 {
        return Ok(ancillary);
    }
    if length as usize > MAX_CONTROL {
        return Err(Errno::ENOBUFS);
    }
    let mut short = [0; SHORT_CONTROL];
    let mut long;
    let bytes = match short.get_mut(..length as usize) {
        Some(bytes) => bytes,
        None => {
            long = asked::filled(0, length as usize).map_err(|_| Errno::ENOBUFS)?;
            &mut long[..]
        }
    };
    uaccess::copy_from_user(address, bytes)?;
    let mut files = None;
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
                    if ancillary.rights.len() + count > SCM_MAX_FD {
                        return Err(Errno::EINVAL);
                    }
                    let table = files.get_or_insert_with(|| current().thread().files());
                    for fd in i32::all_from(data) {
                        let file = table.get(fd)?;
                        if uring::is_ring(&file) {
                            return Err(Errno::EINVAL);
                        }
                        ancillary.rights.push(file);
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
    let process = match claimed.pid == own.own() {
        true => current.process().clone(),
        false => {
            cred.require_in(own.ns().owner(), Capability::SysAdmin)?;
            process::find_here(claimed.pid).ok_or(Errno::ESRCH)?
        }
    };
    let claimed = Sender {
        process: Known::Process(process),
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

pub fn sendmsg(fd: i32, message: u64, raw_flags: u32) -> Result {
    let (file, socket) = socket_of(fd)?;
    let header: Msghdr = uaccess::read(message)?;
    let (sent, _) = socket.send_message(&file, &header, raw_flags)?;
    Ok(sent)
}

pub fn sendmmsg(fd: i32, messages: u64, count: u32, raw_flags: u32) -> Result {
    pass_gate_first();
    let (file, socket) = socket_of(fd)?;
    let mut sent = 0;
    // What the first one sent before a rest.
    let mut before = signal::has_moved();
    for index in 0..self::messages(count) {
        let at = messages + u64::from(index) * size_of::<Mmsghdr>() as u64;
        let result = uaccess::read::<Mmsghdr>(at)
            .and_then(|entry| socket.send_message(&file, &entry.msg_hdr, raw_flags));
        match result {
            Ok((length, cut)) => {
                let length = mem::take(&mut before) + length;
                uaccess::write(at + size_of::<Msghdr>() as u64, &(length as u32))?;
                sent += 1;
                if cut && signal::keep(|left| left.part = length as u32) {
                    break;
                }
                has_moved_message();
                // As on Linux, nothing follows a message a stream took only
                // part of. The caller sends the rest of it first, so that
                // the next message does not land in its middle.
                if cut || between_steps().is_err() {
                    break;
                }
            }
            Err(err) if sent == 0 => return Err(err),
            Err(_) => break,
        }
    }
    Ok(sent)
}

/// How many messages a call that is given `count` moves at most.
pub(super) fn messages(count: u32) -> u32 {
    count.min(MAX_MESSAGES)
}

/// A call has moved one of its messages, and what a rest left of that is not
/// the next one's.
fn has_moved_message() {
    current().thread().forget_restart();
    signal::forget_left();
}

/// The control messages a receive returns, in what room there is for them.
struct ControlRoom {
    short: [u8; SHORT_CONTROL],
    long: Vec<u8>,
    used: usize,
    room: usize,
    /// Some of them did not fit.
    cut: bool,
}

impl ControlRoom {
    const HEADER: usize = size_of::<Cmsghdr>();

    fn left(&self) -> usize {
        self.room - self.used
    }

    fn bytes(&self) -> &[u8] {
        if self.used <= SHORT_CONTROL {
            &self.short[..self.used]
        } else {
            &self.long
        }
    }

    /// Adds a message of `kind`, cut to what there is room for.
    fn put(&mut self, kind: i32, data: &[u8]) {
        let Some(most) = self.left().checked_sub(Self::HEADER) else {
            self.cut = true;
            return;
        };
        self.cut |= data.len() > most;
        let data = &data[..data.len().min(most)];
        let head = Cmsghdr {
            cmsg_len: (Self::HEADER + data.len()) as u64,
            cmsg_level: SocketOption::SOL_SOCKET.0 as i32,
            cmsg_type: kind,
        };
        let start = self.used;
        let end = start + Self::HEADER + data.len();
        self.used = cmsg_align(end).min(self.room);
        let out = if self.used <= SHORT_CONTROL {
            &mut self.short[..]
        } else {
            self.long.resize(self.used, 0);
            if start <= SHORT_CONTROL {
                self.long[..start].copy_from_slice(&self.short[..start]);
            }
            &mut self.long[..]
        };
        out[start..start + Self::HEADER].copy_from_slice(head.as_bytes());
        out[start + Self::HEADER..end].copy_from_slice(data);
    }

    /// Adds `files` as new descriptors, as many as fit.
    fn put_files(&mut self, files: Vec<Arc<OpenFile>>, cloexec: bool) {
        if files.is_empty() {
            return;
        }
        let fits = self.left().saturating_sub(Self::HEADER) / size_of::<i32>();
        self.cut |= files.len() > fits;
        let table = current().thread().files();
        let mut fds = Vec::new();
        for file in files.into_iter().take(fits) {
            let Ok(fd) = table.insert(file, cloexec) else {
                self.cut = true;
                break;
            };
            fds.extend_from_slice(&fd.to_ne_bytes());
        }
        if !fds.is_empty() {
            self.put(SCM_RIGHTS, &fds);
        }
    }

    /// Adds a descriptor of the process of `sender`, or the error there was
    /// in its place. No descriptor is made without room for its number.
    fn put_pidfd(&mut self, sender: Option<Sender>) {
        if self.left() < Self::HEADER + size_of::<i32>() {
            self.cut = true;
            return;
        }
        if let Some(sender) = sender {
            let pidfd = PidFd::of_known(sender.process);
            let fd = pidfd::install(pidfd, OpenFlags::empty()).unwrap_or_else(|err| -(err as i32));
            self.put(SCM_PIDFD, &fd.to_ne_bytes());
        }
    }
}

/// Writes the control messages of `received` into the buffer `header`
/// names, installing the descriptors, and returns the bytes used and
/// whether some did not fit.
fn write_control(
    header: &Msghdr,
    received: Received,
    raw_flags: u32,
    inq: Option<i32>,
) -> Result<(usize, bool)> {
    let mut control = ControlRoom {
        short: [0; SHORT_CONTROL],
        long: Vec::new(),
        used: 0,
        room: match header.msg_control {
            0 => 0,
            _ => header.msg_controllen as usize,
        },
        cut: false,
    };
    for stamp in received.timestamps() {
        control.put(stamp.kind as i32, &stamp.data);
    }
    if received.passes.cred {
        let shown = received.sender.as_ref().map_or(NOBODY, Sender::shown);
        control.put(SCM_CREDENTIALS, shown.as_bytes());
    }
    control.put_files(received.rights, raw_flags & MSG_CMSG_CLOEXEC != 0);
    if received.passes.pidfd {
        control.put_pidfd(received.sender);
    }
    if let Some(left) = inq {
        control.put(SocketOption::SO_INQ.0 as i32, &left.to_ne_bytes());
    }
    if control.used != 0 {
        uaccess::copy_to_user(header.msg_control, control.bytes())?;
    }
    Ok((control.used, control.cut))
}

fn receive_message(
    file: &OpenFile,
    socket: &Socket,
    vectors: &[Iovec],
    header: &mut Msghdr,
    raw_flags: u32,
) -> Result {
    let flags = flags(raw_flags)?;
    let total = vectors.iter().map(|v| v.iov_len).sum::<u64>() as usize;
    let copy = |mut at: usize, mut rest: &[u8]| {
        for vector in vectors {
            if rest.is_empty() {
                break;
            }
            let length = vector.iov_len as usize;
            let skip = at.min(length);
            let take = rest.len().min(length - skip);
            uaccess::copy_to_user(vector.iov_base + skip as u64, &rest[..take])?;
            rest = &rest[take..];
            at -= skip;
        }
        Ok(())
    };
    let most = total.min(super::rw::MAX_COUNT);
    let received = socket.recv_to(most, flags, file.nonblocking(), copy)?;
    let length = reported_length(&received, raw_flags);
    let mut out_flags = 0;
    if received.length > received.copied {
        out_flags |= MSG_TRUNC;
    }
    if header.msg_name != 0 {
        let mut name = [0u8; ADDRESS_ROOM];
        let whole = match socket.sender_name(&received) {
            // Not even the bytes of its family.
            Address::Unnamed => 0,
            sender => address_bytes(&sender, &mut name),
        };
        let copied = whole.min(header.msg_namelen as usize);
        uaccess::copy_to_user(header.msg_name, &name[..copied])?;
        header.msg_namelen = whole as u32;
    }
    // Only a stream can enable SO_INQ. Packet receives need no
    // second look at the socket's settings after taking a message.
    let inq = (socket.kind() == Kind::Stream && socket.settings().inq)
        .then(|| socket.readable_bytes().min(i32::MAX as usize) as i32);
    let (used, cut) = write_control(header, received, raw_flags, inq)?;
    header.msg_controllen = used as u64;
    if cut {
        out_flags |= MSG_CTRUNC;
    }
    header.msg_flags = out_flags;
    Ok(length)
}

/// Encodes `name` as a `sockaddr_un` into `out` and returns its length.
fn address_bytes(name: &Address, out: &mut [u8; ADDRESS_ROOM]) -> usize {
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

/// Writes what a receive says in the header at `address`. The rest of it is
/// the program's to change meanwhile.
pub(crate) fn write_received(address: u64, header: &Msghdr) -> Result<()> {
    let at = |offset: usize| address.wrapping_add(offset as u64);
    if header.msg_name != 0 {
        uaccess::write(at(offset_of!(Msghdr, msg_namelen)), &header.msg_namelen)?;
    }
    uaccess::write(
        at(offset_of!(Msghdr, msg_controllen)),
        &header.msg_controllen,
    )?;
    uaccess::write(at(offset_of!(Msghdr, msg_flags)), &header.msg_flags)
}

pub fn recvmsg(fd: i32, message: u64, raw_flags: u32) -> Result {
    let (file, socket) = socket_of(fd)?;
    let (length, _) = receive_at(message, &file, &socket, raw_flags)?;
    Ok(length)
}

/// Receives into the message whose header is at `address`, or what is left of
/// it after a rest. Returns how many bytes came, and whether there is room for
/// more.
fn receive_at(
    address: u64,
    file: &OpenFile,
    socket: &AnySocket,
    raw_flags: u32,
) -> Result<(u64, bool)> {
    let mut header: Msghdr = uaccess::read(address)?;
    if let Some(room) = signal::left().and_then(|left| left.room) {
        header.msg_namelen = room.name;
        header.msg_controllen = room.control;
    }
    let room = Room {
        name: header.msg_namelen,
        control: header.msg_controllen,
    };
    let vectors = message_vectors(&header)?;
    let length = socket.receive_message(file, &vectors, &mut header, raw_flags)?;
    write_received(address, &header)?;
    signal::keep(|left| left.room = Some(room));
    Ok((length, length < super::rw::total(&vectors)))
}

/// `recvmmsg`. With `MSG_WAITFORONE`, only the first message is waited
/// for. The timeout is checked between messages, as on Linux.
pub fn recvmmsg(fd: i32, messages: u64, count: u32, raw_flags: u32, timeout: u64) -> Result {
    let (file, socket) = socket_of(fd)?;
    let times = match timeout {
        0 => None,
        address => {
            let timeout = super::time::read_duration(address)?;
            let began = signal::began();
            Some((began, began + timeout))
        }
    };
    // A flag for this call, which the sockets do not know.
    let wait_for_one = raw_flags & MSG_WAITFORONE != 0;
    let mut raw_flags = raw_flags & !MSG_WAITFORONE;
    let mut received = 0;
    // What the first one received before a rest.
    let mut before = signal::has_moved();
    let mut failed = None;
    for index in 0..self::messages(count) {
        let at = messages + u64::from(index) * size_of::<Mmsghdr>() as u64;
        let result = receive_at(at, &file, &socket, raw_flags).and_then(|(length, has_room)| {
            let length = mem::take(&mut before) + length;
            uaccess::write(at + offset_of!(Mmsghdr, msg_len) as u64, &(length as u32))?;
            Ok((length, has_room))
        });
        match result {
            Ok((length, has_room)) => {
                received += 1;
                if has_room && signal::keep(|left| left.part = length as u32) {
                    break;
                }
                has_moved_message();
            }
            Err(err) => {
                failed = Some(err);
                break;
            }
        }
        if wait_for_one {
            raw_flags |= MSG_DONTWAIT;
        }
        if times.is_some_and(|(_, deadline)| crate::time::now() >= deadline) {
            break;
        }
    }
    if let Some((began, _)) = times {
        signal::keep(|left| left.began = Some(began));
    }
    match failed {
        Some(err) if received == 0 => return Err(err),
        Some(Errno::EAGAIN | Errno::EINTR) | None => {}
        Some(err) => match &socket {
            AnySocket::Inet(crate::inet::Socket::Udp(socket)) => socket.put_back_error(err),
            AnySocket::Inet(crate::inet::Socket::Raw(socket)) => socket.put_back_error(err),
            _ => {}
        },
    }
    Ok(received)
}
