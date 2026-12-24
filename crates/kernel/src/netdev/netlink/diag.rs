//! `NETLINK_SOCK_DIAG`: the sockets of a network namespace by family, as
//! `ss` asks for them. A list is written as it is read, and is of the sockets
//! there are by then. Destroying a socket is refused.

use alloc::{sync::Arc, vec::Vec};

use abi::{
    socket::{AF_INET, AF_INET6, AF_NETLINK, AF_PACKET, AF_UNIX},
    Errno,
};
use cred::Capability;
use net::{
    diag::{self, inet as attribute, Filter, InetBody, InetRequest, LocalBody, LocalRequest, Seen},
    ip,
    netlink::{flags as nlm, AttributeWriter, Attributes, Header, Message, Writer},
};

use super::{
    request::{Answer, Asker, Dump, Result},
    NetlinkSocket,
};
use crate::{
    inet::diag::{self as sockets, Shown, Sockets},
    mm::asked,
    namespace::Net,
    netdev::packet,
    process, unix,
};

/// The state by which a request asks for TCP's sockets that only have a port.
/// The answer has them closed.
const BOUND_INACTIVE: u8 = 13;
/// The highest address family and one.
const AF_MAX: u8 = 46;

/// Answers `request`, one for what one socket or all that it describes are.
#[inline(never)]
pub(super) fn request(net: &Net, asker: &Asker, request: &Message) -> Result<Answer> {
    let header = request.header;
    match header.kind {
        diag::BY_FAMILY => {}
        diag::DESTROY => {
            net.require(Capability::NetAdmin)?;
            return Err(Errno::EOPNOTSUPP.into());
        }
        _ => return Err(Errno::EINVAL.into()),
    }
    let body = request.body();
    let Some(&[family, _]) = body.first_chunk() else {
        return Err(Errno::EINVAL.into());
    };
    let dump = header.flags & nlm::DUMP != 0;
    let reply = Header {
        kind: diag::BY_FAMILY,
        flags: if dump { nlm::MULTI } else { 0 },
        seq: header.seq,
        port: asker.port,
    };
    match u32::from(family) {
        AF_INET | AF_INET6 => internet(net, request, reply, dump),
        AF_UNIX => local(net, request, true, reply, dump, unix_sockets()),
        AF_NETLINK => local(net, request, false, reply, dump, netlink_sockets()),
        AF_PACKET => local(net, request, false, reply, dump, packet_sockets()),
        _ if family >= AF_MAX => Err(Errno::EINVAL.into()),
        _ => Err(Errno::ENOENT.into()),
    }
}

/// The number of a socket's inode where messages have 32 bits for it, which
/// is its cookie too.
fn number(inode: u64) -> u32 {
    inode as u32
}

/// `SK_MEMINFO_*` of a socket: what waits to be read, both buffers, what
/// waits to be sent and what was dropped.
fn memory(received: usize, buffers: (usize, usize), sent: usize, drops: u32) -> [u32; 9] {
    let (receive, send) = buffers;
    [
        received as u32,
        receive as u32,
        sent as u32,
        send as u32,
        0,
        sent as u32,
        0,
        0,
        drops,
    ]
}

fn internet(net: &Net, request: &Message, header: Header, dump: bool) -> Result<Answer> {
    const PROTOCOL: u16 = 3;
    let (wanted, rest) = request.parse::<InetRequest>()?;
    let attributes = Attributes::new(rest);
    let protocol = match attributes.u32(PROTOCOL)? {
        Some(protocol) => u8::try_from(protocol).map_err(|_| Errno::ENOENT)?,
        None => wanted.protocol,
    };
    let bound = dump && wanted.states & 1 << BOUND_INACTIVE != 0;
    let mut sockets = Sockets::of(protocol, bound).ok_or(Errno::ENOENT)?;
    let v6 = u32::from(wanted.family) == AF_INET6;
    let privileged = net.allows(Capability::NetAdmin);
    let names = process::user_ns();
    let write = move |writer: &mut Writer, header: Header, shown: &Shown| {
        let body = InetBody {
            family: wanted.family,
            state: shown.line.state,
            timer: shown.timer.map_or(0, |(timer, ..)| timer as u8),
            tries: shown.timer.map_or(0, |(_, tries, _)| tries.min(255) as u8),
            expires: shown.timer.map_or(0, |(.., left)| left),
            id: id(shown),
            receive_queue: shown.line.receive_queue,
            send_queue: shown.line.send_queue,
            uid: names.shown_uid(shown.line.uid),
            inode: number(shown.line.inode),
        };
        writer.message(header, &body, |out| {
            describe(out, &wanted, shown, privileged);
        })
    };
    if !dump {
        let shown = find(net, &wanted, protocol, sockets).ok_or(Errno::ENOENT)?;
        let cookie = wanted.id.cookie;
        if cookie != diag::ANY_COOKIE && cookie != id(&shown).cookie {
            // Linux says of TCP's that there is none.
            let tcp = protocol == ip::TCP;
            return Err(if tcp { Errno::ENOENT } else { Errno::ESTALE }.into());
        }
        let mut writer = Writer::new(usize::MAX);
        write(&mut writer, header, &shown);
        return Ok(Answer::Reply(writer.into_bytes()));
    }
    let filter = match attributes.get(attribute::BYTECODE) {
        Some(program) => {
            let program = asked::list(program.len(), program.iter().copied())?;
            Some(Filter::parse(program).ok_or(Errno::EINVAL)?)
        }
        None => None,
    };
    let matches = move |shown: &Shown| {
        let (line, ports) = (&shown.line, wanted.id);
        let port = |wanted: u16, port: u16| wanted == 0 || wanted == port;
        let state = match (protocol, line.state) {
            (ip::TCP, sockets::CLOSED) => BOUND_INACTIVE,
            (_, state) => state,
        };
        line.v6 == v6
            && wanted.states & 1 << state != 0
            && port(ports.local.port(), line.local.port())
            && port(ports.remote.port(), line.remote.port())
            && filter.as_ref().is_none_or(|filter| {
                filter.keeps(&Seen {
                    v6,
                    local: line.local,
                    remote: line.remote,
                    index: shown.options.device,
                    mark: shown.options.mark,
                    automatic: false,
                })
            })
    };
    Ok(Answer::Dump(Dump::streaming(
        header,
        move |net, writer, header| {
            sockets.on(net, |shown| {
                !matches(&shown) || write(writer, header, &shown)
            })
        },
    )))
}

fn id(shown: &Shown) -> diag::SocketId {
    diag::SocketId {
        local: shown.line.local,
        remote: shown.line.remote,
        index: shown.options.device,
        cookie: shown.line.inode,
    }
}

/// The one of `sockets` that takes what comes from the remote end of the
/// request to its local one: a connection, or else who listens there.
fn find(net: &Net, wanted: &InetRequest, protocol: u8, mut sockets: Sockets) -> Option<Shown> {
    let v6 = u32::from(wanted.family) == AF_INET6;
    let (mut local, mut remote) = (wanted.id.local, wanted.id.remote);
    if protocol == ip::UDP {
        // Linux has the ends of UDP's the other way round.
        core::mem::swap(&mut local, &mut remote);
    }
    if protocol == ip::TCP {
        // There may be too many connections to look at each.
        let connection = sockets::connection(net, local, remote, wanted.id.index);
        if let Some(shown) = connection.filter(|shown| shown.line.v6 == v6) {
            return Some(shown);
        }
    }
    let score = |shown: &Shown| {
        let line = &shown.line;
        let connected = line.remote == remote;
        let (port, address) = (line.local.port(), line.local.ip());
        let waits = line.remote.port() == 0;
        if port != local.port() || line.v6 != v6 || !(connected || waits) {
            return 0;
        }
        match address {
            _ if address == local.ip() => 2 + 2 * u32::from(connected),
            _ if address.is_unspecified() => 1 + 2 * u32::from(connected),
            _ => 0,
        }
    };
    let (mut best, mut most) = (None, 1);
    sockets.on(net, |shown| {
        let score = score(&shown);
        if score >= most {
            (best, most) = (Some(shown), score);
        }
        true
    });
    best
}

/// Adds what `wanted` asks for of a socket, and what every one tells.
fn describe(out: &mut AttributeWriter, wanted: &InetRequest, shown: &Shown, privileged: bool) {
    const CONNECTION: u8 = 1 << 1;
    const FREEBIND: u8 = 1 << 2;
    const TRANSPARENT: u8 = 1 << 5;
    const MULTICAST: u8 = 1 << 4 | 1 << 6;
    let (line, options) = (&shown.line, &shown.options);
    out.u8(attribute::SHUTDOWN, shown.shutdown);
    if wanted.wants(attribute::TOS) && !line.v6 {
        out.u8(attribute::TOS, options.tos);
    }
    if line.v6 {
        if wanted.wants(attribute::TCLASS) {
            out.u8(attribute::TCLASS, options.tos);
        }
        out.u8(attribute::V6ONLY, options.v6only.into());
    }
    if privileged {
        out.u32(attribute::MARK, options.mark);
    }
    let bit = |on: bool, bit: u8| if on { bit } else { 0 };
    let flags = bit(shown.info.is_some(), CONNECTION)
        | bit(options.freebind, FREEBIND)
        | bit(options.transparent, TRANSPARENT)
        | MULTICAST;
    out.bytes(attribute::SOCKOPT, &[flags, 0]);
    let (received, sent) = (line.receive_queue as usize, line.send_queue as usize);
    if wanted.wants(attribute::MEMORY) {
        out.words(
            attribute::MEMORY,
            &[received as u32, sent as u32, 0, sent as u32],
        );
    }
    if wanted.wants(attribute::SOCKET_MEMORY) {
        out.words(
            attribute::SOCKET_MEMORY,
            &memory(received, shown.buffers, sent, shown.drops),
        );
    }
    // Those of TCP that only have a port come without.
    let info = shown.info.as_ref();
    if let Some(info) = info.filter(|_| line.state != sockets::CLOSED) {
        if wanted.wants(attribute::INFO) {
            out.bytes(attribute::INFO, &info.to_linux());
        }
        if wanted.wants(attribute::CONGESTION) {
            out.string(attribute::CONGESTION, b"reno");
        }
    }
}

/// A socket of a family without addresses to look for.
struct Local {
    inode: u64,
    protocol: u8,
    state: u8,
    body: LocalBody,
    describe: Describe,
}

/// Writes what a request with these bits asks of a socket.
type Describe = alloc::boxed::Box<dyn Fn(&mut AttributeWriter, u32) + Send>;

/// Goes on through the sockets of a family until what it is given is false
/// for one, before which it stays. True at the end.
trait Locals: FnMut(&Net, &mut dyn FnMut(Local) -> bool) -> bool + Send + 'static {}

impl<F: FnMut(&Net, &mut dyn FnMut(Local) -> bool) -> bool + Send + 'static> Locals for F {}

/// Answers `request` for one of `sockets`, or for all.
fn local(
    net: &Net,
    request: &Message,
    states: bool,
    header: Header,
    dump: bool,
    mut sockets: impl Locals,
) -> Result<Answer> {
    let wanted = LocalRequest::read(request.body(), states).ok_or(Errno::EINVAL)?;
    let write = move |writer: &mut Writer, header: Header, socket: &Local| {
        let fill = |out: &mut AttributeWriter| (socket.describe)(out, wanted.show);
        writer.message(header, &socket.body, fill)
    };
    if dump {
        // Only a request with states has nothing to say of the protocol.
        let every = states || wanted.protocol == diag::netlink::EVERY_PROTOCOL;
        let packets = u32::from(wanted.family) == AF_PACKET;
        let wants = move |socket: &Local| {
            (every || packets || socket.protocol == wanted.protocol)
                && wanted.states & 1 << socket.state != 0
        };
        return Ok(Answer::Dump(Dump::streaming(
            header,
            move |net, writer, header| {
                sockets(net, &mut |socket| {
                    !wants(&socket) || write(writer, header, &socket)
                })
            },
        )));
    }
    if !states {
        return Err(Errno::EOPNOTSUPP.into());
    }
    if wanted.inode == 0 {
        return Err(Errno::EINVAL.into());
    }
    let mut found = None;
    sockets(net, &mut |socket| {
        let is_it = number(socket.inode) == wanted.inode;
        if is_it {
            found = Some(socket);
        }
        !is_it
    });
    let socket = found.ok_or(Errno::ENOENT)?;
    if wanted.cookie != diag::ANY_COOKIE && wanted.cookie != socket.inode {
        return Err(Errno::ESTALE.into());
    }
    let mut writer = Writer::new(usize::MAX);
    write(&mut writer, header, &socket);
    Ok(Answer::Reply(writer.into_bytes()))
}

fn unix_sockets() -> impl Locals {
    use net::diag::unix::*;
    let names = process::user_ns();
    let one = move |socket: &unix::Socket| {
        let shown = socket.shown();
        let uid = names.shown_uid(shown.uid);
        let first = [AF_UNIX as u8, shown.kind.raw() as u8, shown.state, 0];
        Local {
            inode: shown.ino,
            protocol: 0,
            state: shown.state,
            body: LocalBody::new(first, &[number(shown.ino)], shown.ino),
            describe: alloc::boxed::Box::new(move |out, show| {
                let wants = |bit: u32| show & bit != 0;
                if wants(SHOW_NAME) {
                    match &shown.address {
                        unix::Address::Unnamed => {}
                        unix::Address::Path(path) => out.string(NAME, path),
                        unix::Address::Abstract(name) => {
                            out.bytes(NAME, &[&[0], &name[..]].concat());
                        }
                    }
                }
                if let Some((inode, device)) = shown.file.filter(|_| wants(SHOW_VFS)) {
                    out.words(VFS, &[inode as u32, device]);
                }
                if let Some(peer) = shown.peer.filter(|_| wants(SHOW_PEER)) {
                    out.u32(PEER, number(peer));
                }
                if wants(SHOW_PENDING) && !shown.pending.is_empty() {
                    let pending: Vec<u32> = shown.pending.iter().map(|&i| number(i)).collect();
                    out.words(PENDING, &pending);
                }
                if wants(SHOW_QUEUES) {
                    let queues = [shown.receive_queue as u32, shown.send_queue as u32];
                    out.words(QUEUES, &queues);
                }
                if wants(SHOW_MEMORY) {
                    let [queued, receive, send] = shown.memory;
                    out.words(MEMORY, &memory(queued, (receive, send), 0, 0));
                }
                if wants(SHOW_UID) {
                    out.u32(UID, uid);
                }
                out.u8(SHUTDOWN, shown.shutdown);
            }),
        }
    };
    let mut next = 0;
    move |net: &Net, visit: &mut dyn FnMut(Local) -> bool| {
        unix::visit(net, &mut next, |socket| visit(one(socket)))
    }
}

fn netlink_sockets() -> impl Locals {
    use net::diag::netlink::*;
    let one = |socket: &Arc<NetlinkSocket>| {
        let state = socket.state.lock();
        let protocol = socket.protocol as u8;
        let (port, groups) = (state.port, state.groups);
        let (peer, group) = state.peer.unwrap_or_default();
        let settings = state.settings;
        let queued = state.bytes;
        Local {
            inode: socket.inode.ino,
            protocol,
            state: 0,
            body: LocalBody::new(
                [AF_NETLINK as u8, socket.kind as u8, protocol, 0],
                &[port, peer, group.unwrap_or(0), number(socket.inode.ino)],
                socket.inode.ino,
            ),
            describe: alloc::boxed::Box::new(move |out, show| {
                if show & SHOW_MEMORY != 0 {
                    let buffers = (settings.receive_buffer, settings.send_buffer);
                    out.words(MEMORY, &memory(queued, buffers, 0, 0));
                }
                if show & SHOW_GROUPS != 0 {
                    out.bytes(GROUPS, &groups.to_le_bytes());
                }
            }),
        }
    };
    let mut next = 0;
    move |net: &Net, visit: &mut dyn FnMut(Local) -> bool| {
        super::visit(net, &mut next, |socket| visit(one(socket)))
    }
}

fn packet_sockets() -> impl Locals {
    use net::diag::packet::*;
    let names = process::user_ns();
    let one = move |shown: packet::Shown| {
        let [low, high] = shown.protocol.to_ne_bytes();
        let uid = names.shown_uid(shown.uid);
        Local {
            inode: shown.ino,
            protocol: 0,
            state: 0,
            body: LocalBody::new(
                [AF_PACKET as u8, shown.kind as u8, low, high],
                &[number(shown.ino)],
                shown.ino,
            ),
            describe: alloc::boxed::Box::new(move |out, show| {
                if show & SHOW_INFO != 0 {
                    out.words(INFO, &[shown.index, 0, 0, 0, 0, 0]);
                    out.u32(UID, uid);
                }
                if show & SHOW_MEMORY != 0 {
                    out.words(MEMORY, &memory(shown.queued, shown.buffers, 0, shown.drops));
                }
            }),
        }
    };
    let mut next = 0;
    move |net: &Net, visit: &mut dyn FnMut(Local) -> bool| {
        packet::visit(net, &mut next, |shown| visit(one(shown)))
    }
}
