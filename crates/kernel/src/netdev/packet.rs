//! Packet sockets, `AF_PACKET`: whole Ethernet frames or the packets in
//! them, as an interface receives and sends them.
//!
//! Every open socket has a [`Hook`] in a snapshot each CPU holds a copy of:
//! the protocol, interface and filter it is bound with. A frame passes
//! [`tap`], which with no socket bound is one load of a counter that only
//! binding writes; with some, it reads its CPU's copy and takes the lock of
//! a socket only to queue a frame that socket's filter kept.
//!
//! A queued frame is a copy of the bytes the filter kept, so it holds no
//! receive buffer of the card, and is charged to `SO_RCVBUF` with what it
//! costs besides: a flood fills the queue and then counts as dropped.
//!
//! With a [`Ring`] the frame is copied into that instead, under the socket's
//! lock, and nothing is allocated for it.
//!
//! Lock order: the configuration's writer, the hooks' writer, a socket.

pub mod record;
pub mod ring;

use alloc::{
    collections::{LinkedList, VecDeque},
    format,
    sync::Arc,
    vec::Vec,
};
use core::{
    convert::Infallible,
    fmt::Write,
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};

use abi::{
    socket::{AF_PACKET, MSG_DONTWAIT, MSG_ERRQUEUE, MSG_PEEK, MSG_TRUNC, SOCK_DGRAM, SOCK_RAW},
    Errno, Ioctl, SocketOption,
};
use cred::{Capability, UserNs};
use handover::sort_by_key;
use net::{
    bytes::Checksum,
    charge, vnet,
    wire::ethernet::{self, ethertype, Header, Mac, Tag},
    Bytes, Packet, View,
};
use vfs::{FileOps, OpenFile, OwnedInode, PollEvents, PollHead};

use self::ring::{Arrival, Layout, Ring, Version};
use super::{
    config::{Change, Config, Link, Membership},
    ethernet as link_layer, ioctl,
    send_buffer::SendBuffer,
    socket::{self, Control, LinkSocket, Received, Settings, Wishes, OVERHEAD, READABLE, WRITABLE},
    Direction, Interface, Kind,
};
use crate::{
    fs::nameless::socket_inode,
    inet::filter::{Filter, Seen},
    mm::{asked, user::KernelPages, PAGE_SIZE},
    namespace::{Net, NetNs},
    poll::Head,
    process::{cred, work::DropInTask},
    procfs::Piece,
    sched::timer::{self, Expiry, TimerKey},
    stamp::{self, Last},
    sync::{IrqSpinLock, Mutex, Published},
    time, uaccess,
};

/// `ETH_P_ALL`: frames of every protocol, sent ones too.
const EVERY_PROTOCOL: u16 = 0x0003;
/// `ETH_P_802_3` and `ETH_P_802_2`, the protocols of frames that carry a
/// length in place of an ethertype: Novell's raw ones and the others.
const RAW_802_3: u16 = 0x0001;
const LLC: u16 = 0x0004;

/// `sizeof(struct sockaddr_ll)`, and the offset of its address.
const SOCKADDR_LL: usize = 20;
const ADDRESS_AT: usize = 12;
/// The length of a MAC address, which `lo` has too.
const MAC_LEN: usize = 6;
/// What a VLAN tag adds to the longest frame.
const VLAN_TAG: usize = 4;

pub const SOL_PACKET: u32 = 263;
const PACKET_ADD_MEMBERSHIP: u32 = 1;
const PACKET_DROP_MEMBERSHIP: u32 = 2;
const PACKET_RX_RING: u32 = 5;
const PACKET_STATISTICS: u32 = 6;
const PACKET_AUXDATA: u32 = 8;
const PACKET_VERSION: u32 = 10;
pub const PACKET_HDRLEN: u32 = 11;
const PACKET_RESERVE: u32 = 12;
const PACKET_VNET_HDR: u32 = 15;
const PACKET_TIMESTAMP: u32 = 17;
const PACKET_FANOUT: u32 = 18;
const PACKET_ROLLOVER_STATS: u32 = 21;
const PACKET_IGNORE_OUTGOING: u32 = 23;
const PACKET_VNET_HDR_SZ: u32 = 24;
/// The length of a virtio header with its count of buffers, which is zero
/// here.
const VNET_LEN_MERGEABLE: usize = vnet::LEN + 2;

const PACKET_MR_MULTICAST: u16 = 0;
const PACKET_MR_PROMISC: u16 = 1;
const PACKET_MR_ALLMULTI: u16 = 2;
const PACKET_MR_UNICAST: u16 = 3;
/// `sizeof(struct packet_mreq)`, and of the `packet_mreq_max` of kernels
/// with longer addresses.
const MREQ: usize = 16;
const MREQ_MAX: usize = 40;

/// `TP_STATUS_*` of `struct tpacket_auxdata`.
const STATUS_USER: u32 = 1 << 0;
const STATUS_CSUM_NOT_READY: u32 = 1 << 3;
const STATUS_CSUM_VALID: u32 = 1 << 7;
/// The tag and its protocol are there.
const STATUS_VLAN_VALID: u32 = 1 << 4 | 1 << 6;
/// The time is the software's, for who asked for that.
const STATUS_TIME_SOFTWARE: u32 = 1 << 29;

/// Where a socket is bound and what it takes there.
#[derive(Clone)]
struct Hook {
    socket: Arc<PacketSocket>,
    /// The protocol in host order; zero takes nothing.
    protocol: u16,
    /// The interface, or zero for all.
    ifindex: u32,
    /// Cleared while the interface is down.
    running: bool,
    /// `PACKET_IGNORE_OUTGOING`.
    ignore_outgoing: bool,
    filter: Filter,
}

impl Hook {
    fn active(&self) -> bool {
        self.running && self.protocol != 0
    }

    /// Whether the socket takes frames of `protocol` that go in `direction`
    /// on interface `index`.
    fn takes(&self, index: u32, protocol: u16, direction: Direction) -> bool {
        if !self.active() || (self.ifindex != 0 && self.ifindex != index) {
            return false;
        }
        match direction {
            Direction::Outgoing => self.protocol == EVERY_PROTOCOL && !self.ignore_outgoing,
            _ => self.protocol == EVERY_PROTOCOL || self.protocol == protocol,
        }
    }
}

/// The hook of every open socket of a network namespace.
#[derive(Default)]
pub struct Hooks {
    /// By the inode numbers of the sockets.
    published: Published<Arc<Vec<Hook>>>,
    /// How many of them are active.
    active: AtomicUsize,
}

impl Hooks {
    /// Changes a copy of the list, which has room for one more, and publishes
    /// that. `ENOMEM` if there is no memory for it.
    fn change<T>(&self, change: impl FnOnce(&mut Vec<Hook>) -> T) -> Result<T, Errno> {
        self.replace(|count| asked::room(count + 1), change)
    }

    /// The same for what cannot fail and makes the list no longer.
    fn change_anyway<T>(&self, change: impl FnOnce(&mut Vec<Hook>) -> T) -> T {
        let room = |count| Ok::<_, Infallible>(Vec::with_capacity(count));
        let Ok(result) = self.replace(room, change);
        result
    }

    /// Lets go of all sockets at once, none of which gets a frame any more.
    #[cfg(feature = "ktest")]
    pub fn clear(&self) {
        self.change_anyway(Vec::clear);
    }

    fn replace<T, E>(
        &self,
        room: impl FnOnce(usize) -> Result<Vec<Hook>, E>,
        change: impl FnOnce(&mut Vec<Hook>) -> T,
    ) -> Result<T, E> {
        let mut published = self.published.lock();
        let old = published.current();
        let old: &[Hook] = old.map_or(&[], |hooks| hooks);
        let mut hooks = room(old.len())?;
        hooks.extend_from_slice(old);
        let result = change(&mut hooks);
        let active = hooks.iter().filter(|hook| hook.active()).count();
        published.publish(Arc::new(hooks));
        self.active.store(active, Ordering::Relaxed);
        Ok(result)
    }

    /// Whether a socket is bound that may take a frame.
    #[inline]
    pub fn watched(&self) -> bool {
        self.active.load(Ordering::Relaxed) != 0
    }
}

/// Every frame an interface receives or sends passes here, with its
/// Ethernet header, its packet and its mark, for packet sockets to see. It
/// runs on the packet path, in interrupt context, so it does not block.
#[inline]
pub fn tap(
    interface: &Interface,
    header: &Header,
    packet: &Packet,
    mark: u32,
    direction: Direction,
) {
    if interface.net.packets.watched() {
        deliver(interface, header, packet, mark, direction, None);
    }
}

/// `tap` for a frame that leaves. If `sender` made it, that does not see it
/// itself.
#[inline]
pub fn tap_from(sender: Option<&PacketSocket>, interface: &Interface, frame: &super::Frame) {
    if interface.net.packets.watched() {
        let (header, packet, mark) = (&frame.header, &frame.packet, frame.mark());
        deliver(interface, header, packet, mark, Direction::Outgoing, sender);
    }
}

#[cold]
fn deliver(
    interface: &Interface,
    header: &Header,
    packet: &Packet,
    mark: u32,
    direction: Direction,
    sender: Option<&PacketSocket>,
) {
    let Some(hooks) = interface.net.packets.published.get() else {
        return;
    };
    let protocol = protocol_of(header, packet);
    // As from Linux, a tag is beside the frame, not in it.
    let mut link_header = [0u8; ethernet::HEADER];
    Header {
        tag: None,
        ..*header
    }
    .emit(&mut link_header);
    for hook in hooks.iter() {
        let socket = &hook.socket;
        if !hook.takes(interface.index, protocol, direction)
            || sender.is_some_and(|sender| core::ptr::eq(sender, &**socket))
        {
            continue;
        }
        let offset = match socket.raw {
            true => interface.kind.header_len(),
            false => 0,
        };
        let seen = Seen {
            view: View::new(&link_header[..offset], packet),
            protocol,
            kind: direction as u8,
            ifindex: interface.index,
            tag: header.tag,
        };
        let keep = hook.filter.keep(&seen);
        if keep == 0 {
            continue;
        }
        let arrival = Arrival {
            data: seen.view.slice(0..keep),
            length: seen.view.len(),
            link: offset,
            from: address(protocol, Some(interface), direction as u8, header.src),
            checksum: checksum_status(interface, packet, direction),
            tag: header.tag,
        };
        socket.queue(&arrival, |at, want_vnet| {
            // Describing offload can change the partial checksum in the
            // packet. Only the copy for this reader may change.
            let (vnet, data) = if want_vnet {
                let mut copy = packet.clone();
                let header = vnet::Header::describe(offset, &mut copy).unwrap_or_default();
                (header, View::new(&link_header[..offset], &copy).copy(keep))
            } else {
                (vnet::Header::default(), arrival.data.copy(keep))
            };
            Frame {
                at,
                vnet,
                data,
                length: arrival.length,
                from: arrival.from,
                checksum: arrival.checksum,
                network_offset: offset as u16,
                tag: arrival.tag,
                mark,
                priority: packet.transmit.priority,
                lost: 0,
            }
        });
    }
}

/// The protocol of a frame, as Linux's `eth_type_trans` tells it.
fn protocol_of(header: &Header, packet: &Packet) -> u16 {
    if header.ethertype >= ethertype::MIN {
        return header.ethertype;
    }
    match packet.front() {
        [0xff, 0xff, ..] => RAW_802_3,
        _ => LLC,
    }
}

/// What `tp_status` says of a packet's checksums.
fn checksum_status(interface: &Interface, packet: &Packet, direction: Direction) -> u32 {
    let received = direction != Direction::Outgoing && interface.kind != Kind::Loopback;
    match packet.checksum {
        Checksum::Missing => STATUS_CSUM_NOT_READY,
        Checksum::Valid if received => STATUS_CSUM_VALID,
        _ => 0,
    }
}

/// A `struct sockaddr_ll`: the MAC is `mac`, unless there is no interface
/// to have one.
fn address(protocol: u16, interface: Option<&Interface>, kind: u8, mac: Mac) -> [u8; SOCKADDR_LL] {
    let mut out = [0u8; SOCKADDR_LL];
    out[..2].copy_from_slice(&(AF_PACKET as u16).to_ne_bytes());
    out[2..4].copy_from_slice(&protocol.to_be_bytes());
    if let Some(interface) = interface {
        out[4..8].copy_from_slice(&(interface.index as i32).to_ne_bytes());
        out[8..10].copy_from_slice(&interface.hardware_type().to_ne_bytes());
        if interface.kind != Kind::Bare {
            out[11] = MAC_LEN as u8;
            out[ADDRESS_AT..ADDRESS_AT + MAC_LEN].copy_from_slice(&mac.0);
        }
    }
    out[10] = kind;
    out
}

/// A frame waiting to be read.
struct Frame {
    /// When it came, if the socket was to tell so.
    at: Option<Duration>,
    /// The offloads of the packet, for a socket that takes them.
    vnet: vnet::Header,
    data: Vec<u8>,
    /// The frame's length before the filter cut it.
    length: usize,
    from: [u8; SOCKADDR_LL],
    checksum: u32,
    /// Where the packet starts in `data`.
    network_offset: u16,
    tag: Option<Tag>,
    mark: u32,
    priority: u32,
    /// How many the socket had lost by then, if it was to tell so.
    lost: u32,
}

impl Frame {
    fn cost(&self) -> usize {
        self.data.len() + OVERHEAD
    }

    /// The frame's `struct tpacket_auxdata`.
    fn auxdata(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(20);
        let tagged = self.tag.map_or(0, |_| STATUS_VLAN_VALID);
        out.extend((STATUS_USER | self.checksum | tagged).to_ne_bytes());
        out.extend((self.length as u32).to_ne_bytes());
        out.extend((self.data.len() as u32).to_ne_bytes());
        out.extend(0u16.to_ne_bytes());
        out.extend(self.network_offset.to_ne_bytes());
        let (control, protocol) = self.tag.map_or((0, 0), |tag| (tag.control, tag.protocol));
        out.extend(control.to_ne_bytes());
        out.extend(protocol.to_ne_bytes());
        out
    }
}

/// One `PACKET_ADD_MEMBERSHIP`, and how often it was asked for.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Member {
    ifindex: u32,
    kind: u16,
    /// The address and its length, which `PACKET_MR_PROMISC` and
    /// `PACKET_MR_ALLMULTI` only compare.
    len: u16,
    mac: Mac,
}

impl Member {
    /// What the link is asked for while this membership is held.
    fn membership(&self) -> Option<Membership> {
        match self.kind {
            PACKET_MR_PROMISC => Some(Membership::Promiscuous),
            PACKET_MR_ALLMULTI => Some(Membership::AllMulticast),
            PACKET_MR_MULTICAST => Some(Membership::Multicast(self.mac)),
            PACKET_MR_UNICAST => Some(Membership::Unicast),
            _ => None,
        }
    }

    fn ask(&self, net: &Net, more: bool) -> Result<(), Errno> {
        match self.membership() {
            Some(membership) => net.change(|draft| draft.ask(self.ifindex, membership, more)),
            None => Ok(()),
        }
    }
}

#[derive(Default)]
struct State {
    frames: VecDeque<Arc<Frame>>,
    last: Last,
    bytes: usize,
    /// `PACKET_STATISTICS`: the frames queued and dropped since last read.
    queued: u32,
    dropped: u32,
    /// The frames dropped since the socket is there.
    lost: u32,
    auxdata: bool,
    /// `PACKET_VERSION`, the layout of the statistics and of a ring.
    version: Version,
    /// `PACKET_RESERVE` and `PACKET_TIMESTAMP`, for a ring.
    reserve: u32,
    times: u32,
    /// Where the frames go instead of `frames`.
    ring: Option<Ring>,
    /// How often that had no block for the kernel, since last read.
    freezes: u32,
    /// `PACKET_VNET_HDR_SZ`: the length of the virtio header before each
    /// frame, zero for none.
    vnet: usize,
    settings: Settings,
    error: Option<Errno>,
}

impl State {
    /// Counts a frame that there was no room for.
    fn lose(&mut self) {
        self.dropped = self.dropped.saturating_add(1);
        self.lost = self.lost.wrapping_add(1);
    }

    /// Puts `frame` in the ring, if there is one. True if the program has
    /// something new to read there.
    fn fill(&mut self, frame: &Arrival, arm: impl Fn(time::Instant) -> TimerKey) -> bool {
        let Some(ring) = &mut self.ring else {
            return false;
        };
        let status = match stamp::is_of_software(self.times) {
            true => STATUS_TIME_SOFTWARE,
            false => 0,
        };
        let outcome = ring.put(frame, time::realtime(), status, self.dropped > 0, arm);
        self.freezes = self.freezes.saturating_add(outcome.is_frozen.into());
        match outcome.is_kept {
            true => self.queued = self.queued.saturating_add(1),
            false => self.lose(),
        }
        outcome.is_ready
    }
}

pub struct PacketSocket {
    net: NetNs,
    /// The effective user that made it.
    uid: u32,
    /// `SOCK_RAW`: frames come and go with their link header.
    raw: bool,
    state: IrqSpinLock<State>,
    /// What the socket asked its links to receive, until it closes.
    members: Mutex<Vec<(Member, u32)>>,
    head: Arc<Head>,
    inode: OwnedInode,
    buffer: SendBuffer,
}

/// What tells of a packet socket to who lists them.
pub struct Shown {
    pub kind: u32,
    pub protocol: u16,
    /// The interface it is bound to, zero for all.
    pub index: u32,
    pub running: bool,
    pub uid: u32,
    pub ino: u64,
    pub queued: usize,
    /// `SO_RCVBUF` and `SO_SNDBUF`.
    pub buffers: (usize, usize),
    pub drops: u32,
    /// `PACKET_VERSION`, `PACKET_RESERVE` and `PACKET_TIMESTAMP`.
    pub version: Version,
    pub reserve: u32,
    pub times: u32,
    pub ring: Option<Layout>,
}

/// Goes through the packet sockets of `net`, from that with the inode number
/// `next` or the first after it, until `visit` is false for one, at which
/// `next` stays. True at the end.
pub fn visit(net: &Net, next: &mut u64, mut visit: impl FnMut(Shown) -> bool) -> bool {
    let Some(hooks) = net.packets.published.get() else {
        return true;
    };
    let first = hooks.partition_point(|hook| hook.socket.inode.ino < *next);
    for hook in &hooks[first..] {
        *next = hook.socket.inode.ino;
        let state = hook.socket.state.lock();
        let shown = Shown {
            kind: hook.socket.kind(),
            protocol: hook.protocol,
            index: hook.ifindex,
            running: hook.running,
            uid: hook.socket.uid,
            ino: hook.socket.inode.ino,
            queued: state.bytes,
            buffers: (state.settings.receive_buffer, state.settings.send_buffer),
            drops: state.lost,
            version: state.version,
            reserve: state.reserve,
            times: state.times,
            ring: state.ring.as_ref().map(|ring| *ring.layout()),
        };
        drop(state);
        if !visit(shown) {
            return false;
        }
        *next += 1;
    }
    true
}

/// `/proc/net/packet`
pub fn proc(net: &Net, names: &UserNs, piece: &mut Piece) {
    if piece.is_first() {
        let header = "sk       RefCnt Type Proto  Iface R Rmem   User   Inode\n";
        piece.lines.push(header);
    }
    let mut next = piece.from();
    visit(net, &mut next, |shown| {
        if !piece.takes(shown.ino) {
            return false;
        }
        let _ = writeln!(
            piece.lines,
            "{:016} {:<6} {:<4} {:04x}   {:<5} {} {:<6} {:<6} {:<6}",
            0,
            3,
            shown.kind,
            shown.protocol,
            shown.index,
            u32::from(shown.running),
            shown.queued,
            names.shown_uid(shown.uid),
            shown.ino,
        );
        true
    });
}

impl PacketSocket {
    /// A socket of `kind` for `protocol`, in host order, on every
    /// interface of the caller's network namespace.
    pub fn new(kind: u32, protocol: u16) -> Result<Arc<PacketSocket>, Errno> {
        let net = Net::current();
        net.require(Capability::NetRaw)?;
        let raw = match kind {
            SOCK_RAW => true,
            SOCK_DGRAM => false,
            _ => return Err(Errno::ESOCKTNOSUPPORT),
        };
        Self::opened(raw, protocol, cred().euid, net)
    }

    /// One of the user `uid`, with the headers of frames if it is `raw`.
    pub fn opened(raw: bool, protocol: u16, uid: u32, net: NetNs) -> Result<Arc<Self>, Errno> {
        let head = Arc::new(Head::new());
        let socket = Arc::new(PacketSocket {
            net,
            uid,
            raw,
            state: IrqSpinLock::new(State::default()),
            members: Mutex::new(Vec::new()),
            inode: socket_inode(c"PACKET"),
            buffer: SendBuffer::new(&head),
            head,
        });
        let hook = Hook {
            socket: socket.clone(),
            protocol,
            ifindex: 0,
            running: true,
            ignore_outgoing: false,
            filter: Filter::default(),
        };
        socket.net.packets.change(|hooks| {
            let number = socket.inode.ino;
            let at = hooks.partition_point(|other| other.socket.inode.ino < number);
            hooks.insert(at, hook);
        })?;
        Ok(socket)
    }

    fn is(&self, hook: &Hook) -> bool {
        core::ptr::eq(&*hook.socket, self)
    }

    /// Waits until the send buffer has room for one more frame.
    fn wait_for_room(&self, nonblocking: bool) -> Result<(), Errno> {
        let has_room = || self.buffer.has_room(self.settings().send_buffer);
        let ready = || self.state.lock().error.is_some() || has_room();
        let timeout = || self.settings().send_timeout;
        let wait = || match self.take_error() {
            Some(error) => Err(error),
            None => Ok(has_room()),
        };
        self.buffer.send(nonblocking, timeout, ready, wait)
    }

    /// The socket's hook; `None` once it is closed.
    fn hook(&self) -> Option<Hook> {
        let hooks = self.net.packets.published.get()?;
        hooks.iter().find(|hook| self.is(hook)).cloned()
    }

    fn change_hook<T>(
        &self,
        change: impl FnOnce(&mut Hook) -> Result<T, Errno>,
    ) -> Result<T, Errno> {
        self.net.packets.change(|hooks| {
            let hook = hooks.iter_mut().find(|hook| self.is(hook));
            change(hook.ok_or(Errno::EBADF)?)
        })?
    }

    /// Takes the socket off every interface and gives back what it asked
    /// them for.
    pub fn close(&self) {
        let hooks = &self.net.packets;
        hooks.change_anyway(|hooks| hooks.retain(|hook| !self.is(hook)));
        for (member, _) in core::mem::take(&mut *self.members.lock()) {
            let _ = member.ask(&self.net, false);
        }
        // Freed without the lock.
        let ring = self.state.lock().ring.take();
        drop(ring);
    }

    /// Takes what came: `arrival` into the ring, or what `frame` makes of it
    /// into the queue.
    fn queue(
        self: &Arc<Self>,
        arrival: &Arrival,
        frame: impl FnOnce(Option<Duration>, bool) -> Frame,
    ) {
        let (at, vnet, lost) = {
            let mut state = self.state.lock();
            if state.ring.is_some() {
                let is_ready = state.fill(arrival, |due| timer::arm(due, self.clone()));
                drop(state);
                if is_ready {
                    self.head.notify(READABLE);
                }
                return;
            }
            if state.bytes >= state.settings.receive_buffer {
                state.lose();
                return;
            }
            let tells = state.settings.extra.is_on(SocketOption::SO_RXQ_OVFL);
            let lost = if tells { state.lost } else { 0 };
            (state.settings.stamps.now(), state.vnet > 0, lost)
        };
        // Copied outside the lock; CPUs that pass the check at once may
        // each queue a frame past the limit.
        let frame = Arc::new(Frame {
            lost,
            ..frame(at, vnet)
        });
        {
            let mut state = self.state.lock();
            state.queued = state.queued.saturating_add(1);
            state.bytes += frame.cost();
            state.frames.push_back(frame);
        }
        self.head.notify(READABLE);
    }

    /// `PACKET_RX_RING`: gives the socket the ring of the `request`, or takes
    /// away what it has. A ring that is mapped stays.
    fn set_ring(&self, request: &[u8]) -> Result<(), Errno> {
        let layout = {
            let state = self.state.lock();
            if state.vnet > 0 {
                return Err(Errno::EINVAL);
            }
            let layout = Layout::parse(state.version, state.reserve, request);
            match &state.ring {
                Some(ring) if ring.area().is_mapped() => return Err(Errno::EBUSY),
                Some(_) if !matches!(layout, Ok(Layout { blocks: 0, .. })) => {
                    return Err(Errno::EBUSY);
                }
                _ => layout?,
            }
        };
        let mut ring = match layout.blocks {
            0 => None,
            _ => Some(Ring::new(layout)?),
        };
        let mut frames = VecDeque::new();
        {
            let mut state = self.state.lock();
            let is_mapped = state
                .ring
                .as_ref()
                .is_some_and(|own| own.area().is_mapped());
            if is_mapped || (ring.is_some() && state.ring.is_some()) {
                return Err(Errno::EBUSY);
            }
            if let Some(ring) = &mut ring {
                // Another thread may have changed what the layout is made
                // after, but not how much memory the request asks for.
                if state.vnet > 0 {
                    return Err(Errno::EINVAL);
                }
                ring.lay_out(Layout::parse(state.version, state.reserve, request)?);
            }
            if ring.is_some() {
                core::mem::swap(&mut state.frames, &mut frames);
                state.bytes = 0;
            }
            core::mem::swap(&mut state.ring, &mut ring);
        }
        // What the socket had is freed here, without the lock.
        Ok(())
    }

    /// Runs `change` on what a ring is made after, which stays as it is while
    /// there is one.
    fn before_ring(&self, change: impl FnOnce(&mut State)) -> Result<(), Errno> {
        let mut state = self.state.lock();
        if state.ring.is_some() {
            return Err(Errno::EBUSY);
        }
        change(&mut state);
        Ok(())
    }

    fn fail(&self, error: Errno) {
        self.state.lock().error = Some(error);
        self.head.notify(PollEvents::ERR);
    }

    fn take(&self, peek: bool) -> Option<Result<Arc<Frame>, Errno>> {
        let mut state = self.state.lock();
        if let Some(error) = state.error.take() {
            return Some(Err(error));
        }
        if peek {
            return state.frames.front().cloned().map(Ok);
        }
        let frame = state.frames.pop_front()?;
        state.bytes -= frame.cost();
        Some(Ok(frame))
    }

    fn membership(&self, value: &[u8], add: bool) -> Result<(), Errno> {
        if value.len() < MREQ {
            return Err(Errno::EINVAL);
        }
        let value = &value[..value.len().min(MREQ_MAX)];
        let half = |at: usize| u16::from_ne_bytes([value[at], value[at + 1]]);
        let (kind, len) = (half(4), half(6));
        if value.len() < usize::from(len) + 8 {
            return Err(Errno::EINVAL);
        }
        let mut mac = [0u8; MAC_LEN];
        let used = usize::from(len).min(MAC_LEN);
        mac[..used].copy_from_slice(&value[8..8 + used]);
        let member = Member {
            ifindex: u32::from_ne_bytes(value[..4].try_into().expect("4 bytes")),
            kind,
            len,
            mac: Mac(mac),
        };
        let mut members = self.members.lock();
        let held = members.iter().position(|(held, _)| *held == member);
        match (add, held) {
            (true, Some(at)) => {
                members[at].1 = members[at].1.checked_add(1).ok_or(Errno::EOVERFLOW)?;
            }
            (true, None) => {
                let config = self.net.config();
                config.link(member.ifindex).ok_or(Errno::ENODEV)?;
                let len = usize::from(len);
                let addressed = matches!(kind, PACKET_MR_MULTICAST | PACKET_MR_UNICAST);
                if len > MAC_LEN || (addressed && len != MAC_LEN) {
                    return Err(Errno::EINVAL);
                }
                member.ask(&self.net, true)?;
                members.push((member, 1));
            }
            (false, Some(at)) if members[at].1 > 1 => members[at].1 -= 1,
            (false, Some(at)) => {
                members.remove(at);
                member.ask(&self.net, false)?;
            }
            // Linux does not say that there was nothing to drop.
            (false, None) => {}
        }
        Ok(())
    }
}

/// The timer of an open block of its ring.
impl Expiry for PacketSocket {
    fn expire(self: Arc<Self>, key: TimerKey) {
        // Nothing of a socket that closes meanwhile goes in an interrupt.
        let own = DropInTask::from(self);
        let is_ready = {
            let state = &mut *own.state.lock();
            let is_losing = state.dropped > 0;
            let ring = state.ring.as_mut();
            ring.is_some_and(|ring| ring.expire(key, is_losing))
        };
        if is_ready {
            own.head.notify(READABLE);
        }
    }
}

/// The ring of the socket that `file` is, for a mapping of `len` bytes at
/// `offset`, which has to be all of it; `None` if it is no packet socket.
pub fn map(file: &OpenFile, offset: u64, len: usize) -> Result<Option<Arc<KernelPages>>, Errno> {
    let Some(socket) = file.ops_as::<PacketSocket>() else {
        return Ok(None);
    };
    let state = socket.state.lock();
    let ring = state.ring.as_ref().ok_or(Errno::EINVAL)?;
    let pages = ring.area().pages();
    if offset != 0 || len.div_ceil(PAGE_SIZE) != pages.len() {
        return Err(Errno::EINVAL);
    }
    Ok(Some(pages.clone()))
}

/// Takes sockets off a link that went down, which tells them, and puts them
/// back on one that came up. It runs under the configuration's writer lock.
pub(super) fn links_changed(net: &Net, config: &Config, changes: &LinkedList<Change>) {
    let published = &net.packets.published;
    if published.get().is_none_or(|hooks| hooks.is_empty()) {
        return;
    }
    let links = changes.iter().filter_map(|change| match change {
        Change::Link(index) => Some(*index),
        Change::Closed(link) | Change::DelLink(link) => Some(link.index()),
        _ => None,
    });
    // There may be as many of them as sockets.
    let mut links: Vec<u32> = links.collect();
    sort_by_key(&mut links, |index| *index);
    let changed = |hook: &Hook| {
        if links.binary_search(&hook.ifindex).is_err() {
            return false;
        }
        match config.link(hook.ifindex).is_some_and(Link::is_up) {
            true => !hook.running && hook.protocol != 0,
            false => hook.active(),
        }
    };
    if !published
        .get()
        .is_some_and(|hooks| hooks.iter().any(changed))
    {
        return;
    }
    let down = net.packets.change_anyway(|hooks| {
        let mut down = Vec::new();
        for hook in hooks.iter_mut().filter(|hook| changed(hook)) {
            hook.running = !hook.running;
            if !hook.running {
                down.push(hook.socket.clone());
            }
        }
        down
    });
    for socket in down {
        socket.fail(Errno::ENETDOWN);
    }
}

impl LinkSocket for PacketSocket {
    fn net(&self) -> &Net {
        &self.net
    }

    fn domain(&self) -> u32 {
        AF_PACKET
    }

    fn kind(&self) -> u32 {
        if self.raw {
            SOCK_RAW
        } else {
            SOCK_DGRAM
        }
    }

    fn protocol(&self) -> u32 {
        0
    }

    fn settings(&self) -> Settings {
        self.state.lock().settings
    }

    fn set_settings(&self, change: &mut dyn FnMut(&mut Settings)) {
        let has_other_room = {
            let settings = &mut self.state.lock().settings;
            let before = settings.send_buffer;
            change(settings);
            settings.send_buffer != before
        };
        if has_other_room {
            self.head.notify(WRITABLE);
        }
    }

    fn take_error(&self) -> Option<Errno> {
        self.state.lock().error.take()
    }

    fn memory(&self) -> [u32; 9] {
        let sent = self.buffer.taken();
        let state = self.state.lock();
        let settings = &state.settings;
        let buffers = (settings.receive_buffer, settings.send_buffer);
        socket::memory(state.bytes, buffers, sent, state.lost)
    }

    fn filter(&self) -> Filter {
        self.hook().map_or_else(Filter::default, |hook| hook.filter)
    }

    fn change_filter(
        &self,
        change: &mut dyn FnMut(&mut Filter) -> Result<(), Errno>,
    ) -> Result<(), Errno> {
        self.change_hook(|hook| change(&mut hook.filter))
    }

    fn bind(&self, address: &[u8]) -> Result<(), Errno> {
        let half = |at: usize| [address[at], address[at + 1]];
        if address.len() < SOCKADDR_LL || u32::from(u16::from_ne_bytes(half(0))) != AF_PACKET {
            return Err(Errno::EINVAL);
        }
        let protocol = u16::from_be_bytes(half(2));
        let ifindex = u32::from_ne_bytes(address[4..8].try_into().expect("4 bytes"));
        let down = self.change_hook(|hook| {
            // Read under the hooks' lock: a link going down takes it after
            // it shows in the configuration, and finds this hook.
            let config = self.net.config();
            let up = match ifindex {
                0 => true,
                index => config.link(index).ok_or(Errno::ENODEV)?.is_up(),
            };
            let protocol = if protocol == 0 {
                hook.protocol
            } else {
                protocol
            };
            if (protocol, ifindex) == (hook.protocol, hook.ifindex) {
                return Ok(false);
            }
            hook.protocol = protocol;
            hook.ifindex = ifindex;
            hook.running = up;
            Ok(!up && protocol != 0)
        })?;
        if down {
            self.fail(Errno::ENETDOWN);
        }
        Ok(())
    }

    fn connect(&self, _address: &[u8]) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }

    fn local_address(&self) -> Vec<u8> {
        let (protocol, ifindex) = self
            .hook()
            .map_or((0, 0), |hook| (hook.protocol, hook.ifindex));
        let config = self.net.config();
        let Some(link) = config.link(ifindex) else {
            return address(protocol, None, 0, Mac::ZERO)[..ADDRESS_AT].to_vec();
        };
        let interface = &link.interface;
        address(protocol, Some(interface), 0, interface.mac)[..ADDRESS_AT + MAC_LEN].to_vec()
    }

    fn peer_address(&self) -> Result<Vec<u8>, Errno> {
        Err(Errno::EOPNOTSUPP)
    }

    fn send(
        &self,
        length: usize,
        read: &mut dyn FnMut() -> Result<Bytes, Errno>,
        to: Option<&[u8]>,
        wishes: Wishes,
        flags: u32,
    ) -> Result<(), Errno> {
        let (protocol, ifindex, dst) = match to {
            None => {
                let hook = self.hook().ok_or(Errno::EBADF)?;
                (hook.protocol, hook.ifindex, None)
            }
            Some(to) => {
                if to.len() < SOCKADDR_LL || to.len() < ADDRESS_AT + usize::from(to[11]) {
                    return Err(Errno::EINVAL);
                }
                (
                    u16::from_be_bytes([to[2], to[3]]),
                    u32::from_ne_bytes(to[4..8].try_into().expect("4 bytes")),
                    Some(Mac::from_slice(&to[ADDRESS_AT..])),
                )
            }
        };
        let config = self.net.config();
        let link = config.link(ifindex).ok_or(Errno::ENXIO)?;
        if !link.is_up() {
            return Err(Errno::ENETDOWN);
        }
        let (Settings { kept, extra, .. }, prefix) = {
            let state = self.state.lock();
            (state.settings, state.vnet)
        };
        if wishes.departure.is_some() && extra.departures.is_none() {
            return Err(Errno::EINVAL);
        }
        // No card here takes the checksum of a frame from its sender.
        if extra.is_on(SocketOption::SO_NOFCS) {
            return Err(Errno::EPROTONOSUPPORT);
        }
        let ethernet = link.interface.kind == Kind::Ethernet;
        let header_len = match self.raw {
            true => link.interface.kind.header_len(),
            false => 0,
        };
        // Of a whole header at least, or of something to put one before.
        let shortest = header_len.max(1);
        let longest = link.mtu + header_len;
        if (prefix == 0 && length > longest + VLAN_TAG)
            || length > 65_535 + header_len + VLAN_TAG + prefix
        {
            return Err(Errno::EMSGSIZE);
        }
        if let Some(error) = self.take_error() {
            return Err(error);
        }
        if !self.raw && dst.is_none() && ethernet {
            return Err(Errno::EINVAL);
        }
        let interface = &link.interface;
        let may_wait = interface.kind != Kind::Loopback || interface.traffic.active();
        if may_wait {
            self.wait_for_room(flags & MSG_DONTWAIT != 0)?;
        }
        let data = read()?;
        if data.len() < prefix + shortest {
            return Err(Errno::EINVAL);
        }
        let vnet = if prefix == 0 {
            None
        } else {
            Some(vnet::Header::parse(
                data[..vnet::LEN].try_into().map_err(|_| Errno::EINVAL)?,
            ))
        };
        let data = data.slice(prefix..data.len());
        if vnet.is_some_and(|v| usize::from(v.hdr_len) > data.len()) {
            return Err(Errno::EINVAL);
        }
        let (header, header_len) = if header_len > 0 {
            let header = Header::parse(&data).map_err(|_| Errno::EINVAL)?;
            (header, header.len())
        } else {
            let protocol = match (protocol, data[0] >> 4) {
                (0, 4) => ethertype::IPV4,
                (0, 6) => ethertype::IPV6,
                _ => protocol,
            };
            let dst = dst.unwrap_or(Mac::ZERO);
            (Header::new(dst, link.interface.mac, protocol), 0)
        };
        let mut packet = Packet::from_wire(data.slice(header_len..data.len()));
        if let Some(vnet) = vnet {
            vnet.apply(header_len, &mut packet)
                .map_err(|_| Errno::EINVAL)?;
        }
        let tag = match ethernet && header.tag.is_some() {
            true => VLAN_TAG,
            false => 0,
        };
        if packet.gso.is_none() && data.len() > longest + tag {
            return Err(Errno::EMSGSIZE);
        }
        if may_wait {
            packet.charge = Some(self.buffer.charge(charge::size_of(data.len())));
        }
        packet.transmit.rate = extra.rate;
        packet.transmit.departure = wishes.departure.unwrap_or(0);
        packet.transmit.priority = wishes.priority.unwrap_or(kept.priority);
        let mark = wishes.mark.unwrap_or(extra.mark);
        let mut frame = super::Frame::new(header, packet);
        frame.set_mark(mark, &self.net);
        link_layer::send_frame(&config, link, frame, self);
        Ok(())
    }

    fn recv(
        &self,
        max: usize,
        flags: u32,
        nonblocking: bool,
        sink: socket::Sink,
    ) -> Result<Received, Errno> {
        if flags & !(MSG_PEEK | MSG_DONTWAIT | MSG_TRUNC | MSG_ERRQUEUE) != 0 {
            return Err(Errno::EINVAL);
        }
        if flags & MSG_ERRQUEUE != 0 {
            return Err(Errno::EAGAIN);
        }
        let nonblocking = nonblocking || flags & MSG_DONTWAIT != 0;
        let timeout = self.settings().receive_timeout;
        let frame = socket::wait(&self.head, timeout, nonblocking, || {
            self.take(flags & MSG_PEEK != 0)
        })?;
        let (auxdata, Settings { stamps, extra, .. }, prefix) = {
            let mut state = self.state.lock();
            let settings = state.settings;
            settings.stamps.read(&mut state.last, frame.at);
            (state.auxdata, settings, state.vnet)
        };
        let copied = if prefix == 0 {
            sink(&frame.data[..frame.data.len().min(max)])?
        } else {
            if max < prefix {
                return Err(Errno::EINVAL);
            }
            let mut data = frame.vnet.emit().to_vec();
            data.resize(prefix, 0);
            data.extend_from_slice(&frame.data[..frame.data.len().min(max - prefix)]);
            sink(&data)?
        };
        let told = |option, value| extra.is_on(option).then_some(value);
        let told = socket::told(
            told(SocketOption::SO_RXQ_OVFL, frame.lost),
            told(SocketOption::SO_RCVMARK, frame.mark),
            told(SocketOption::SO_RCVPRIORITY, frame.priority),
        );
        let auxdata = auxdata.then(|| Control {
            level: SOL_PACKET,
            kind: PACKET_AUXDATA,
            data: frame.auxdata(),
        });
        Ok(Received {
            from: frame.from.to_vec(),
            copied,
            length: prefix + frame.data.len(),
            control: stamps
                .told(frame.at)
                .into_iter()
                .chain(stamps.software(frame.at))
                .chain(told)
                .chain(auxdata)
                .collect(),
        })
    }

    fn option(&self, level: u32, name: u32, room: usize) -> Result<(Vec<u8>, usize), Errno> {
        if level != SOL_PACKET {
            return Err(Errno::ENOPROTOOPT);
        }
        let value = match name {
            PACKET_STATISTICS => {
                let mut state = self.state.lock();
                let dropped = core::mem::take(&mut state.dropped);
                let seen = core::mem::take(&mut state.queued).saturating_add(dropped);
                let mut data = [seen.to_ne_bytes(), dropped.to_ne_bytes()].concat();
                if state.version == Version::Three {
                    let freezes = core::mem::take(&mut state.freezes);
                    data.extend(freezes.to_ne_bytes());
                }
                data
            }
            PACKET_VERSION => {
                let version = self.state.lock().version;
                version.number().to_ne_bytes().to_vec()
            }
            PACKET_RESERVE => self.state.lock().reserve.to_ne_bytes().to_vec(),
            PACKET_TIMESTAMP => self.state.lock().times.to_ne_bytes().to_vec(),
            PACKET_VNET_HDR => i32::from(self.state.lock().vnet != 0)
                .to_ne_bytes()
                .to_vec(),
            PACKET_VNET_HDR_SZ => (self.state.lock().vnet as i32).to_ne_bytes().to_vec(),
            // The socket is in no fanout group, so it has no statistics of one.
            PACKET_FANOUT => 0i32.to_ne_bytes().to_vec(),
            PACKET_ROLLOVER_STATS => return Err(Errno::EINVAL),
            PACKET_AUXDATA => i32::from(self.state.lock().auxdata).to_ne_bytes().to_vec(),
            PACKET_IGNORE_OUTGOING => {
                let ignore = self.hook().is_some_and(|hook| hook.ignore_outgoing);
                i32::from(ignore).to_ne_bytes().to_vec()
            }
            _ => return Err(Errno::ENOPROTOOPT),
        };
        let length = value.len().min(room);
        Ok((value, length))
    }

    fn set_option(&self, level: u32, name: u32, value: &[u8]) -> Result<(), Errno> {
        if level != SOL_PACKET {
            return Err(Errno::ENOPROTOOPT);
        }
        match name {
            PACKET_ADD_MEMBERSHIP => self.membership(value, true),
            PACKET_DROP_MEMBERSHIP => self.membership(value, false),
            PACKET_VERSION => {
                let version = Version::of(whole_int(value)?).ok_or(Errno::EINVAL)?;
                self.before_ring(|state| state.version = version)
            }
            PACKET_RESERVE => {
                let reserve = u32::try_from(whole_int(value)?).map_err(|_| Errno::EINVAL)?;
                self.before_ring(|state| state.reserve = reserve)
            }
            PACKET_TIMESTAMP => {
                let times = whole_int(value)? as u32;
                self.state.lock().times = times;
                Ok(())
            }
            PACKET_RX_RING => self.set_ring(value),
            PACKET_VNET_HDR | PACKET_VNET_HDR_SZ => {
                if !self.raw {
                    return Err(Errno::EINVAL);
                }
                let size = socket::read_int(value)?;
                let size = match (name, size) {
                    (_, 0) => 0,
                    (PACKET_VNET_HDR, _) => vnet::LEN,
                    (_, size) => match usize::try_from(size) {
                        Ok(size @ (vnet::LEN | VNET_LEN_MERGEABLE)) => size,
                        _ => return Err(Errno::EINVAL),
                    },
                };
                self.before_ring(|state| state.vnet = size)
            }
            PACKET_AUXDATA => {
                let on = socket::read_int(value)? != 0;
                self.state.lock().auxdata = on;
                Ok(())
            }
            PACKET_IGNORE_OUTGOING => {
                let ignore = match (value.len(), socket::read_int(value)?) {
                    (4, 0) => false,
                    (4, 1) => true,
                    _ => return Err(Errno::EINVAL),
                };
                self.change_hook(|hook| {
                    hook.ignore_outgoing = ignore;
                    Ok(())
                })
            }
            _ => Err(Errno::ENOPROTOOPT),
        }
    }
}

/// The integer that is all of `value`.
fn whole_int(value: &[u8]) -> Result<i32, Errno> {
    let value = value.try_into().map_err(|_| Errno::EINVAL)?;
    Ok(i32::from_ne_bytes(value))
}

impl FileOps for PacketSocket {
    fn read(&self, file: &OpenFile, buf: &mut [u8]) -> vfs::Result<usize> {
        let room = buf.len();
        let received = self.recv(room, 0, file.nonblocking(), &mut |bytes| {
            buf[..bytes.len()].copy_from_slice(bytes);
            Ok(bytes.len())
        })?;
        Ok(received.copied)
    }

    fn write(&self, file: &OpenFile, buf: &[u8]) -> vfs::Result<usize> {
        let flags = match file.nonblocking() {
            true => MSG_DONTWAIT,
            false => 0,
        };
        let mut read = || Ok(Bytes::copy_from(buf));
        self.send(buf.len(), &mut read, None, Wishes::default(), flags)?;
        Ok(buf.len())
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        let state = self.state.lock();
        let mut ready = PollEvents(0);
        if self.buffer.is_half_free(state.settings.send_buffer) {
            ready = ready | WRITABLE;
        }
        if !state.frames.is_empty() || state.ring.as_ref().is_some_and(Ring::is_ready) {
            ready = ready | READABLE;
        }
        if state.error.is_some() {
            ready = ready | PollEvents::ERR;
            if state
                .settings
                .extra
                .is_on(SocketOption::SO_SELECT_ERR_QUEUE)
            {
                ready = ready | PollEvents::PRI;
            }
        }
        ready
    }

    fn ioctl(&self, _file: &OpenFile, cmd: u32, arg: u64) -> vfs::Result<u64> {
        if stamp::is_ioctl(cmd) {
            let at = {
                let state = &mut *self.state.lock();
                state.settings.stamps.last(&mut state.last)
            };
            return stamp::ioctl(cmd, arg, at);
        }
        let value = match Ioctl(cmd) {
            Ioctl::FIONREAD => {
                let state = self.state.lock();
                state.frames.front().map_or(0, |frame| frame.data.len())
            }
            Ioctl::TIOCOUTQ => self.buffer.taken(),
            _ => return ioctl::ioctl(&self.net, cmd, arg, ioctl::Scope::Inet),
        };
        uaccess::write(arg, &(value as i32))?;
        Ok(0)
    }

    fn poll_head(&self) -> Option<Arc<dyn PollHead>> {
        Some(self.head.clone())
    }

    fn release(&self, _file: &OpenFile) {
        self.close();
    }

    fn name(&self) -> Vec<u8> {
        format!("socket:[{}]", self.inode.ino).into_bytes()
    }

    fn owned(&self) -> Option<&OwnedInode> {
        Some(&self.inode)
    }
}
