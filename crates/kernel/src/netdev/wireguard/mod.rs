//! WireGuard interfaces: what one sends goes sealed over UDP to the peer
//! that the destination belongs to, and what a peer sends arrives on it.
//!
//! The protocol is the `wireguard` crate's. Here is what the kernel adds: the
//! [`Peer`]s with their queues and timers, the threads that seal, open and
//! shake hands ([`workers`]), what each [`User`] may take of the machine, the
//! sockets, and the settings that programs make through generic netlink
//! ([`settings`]).
//!
//! Whoever is root in a user namespace of their own can have such interfaces,
//! with as many peers and keys as they like and a flood of whatever they
//! send. Nobody else may feel that. So what is done for all peers happens in
//! steps, nothing but the settings of the same interface waits for those, and
//! what a program can have any number of fails with `ENOMEM` when there is no
//! memory left.
//!
//! The sockets are in the network namespace that the interface was made in
//! and stay there when it moves. So a namespace can have such an interface
//! and nothing else, and reach others through it alone.

mod crypt;
mod forget;
mod handshake;
mod index;
mod line;
pub mod peer;
pub mod record;
pub mod settings;
mod user;
mod workers;

use alloc::{
    collections::BTreeMap,
    sync::{Arc, Weak},
};
use core::{
    iter,
    net::{IpAddr, SocketAddr},
    ops::{Bound, RangeInclusive},
    sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering},
};

use abi::Errno;
use buffer::Bytes;
use net::{charge::Charge, gso, ip, Packet, Payload};
use spin::Once;
use wireguard::{
    allowed::Table, cookie::Checker, handshake::Identity, inner, message::Kind as Type, PublicKey,
};

pub use self::forget::forget_keys;
#[cfg(feature = "ktest")]
pub use self::forget::test_go_on;
use self::{
    crypt::{Batch, ToOpen},
    handshake::Message,
    index::{Entry, Indexes},
    peer::{Endpoint, Peer},
    settings::Settings,
    user::User,
    workers::Seats,
};
use super::{ethernet, Count, Device, Frame, Interface, Kind, Offloads, Port, What};
use crate::{
    inet::{
        self, icmp,
        udp::{
            self,
            tunnel::{Socket, Tunnel},
        },
        Family, Queue,
    },
    irq,
    namespace::Net,
    sync::{IrqSpinLock, Mutex, Published, RwLock},
};

/// An Ethernet card's MTU less what is around a packet: the outer headers,
/// that of the message and its tag.
pub const MTU: usize = 1420;
/// Linux's, the largest multiple of 16 that an `int` holds, less the same.
const MAX_MTU: usize = (i32::MAX as usize & !15) - 80;
/// How often a port that is free over IPv4 is looked for that is so over
/// IPv6 too.
const TRIES: usize = 100;
/// The part of the interrupt stack that telling a sender of an error needs.
const ROOM: usize = 20 << 10;

/// The sockets, which are open while the interface is up.
#[derive(Default)]
struct Sockets {
    v4: Option<Arc<Socket>>,
    v6: Option<Arc<Socket>>,
    /// Their port, or the one they are to have, or zero for any.
    port: u16,
    up: bool,
    /// How often the interface went down.
    downs: u64,
    /// The namespace they were in is gone.
    ended: bool,
}

impl Sockets {
    /// Closes them. The port is free at once, whoever is still sending.
    fn close(&mut self) {
        let open = [self.v4.take(), self.v6.take()];
        open.iter().flatten().for_each(|socket| socket.close());
    }
}

pub struct Wireguard {
    me: Weak<Wireguard>,
    port: Once<Weak<Port>>,
    /// Where it was made, and has its sockets.
    origin: Net,
    /// Who takes what it takes of the machine, and its places at the workers.
    user: Arc<User>,
    seats: Seats,
    /// Taken before every other lock here.
    settings: Mutex<Settings>,
    /// The peers are to follow what became of the interface, but somebody had
    /// the settings, who has to see to it afterwards.
    missed: AtomicBool,
    /// The interface is gone.
    ended: AtomicBool,
    identity: RwLock<Option<Identity>>,
    checker: Mutex<Option<Checker>>,
    peers: IrqSpinLock<BTreeMap<PublicKey, Arc<Peer>>>,
    /// The peer that each address belongs to.
    table: Published<Table<Arc<Peer>>>,
    indexes: Indexes,
    sockets: IrqSpinLock<Sockets>,
    mark: AtomicU32,
    mtu: AtomicUsize,
    /// The last field: it is among [`DEVICES`] until its keys are wiped.
    _number: Number,
}

/// The interfaces there are, for a namespace that ends to find those that
/// were made in it: by its inode and a number of their own.
static DEVICES: IrqSpinLock<BTreeMap<(u64, u64), Weak<Wireguard>>> =
    IrqSpinLock::new(BTreeMap::new());

/// A new one, which has its sockets in `origin`, in no namespace yet.
/// `ENOMEM` without memory for it or for the threads that it needs.
pub fn port(origin: &Net) -> Result<Arc<Port>, Errno> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    workers::start()?;
    let user = User::behind(&origin.origin.owner);
    let seats = Seats::new(&user.turn);
    let number = (origin.origin.inode, NEXT.fetch_add(1, Ordering::Relaxed));
    let device = Arc::new_cyclic(|me| Wireguard {
        me: me.clone(),
        port: Once::new(),
        origin: origin.clone(),
        user,
        seats,
        settings: Mutex::default(),
        missed: AtomicBool::new(false),
        ended: AtomicBool::new(false),
        identity: RwLock::new(None),
        checker: Mutex::new(None),
        peers: IrqSpinLock::default(),
        table: Published::new(),
        indexes: Indexes::default(),
        sockets: IrqSpinLock::default(),
        mark: AtomicU32::new(0),
        mtu: AtomicUsize::new(MTU),
        _number: Number(number),
    });
    DEVICES.lock().insert(number, Arc::downgrade(&device));
    let port = Port::new(Kind::Bare, MAX_MTU, Some(device.clone()));
    port.set_carrier(true);
    device.port.call_once(|| Arc::downgrade(&port));
    Ok(port)
}

/// The device of `port`, if it is one.
pub fn of(port: &Port) -> Option<&Wireguard> {
    match port.what() {
        What::Wireguard(device) => Some(device),
        _ => None,
    }
}

/// `net` ended: interfaces that were made there and are elsewhere have no
/// way out any more.
pub fn end(net: &Net) {
    let here = (net.origin.inode, 0)..=(net.origin.inode, u64::MAX);
    devices_in(here).for_each(|device| {
        {
            let mut sockets = device.sockets.lock();
            sockets.ended = true;
            sockets.close();
        }
        if let Some(port) = device.port() {
            port.set_carrier(false);
        }
    });
}

/// Every interface there is, one after the other.
fn each_device() -> impl Iterator<Item = Arc<Wireguard>> {
    devices_in((0, 0)..=(u64::MAX, u64::MAX))
}

/// The interfaces whose numbers are in `range`. None is locked meanwhile.
fn devices_in(range: RangeInclusive<(u64, u64)>) -> impl Iterator<Item = Arc<Wireguard>> {
    let (mut from, to) = (Bound::Included(*range.start()), *range.end());
    let next = move || {
        let devices = DEVICES.lock();
        let (number, device) = devices.range((from, Bound::Included(to))).next()?;
        from = Bound::Excluded(*number);
        Some(device.upgrade())
    };
    iter::from_fn(next).flatten()
}

/// How many packets their peers seal, open or are about to send or hand up, and
/// how many of these have something else to do.
pub fn under_way() -> usize {
    let of_one = |device: Arc<Wireguard>| device.sum_of_peers(|peer| peer.under_way());
    each_device().map(of_one).sum()
}

/// Has the peers go on with the keys that were left to the next kernel, which
/// does not start.
pub fn stay() {
    each_device().for_each(|device| {
        device.sum_of_peers(|peer| {
            peer.stay();
            0
        });
    });
}

/// The place of a device among [`DEVICES`].
struct Number((u64, u64));

impl Drop for Number {
    fn drop(&mut self) {
        let _ = DEVICES.lock().remove(&self.0);
    }
}

impl Wireguard {
    fn port(&self) -> Option<Arc<Port>> {
        self.port.get()?.upgrade()
    }

    fn arc(&self) -> Arc<Wireguard> {
        self.me.upgrade().expect("somebody has it")
    }

    fn count(&self, count: Count) {
        if let Some(port) = self.port() {
            port.count(count);
        }
    }

    fn mtu(&self) -> usize {
        self.mtu.load(Ordering::Relaxed)
    }

    pub fn is_up(&self) -> bool {
        self.sockets.lock().up
    }

    /// Whether the namespace that had its sockets is gone.
    pub fn is_cut_off(&self) -> bool {
        self.sockets.lock().ended
    }

    fn peer(&self, key: &PublicKey) -> Option<Arc<Peer>> {
        self.peers.lock().get(key).cloned()
    }

    /// Opens the sockets, as the interface comes up. It fails if somebody
    /// has the port, or with `ENONET` if the namespace is gone.
    pub fn come_up(&self) -> Result<(), Errno> {
        let port = self.sockets.lock().port;
        self.bind(port, true)
    }

    /// Closes the sockets, as the interface goes down.
    pub fn go_down(&self) {
        let mut sockets = self.sockets.lock();
        sockets.up = false;
        sockets.downs += 1;
        sockets.close();
    }

    /// Opens sockets on `port` in the place of those there are, if the
    /// interface is up or comes up.
    fn bind(&self, port: u16, comes_up: bool) -> Result<(), Errno> {
        if self.sockets.lock().ended {
            return Err(Errno::ENONET);
        }
        let mut tries = 0;
        let (v4, v6) = loop {
            let open = |family, port| Socket::open(&self.origin, family, port, self.arc());
            let v4 = open(Family::V4, port)?;
            match open(Family::V6, v4.port()) {
                Ok(v6) => break (v4, v6),
                Err(Errno::EADDRINUSE) if port == 0 && tries < TRIES => tries += 1,
                Err(error) => return Err(error),
            }
        };
        let mut sockets = self.sockets.lock();
        if sockets.ended {
            return Err(Errno::ENONET);
        }
        sockets.port = if sockets.up || comes_up {
            v4.port()
        } else {
            port
        };
        if !sockets.up && !comes_up {
            return Ok(());
        }
        sockets.up = true;
        sockets.close();
        sockets.v4 = Some(Arc::new(v4));
        sockets.v6 = Some(Arc::new(v6));
        Ok(())
    }

    /// The interface came up, went down or has another MTU.
    pub fn changed(&self, interface: &Interface, turned: Option<bool>) {
        if let Some(link) = interface.port.link() {
            self.mtu.store(link.mtu, Ordering::Relaxed);
        }
        if turned.is_some() {
            self.seats.walk(self.arc());
        }
    }

    /// The interface is gone for good.
    pub fn end(&self) {
        self.go_down();
        self.ended.store(true, Ordering::Release);
        self.seats.walk(self.arc());
    }

    /// The peer that `packet` goes to.
    fn route(&self, packet: &Packet) -> Option<Arc<Peer>> {
        let to = inet::packet_destination(packet)?;
        self.table.get()?.peer(to).cloned()
    }

    /// Tells who sent `packet` that there is no way to its destination.
    #[cold]
    fn refuse(&self, packet: Packet) {
        self.count(Count::SendError);
        let port = self.port();
        let Some(place) = port.and_then(|port| port.place.get()) else {
            return;
        };
        let Ok(datagram) = ip::parse(packet) else {
            return;
        };
        if irq::has_room(ROOM) {
            irq::with_room(|| {
                let mut out = Queue::new(&place.net);
                let error = net::icmp::Error::Host;
                icmp::error(&datagram, error, place.index, &mut out);
                out.flush();
            });
        }
    }

    /// Sends `runs` of messages of `segment` bytes to `endpoint`, which
    /// forgets its source if packets cannot leave from there any more. They
    /// take what `buffer` says of the send buffer that it is of.
    fn send(
        &self,
        endpoint: &mut Endpoint,
        class: u8,
        segment: usize,
        runs: impl IntoIterator<Item = Bytes>,
        buffer: Option<Charge>,
    ) -> Result<(), Errno> {
        let socket = {
            let sockets = self.sockets.lock();
            match endpoint.address {
                SocketAddr::V4(_) => sockets.v4.clone(),
                SocketAddr::V6(_) => sockets.v6.clone(),
            }
        };
        let socket = socket.ok_or(Errno::ENONET)?;
        let gone = |source: IpAddr| !socket.is_local(source);
        if endpoint.source.is_some_and(gone) {
            endpoint.forget_source();
        }
        let mark = self.mark.load(Ordering::Relaxed);
        let way = |source| socket.way(endpoint.address, source, mark, class);
        let mut found = way(endpoint.source);
        // An IPv4 peer is answered from the address it wrote to only as long
        // as its packets leave where they come in.
        let elsewhere = match &found {
            Ok(way) => way.interface() != endpoint.interface,
            Err(error) => *error == Errno::EINVAL,
        };
        if elsewhere && endpoint.interface != 0 && endpoint.address.is_ipv4() {
            found = way(None);
            endpoint.forget_source();
        }
        let way = found?;
        if self.is_at(way.interface()) {
            // It would come back to be sealed again, and again.
            self.count(Count::SendError);
            return Err(Errno::ELOOP);
        }
        socket.send(&way, segment, runs, buffer);
        Ok(())
    }

    /// Whether this is interface `index` of the namespace with the sockets.
    fn is_at(&self, index: u32) -> bool {
        let place = self.port().and_then(|port| port.place.get());
        place.is_some_and(|place| place.index == index && place.net == self.origin)
    }

    /// Sends the answer to a message whose sender is not known.
    fn answer(&self, to: Endpoint, message: &[u8]) {
        let bytes = Bytes::copy_from(message);
        if self
            .send(&mut { to }, 0, message.len(), [bytes], None)
            .is_ok()
        {
            self.count(Count::Sent(message.len()));
        }
    }

    /// Takes `data`, messages of `segment` bytes that came from one place
    /// and name one key.
    fn take_data(&self, index: u32, data: Payload, segment: usize, from: Endpoint, class: u8) {
        let Some(Entry::Key(peer, key)) = self.indexes.get(index) else {
            return;
        };
        let bytes = data.pieces().iter().map(|piece| piece.capacity()).sum();
        let Some(charge) = self.user.charge(bytes) else {
            return self.count(Count::ReceiveDropped);
        };
        let sealed = ToOpen {
            key,
            data,
            segment,
            from,
            class,
            charge,
        };
        peer.take(sealed, bytes);
    }
}

/// The first `N` bytes of `data` from `at` on, if there are as many.
fn read<const N: usize>(data: &Payload, at: usize) -> Option<[u8; N]> {
    let mut bytes = [0; N];
    let (mut skip, mut have) = (at, 0);
    for piece in data.pieces() {
        let start = skip.min(piece.len());
        let take = (piece.len() - start).min(N - have);
        bytes[have..have + take].copy_from_slice(&piece[start..start + take]);
        skip -= start;
        have += take;
    }
    (have == N).then_some(bytes)
}

impl Tunnel for Wireguard {
    fn receive(&self, message: udp::Message) {
        let udp::Message {
            from,
            arrival,
            mut data,
        } = message;
        let from = Endpoint::of(from, &arrival);
        let segment = arrival.segment.filter(|&segment| segment != 0);
        let segment = segment.map_or(data.len(), usize::from);
        // Messages that came as one packet mostly have one key too, and are
        // opened together.
        while !data.is_empty() {
            let len = segment.min(data.len());
            let kind = read(&data, 0).and_then(|head| Type::of(head, len));
            let index = |at| read(&data, at + 4).map(u32::from_le_bytes);
            let mut end = len;
            if kind == Some(Type::Data) {
                let first = index(0);
                while end < data.len() {
                    let len = segment.min(data.len() - end);
                    let kind = read(&data, end).and_then(|head| Type::of(head, len));
                    if kind != Some(Type::Data) || index(end) != first {
                        break;
                    }
                    end += len;
                }
            }
            let index = index(0);
            let rest = data.split_off_front(end);
            data.truncate(end);
            match (kind, index) {
                (Some(Type::Data), Some(index)) => {
                    self.take_data(index, data, segment, from, arrival.tos);
                }
                (Some(kind), _) => {
                    let message = Message::new(self.arc(), from, kind, &data);
                    if !message.is_some_and(|message| self.seats.receive(message)) {
                        self.count(Count::ReceiveDropped);
                    }
                }
                (None, _) => {}
            }
            data = rest;
        }
    }
}

impl Device for Wireguard {
    fn transmit(&self, frame: Frame) {
        let packet = frame.packet;
        if ethernet::ethertype_of(&packet) != frame.header.ethertype {
            return self.count(Count::SendError);
        }
        let messages = match packet.gso {
            Some(mss) => gso::count(&packet, mss.into()),
            None => Ok(1),
        };
        let Ok(messages) = messages else {
            return self.count(Count::SendError);
        };
        let peer = self.route(&packet);
        let Some(peer) = peer.filter(|peer| peer.has_endpoint()) else {
            return self.refuse(packet);
        };
        let messages = messages as u64;
        let Some(charge) = self.user.charge(crypt::bytes_of(packet.len(), messages)) else {
            return peer.count(Count::SendDropped, messages);
        };
        let class = inner::read(packet.front(), packet.len()).map_or(0, |inner| inner.class);
        peer.send(Batch {
            packet: Some(packet),
            messages,
            class: inner::outer_class(class),
            charge: Some(charge),
        });
    }

    /// The workers cut what is to be cut and finish checksums.
    fn offloads(&self) -> Offloads {
        Offloads::ALL
    }

    fn set_receive_mode(&self, _promiscuous: bool, _all_multicast: bool) {}

    fn what(&self) -> What<'_> {
        What::Wireguard(self)
    }
}
