//! Effective packet programs. All sockets made in a group share one pair
//! of lists, beside those of the programs that see what happens to a socket.
//! Only opening the first socket and changing attachments walk the hierarchy.

use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::{
    net::IpAddr,
    sync::atomic::{fence, AtomicU64, Ordering},
};

use bpf::skb::{self, Action, Flow};
use cgroup::devices::{Filter, Hook, Program};
use net::{ip::Datagram, tcp::Seq, Bytes, Packet};

use super::{with_tree, Id, Tree};
use crate::{netdev::LOOPBACK, process, sync::Published};

#[derive(Default)]
struct Chain {
    /// Writers under the hierarchy lock publish before changing the stamp.
    /// Its low bit distinguishes an empty list without a snapshot.
    stamp: AtomicU64,
    programs: Published<Vec<Arc<Filter>>>,
}

impl Chain {
    fn replace(&self, filters: Vec<Arc<Filter>>) {
        let active = !filters.is_empty();
        let next = (self.stamp.load(Ordering::Relaxed) & !1).wrapping_add(2);
        if active || self.active() {
            self.programs.lock().publish(filters);
            self.stamp
                .store(next | u64::from(active), Ordering::Release);
        }
    }

    #[inline]
    fn version(&self) -> u64 {
        self.stamp.load(Ordering::Acquire)
    }

    fn active(&self) -> bool {
        self.version() & 1 != 0
    }

    fn allows(&self, data: Data) -> bool {
        let mut allow = true;
        if let Some(filters) = self.programs.get() {
            for filter in filters.iter() {
                if let Program::Packet(p) = &filter.program {
                    // A denial does not suppress another program's accounting.
                    allow &= p.allows(&data);
                }
            }
        }
        allow
    }

    fn specialize(&self, flow: &Flow) -> Option<Action> {
        let mut action = Action::accept();
        if let Some(filters) = self.programs.get() {
            for filter in filters.iter() {
                let Program::Packet(p) = &filter.program else {
                    return None;
                };
                action.append(p.for_flow(flow)?);
            }
        }
        Some(action)
    }
}

/// One direction of a UDP socket. A reconnect or a per-message source
/// or destination override can change the addresses without a new socket.
#[derive(Default)]
pub struct DatagramCache(Option<Box<Decision>>);

struct Decision {
    flow: Flow,
    stamp: u64,
    action: Option<Action>,
}

impl DatagramCache {
    #[inline]
    fn allows(&mut self, chain: &Chain, flow: &Flow, length: usize) -> Option<bool> {
        let stamp = chain.version();
        if stamp & 1 == 0 {
            return Some(true);
        }
        if self.0.as_ref().is_none_or(|d| {
            d.stamp != stamp || d.flow != *flow || d.action.as_ref().is_some_and(|a| !a.valid())
        }) {
            self.resolve(chain, stamp, flow)?;
        }
        let action = self.0.as_ref()?.action.as_ref()?;
        action.count(1, length as u64);
        Some(action.accepts())
    }

    #[cold]
    fn resolve(&mut self, chain: &Chain, stamp: u64, flow: &Flow) -> Option<()> {
        let action = chain.specialize(flow);
        if stamp != chain.version() || action.as_ref().is_some_and(|a| !a.valid()) {
            return None;
        }
        self.0 = Some(Box::new(Decision {
            flow: *flow,
            stamp,
            action,
        }));
        Some(())
    }
}

/// At least one program needs a real packet or refuses this flow.
pub struct NeedsSegments;

/// Tied to a single connected pair. A negative result means the ordinary
/// TCP path has to build segments and run the programs there.
pub struct Direct {
    stamps: [u64; 4],
    data: Action,
    /// When both directions see the same hooks and IP fields, add their
    /// totals together and visit each counter once.
    ack: Option<Action>,
    /// How far the peer's data was read at the last write.
    last_read: Option<Seq>,
}

impl Direct {
    fn valid(&self, stamps: [u64; 4]) -> bool {
        self.stamps == stamps && self.data.valid() && self.ack.as_ref().is_none_or(Action::valid)
    }

    fn accepts(&self) -> bool {
        self.data.accepts() && self.ack.as_ref().is_none_or(Action::accepts)
    }

    /// Counts `packets` of `bytes` in all, each with a header of so many, and
    /// what acknowledges them. The peer's data begins at `first` and was read up
    /// to `read`.
    ///
    /// A reply carries the acknowledgment with its data. For a one-way transfer
    /// count a separate ACK for each pair of segments, including a final short
    /// segment.
    pub fn count(&mut self, packets: usize, bytes: usize, header: usize, first: Seq, read: Seq) {
        let replied = self.last_read.replace(read).unwrap_or(first) != read;
        let acks = packets.div_ceil(2).saturating_sub(usize::from(replied));
        let ack_bytes = acks * header;
        if let Some(ack) = &self.ack {
            self.data.count(packets as u64, bytes as u64);
            if acks != 0 {
                ack.count(acks as u64, ack_bytes as u64);
            }
        } else {
            self.data
                .count((packets + acks) as u64, (bytes + ack_bytes) as u64);
        }
    }
}

/// Every packet looks here, and every socket that is made or closed changes how
/// many have it: the alignment keeps that count off what the packets read.
#[derive(Default)]
#[repr(align(128))]
pub struct PacketFilters {
    /// The number of the group, or 0 for one that nobody remembers.
    group: Id,
    ingress: Chain,
    egress: Chain,
    /// What runs when something happens to a socket.
    pub events: super::sockets::Events,
}

impl PacketFilters {
    pub fn current() -> Arc<Self> {
        let process = process::current().process().clone();
        Self::of(|| process.membership().group())
    }

    /// Those of the group with this [number](PacketFilters::number), which
    /// is there if it is not 0. Of one that nobody remembers there are none.
    pub fn of_group(number: Id) -> Arc<Self> {
        match number {
            0 => Arc::default(),
            id => Self::of(|| id),
        }
    }

    /// The number of the group, or 0 once it is gone and nobody finds it.
    pub fn number(&self) -> Id {
        match with_tree(|tree| tree.has_group(self.group)) {
            true => self.group,
            false => 0,
        }
    }

    /// Whether a program looks at what the sockets do, and the next kernel would
    /// not know which.
    pub fn is_lost(&self) -> bool {
        (self.active() || self.events.has_any()) && self.number() == 0
    }

    /// `group` is asked while the groups stay as they are.
    fn of(group: impl FnOnce() -> Id) -> Arc<Self> {
        with_tree(|tree| {
            let id = group();
            let dir = tree.handle(id);
            dir.packets
                .call_once(|| {
                    let filters = Arc::new(Self {
                        group: id,
                        ..Self::default()
                    });
                    filters
                        .ingress
                        .replace(tree.effective_filters(id, Hook::Ingress));
                    filters
                        .egress
                        .replace(tree.effective_filters(id, Hook::Egress));
                    filters.events.fill(tree, id);
                    filters
                })
                .clone()
        })
    }

    /// What a packet takes along that a socket of the group sends: the group
    /// if a program looks at what leaves, and else nothing. With a reference in
    /// each packet all CPUs that send for the group would write one word.
    ///
    /// A program meets every packet that is built once the call that attached
    /// it has returned. So the call that builds a packet is the one that hands
    /// it to [`PacketFilters::send`]: whatever keeps packets for later, as a
    /// discipline or the queue of a neighbor does, comes after that.
    #[inline]
    pub fn for_sending(self: &Arc<Self>) -> Option<Arc<Self>> {
        self.egress.active().then(|| self.clone())
    }

    pub fn active(&self) -> bool {
        self.ingress.active() || self.egress.active()
    }

    fn stamps(&self, peer: &Self) -> [u64; 4] {
        [
            self.egress.version(),
            peer.ingress.version(),
            peer.egress.version(),
            self.ingress.version(),
        ]
    }

    /// A write cannot bypass a program that would reject either the data
    /// or the acknowledgment. Leave all additions to the path that delivers.
    #[inline]
    pub fn direct<'a>(
        &self,
        peer: &Self,
        cache: &'a mut Option<Box<Direct>>,
        src: IpAddr,
        dst: IpAddr,
    ) -> Result<Option<&'a mut Direct>, NeedsSegments> {
        let stamps = self.stamps(peer);
        if stamps.iter().all(|s| s & 1 == 0) {
            return Ok(None);
        }
        if cache.as_ref().is_none_or(|d| !d.valid(stamps)) {
            let last_read = cache.take().and_then(|direct| direct.last_read);
            *cache = self.resolve(peer, stamps, src, dst);
            if let Some(direct) = cache {
                direct.last_read = last_read;
            }
        }
        cache
            .as_deref_mut()
            .filter(|d| d.accepts())
            .map(Some)
            .ok_or(NeedsSegments)
    }

    #[cold]
    fn resolve(
        &self,
        peer: &Self,
        stamps: [u64; 4],
        src: IpAddr,
        dst: IpAddr,
    ) -> Option<Box<Direct>> {
        let there = Flow {
            src,
            dst,
            interface: LOOPBACK,
        };
        let back = Flow {
            src: dst,
            dst: src,
            interface: LOOPBACK,
        };
        let mut data = self.egress.specialize(&there)?;
        data.append(peer.ingress.specialize(&there)?);
        let ack = if core::ptr::eq(self, peer) && src == dst {
            None
        } else {
            let mut ack = peer.egress.specialize(&back)?;
            ack.append(self.ingress.specialize(&back)?);
            Some(ack)
        };
        let direct = Direct {
            stamps,
            data,
            ack,
            last_read: None,
        };
        direct.valid(self.stamps(peer)).then(|| Box::new(direct))
    }

    #[inline]
    pub fn send_udp(&self, cache: &mut DatagramCache, flow: &Flow, length: usize) -> Option<bool> {
        cache.allows(&self.egress, flow, length)
    }

    #[inline]
    pub fn receive_udp(
        &self,
        cache: &mut DatagramCache,
        datagram: &Datagram,
        interface: u32,
    ) -> bool {
        let flow = Flow {
            src: datagram.src,
            dst: datagram.dst,
            interface,
        };
        cache
            .allows(&self.ingress, &flow, datagram.end)
            .unwrap_or_else(|| self.receive(datagram, interface))
    }

    /// Whether a datagram that came in on `interface` gets through.
    pub fn receive(&self, datagram: &Datagram, interface: u32) -> bool {
        !self.ingress.active()
            || self.ingress.allows(Data {
                packet: &datagram.packet,
                length: datagram.end,
                interface,
            })
    }

    /// Whether a packet that leaves through `interface` gets through.
    pub fn send(&self, packet: &Packet, interface: u32) -> bool {
        !self.egress.active()
            || self.egress.allows(Data {
                packet,
                length: packet.len(),
                interface,
            })
    }
}

pub fn refresh(tree: &Tree, id: Id, hook: Hook) {
    if hook == Hook::Device {
        return;
    }
    if let Hook::Socket(_) = hook {
        super::sockets::mark_used();
    }
    for dir in tree.within(id) {
        if let Some(filters) = dir.packets.get() {
            let effective = tree.effective_filters(dir.id(), hook);
            match hook {
                Hook::Ingress => filters.ingress.replace(effective),
                Hook::Egress => filters.egress.replace(effective),
                Hook::Socket(kind) => filters.events.replace(kind, effective),
                Hook::Device => {}
            }
        }
    }
    // Whoever sees what the program does after this call sees the lists too.
    fence(Ordering::SeqCst);
}

struct Data<'a> {
    packet: &'a Packet,
    length: usize,
    interface: u32,
}

impl skb::Packet for Data<'_> {
    fn length(&self) -> u32 {
        self.length as u32
    }
    fn interface(&self) -> u32 {
        self.interface
    }
    fn protocol(&self) -> u16 {
        match self.packet.front().first().map(|b| b >> 4) {
            Some(4) => 0x0800u16.to_be(),
            Some(6) => 0x86ddu16.to_be(),
            _ => 0,
        }
    }

    fn load(&self, offset: u32, mut into: &mut [u8]) -> bool {
        let mut skip = offset as usize;
        if skip + into.len() > self.length {
            return false;
        }
        if let Some(bytes) = self.packet.front().get(skip..skip + into.len()) {
            into.copy_from_slice(bytes);
            return true;
        }
        for piece in core::iter::once(self.packet.head())
            .chain(self.packet.payload.pieces().iter().map(Bytes::as_slice))
        {
            if skip >= piece.len() {
                skip -= piece.len();
                continue;
            }
            let n = into.len().min(piece.len() - skip);
            into[..n].copy_from_slice(&piece[skip..skip + n]);
            into = &mut into[n..];
            if into.is_empty() {
                return true;
            }
            skip = 0;
        }
        false
    }
}
