//! Packets that this machine puts around others: the way they go, whose one
//! that came in is, and what becomes of the errors about them.
//!
//! A tunnel is an interface of [`tunnel`], in whatever namespace, but its
//! outer packets are sent and arrive where it was made. That namespace has it
//! in [`Tunnels`], where it is found by the ends of a packet.

use alloc::{boxed::Box, sync::Arc};
use core::{
    net::IpAddr,
    sync::atomic::{AtomicUsize, Ordering},
};

use abi::Errno;
use net::{
    checksum::Sum,
    icmp::{Error, Quoted},
    ip::{self, Datagram},
    route::Flow,
    tunnel::{key, protocol_behind_udp, Ends, Gre, Sort, Table, FRAME, GRE_MOST},
    wire::protocol,
    Packet,
};
use spin::Once;

use super::{errors::Report, icmp, path, Meta, Path, Queue, Sender};
use crate::{
    namespace::Net,
    netdev::{tunnel, Port, What},
    sync::IrqSpinLock,
};

/// How the packets around others get to their destination.
pub struct Way {
    path: Path,
    source: IpAddr,
    mark: u32,
}

impl Way {
    /// The way in `net` for packets of `flow`, from the source that has or
    /// else from the one of the route.
    pub fn find(net: &Net, flow: Flow) -> Result<Way, Errno> {
        let path = path(net, flow)?;
        let source = flow.src.map_or_else(|| path.source(), Ok)?;
        Ok(Way {
            path,
            source,
            mark: flow.mark,
        })
    }

    pub fn source(&self) -> IpAddr {
        self.source
    }

    /// The interface they leave by.
    pub fn interface(&self) -> u32 {
        self.path.oif
    }

    /// The longest that gets there, as far as is known.
    pub fn mtu(&self) -> usize {
        self.path.mtu
    }

    /// How many routers they may pass, unless something else says it.
    pub fn ttl(&self, net: &Net) -> u8 {
        let default = || net.inet.settings.default_ttl();
        self.path.hop_limit.unwrap_or_else(default)
    }

    /// Whether they would leave by the interface of `port` itself, if that is
    /// one of `net`.
    pub fn leads_to(&self, net: &Net, port: &Port) -> bool {
        port.is_at(net, self.path.oif)
    }

    pub fn sender(&self) -> Sender {
        Sender {
            device: self.path.device,
            mark: self.mark,
            local: self.path.local,
            ..Sender::machine()
        }
    }
}

/// Tells the sender of `packet`, which was to go out by the interface of
/// `port`, that `error` befell it.
pub fn refuse(port: &Port, packet: Packet, error: Error) {
    let Some(place) = port.place() else {
        return;
    };
    let Ok(datagram) = ip::parse(packet) else {
        return;
    };
    let mut out = Queue::new(&place.net);
    icmp::error(&datagram, error, place.index, &mut out);
    out.flush();
}

/// Tells the sender of a packet that went out by the interface of `port`, of
/// which `quote` is what came back, that `error` befell it on the way to the
/// other end, in the name of `from` if there is one. Whether enough did for
/// that.
pub fn relay(port: &Port, quote: &[u8], error: Error, from: Option<IpAddr>) -> bool {
    let (Some(place), Some(datagram)) = (port.place(), ip::quoted(quote)) else {
        return false;
    };
    let mut out = Queue::new(&place.net);
    icmp::relay(&datagram, error, place.index, from, &mut out);
    out.flush();
    true
}

const SHARDS: usize = 64;
/// How many tunnels are taken from a shard at once.
const FEW: usize = 32;

type Shard = IrqSpinLock<Table<Arc<Port>>>;

/// The tunnels whose outer packets are those of a network namespace. The
/// first shard has those that take packets from anywhere, as one to a group
/// does, and the others share the rest by where these come from, so that
/// making or finding one of many touches few.
#[derive(Default)]
pub struct Tunnels {
    shards: Once<Box<[Shard]>>,
    /// How many are in the first.
    open: AtomicUsize,
}

fn shard_of(remote: IpAddr) -> usize {
    let bits = match remote {
        _ if remote.is_unspecified() || remote.is_multicast() => return 0,
        IpAddr::V4(v4) => u64::from(v4.to_bits()),
        IpAddr::V6(v6) => {
            let bits = v6.to_bits();
            (bits >> 64) as u64 ^ bits as u64
        }
    };
    // Neighbors differ in their last bits, and networks before those.
    let mixed = bits.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 32;
    1 + mixed as usize % (SHARDS - 1)
}

impl Tunnels {
    /// Adds the interface of `port`: `EEXIST` if another has the same ends.
    pub fn add(&self, ends: Ends, port: &Arc<Port>) -> Result<(), Errno> {
        let new = || (0..SHARDS).map(|_| Shard::default()).collect();
        let shards = self.shards.call_once(new);
        let at = shard_of(ends.remote);
        let mut table = shards[at].lock();
        if table.get(&ends).is_some() {
            return Err(Errno::EEXIST);
        }
        table.insert(ends, port.clone());
        table.set_up(&ends, port.is_up());
        self.open.fetch_add(usize::from(at == 0), Ordering::Relaxed);
        Ok(())
    }

    pub fn remove(&self, ends: &Ends) {
        let Some(shards) = self.shards.get() else {
            return;
        };
        let at = shard_of(ends.remote);
        let removed = shards[at].lock().remove(ends);
        let open = removed.is_some() && at == 0;
        self.open.fetch_sub(usize::from(open), Ordering::Relaxed);
    }

    pub fn get(&self, ends: &Ends) -> Option<Arc<Port>> {
        let table = self.shards.get()?[shard_of(ends.remote)].lock();
        table.get(ends).cloned()
    }

    /// The interface of `port`, whose tunnel has these ends, came up or went
    /// down.
    pub fn turned(&self, ends: &Ends, port: &Port) {
        if let Some(shards) = self.shards.get() {
            let mut table = shards[shard_of(ends.remote)].lock();
            table.set_up(ends, port.is_up());
        }
    }

    /// Calls `each` with every tunnel, [`FEW`] of them for each time that a
    /// lock is held.
    pub fn for_each(&self, mut each: impl FnMut(Arc<Port>)) {
        for shard in self.shards.get().into_iter().flatten() {
            let mut last = None;
            loop {
                let mut few = [const { None }; FEW];
                {
                    let table = shard.lock();
                    for (place, (ends, port)) in few.iter_mut().zip(table.after(last.as_ref())) {
                        *place = Some((*ends, port.clone()));
                    }
                }
                let Some((ends, _)) = few.iter().flatten().last() else {
                    break;
                };
                last = Some(*ends);
                few.into_iter().flatten().for_each(|(_, port)| each(port));
            }
        }
    }

    /// The tunnel that a packet with the ends `packet` came by.
    fn find(&self, packet: &Ends) -> Option<Arc<Port>> {
        let shards = self.shards.get()?;
        let of = |at: usize| {
            let table = shards[at].lock();
            let (rank, port) = table.find(packet)?;
            Some((rank, port.clone()))
        };
        let named = of(shard_of(packet.remote));
        let open = match self.open.load(Ordering::Relaxed) {
            0 => None,
            _ => of(0),
        };
        let best = named.into_iter().chain(open).min_by_key(|(rank, _)| *rank);
        best.map(|(_, port)| port)
    }
}

/// The sorts of tunnels that a packet of `protocol` may belong to, which has
/// something of the ethertype `inside` behind a header of GRE if it has one.
fn sorts(v6: bool, protocol: u8, inside: u16) -> &'static [Sort] {
    /// Copies of frames that a switch sends to who watches it.
    const MIRRORED: [u16; 2] = [0x88be, 0x22eb];
    match protocol {
        protocol::IPIP if !v6 => &[Sort::Ipip, Sort::Sit],
        protocol::IPV6 if !v6 => &[Sort::Sit],
        protocol::IPIP | protocol::IPV6 => &[Sort::Ip6],
        protocol::GRE if inside == FRAME => &[Sort::GreFrames],
        protocol::GRE if !MIRRORED.contains(&inside) => &[Sort::Gre],
        _ => &[],
    }
}

/// The tunnel of `net` that a packet of `protocol` belongs to, with the
/// header `gre` if that is one of GRE, which came from `remote` to `local` by
/// interface `link`.
fn find(
    net: &Net,
    (remote, local): (IpAddr, IpAddr),
    protocol: u8,
    gre: Option<&Gre>,
    link: u32,
) -> Option<Arc<Port>> {
    let v6 = remote.is_ipv6();
    let sorts = sorts(v6, protocol, gre.map_or(0, |gre| gre.protocol));
    sorts.iter().find_map(|&sort| {
        net.inet.tunnels.find(&Ends {
            sort,
            remote,
            local,
            key: gre.and_then(|gre| key(gre.key, v6)),
            link,
        })
    })
}

/// Hands `datagram`, which came by interface `index` for this machine, to
/// the tunnel it belongs to; whether there is one.
pub fn input(datagram: &Datagram, index: u32, meta: &Meta, out: &Queue) -> bool {
    if out.net.inet.tunnels.shards.get().is_none() {
        return false;
    }
    let mut gre = None;
    if datagram.protocol == protocol::GRE {
        let mut payload = datagram.packet.tail(datagram.upper);
        payload.truncate(datagram.end.saturating_sub(datagram.upper));
        let mut front = [0; GRE_MOST];
        let mut first = payload.clone();
        first.truncate(front.len());
        let len = first.len();
        first.copy_to(&mut front[..len]);
        // Nobody is told of one that is broken.
        let Ok(header) = Gre::parse(&front[..len]) else {
            return true;
        };
        if header.checksum {
            let mut sum = Sum::new();
            sum.add_payload(&payload);
            if !header.verify(sum) {
                return true;
            }
        }
        gre = Some(header);
    }
    let ends = (datagram.src, datagram.dst);
    let Some(port) = find(out.net, ends, datagram.protocol, gre.as_ref(), index) else {
        return false;
    };
    tunnel::receive(&port, datagram, gre.as_ref(), meta);
    true
}

/// What an outer packet has behind its headers of IP and UDP.
pub struct Inside {
    pub protocol: u8,
    /// Where that begins in what came back of the packet.
    pub at: usize,
    pub gre: Option<Gre>,
}

/// The tunnel that sent the outer packet of `quoted`, the front of which is
/// `quote`, and what is in it. An error that came by interface `index` says
/// that it did not get there.
fn sender_of(net: &Net, quoted: &Quoted, quote: &[u8], index: u32) -> Option<(Arc<Port>, Inside)> {
    net.inet.tunnels.shards.get()?;
    let udp = quoted.protocol == protocol::UDP;
    let (protocol, at) = match udp {
        true => {
            let at = quoted.payload_at;
            (protocol_behind_udp(*quote.get(at)?), at)
        }
        false => (quoted.protocol, quoted.upper_at()),
    };
    let gre = match protocol {
        protocol::GRE => Some(Gre::parse(quote.get(at..)?).ok()?),
        _ => None,
    };
    let ends = (quoted.dst, quoted.src);
    let port = find(net, ends, protocol, gre.as_ref(), index)?;
    let ports = udp.then(|| (quoted.source_port(), quoted.destination_port()));
    let What::Tunnel(tunnel) = port.what() else {
        return None;
    };
    let inside = Inside { protocol, at, gre };
    let sent = tunnel.settings().udp.sends(ports);
    sent.then_some((port, inside))
}

/// Whether a tunnel sent the outer packet of `quoted`, of which `quote` is
/// what came back by interface `index`.
pub fn sent(net: &Net, quoted: &Quoted, quote: &[u8], index: u32) -> bool {
    sender_of(net, quoted, quote, index).is_some()
}

/// Has the tunnel that sent the outer packet of `quoted` hear `report`.
pub fn returned(net: &Net, quoted: &Quoted, report: &Report) {
    let sender = sender_of(net, quoted, report.quote, report.arrival.index);
    let Some((port, inside)) = sender else {
        return;
    };
    if let What::Tunnel(tunnel) = port.what() {
        tunnel.returned(quoted, &inside, report);
    }
}
