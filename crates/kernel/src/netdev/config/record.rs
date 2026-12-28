//! The interfaces in the record of the programs that the next kernel goes on
//! with: `lo`, the cards and TUN devices, with all that somebody set of them,
//! and the [paths](routes) by them.
//!
//! The patterns here name every field and have no `..`: whoever adds one has
//! to see to it here.

pub mod routes;

use alloc::vec::Vec;
use core::{net::Ipv6Addr, sync::atomic::Ordering};

use abi::Errno;
use handover::{
    parts::{
        Card, Interface as Left, InterfaceCounts, InterfaceMarks, InterfaceSettings,
        InterfaceTraffic, Interfaces,
    },
    Bytes, Why,
};
use net::{
    conf::{Shared, Values4, Values6},
    wire::ethernet::Mac,
};

use super::{flags, is_odd, Config, Draft, Kind, Link, Port, Secret, What, LOOPBACK, MOST_ALIAS};
use crate::{
    kexec::memory::{bytes_of, list_from, list_of},
    namespace::Net,
    netdev::{Stats, MIN_MTU},
};

/// The flags and their places in the record, but for whether it is up.
const FLAGS: [(u32, InterfaceMarks); 4] = [
    (flags::PROMISC, InterfaceMarks::PROMISCUOUS),
    (flags::ALLMULTI, InterfaceMarks::ALL_MULTICAST),
    (flags::NOARP, InterfaceMarks::NO_ARP),
    (flags::MULTICAST, InterfaceMarks::MULTICAST),
];

/// None is without a place.
const _: () = {
    let (mut all, mut at) = (flags::UP, 0);
    while at < FLAGS.len() {
        all |= FLAGS[at].0;
        at += 1;
    }
    assert!(all == flags::SETTABLE);
};

fn settings(v4: &Values4, v6: &Values6) -> InterfaceSettings {
    let ((v4, chosen4), (v6, chosen6)) = (v4.parts(), v6.parts());
    InterfaceSettings {
        v4,
        chosen4,
        v6,
        chosen6,
    }
}

fn settings_again(left: &InterfaceSettings) -> (Values4, Values6) {
    let InterfaceSettings {
        v4,
        chosen4,
        v6,
        chosen6,
    } = left;
    (
        Values4::from_parts(*v4, *chosen4),
        Values6::from_parts(*v6, *chosen6),
    )
}

fn secret_again(left: Option<[u8; 16]>) -> Option<Secret> {
    left.map(|bytes| Secret(Ipv6Addr::from(bytes)))
}

/// What `net`, which has this `number`, has of interfaces that go on.
pub fn recorded(net: &Net, number: u32) -> Result<(Interfaces, Vec<Left>), Errno> {
    net.config().recorded(number)
}

impl Config {
    /// [`recorded`] of what is in the configuration.
    pub(crate) fn recorded(&self, net: u32) -> Result<(Interfaces, Vec<Left>), Errno> {
        let all = Interfaces {
            net,
            last_number: self.last_index,
            all: settings(&self.conf4.all, &self.conf6.all),
            new: settings(&self.conf4.default, &self.conf6.default),
            secret: self.default_secret.map(|secret| secret.0.octets()),
        };
        let goes_on = |link: &&Link| matches!(link.interface.what(), What::Card | What::Tun(_));
        let links = self.links.iter().filter(goes_on);
        Ok((all, list_from(links, |link| link.recorded(net))?))
    }
}

impl Link {
    fn recorded(&self, net: u32) -> Result<Left, Errno> {
        let Self {
            interface,
            flags: own_flags,
            mtu,
            // By the flags, and by packet sockets, which ask again.
            promiscuity: _,
            all_multicast: _,
            multicast: _,
            unicast: _,
            global_multicast,
            // Of a bridge, which does not go on either.
            master: _,
            group,
            alias,
            queue_len,
            conf4,
            conf6,
            desync,
            secret,
        } = self;
        let mut marks = InterfaceMarks::default();
        for (flag, mark) in FLAGS.into_iter().chain([(flags::UP, InterfaceMarks::UP)]) {
            if own_flags & flag != 0 {
                marks = marks.with(mark);
            }
        }
        if interface.awaits_queues(self.is_up()) {
            marks = marks.with(InterfaceMarks::AWAITS_QUEUES);
        }
        let (of_port, carrier_changes, counts) = interface.port.recorded();
        let is_card = interface.kind != Kind::Loopback && matches!(interface.what(), What::Card);
        let card = is_card.then(|| card_of(&interface.port)).transpose()?;
        Ok(Left {
            net,
            number: interface.index,
            name: bytes_of(interface.name.as_bytes())?,
            card,
            marks: marks.with(of_port),
            mtu: *mtu as u32,
            address: interface.has_chosen_mac().then_some(interface.mac.0),
            group: *group,
            alias: bytes_of(alias)?,
            queue_len: *queue_len,
            groups: list_from(global_multicast.iter(), |mac| Ok(mac.0))?,
            settings: settings(conf4, conf6),
            secret: secret.map(|secret| secret.0.octets()),
            desync: *desync,
            carrier_changes,
            counts,
        })
    }
}

/// Whether this kernel gives an interface that has an MTU of `most` at most what
/// `left` has. The names of all others are not looked at.
pub fn check(left: &Left, most: usize) -> Result<(), Why> {
    // Each `%` stands for a number.
    if is_odd(&left.name.0) || left.name.0.contains(&b'%') {
        return Err(Why::Value("a name that no interface has"));
    }
    if left.alias.0.len() >= MOST_ALIAS {
        return Err(Why::Value("an alias that is too long"));
    }
    match (MIN_MTU..=most).contains(&(left.mtu as usize)) {
        true => Ok(()),
        false => Err(Why::Value("an MTU that it cannot have")),
    }
}

/// By what the next kernel knows the card at `port` again.
pub fn card_of(port: &Port) -> Result<Card, Errno> {
    let on = port.device().and_then(|device| device.hardware());
    Ok(Card {
        place: Bytes(place_of(on.map_or("", |on| &on.path))?),
        address: port.permanent_mac().map(|mac| mac.0),
    })
}

/// The path of a device without the numbers of virtio devices and of buses of
/// USB, which are given in the order in which those are found.
pub(crate) fn place_of(path: &str) -> Result<Vec<u8>, Errno> {
    // Without the numbers it is no longer than that.
    let mut place = list_of(path.len())?;
    let mut is_on_usb = false;
    for (at, name) in path.split('/').enumerate() {
        let is_numbered = |kind: &str| {
            let number = name.strip_prefix(kind);
            number.is_some_and(|it| !it.is_empty() && it.bytes().all(|at| at.is_ascii_digit()))
        };
        let shown = if is_numbered("virtio") {
            "virtio"
        } else if is_numbered("usb") {
            is_on_usb = true;
            "usb"
        } else if is_on_usb {
            // The number of the bus, and the ports that lead there.
            name.trim_start_matches(|at: char| at.is_ascii_digit())
        } else {
            name
        };
        if at != 0 {
            place.push(b'/');
        }
        place.extend_from_slice(shown.as_bytes());
    }
    Ok(place)
}

impl Draft {
    /// Has what all interfaces have be as `left` has it, for those that come
    /// from here on.
    pub fn take_all_again(&mut self, left: &Interfaces) {
        let Interfaces {
            net: _,
            last_number,
            all,
            new,
            secret,
        } = left;
        let ((all4, all6), (new4, new6)) = (settings_again(all), settings_again(new));
        let config = &mut self.config;
        config.last_index = (*last_number).max(LOOPBACK);
        config.conf4 = Shared {
            all: all4,
            default: new4,
        };
        config.conf6 = Shared {
            all: all6,
            default: new6,
        };
        config.default_secret = secret_again(*secret);
        self.dirty = true;
    }

    /// Has link `index` be as `left` has it, but for whether it is up, and for
    /// what its [`Port`] has.
    pub fn take_link_again(&mut self, index: u32, left: &Left) -> Result<(), Errno> {
        let Left {
            // It has these from the start.
            net: _,
            number: _,
            name: _,
            card: _,
            address: _,
            // The port has these.
            carrier_changes: _,
            counts: _,
            marks,
            mtu,
            group,
            alias,
            queue_len,
            groups,
            settings,
            secret,
            desync,
        } = left;
        let up = self.link_mut(index)?.flags & flags::UP;
        let flags = FLAGS.into_iter().filter(|(_, mark)| marks.contains(*mark));
        self.set_flags(index, flags.fold(up, |all, (flag, _)| all | flag))?;
        self.set_mtu(index, *mtu as usize)?;
        self.set_group(index, *group)?;
        self.set_alias(index, &alias.0)?;
        self.set_queue_len(index, *queue_len)?;
        for mac in groups {
            self.global_multicast(index, Mac(*mac), true)?;
        }
        let link = self.link_mut(index)?;
        // After the MTU, which sets one of them.
        (link.conf4, link.conf6) = settings_again(settings);
        link.secret = secret_again(*secret);
        link.desync = *desync;
        self.dirty = true;
        Ok(())
    }
}

impl Port {
    /// What the port itself has of `left`.
    fn recorded(&self) -> (InterfaceMarks, [u32; 2], InterfaceCounts) {
        let Self {
            // The next kernel makes the queues, and one of tc, or one that it
            // would not make, stands in its way.
            traffic: _,
            // The device says these.
            kind: _,
            max_mtu: _,
            device: _,
            counts_itself: _,
            carrier: _,
            place: _,
            carrier_up,
            carrier_down,
            // Interfaces that do not go on.
            above: _,
            topped: _,
            counters: _,
            // They begin anew as the interface comes up.
            solicitations: _,
            advertised: _,
            // With the address.
            chosen_mac: _,
            merges,
        } = self;
        let marks = match merges.load(Ordering::Relaxed) {
            true => InterfaceMarks::MERGES,
            false => InterfaceMarks::default(),
        };
        let changes = [carrier_up, carrier_down].map(|count| count.load(Ordering::Relaxed));
        let Stats {
            rx_packets,
            rx_bytes,
            rx_errors,
            rx_dropped,
            rx_multicast,
            tx_packets,
            tx_bytes,
            tx_errors,
            tx_dropped,
        } = self.own_stats();
        let counts = InterfaceCounts {
            received: InterfaceTraffic {
                packets: rx_packets,
                bytes: rx_bytes,
                errors: rx_errors,
                dropped: rx_dropped,
            },
            received_multicast: rx_multicast,
            sent: InterfaceTraffic {
                packets: tx_packets,
                bytes: tx_bytes,
                errors: tx_errors,
                dropped: tx_dropped,
            },
        };
        (marks, changes, counts)
    }

    /// Has the port, which is new, go on from what `left` has of it.
    pub(in crate::netdev) fn go_on_from(&self, left: &Left) {
        let InterfaceCounts {
            received,
            received_multicast,
            sent,
        } = &left.counts;
        self.count_all(&Stats {
            rx_packets: received.packets,
            rx_bytes: received.bytes,
            rx_errors: received.errors,
            rx_dropped: received.dropped,
            rx_multicast: *received_multicast,
            tx_packets: sent.packets,
            tx_bytes: sent.bytes,
            tx_errors: sent.errors,
            tx_dropped: sent.dropped,
        });
        let [up, down] = left.carrier_changes;
        self.carrier_up.fetch_add(up, Ordering::Relaxed);
        self.carrier_down.fetch_add(down, Ordering::Relaxed);
        self.set_merges(left.marks.contains(InterfaceMarks::MERGES));
        self.chosen_mac
            .store(left.address.is_some(), Ordering::Relaxed);
    }
}
