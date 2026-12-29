//! `vlan`: the frames of one VLAN on the link of another interface, as an
//! interface of their own. What it sends leaves by that one with the VLAN's
//! tag; what comes there with the tag arrives here without.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use net::wire::ethernet::Tag;

use super::{
    above, backlog, config::Membership, ethernet, Count, Device, Frame, Kind, Offloads, Port, What,
};

/// `VLAN_FLAG_*`. The interface is up whatever the one below is.
pub const LOOSE_BINDING: u32 = 0x4;
/// The flags that can be set; those of the protocols that register VLANs with
/// a switch, which are not spoken here, cannot.
pub const SETTABLE: u32 = REORDER_HEADER | LOOSE_BINDING;
/// Packet sockets see frames without the tag, which is always so here: it is
/// refused to turn this off.
pub const REORDER_HEADER: u32 = 0x1;

pub struct Vlan {
    pub lower: Arc<Port>,
    /// The tag's protocol and the VLAN's number.
    pub protocol: u16,
    pub id: u16,
    flags: AtomicU32,
    /// An administrator chose its address; it has the lower one's else.
    own_mac: AtomicBool,
    /// The lower interface is asked for frames to that address.
    asks: AtomicBool,
}

impl Vlan {
    pub fn flags(&self) -> u32 {
        self.flags.load(Ordering::Relaxed)
    }

    /// Sets the flags in `mask` as in `flags`.
    pub fn set_flags(&self, flags: u32, mask: u32) {
        let next = |held| Some(held & !mask | flags & mask);
        let _ = self
            .flags
            .try_update(Ordering::Relaxed, Ordering::Relaxed, next);
    }

    pub fn is_loose(&self) -> bool {
        self.flags() & LOOSE_BINDING != 0
    }

    pub fn follows_mac(&self) -> bool {
        !self.own_mac.load(Ordering::Relaxed)
    }

    pub fn chose_mac(&self) {
        self.own_mac.store(true, Ordering::Relaxed);
    }

    /// Asks the lower interface for the frames to an address of its own, if
    /// it has one, or no more.
    pub(super) fn ask(&self, more: bool) {
        let more = more && !self.follows_mac();
        if self.asks.swap(more, Ordering::Relaxed) != more {
            above::ask_below(&self.lower, Membership::Unicast, more);
        }
    }

    /// Whether whoever calls has to ask the lower interface for it, once: it has
    /// an address of its own, for whose frames nobody has asked yet.
    pub(super) fn begins_to_ask(&self) -> bool {
        !self.follows_mac() && !self.asks.swap(true, Ordering::Relaxed)
    }

    pub(super) fn asks(&self) -> bool {
        self.asks.load(Ordering::Relaxed)
    }
}

impl Device for Vlan {
    fn transmit(&self, mut frame: Frame) {
        let tag = Tag {
            protocol: self.protocol,
            control: self.id,
        };
        let Some(inner) = frame.header.tag.replace(tag) else {
            return backlog::send(&self.lower, frame);
        };
        // The tag of a VLAN within this one is freight, in front of the
        // packet. Nothing below finds the packet's headers behind it.
        let sent = ethernet::finish(frame, Offloads::default(), &mut |mut frame| {
            let [a, b] = inner.control.to_be_bytes();
            let [c, d] = frame.header.ethertype.to_be_bytes();
            frame.packet.prepend(&[a, b, c, d]);
            frame.header.ethertype = inner.protocol;
            backlog::send(&self.lower, frame);
        });
        if sent.is_err() {
            self.lower.count(Count::SendError);
        }
    }

    fn speed_duplex(&self) -> Option<(u32, bool)> {
        self.lower.device()?.speed_duplex()
    }

    fn offloads(&self) -> Offloads {
        Offloads::ALL
    }

    fn set_receive_mode(&self, _promiscuous: bool, _all_multicast: bool) {}

    fn what(&self) -> What<'_> {
        What::Vlan(self)
    }
}

/// A new one on `lower`, in no namespace yet.
pub fn port(lower: &Arc<Port>, protocol: u16, id: u16, flags: u32, own_mac: bool) -> Arc<Port> {
    let vlan = Vlan {
        lower: lower.clone(),
        protocol,
        id,
        flags: AtomicU32::new(flags),
        own_mac: AtomicBool::new(own_mac),
        asks: AtomicBool::new(false),
    };
    Port::new(Kind::Ethernet, lower.max_mtu, Some(Arc::new(vlan)))
}
