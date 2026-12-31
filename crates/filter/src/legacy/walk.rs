//! Taking a packet through a table.

use core::net::IpAddr;

use super::{
    blob::{array, u16_at, Layout, DEEPEST, NOT_PROTOCOL},
    Action, Table,
};
use crate::{
    context::{Context, Device},
    data::{Registers, Verdict},
};

/// What an entry compares a packet with, beside its matches.
pub struct Test {
    /// Addresses and names of interfaces, each with the bits that count.
    src: (u128, u128),
    dst: (u128, u128),
    iif: (u128, u128),
    oif: (u128, u128),
    protocol: Option<u16>,
    /// Only for fragments that are not the first.
    fragment: bool,
    /// `IPT_INV_*`, which are those of IPv6 as well. That has none for
    /// fragments, though programs may set it.
    inverted: u8,
}

const NOT_IN: u8 = 1;
const NOT_OUT: u8 = 2;
const NOT_FROM: u8 = 8;
const NOT_TO: u8 = 0x10;
const NOT_FRAGMENT: u8 = 0x20;

/// The same of a packet.
struct Packet {
    src: u128,
    dst: u128,
    iif: u128,
    oif: u128,
    protocol: u16,
    fragment: bool,
}

impl Packet {
    fn of(context: &Context) -> Packet {
        let name = |device: Option<&dyn Device>| {
            device.map_or(0, |device| u128::from_ne_bytes(device.name()))
        };
        Packet {
            src: number(context.datagram.src),
            dst: number(context.datagram.dst),
            iif: name(context.iif),
            oif: name(context.oif),
            protocol: context.datagram.protocol.into(),
            fragment: context.fragment_offset() != 0,
        }
    }
}

fn number(address: IpAddr) -> u128 {
    match address {
        IpAddr::V4(address) => u32::from(address).into(),
        IpAddr::V6(address) => address.into(),
    }
}

impl Test {
    /// Reads it from an entry.
    pub fn read(layout: &Layout, entry: &[u8]) -> Test {
        const FRAGMENT: u8 = 1;
        const PROTOCOL: u8 = 1;
        let v6 = layout.is_v6();
        let address = |at: usize| match v6 {
            true => u128::from_be_bytes(array(entry, at * 16)),
            false => u32::from_be_bytes(array(entry, at * 4)).into(),
        };
        let masked = |(value, mask): (u128, u128)| (value & mask, mask);
        // An address of IPv4 with bits outside of its mask is that of nobody.
        let ends = |at: usize| match (address(at), address(at + 2)) {
            ends if v6 => masked(ends),
            ends => ends,
        };
        let names = if v6 { 64 } else { 16 };
        let name = |at: usize| u128::from_ne_bytes(array(entry, names + at * 16));
        let flags = entry[layout.flags];
        let protocol = u16_at(entry, layout.protocol);
        let has_protocol = protocol != 0 && (!v6 || flags & PROTOCOL != 0);
        Test {
            src: ends(0),
            dst: ends(1),
            iif: masked((name(0), name(2))),
            oif: masked((name(1), name(3))),
            protocol: has_protocol.then_some(protocol),
            fragment: !v6 && flags & FRAGMENT != 0,
            inverted: match v6 {
                true => entry[layout.inverted] & !NOT_FRAGMENT,
                false => entry[layout.inverted],
            },
        }
    }

    #[inline]
    fn holds(&self, packet: &Packet) -> bool {
        let is = |found: bool, bit: u8| found != (self.inverted & bit != 0);
        let same = |of: u128, (value, mask): (u128, u128)| of & mask == value;
        is(same(packet.src, self.src), NOT_FROM)
            && is(same(packet.dst, self.dst), NOT_TO)
            && is(same(packet.iif, self.iif), NOT_IN)
            && is(same(packet.oif, self.oif), NOT_OUT)
            && self
                .protocol
                .is_none_or(|protocol| is(protocol == packet.protocol, NOT_PROTOCOL))
            && is(!self.fragment || packet.fragment, NOT_FRAGMENT)
    }
}

impl Table {
    /// Takes a packet through the chain of its hook.
    pub fn run(&self, context: &mut Context) -> Verdict {
        /// What nearly every table does with.
        const SHALLOW: usize = 16;
        context.nfproto = self.layout.family;
        match usize::from(self.depth) {
            0..=SHALLOW => self.walk::<SHALLOW>(context),
            _ => self.walk::<DEEPEST>(context),
        }
    }

    fn walk<const DEPTH: usize>(&self, context: &mut Context) -> Verdict {
        let hook = context.hook as usize;
        let Some(&(start, policy)) = self.hooks.get(hook).and_then(Option::as_ref) else {
            return Verdict::Accept;
        };
        // Once is enough: no target that changes one of these lets a packet go on
        // in the table.
        let packet = Packet::of(context);
        let mut registers = Registers::default();
        // Where to go on when a chain ends.
        let mut stack = [0; DEPTH];
        let mut depth = 0;
        let mut at = start;
        // The checks of a table see to it that this ends.
        'entries: loop {
            let Some(entry) = self.entries.get(at as usize) else {
                return Verdict::Drop;
            };
            at += 1;
            if !entry.test.holds(&packet) {
                continue;
            }
            for one in &entry.matches {
                match one.run(&mut registers, context, &self.frame) {
                    Verdict::Continue => {}
                    Verdict::Drop => return Verdict::Drop,
                    _ => continue 'entries,
                }
            }
            entry.counter.count(context);
            match &entry.action {
                Action::Verdict(verdict) => return *verdict,
                Action::Return if depth == 0 => at = policy,
                Action::Return => {
                    depth -= 1;
                    at = stack[depth];
                }
                Action::Call(to) => {
                    let Some(place) = stack.get_mut(depth) else {
                        return Verdict::Drop;
                    };
                    *place = at;
                    depth += 1;
                    at = *to;
                }
                Action::Go(to) => at = *to,
                Action::Target(target) => match target.run(&mut registers, context, &self.frame) {
                    Verdict::Continue | Verdict::Break => {}
                    verdict => return verdict,
                },
            }
        }
    }
}
