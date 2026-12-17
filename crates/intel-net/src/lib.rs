//! Intel copper Ethernet controllers. All offsets are bytes in BAR 0.
#![no_std]
#![forbid(unsafe_code)]

mod control;
pub mod descriptor;
mod interrupt;
pub mod registers;
pub use control::*;
pub use interrupt::Interrupts;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    E1000e,
    Igb,
    Igc,
}

impl Family {
    pub const fn driver(self) -> &'static str {
        match self {
            Self::E1000e => "e1000e",
            Self::Igb => "igb",
            Self::Igc => "igc",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layout {
    Desktop,
    Chipset,
    Sunrise,
    DualPort,
    Server,
    MultiGig,
}

#[derive(Clone, Copy, Debug)]
pub struct Model {
    pub name: &'static str,
    pub family: Family,
    pub layout: Layout,
    pub queues: usize,
    pub mtu: usize,
    ids: &'static [u16],
}

use Family::*;
use Layout::*;
const INTEL: u16 = 0x8086;
const MODELS: &[Model] = &[
    Model {
        name: "82574",
        family: E1000e,
        layout: Desktop,
        queues: 2,
        mtu: 9000,
        ids: &[0x10d3, 0x10f6],
    },
    Model {
        name: "82579",
        family: E1000e,
        layout: Chipset,
        queues: 1,
        mtu: 1500,
        ids: &[0x1502, 0x1503],
    },
    Model {
        name: "I217",
        family: E1000e,
        layout: Chipset,
        queues: 1,
        mtu: 1500,
        ids: &[0x153a, 0x153b],
    },
    Model {
        name: "I218",
        family: E1000e,
        layout: Chipset,
        queues: 1,
        mtu: 1500,
        ids: &[0x1559, 0x155a, 0x15a0, 0x15a1, 0x15a2, 0x15a3],
    },
    Model {
        name: "I219",
        family: E1000e,
        layout: Sunrise,
        queues: 1,
        mtu: 1500,
        ids: &[
            0x156f, 0x1570, 0x15b7, 0x15b8, 0x15b9, 0x15d7, 0x15d8, 0x15e3, 0x15d6, 0x15bd, 0x15be,
            0x15bb, 0x15bc, 0x15df, 0x15e0, 0x15e1, 0x15e2, 0x0d4e, 0x0d4f, 0x0d4c, 0x0d4d, 0x0d53,
            0x0d55, 0x15fb, 0x15fc, 0x15f9, 0x15fa, 0x15f4, 0x15f5, 0x0dc5, 0x0dc6, 0x1a1e, 0x1a1f,
            0x1a1c, 0x1a1d, 0x0dc7, 0x0dc8, 0x550a, 0x550b, 0x550c, 0x550d, 0x550e, 0x550f, 0x5510,
            0x5511, 0x57a0, 0x57a1, 0x57b3, 0x57b4, 0x57b7, 0x57b8, 0x57b9, 0x57ba,
        ],
    },
    Model {
        name: "82576",
        family: Igb,
        layout: DualPort,
        queues: 8,
        mtu: 9000,
        ids: &[0x10c9, 0x10e8, 0x1526, 0x150a],
    },
    Model {
        name: "82580",
        family: Igb,
        layout: Server,
        queues: 8,
        mtu: 9000,
        ids: &[0x150e, 0x1516],
    },
    Model {
        name: "I350",
        family: Igb,
        layout: Server,
        queues: 8,
        mtu: 9000,
        ids: &[0x1521],
    },
    Model {
        name: "I210",
        family: Igb,
        layout: Server,
        queues: 4,
        mtu: 9000,
        ids: &[0x1533, 0x157b],
    },
    Model {
        name: "I211",
        family: Igb,
        layout: Server,
        queues: 2,
        mtu: 9000,
        ids: &[0x1539],
    },
    Model {
        name: "I225",
        family: Igc,
        layout: MultiGig,
        queues: 4,
        mtu: 9000,
        ids: &[0x15f2, 0x15f3, 0x15f8, 0x3100, 0x3101, 0x5502, 0x0d9f],
    },
    Model {
        name: "I226",
        family: Igc,
        layout: MultiGig,
        queues: 4,
        mtu: 9000,
        ids: &[0x125b, 0x125c, 0x125d, 0x3102, 0x5503],
    },
];

pub fn model(vendor: u16, id: u16) -> Option<&'static Model> {
    MODELS
        .iter()
        .find(|m| vendor == INTEL && m.ids.contains(&id))
}

impl Model {
    pub fn advanced(&self) -> bool {
        self.family != E1000e
    }

    pub fn integrated(&self) -> bool {
        matches!(self.layout, Chipset | Sunrise)
    }
}

/// Producer and consumer are software cursors. Leaving one descriptor free
/// makes an equal head and tail unambiguously empty for the controller.
#[derive(Default)]
pub struct Ring {
    head: usize,
    tail: usize,
}
pub const COUNT: usize = 256;
pub const STRIDE: usize = 16;
pub const BYTES: usize = COUNT * STRIDE;
impl Ring {
    pub fn head(&self) -> usize {
        self.head
    }

    pub fn tail(&self) -> usize {
        self.tail
    }

    pub fn free(&self) -> usize {
        (self.head + COUNT - 1 - self.tail) % COUNT
    }

    pub fn push(&mut self) -> Option<usize> {
        if self.free() == 0 {
            return None;
        }
        let at = self.tail;
        self.tail = (at + 1) % COUNT;
        Some(at)
    }

    /// Only an in-order packet's last descriptor can retire the chain.
    pub fn complete(&mut self, head: usize, last: usize, done: bool) -> bool {
        if !done
            || head != self.head
            || last >= COUNT
            || (last + COUNT - head) % COUNT >= COUNT - 1 - self.free()
        {
            return false;
        }
        self.head = (last + 1) % COUNT;
        true
    }
}

#[cfg(test)]
mod tests;
