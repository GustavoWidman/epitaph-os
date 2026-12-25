//! xHCI command, transfer and event rings. One segment per ring.
//! Publishing the first cycle bit last keeps even a running endpoint
//! from seeing a partially written transfer descriptor.
use super::Setup;
use alloc::vec::Vec;

/// TRB type codes shared by command, transfer and event rings.
pub mod trb {
    pub const NORMAL: u8 = 1;
    pub const SETUP: u8 = 2;
    pub const DATA: u8 = 3;
    pub const STATUS: u8 = 4;
    pub const LINK: u8 = 6;
    pub const ENABLE_SLOT: u8 = 9;
    pub const DISABLE_SLOT: u8 = 10;
    pub const ADDRESS_DEVICE: u8 = 11;
    pub const CONFIGURE_ENDPOINT: u8 = 12;
    pub const EVALUATE_CONTEXT: u8 = 13;
    pub const RESET_ENDPOINT: u8 = 14;
    pub const STOP_ENDPOINT: u8 = 15;
    pub const SET_DEQUEUE: u8 = 16;
    pub const NO_OP_COMMAND: u8 = 23;
    pub const TRANSFER_EVENT: u8 = 32;
    pub const COMMAND_COMPLETION: u8 = 33;
    pub const PORT_CHANGE: u8 = 34;
}

/// Completion codes in the high byte of an event's status word.
pub mod completion {
    /// What an event that never came has.
    pub const INVALID: u8 = 0;
    pub const SUCCESS: u8 = 1;
    pub const BABBLE: u8 = 3;
    pub const TRANSACTION_ERROR: u8 = 4;
    pub const STALL: u8 = 6;
    pub const SHORT_PACKET: u8 = 13;
    pub const CONTEXT_STATE_ERROR: u8 = 19;
    pub const COMMAND_RING_STOPPED: u8 = 24;
    pub const COMMAND_ABORTED: u8 = 25;
    pub const RESERVED: u8 = 30;
    pub const SPLIT_TRANSACTION_ERROR: u8 = 36;
}

/// What an endpoint does, in its output context.
pub mod state {
    pub const RUNNING: u32 = 1;
    pub const HALTED: u32 = 2;
    pub const STOPPED: u32 = 3;
}

/// A 1 MiB request can span 257 pages with an unaligned first byte.
/// Two pages of TRBs also leave room for the link and an empty slot.
pub const BULK_ENTRIES: usize = 512;
pub const CONTROL_ENDPOINT: u8 = 4;
pub const IN_ENDPOINT: u8 = 4;
pub const EP0: u8 = 1;
/// How many contexts a device has: its slot's and one for each endpoint.
pub const CONTEXTS: usize = 32;
pub const SLOT_FLAG: u32 = 1;
pub const EP0_FLAG: u32 = 1 << EP0;
pub const EVENT_DATA: u32 = 1 << 2;
pub const LENGTH_MASK: u32 = 0x1ffff;
const TOGGLE_CYCLE: u32 = 1 << 1;
const IMMEDIATE: u32 = 1 << 6;
const DIRECTION_IN: u32 = 1 << 16;
const STATE_MASK: u32 = 7;

/// The aligned words of a DMA ring or context.
pub trait Memory {
    /// Reads a word at the given byte offset.
    fn load(&self, offset: usize) -> u32;
    /// Publishes a word at the given byte offset.
    fn store(&self, offset: usize, value: u32);
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Trb {
    /// DMA address or immediate data, depending on the TRB type.
    pub pointer: u64,
    /// Length and command-specific status bits.
    pub status: u32,
    /// Type, flags and cycle bit.
    pub control: u32,
}
pub const IOC: u32 = 1 << 5;
pub const CHAIN: u32 = 1 << 4;
pub const ISP: u32 = 1 << 2;
impl Trb {
    /// Builds a TRB with a type and its three payload fields.
    pub fn new(kind: u8, pointer: u64, status: u32, flags: u32) -> Self {
        Self {
            pointer,
            status,
            control: u32::from(kind) << 10 | flags,
        }
    }
    /// Addresses a command to a slot and endpoint context index.
    pub fn command(kind: u8, slot: u8, ep: u8, ptr: u64) -> Self {
        Self::new(kind, ptr, 0, u32::from(slot) << 24 | u32::from(ep) << 16)
    }
    /// Returns the six-bit TRB type.
    pub fn kind(self) -> u8 {
        ((self.control >> 10) & 63) as u8
    }
    /// Returns the slot ID from an event or command.
    pub fn slot(self) -> u8 {
        (self.control >> 24) as u8
    }
    /// Returns the endpoint context index.
    pub fn endpoint(self) -> u8 {
        ((self.control >> 16) & 31) as u8
    }
    /// Returns the event completion code.
    pub fn code(self) -> u8 {
        (self.status >> 24) as u8
    }
    /// Returns the residual byte count reported by a transfer event.
    pub fn residue(self) -> usize {
        (self.status & 0xff_ffff) as usize
    }

    fn publish(self, memory: &impl Memory, index: usize, cycle: bool) {
        let at = index * 16;
        memory.store(at, self.pointer as u32);
        memory.store(at + 4, (self.pointer >> 32) as u32);
        memory.store(at + 8, self.status);
        memory.store(at + 12, (self.control & !1) | u32::from(cycle));
    }
    fn read(memory: &impl Memory, index: usize, cycle: bool) -> Option<Self> {
        let at = index * 16;
        let control = memory.load(at + 12);
        if control & 1 != u32::from(cycle) {
            return None;
        }
        let pointer = u64::from(memory.load(at)) | (u64::from(memory.load(at + 4)) << 32);
        Some(Self {
            pointer,
            status: memory.load(at + 8),
            control,
        })
    }
}

/// Builds the control stages for a setup packet and a DMA data address.
pub fn control(setup: Setup, data: u64) -> Vec<Trb> {
    let length = setup.length();
    let input = setup.input();
    const NO_DATA: u32 = 0;
    const OUT_DATA: u32 = 2;
    const IN_DATA: u32 = 3;
    let trt = match (length, input) {
        (0, _) => NO_DATA,
        (_, true) => IN_DATA,
        (_, false) => OUT_DATA,
    };
    let mut td = Vec::with_capacity(3);
    td.push(Trb::new(
        trb::SETUP,
        u64::from_le_bytes(setup.0),
        8,
        IMMEDIATE | trt << 16,
    ));
    if length != 0 {
        td.push(Trb::new(
            trb::DATA,
            data,
            length as u32,
            if input { DIRECTION_IN | ISP } else { 0 },
        ));
    }
    td.push(Trb::new(
        trb::STATUS,
        0,
        0,
        IOC | if input && length != 0 {
            0
        } else {
            DIRECTION_IN
        },
    ));
    td
}

/// Builds normal TRBs from DMA addresses and lengths in bytes for a
/// transfer of `bytes` bytes with a maximum packet size of `packet` bytes.
/// No normal TRB may cross a 64 KiB boundary. TD Size counts packets
/// remaining after this TRB, capped at 31.
pub fn normal(
    ranges: impl Iterator<Item = (u64, u32)>,
    bytes: u32,
    packet: u16,
) -> Option<Vec<Trb>> {
    if packet == 0 {
        return None;
    }
    let mut td = Vec::new();
    let mut left = bytes;
    for (mut ptr, mut len) in ranges {
        while len != 0 {
            if td.len() >= BULK_ENTRIES - 2 {
                return None;
            }
            let length = len.min(65536 - (ptr as u32 & 65535));
            left = left.checked_sub(length)?;
            let packets = bytes.div_ceil(packet.into()) - (bytes - left) / u32::from(packet);
            let size = if left == 0 { 0 } else { packets.min(31) };
            td.push(Trb::new(
                trb::NORMAL,
                ptr,
                length | size << 17,
                ISP | if left == 0 { IOC } else { CHAIN },
            ));
            ptr = ptr.checked_add(u64::from(length))?;
            len -= length;
        }
    }
    (left == 0 && !td.is_empty()).then_some(td)
}

#[derive(Clone, Copy, Debug)]
pub struct Cursor {
    index: usize,
    cycle: bool,
    count: usize,
}
impl Cursor {
    /// Starts a cursor for a ring of `count` TRBs.
    pub fn new(count: usize) -> Option<Self> {
        (4..=4096).contains(&count).then_some(Self {
            index: 0,
            cycle: true,
            count,
        })
    }
    fn advance(&mut self) {
        self.index += 1;
        if self.index == self.count {
            self.index = 0;
            self.cycle = !self.cycle;
        }
    }
    /// Returns the byte offset of the next TRB.
    pub fn offset(self) -> usize {
        self.index * 16
    }
    /// Combines the next TRB address with its cycle bit.
    pub fn dequeue(self, base: u64) -> u64 {
        (base + self.offset() as u64) | u64::from(self.cycle)
    }
    /// Consumes an event only after the controller publishes its cycle bit.
    pub fn event(&mut self, memory: &impl Memory) -> Option<Trb> {
        let trb = Trb::read(memory, self.index, self.cycle)?;
        self.advance();
        Some(trb)
    }
    /// Controller side of a single-segment command or transfer ring.
    pub fn consume(&mut self, memory: &impl Memory, base: u64) -> Option<Trb> {
        let trb = Trb::read(memory, self.index, self.cycle)?;
        if self.index + 1 == self.count {
            if trb.kind() != trb::LINK || trb.pointer != base || trb.control & TOGGLE_CYCLE == 0 {
                return None;
            }
            self.advance();
            return self.event(memory);
        }
        self.advance();
        Some(trb)
    }
}

/// A producer publishes complete TDs. Its owner reserves ring space
/// through completion, including on both sides of a link.
pub struct Producer {
    base: u64,
    cursor: Cursor,
}
#[derive(Clone, Copy, Debug)]
pub struct Pending {
    base: u64,
    start: usize,
    slots: usize,
    len: usize,
}
impl Pending {
    /// A short normal TRB reports its own residual length. The controller
    /// skips every subsequent TRB of that TD.
    pub fn residual(self, event: Trb, td: &[Trb]) -> Option<usize> {
        let index = self.index(event)?;
        if td.len() != self.len {
            return None;
        }
        let length = |trb: &Trb| (trb.status & LENGTH_MASK) as usize;
        if event.residue() > length(&td[index]) {
            return None;
        }
        let skipped = match event.code() {
            completion::SHORT_PACKET => td[index + 1..].iter().map(length).sum(),
            completion::SUCCESS if index + 1 == self.len => 0,
            _ => return None,
        };
        Some(event.residue() + skipped)
    }

    /// Returns the zero-based TRB index within this outstanding transfer.
    pub fn index(self, event: Trb) -> Option<usize> {
        let offset = event.pointer.checked_sub(self.base)?;
        if offset % 16 != 0
            || offset / 16 >= self.slots as u64
            || !(completion::SUCCESS..=completion::SPLIT_TRANSACTION_ERROR).contains(&event.code())
            || event.code() == completion::RESERVED
        {
            return None;
        }
        let index = (offset as usize / 16 + self.slots - self.start) % self.slots;
        (index < self.len).then_some(index)
    }

    /// Makes a command one that does nothing, for a controller that stopped
    /// before it and starts there again.
    pub fn cancel(self, memory: &impl Memory) {
        let cycle = memory.load(self.start * 16 + 12) & 1 != 0;
        Trb::new(trb::NO_OP_COMMAND, 0, 0, 0).publish(memory, self.start, cycle);
    }
}
impl Producer {
    /// Checks alignment and the 64 KiB boundary of a ring of `count` TRBs.
    pub fn new(base: u64, count: usize) -> Option<Self> {
        let cursor = Cursor::new(count)?;
        if base & 63 != 0 || base.checked_add(count as u64 * 16 - 1)? >> 16 != base >> 16 {
            return None;
        }
        Some(Self { base, cursor })
    }
    /// Returns the DMA dequeue address with its cycle bit.
    pub fn dequeue(&self) -> u64 {
        self.cursor.dequeue(self.base)
    }
    /// Publishes one transfer and returns the range of valid completions.
    pub fn submit(&mut self, memory: &impl Memory, td: &[Trb]) -> Option<Pending> {
        let first = self.cursor;
        if td.is_empty() || td.len() > first.count - 2 {
            return None;
        }
        for (index, &trb) in td.iter().enumerate() {
            if index != 0 {
                trb.publish(memory, self.cursor.index, self.cursor.cycle);
            }
            self.cursor.advance();
            if self.cursor.index == first.count - 1 {
                Trb::new(
                    trb::LINK,
                    self.base,
                    0,
                    TOGGLE_CYCLE | (trb.control & CHAIN),
                )
                .publish(memory, self.cursor.index, self.cursor.cycle);
                self.cursor.advance();
            }
        }
        td[0].publish(memory, first.index, first.cycle);
        Some(Pending {
            base: self.base,
            start: first.index,
            slots: first.count - 1,
            len: td.len(),
        })
    }
}

/// Input context index 0 is the control context, 1 the slot, 2..=32
/// the endpoints. Only the first 32 bytes of each carry fields.
#[derive(Clone, Copy)]
pub struct Layout(
    /// True for 64-byte contexts and false for 32-byte contexts.
    pub bool,
);
impl Layout {
    /// Reads the controller-owned state in the output endpoint context.
    pub fn state(self, output: &impl Memory, dci: u8) -> u32 {
        output.load(self.offset(dci.into())) & STATE_MASK
    }

    /// Reinstalls a running bulk endpoint after CLEAR_FEATURE reset the
    /// device toggle. Dropping and adding it in one command resets the
    /// host toggle without disrupting the other endpoints on the slot.
    pub fn reset_toggle(
        self,
        input: &impl Memory,
        output: &impl Memory,
        address: u64,
        slot: u8,
        dci: u8,
        dequeue: u64,
    ) -> Trb {
        let flag = 1u32 << dci;
        self.write(input, 0, &[flag, flag | SLOT_FLAG]);
        self.write(input, 1, &[output.load(0), output.load(4), output.load(8)]);
        let at = self.offset(dci.into());
        self.write(
            input,
            usize::from(dci) + 1,
            &[
                output.load(at) & !STATE_MASK,
                output.load(at + 4),
                dequeue as u32,
                (dequeue >> 32) as u32,
                output.load(at + 16),
            ],
        );
        Trb::command(trb::CONFIGURE_ENDPOINT, slot, 0, address)
    }

    /// Returns the byte offset of a context by its array index.
    pub fn offset(self, index: usize) -> usize {
        index * if self.0 { 64 } else { 32 }
    }
    /// Writes consecutive words at the start of context `index`.
    pub fn write(self, memory: &impl Memory, index: usize, words: &[u32]) {
        for (position, &word) in words.iter().enumerate() {
            memory.store(self.offset(index) + position * 4, word);
        }
    }
}

#[derive(Clone, Copy, Default, Debug)]
pub struct Slot {
    /// Five downstream port numbers packed into four bits each.
    pub route: u32,
    /// Port speed ID of the negotiated link.
    pub speed: u8,
    /// One-based root port number.
    pub root: u8,
    /// Number of downstream ports, zero for a non-hub.
    pub ports: u8,
    /// Whether each port has its own transaction translator.
    pub multi_tt: bool,
    /// Slot ID of the high-speed translating hub.
    pub tt: u8,
    /// Port number on the translating hub.
    pub tt_port: u8,
    /// Translator delay in units of eight full-speed bit times minus one.
    pub think: u8,
}
impl Slot {
    /// Encodes the slot through its highest enabled endpoint index.
    pub fn words(self, entries: u8) -> [u32; 3] {
        [
            self.route
                | u32::from(self.speed) << 20
                | u32::from(self.multi_tt) << 25
                | u32::from(self.ports != 0) << 26
                | u32::from(entries) << 27,
            u32::from(self.root) << 16 | u32::from(self.ports) << 24,
            u32::from(self.tt) | u32::from(self.tt_port) << 8 | u32::from(self.think) << 16,
        ]
    }
}
/// Encodes packet size and payload in bytes, interval as a microframe exponent, and the DMA dequeue pointer.
pub fn endpoint(
    kind: u8,
    packet: u16,
    interval: u8,
    burst: u8,
    payload: u16,
    dequeue: u64,
) -> [u32; 5] {
    [
        u32::from(interval) << 16,
        6 | u32::from(kind) << 3 | u32::from(burst) << 8 | u32::from(packet) << 16,
        dequeue as u32,
        (dequeue >> 32) as u32,
        u32::from(if kind == CONTROL_ENDPOINT { 8 } else { packet }) | u32::from(payload) << 16,
    ]
}

#[derive(Clone, Debug)]
pub enum Capability {
    /// Byte offset of the legacy handoff registers in the BAR.
    Legacy(usize),
    /// One supported protocol and its contiguous range of root ports.
    Protocol {
        /// Major USB revision.
        major: u8,
        /// Minor USB revision in binary-coded decimal.
        minor: u8,
        /// First one-based root port number.
        first: u8,
        /// Number of root ports in the range.
        count: u8,
        /// Slot type used in Enable Slot.
        slot_type: u8,
        /// Kilobits per second indexed by speed ID, zero for an unspecified rate.
        rates: [u32; 16],
    },
}
/// Walk the forward-only extended capability list inside the BAR.
/// Rates are in kilobits/s, including 1.5 Mb/s low speed.
pub fn capabilities(
    first: usize,
    bytes: usize,
    read: impl Fn(usize) -> u32,
) -> Option<Vec<Capability>> {
    let mut at = first;
    const LEGACY: u8 = 1;
    const PROTOCOL: u8 = 2;
    const USB: u32 = u32::from_le_bytes(*b"USB ");
    let mut caps = Vec::new();
    for _ in 0..256 {
        if at == 0 {
            return Some(caps);
        }
        if !at.is_multiple_of(4) || at.checked_add(4)? > bytes {
            return None;
        }
        let header = read(at);
        let next = ((header >> 8) & 255) as usize * 4;
        let end = if next == 0 {
            bytes
        } else {
            at.checked_add(next)?.min(bytes)
        };
        match header as u8 {
            LEGACY if end - at >= 8 => caps.push(Capability::Legacy(at)),
            PROTOCOL if end - at >= 16 && read(at + 4) == USB => {
                let ports = read(at + 8);
                let length = (ports >> 28) as usize;
                if end - at < 16 + length * 4 {
                    return None;
                }
                let mut rates = [0; 16];
                for index in 0..length {
                    let psi = read(at + 16 + index * 4);
                    let rate = u64::from(psi >> 16) * 1000u64.pow(psi >> 4 & 3) / 1000;
                    rates[(psi & 15) as usize] = rate.min(u64::from(u32::MAX)) as u32;
                }
                caps.push(Capability::Protocol {
                    major: (header >> 24) as u8,
                    minor: (header >> 16) as u8,
                    first: ports as u8,
                    count: (ports >> 8) as u8,
                    slot_type: (read(at + 12) & 31) as u8,
                    rates,
                });
            }
            _ => {}
        }
        if next == 0 {
            return Some(caps);
        }
        at = at.checked_add(next)?;
    }
    None
}
