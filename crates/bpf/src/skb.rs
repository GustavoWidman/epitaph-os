//! Extended programs on the IP packets of a control group. The verifier
//! resolves pointers to constant offsets, map numbers and context fields.
//! No kernel address enters the register file.

use alloc::{boxed::Box, collections::BTreeMap, sync::Arc, vec::Vec};
use core::{
    fmt,
    net::IpAddr,
    ops::Range,
    sync::atomic::{AtomicU64, Ordering},
};

use crate::{
    device::{Instruction, MAX_INSTRUCTIONS},
    map::Map,
};

const STACK: usize = 512;
const FP: usize = 10;

/// The network header is at byte zero in either direction.
pub trait Packet {
    fn length(&self) -> u32;
    fn protocol(&self) -> u16;
    /// The number of the interface that it came in on or leaves through.
    fn interface(&self) -> u32;
    fn load(&self, offset: u32, into: &mut [u8]) -> bool;
}

/// What all packets of a flow in one direction have in common.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Flow {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub interface: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    Operation(usize),
    Access(usize),
    Descriptor(i32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Holds {
    Empty,
    Constant(u64),
    Verdict,
    Number,
    Context,
    Stack(usize),
    Map(usize),
    Nullable(usize),
    Value(usize),
    /// A byte of the only value of a map.
    Global(usize, usize),
}

impl Holds {
    fn scalar(self) -> bool {
        matches!(self, Self::Constant(_) | Self::Verdict | Self::Number)
    }
    fn verdict(self) -> bool {
        matches!(self, Self::Constant(0 | 1) | Self::Verdict)
    }
    fn range(self, offset: i16, size: usize) -> Option<Range<usize>> {
        let Self::Stack(base) = self else { return None };
        let start = base.checked_add_signed(offset as isize)?;
        let end = start.checked_add(size)?;
        (end <= STACK).then_some(start..end)
    }
}

#[derive(Clone, Copy)]
struct State {
    registers: [Holds; 11],
    written: [u64; STACK / 64],
}

impl State {
    fn join(&mut self, other: Self) {
        for (here, there) in self.registers.iter_mut().zip(other.registers) {
            if *here != there {
                *here = if here.verdict() && there.verdict() {
                    Holds::Verdict
                } else if here.scalar() && there.scalar() {
                    Holds::Number
                } else {
                    Holds::Empty
                };
            }
        }
        for (here, there) in self.written.iter_mut().zip(other.written) {
            *here &= there;
        }
    }

    fn write(&mut self, range: Range<usize>) {
        for byte in range {
            self.written[byte / 64] |= 1 << (byte % 64);
        }
    }

    fn initialized(&self, mut range: Range<usize>) -> bool {
        range.all(|byte| self.written[byte / 64] & (1 << (byte % 64)) != 0)
    }
}

#[derive(Debug)]
enum Op {
    Skip,
    Set(usize, u64),
    Copy(usize, usize),
    Or(usize, u32),
    Length(usize),
    Protocol(usize),
    Interface(usize),
    /// The low half of a register, without the rest of it.
    Narrow(usize, usize),
    /// `size` bytes at `at` of the only value of a map.
    Global {
        to: usize,
        slot: usize,
        at: usize,
        size: usize,
    },
    Store(usize, usize),
    StoreImmediate(usize, [u8; 4]),
    LoadBytes(u32, Range<usize>),
    Probe(u32, Range<usize>, Box<Probe>),
    Lookup(usize, Range<usize>),
    Add(usize, usize),
    Branch {
        register: usize,
        /// The bits of the register to compare.
        mask: u64,
        value: u64,
        equal: bool,
        target: usize,
    },
    Jump(usize),
    Exit,
}

#[derive(Debug)]
struct Probe {
    slot: usize,
    prefix: [u8; 4],
    next: usize,
}

/// Fold a byte load, the prefix length store and a lookup. The intervening
/// operations remain available to branches that enter partway through.
fn fold_probes(ops: &mut [Op]) {
    for pc in 0..ops.len() {
        let Op::LoadBytes(start, ref range) = ops[pc] else {
            continue;
        };
        let Some(at) = (pc + 1..ops.len()).find(|&i| !matches!(ops[i], Op::Skip)) else {
            continue;
        };
        let [Op::StoreImmediate(offset, prefix), Op::Lookup(slot, key), ..] = &ops[at..] else {
            continue;
        };
        if *offset == key.start && key.start + 4 == range.start && key.end == range.end {
            let probe = Probe {
                slot: *slot,
                prefix: *prefix,
                next: at + 2,
            };
            ops[pc] = Op::Probe(start, range.clone(), Box::new(probe));
        }
    }
}

/// A constant-key addition to a permanent array entry. An update either
/// counts a fixed amount per packet or adds the packet length.
struct Counter {
    words: Arc<Vec<AtomicU64>>,
    word: usize,
    amount: Option<u64>,
}

pub struct Program {
    accounting: Option<Action>,
    raw: Vec<Instruction>,
    ops: Vec<Op>,
    maps: Vec<Arc<dyn Map>>,
}

impl fmt::Debug for Program {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Program")
            .field("ops", &self.ops)
            .finish_non_exhaustive()
    }
}

impl Program {
    /// They name each map by its number.
    pub fn instructions(&self) -> &[Instruction] {
        &self.raw
    }
    pub fn maps(&self) -> &[Arc<dyn Map>] {
        &self.maps
    }

    /// Every edge is forward. By the time an instruction is decoded, all
    /// incoming states are known, including both sides of a null check.
    pub fn check(
        mut raw: Vec<Instruction>,
        mut resolve: impl FnMut(i32) -> Option<Arc<dyn Map>>,
    ) -> Result<Self, Refused> {
        use Holds::*;
        use Refused::{Access, Operation};
        if raw.is_empty()
            || raw.len() > MAX_INSTRUCTIONS
            || raw.last().is_none_or(|i| i.code != 0x95)
        {
            return Err(Operation(raw.len()));
        }
        let mut ops = Vec::with_capacity(raw.len());
        let mut maps: Vec<Arc<dyn crate::map::Map>> = Vec::new();
        let mut state = State {
            registers: [Empty; 11],
            written: [0; STACK / 64],
        };
        state.registers[1] = Context;
        state.registers[FP] = Stack(STACK);
        let mut targets = BTreeMap::<usize, State>::new();
        let mut falls = true;
        while ops.len() < raw.len() {
            let at = ops.len();
            if let Some(incoming) = targets.remove(&at) {
                if falls {
                    state.join(incoming);
                } else {
                    state = incoming;
                }
            } else if !falls {
                return Err(Operation(at));
            }
            falls = true;
            let Instruction {
                code,
                to,
                from,
                offset,
                value,
            } = raw[at];
            let (to, from) = (to as usize, from as usize);
            if to > FP || from > FP {
                return Err(Operation(at));
            }
            let (dst, src) = (state.registers[to], state.registers[from]);
            let immediate = from == 0 && offset == 0;
            let op = match code {
                0xb7 | 0xb4 if to != FP && immediate => {
                    let number = if code == 0xb4 {
                        value as u32 as u64
                    } else {
                        value as u64
                    };
                    state.registers[to] = Constant(number);
                    Op::Set(to, number)
                }
                0xbf if to != FP && offset == 0 && value == 0 => {
                    state.registers[to] = src;
                    match src {
                        Context | Stack(_) | Map(_) | Global(..) => Op::Skip,
                        _ if src.scalar() => Op::Copy(to, from),
                        _ => return Err(Access(at)),
                    }
                }
                0xbc if to != FP && offset == 0 && value == 0 => {
                    state.registers[to] = match src {
                        Constant(number) => Constant(number as u32 as u64),
                        Verdict => Verdict,
                        Number => Number,
                        _ => return Err(Access(at)),
                    };
                    Op::Narrow(to, from)
                }
                0x07 if to != FP && immediate => {
                    let Stack(base) = dst else {
                        return Err(Access(at));
                    };
                    let end = base
                        .checked_add_signed(value as isize)
                        .filter(|&n| n <= STACK)
                        .ok_or(Access(at))?;
                    state.registers[to] = Stack(end);
                    Op::Skip
                }
                0x44 if to != FP && immediate => {
                    if !dst.scalar() {
                        return Err(Access(at));
                    }
                    state.registers[to] = Number;
                    Op::Or(to, value as u32)
                }
                0x61 | 0x69 | 0x71 if to != FP && value == 0 => {
                    state.registers[to] = Number;
                    match (src, code, offset) {
                        (Context, 0x61, 0) => Op::Length(to),
                        (Context, 0x61, 16) => Op::Protocol(to),
                        (Context, 0x61, 40) => Op::Interface(to),
                        (Global(slot, base), ..) => {
                            let size = match code {
                                0x61 => 4,
                                0x69 => 2,
                                _ => 1,
                            };
                            let end = |start: usize| start.checked_add(size);
                            let start = base
                                .checked_add_signed(offset.into())
                                .filter(|&start| {
                                    end(start).is_some_and(|end| end <= maps[slot].value_size())
                                })
                                .ok_or(Access(at))?;
                            Op::Global {
                                to,
                                slot,
                                at: start,
                                size,
                            }
                        }
                        _ => return Err(Access(at)),
                    }
                }
                0x62 | 0x63 if (code == 0x62 && from == 0) || (code == 0x63 && value == 0) => {
                    let range = dst.range(offset, 4).ok_or(Access(at))?;
                    let start = range.start;
                    if start % 4 != 0 {
                        return Err(Access(at));
                    }
                    state.write(range);
                    if code == 0x62 {
                        Op::StoreImmediate(start, value.to_ne_bytes())
                    } else if src.scalar() {
                        Op::Store(start, from)
                    } else {
                        return Err(Access(at));
                    }
                }
                0x18 if to != FP && matches!(from, 1 | 2) && offset == 0 => {
                    let second = raw.get(at + 1).copied().unwrap_or(raw[at]);
                    let start = second.value as u32 as usize;
                    let clear = Instruction {
                        value: second.value,
                        ..Instruction::default()
                    };
                    if second != clear || from == 1 && start != 0 || targets.contains_key(&(at + 1))
                    {
                        return Err(Operation(at));
                    }
                    let map = resolve(value).ok_or(Refused::Descriptor(value))?;
                    raw[at].value = map.id() as i32;
                    let slot = maps
                        .iter()
                        .position(|m| m.id() == map.id())
                        .unwrap_or_else(|| {
                            maps.push(map);
                            maps.len() - 1
                        });
                    state.registers[to] = if from == 1 {
                        Map(slot)
                    } else if maps[slot].only().is_some() && start < maps[slot].value_size() {
                        Global(slot, start)
                    } else {
                        return Err(Operation(at));
                    };
                    ops.push(Op::Skip);
                    Op::Skip
                }
                0x85 if to == 0 && immediate => {
                    let (result, call) = match (
                        value,
                        state.registers[1],
                        state.registers[2],
                        state.registers[4],
                    ) {
                        (1, Map(slot), key, _) => {
                            let range = key.range(0, maps[slot].key_size()).ok_or(Access(at))?;
                            if !state.initialized(range.clone()) {
                                return Err(Access(at));
                            }
                            (Nullable(slot), Op::Lookup(slot, range))
                        }
                        (26, Context, Constant(start), Constant(size)) if size > 0 => {
                            let range = state.registers[3]
                                .range(0, size as usize)
                                .ok_or(Access(at))?;
                            state.write(range.clone());
                            (Number, Op::LoadBytes(start as u32, range))
                        }
                        (1 | 26, ..) => return Err(Access(at)),
                        _ => return Err(Operation(at)),
                    };
                    state.registers[0] = result;
                    state.registers[1..=5].fill(Empty);
                    call
                }
                0xdb if value == 0 => {
                    let Value(slot) = dst else {
                        return Err(Access(at));
                    };
                    if !src.scalar()
                        || offset < 0
                        || offset % 8 != 0
                        || offset as usize + 8 > maps[slot].value_size()
                    {
                        return Err(Access(at));
                    }
                    Op::Add(offset as usize / 8, from)
                }
                0x15 | 0x55 | 0x16 | 0x56 | 0x05 if from == 0 && offset >= 0 => {
                    let target = at + 1 + offset as usize;
                    if target >= raw.len() {
                        return Err(Operation(at));
                    }
                    let mut taken = state;
                    let equal = matches!(code, 0x15 | 0x16);
                    let mask = match code {
                        0x16 | 0x56 => u64::from(u32::MAX),
                        _ => u64::MAX,
                    };
                    let branch = if code == 0x05 {
                        if to != 0 || value != 0 {
                            return Err(Operation(at));
                        }
                        falls = false;
                        Op::Jump(target)
                    } else {
                        match dst {
                            Nullable(slot) if value == 0 && mask == u64::MAX => {
                                let (null, valid) = if equal {
                                    (&mut taken, &mut state)
                                } else {
                                    (&mut state, &mut taken)
                                };
                                null.registers[to] = Constant(0);
                                valid.registers[to] = Value(slot);
                            }
                            _ if dst.scalar() => {}
                            _ => return Err(Access(at)),
                        }
                        Op::Branch {
                            register: to,
                            mask,
                            value: value as u64 & mask,
                            equal,
                            target,
                        }
                    };
                    targets
                        .entry(target)
                        .and_modify(|s| s.join(taken))
                        .or_insert(taken);
                    branch
                }
                0x95 if to == 0 && immediate && value == 0 => {
                    if !dst.verdict() {
                        return Err(Access(at));
                    }
                    falls = false;
                    Op::Exit
                }
                _ => return Err(Operation(at)),
            };
            ops.push(op);
        }
        fold_probes(&mut ops);
        let accounting = specialize(&ops, &maps, None).filter(Action::accepts);
        Ok(Self {
            raw,
            ops,
            maps,
            accounting,
        })
    }

    pub fn only_counts(&self) -> bool {
        self.accounting.is_some()
    }

    /// A local TCP write can account for several segments together.
    pub fn count(&self, packets: u64, bytes: u64) {
        if let Some(action) = &self.accounting {
            action.count(packets, bytes);
        }
    }

    /// Fold only reads that are invariant for the flow.
    pub fn for_flow(&self, flow: &Flow) -> Option<Action> {
        specialize(&self.ops, &self.maps, Some(flow))
    }

    pub fn allows(&self, packet: &impl Packet) -> bool {
        if self.only_counts() {
            self.count(1, packet.length().into());
            return true;
        }
        let mut registers = [0u64; 11];
        let mut stack = [0u8; STACK];
        let mut entry = None;
        let mut pc = 0;
        while let Some(op) = self.ops.get(pc) {
            pc += 1;
            match *op {
                Op::Skip => {}
                Op::Set(to, value) => registers[to] = value,
                Op::Copy(to, from) => registers[to] = registers[from],
                Op::Or(to, value) => registers[to] = u64::from(registers[to] as u32 | value),
                Op::Length(to) => registers[to] = packet.length().into(),
                Op::Protocol(to) => registers[to] = packet.protocol().into(),
                Op::Interface(to) => registers[to] = packet.interface().into(),
                Op::Narrow(to, from) => registers[to] = registers[from] as u32 as u64,
                Op::Global { to, slot, at, size } => {
                    let value = self.maps[slot].only().and_then(|v| v.load(at, size));
                    let Some(value) = value else { return false };
                    registers[to] = value;
                }
                Op::Store(start, from) => {
                    stack[start..start + 4].copy_from_slice(&(registers[from] as u32).to_ne_bytes())
                }
                Op::StoreImmediate(start, value) => stack[start..start + 4].copy_from_slice(&value),
                Op::LoadBytes(start, ref range) => {
                    let into = &mut stack[range.clone()];
                    registers[0] = if packet.load(start, into) {
                        0
                    } else {
                        into.fill(0);
                        (-14i64) as u64
                    };
                }
                Op::Probe(start, ref range, ref probe) => {
                    if !packet.load(start, &mut stack[range.clone()]) {
                        stack[range.clone()].fill(0);
                    }
                    let key = &mut stack[range.start - 4..range.end];
                    key[..4].copy_from_slice(&probe.prefix);
                    entry = self.maps[probe.slot].lookup(key);
                    registers[0] = u64::from(entry.is_some());
                    pc = probe.next;
                }
                Op::Lookup(slot, ref range) => {
                    entry = self.maps[slot].lookup(&stack[range.clone()]);
                    registers[0] = u64::from(entry.is_some());
                }
                Op::Add(word, from) => {
                    let Some(counter) = entry.as_ref().and_then(|v| v.words().get(word)) else {
                        return false;
                    };
                    counter.fetch_add(registers[from], Ordering::Relaxed);
                }
                Op::Branch {
                    register,
                    mask,
                    value,
                    equal,
                    target,
                } => {
                    if (registers[register] & mask == value) == equal {
                        pc = target;
                    }
                }
                Op::Jump(target) => pc = target,
                Op::Exit => return registers[0] == 1,
            }
        }
        false
    }
}

/// A verdict and its side effects. Evaluating a flow never executes
/// additions. Delivery or the ordinary packet path does that, once.
pub struct Action {
    allow: bool,
    counters: Vec<Counter>,
    revisions: Vec<(Arc<AtomicU64>, u64)>,
}

impl Action {
    pub fn accept() -> Self {
        Self {
            allow: true,
            counters: Vec::new(),
            revisions: Vec::new(),
        }
    }

    pub fn append(&mut self, other: Self) {
        self.allow &= other.allow;
        self.counters.extend(other.counters);
        self.revisions.extend(other.revisions);
    }

    pub fn accepts(&self) -> bool {
        self.allow
    }

    #[inline]
    pub fn valid(&self) -> bool {
        self.revisions
            .iter()
            .all(|(revision, seen)| revision.load(Ordering::Acquire) == *seen)
    }

    #[inline]
    pub fn count(&self, packets: u64, bytes: u64) {
        for counter in &self.counters {
            let n = counter
                .amount
                .map_or(bytes, |amount| packets.wrapping_mul(amount));
            counter.words[counter.word].fetch_add(n, Ordering::Relaxed);
        }
    }
}

fn load_address(&Flow { src, dst, .. }: &Flow, start: u32, into: &mut [u8]) -> Option<()> {
    // Only the contiguous source and destination fields are invariant.
    let mut bytes = [0; 32];
    let (base, addresses) = match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            bytes[..4].copy_from_slice(&src.octets());
            bytes[4..8].copy_from_slice(&dst.octets());
            (12, &bytes[..8])
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            bytes[..16].copy_from_slice(&src.octets());
            bytes[16..].copy_from_slice(&dst.octets());
            (8, &bytes[..])
        }
        _ => return None,
    };
    let offset = (start as usize).checked_sub(base)?;
    into.copy_from_slice(addresses.get(offset..offset + into.len())?);
    Some(())
}

/// Evaluate the checked operations with unknown length and, at program
/// load, unknown endpoints. Only fixed array additions may survive.
fn specialize(ops: &[Op], maps: &[Arc<dyn Map>], flow: Option<&Flow>) -> Option<Action> {
    #[derive(Clone, Copy)]
    enum Scalar {
        Constant(u64),
        Length,
        Unknown,
    }
    impl Scalar {
        fn known(self) -> Option<u64> {
            match self {
                Self::Constant(n) => Some(n),
                _ => None,
            }
        }
    }
    use Scalar::*;
    let mut registers = [Unknown; 11];
    let mut stack = [0; STACK];
    let mut entry = None;
    let mut action = Action::accept();
    let mut pc = 0;
    while let Some(op) = ops.get(pc) {
        pc += 1;
        match *op {
            Op::Skip => {}
            Op::Set(to, n) => registers[to] = Constant(n),
            Op::Copy(to, from) => registers[to] = registers[from],
            Op::Or(to, n) => registers[to] = Constant(u64::from(registers[to].known()? as u32 | n)),
            Op::Length(to) => registers[to] = Length,
            Op::Protocol(to) => {
                registers[to] = match flow.map(|flow| flow.src) {
                    Some(IpAddr::V4(_)) => Constant(0x0800u16.to_be().into()),
                    Some(IpAddr::V6(_)) => Constant(0x86ddu16.to_be().into()),
                    None => Unknown,
                }
            }
            Op::Interface(to) => {
                registers[to] = flow.map_or(Unknown, |flow| Constant(flow.interface.into()));
            }
            Op::Narrow(to, from) => {
                registers[to] = match registers[from] {
                    Constant(n) => Constant(n as u32 as u64),
                    // A length has 32 bits.
                    other => other,
                }
            }
            Op::Global { to, slot, at, size } => {
                registers[to] = match maps[slot].constant() {
                    true => Constant(maps[slot].only()?.load(at, size)?),
                    false => Unknown,
                }
            }
            Op::Store(start, from) => stack[start..start + 4]
                .copy_from_slice(&(registers[from].known()? as u32).to_ne_bytes()),
            Op::StoreImmediate(start, value) => stack[start..start + 4].copy_from_slice(&value),
            Op::LoadBytes(start, ref range) | Op::Probe(start, ref range, _) => {
                load_address(flow?, start, &mut stack[range.clone()])?;
                registers[0] = Constant(0);
            }
            Op::Lookup(map, ref range) => {
                let map = &maps[map];
                let key = &stack[range.clone()];
                if let Some(revision) = map.revision() {
                    flow?;
                    // Sample before lookup, including misses. A concurrent
                    // change invalidates this action even on its first use.
                    let seen = revision.load(Ordering::Acquire);
                    action.revisions.push((revision.clone(), seen));
                    registers[0] = Constant(u64::from(map.lookup(key).is_some()));
                    entry = None;
                } else {
                    let crate::map::Value::Array(words, range) = map.lookup(key)? else {
                        return None;
                    };
                    entry = Some((words, range.start));
                    registers[0] = Constant(1);
                }
            }
            Op::Add(word, from) => {
                let (words, start) = entry?;
                let amount = match registers[from] {
                    Constant(n) => Some(n),
                    Length => None,
                    Unknown => return None,
                };
                action.counters.push(Counter {
                    words: words.clone(),
                    word: start + word,
                    amount,
                });
            }
            Op::Branch {
                register,
                mask,
                value,
                equal,
                target,
            } => {
                if (registers[register].known()? & mask == value) == equal {
                    pc = target;
                }
            }
            Op::Jump(target) => pc = target,
            Op::Exit => {
                action.allow = registers[0].known()? == 1;
                return Some(action);
            }
        }
    }
    None
}
