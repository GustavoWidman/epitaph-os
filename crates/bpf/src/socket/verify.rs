//! Follows every way through a program, with what the registers and the
//! stack may hold on it.
//!
//! The states at instructions that more than one way leads to are kept. A
//! way ends where it comes to one that was followed to its end before and
//! leaves everything open that this one does: nothing new can happen from
//! there. A way that comes to a state it has itself been in goes round for
//! ever. Registers that nothing reads any more are left out of a state, so
//! that the ways through the body of a loop meet again at its end.
//!
//! A number stored on the stack loses its range, and a loop that counts
//! there is taken for one that does not end.

use alloc::{sync::Arc, vec::Vec};

use super::{
    decode::{Helper, Op, Operand, FRAME, REGISTERS},
    fields::{socket_loads, Kind, Loads},
    Refused, STACK,
};
use crate::{
    arithmetic::{holds, math, Math, Test},
    map::Map,
};

/// How many instructions to follow, over all ways, and how many states to
/// compare. Linux follows as many. No program that is taken runs for longer:
/// each instruction it runs was followed in a state like the one it runs in,
/// and no state leads back to itself.
pub(super) const WORK: usize = 1_000_000;
/// How many states to keep.
const STATES: usize = 1 << 14;
/// How far a pointer may be moved. No value of a map is as large.
const FAR: u64 = 1 << 29;

/// The numbers from `least` to `most`, without a sign.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Range {
    least: u64,
    most: u64,
}

impl Range {
    const NARROW: Range = Range::to(u32::MAX as u64);
    const ANY: Range = Range::to(u64::MAX);

    const fn to(most: u64) -> Range {
        Range { least: 0, most }
    }

    const fn one(number: u64) -> Range {
        Range {
            least: number,
            most: number,
        }
    }

    fn only(self) -> Option<u64> {
        (self.least == self.most).then_some(self.least)
    }

    fn covers(self, other: Range) -> bool {
        self.least <= other.least && other.most <= self.most
    }

    fn is_narrow(self) -> bool {
        self.most <= Range::NARROW.most
    }

    /// The range, unless nothing is in it.
    fn some(self) -> Option<Range> {
        (self.least <= self.most).then_some(self)
    }
}

/// What a register holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Holds {
    Nothing,
    Number(Range),
    Context,
    Socket,
    /// A byte of the stack, whose end is at [`STACK`].
    Stack(i64),
    Map(usize),
    /// What the lookup at instruction `from` found, or null. All copies are
    /// known once one is compared with null.
    Found {
        slot: usize,
        from: usize,
    },
    /// Some byte of a value, from `least` to `most`.
    Value {
        slot: usize,
        least: i64,
        most: i64,
    },
}

impl Holds {
    fn number(self) -> Option<Range> {
        match self {
            Holds::Number(range) => Some(range),
            _ => None,
        }
    }

    /// Whether all that may follow from `other` was looked at with `self`.
    fn covers(self, other: Holds) -> bool {
        match (self, other) {
            (Holds::Nothing, _) => true,
            (Holds::Number(all), Holds::Number(some)) => all.covers(some),
            (
                Holds::Value { slot, least, most },
                Holds::Value {
                    slot: other,
                    least: from,
                    most: to,
                },
            ) => slot == other && least <= from && to <= most,
            _ => self == other,
        }
    }

    /// A pointer moved by a number in `by`, or the other way if `back`.
    fn moved(self, by: Range, back: bool) -> Option<Holds> {
        // A number may stand for one below zero only if it is known.
        let (least, most) = match by.only() {
            Some(by) => (by as i64, by as i64),
            None => (by.least.try_into().ok()?, by.most.try_into().ok()?),
        };
        let (least, most) = match back {
            true => (most.checked_neg()?, least.checked_neg()?),
            false => (least, most),
        };
        let near = |at: i64, by: i64| at.checked_add(by).filter(|at| at.unsigned_abs() < FAR);
        Some(match self {
            Holds::Stack(at) if least == most => Holds::Stack(near(at, least)?),
            Holds::Value {
                slot,
                least: from,
                most: to,
            } => Holds::Value {
                slot,
                least: near(from, least)?,
                most: near(to, most)?,
            },
            _ => return None,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct State {
    registers: [Holds; REGISTERS],
    /// The bytes of the stack that hold parts of numbers.
    written: [u64; STACK / 64],
    /// The pointers on the stack, in order of their first bytes.
    pointers: Vec<(usize, Holds)>,
}

impl State {
    fn covers(&self, other: &State) -> bool {
        let registers = self.registers.iter().zip(&other.registers);
        let written = self.written.iter().zip(&other.written);
        let there = |(at, holds): &(usize, Holds)| {
            let same = |(other, it): &(usize, Holds)| other == at && holds.covers(*it);
            other.pointers.iter().any(same)
        };
        registers.into_iter().all(|(all, some)| all.covers(*some))
            && written.into_iter().all(|(needed, set)| needed & !set == 0)
            && self.pointers.iter().all(there)
    }

    fn is_written(&self, start: usize, size: usize) -> bool {
        let set = |byte: usize| self.written[byte / 64] >> (byte % 64) & 1 != 0;
        start + size <= STACK && (start..start + size).all(set)
    }

    fn load(&self, start: usize, size: usize) -> Option<Holds> {
        if self.is_written(start, size) {
            return Some(Holds::Number(numbers(size)));
        }
        let pointer = self.pointers.iter().find(|(at, _)| *at == start)?;
        (size == 8).then_some(pointer.1)
    }

    fn store(&mut self, start: usize, size: usize, holds: Holds) -> Option<()> {
        self.pointers
            .retain(|(at, _)| at + 8 <= start || start + size <= *at);
        let is_number = holds.number().is_some();
        for byte in start..start + size {
            let bit = 1 << (byte % 64);
            match is_number {
                true => self.written[byte / 64] |= bit,
                false => self.written[byte / 64] &= !bit,
            }
        }
        if !is_number {
            if size != 8 || holds == Holds::Nothing {
                return None;
            }
            let place = self.pointers.partition_point(|(at, _)| *at < start);
            self.pointers.insert(place, (start, holds));
        }
        Some(())
    }

    /// Puts `now` in place of every copy of what the lookup at `from` found.
    fn settle(&mut self, from: usize, now: Holds) {
        let is_copy =
            |holds: &Holds| matches!(holds, Holds::Found { from: other, .. } if *other == from);
        for holds in self.registers.iter_mut().filter(|holds| is_copy(holds)) {
            *holds = now;
        }
        if !self.pointers.iter().any(|(_, holds)| is_copy(holds)) {
            return;
        }
        for (at, holds) in core::mem::take(&mut self.pointers) {
            let holds = if is_copy(&holds) { now } else { holds };
            match holds {
                Holds::Nothing => {}
                Holds::Number(_) => {
                    // Eight bytes at a multiple of eight lie in one word.
                    self.written[at / 64] |= 0xff << (at % 64);
                }
                _ => self.pointers.push((at, holds)),
            }
        }
    }
}

/// What a load of `size` bytes may give.
fn numbers(size: usize) -> Range {
    match size {
        8 => Range::ANY,
        _ => Range::to((1 << (size * 8)) - 1),
    }
}

/// The first of `size` bytes on the stack, which has them aligned.
fn stack_place(at: i64, offset: i16, size: usize) -> Option<usize> {
    let start = usize::try_from(at + i64::from(offset)).ok()?;
    (start.is_multiple_of(size) && start + size <= STACK).then_some(start)
}

/// A state that was kept.
struct Kept {
    state: State,
    /// The one kept before it on the same way.
    before: Option<usize>,
    /// The ways that go on from it and have not come to their end.
    open: usize,
}

/// A way that is still to be followed.
struct Way {
    at: usize,
    state: State,
    kept: Option<usize>,
}

struct Search<'a> {
    kind: Kind,
    ops: &'a [Op],
    maps: &'a [Arc<dyn Map>],
    kept: Vec<Kept>,
    /// The kept states at each instruction, for those where ways meet.
    known: Vec<Option<Vec<usize>>>,
    /// The registers that are read from each instruction on, a bit for each.
    needed: Vec<u16>,
    left: Vec<Way>,
    work: usize,
}

pub(super) fn verify(kind: Kind, ops: &[Op], maps: &[Arc<dyn Map>]) -> Result<(), Refused> {
    let mut registers = [Holds::Nothing; REGISTERS];
    registers[1] = Holds::Context;
    registers[FRAME] = Holds::Stack(STACK as i64);
    let state = State {
        registers,
        written: [0; STACK / 64],
        pointers: Vec::new(),
    };
    let mut search = Search {
        kind,
        ops,
        maps,
        kept: Vec::new(),
        known: meetings(ops),
        needed: needed(ops),
        left: alloc::vec![Way {
            at: 0,
            state,
            kept: None,
        }],
        work: WORK,
    };
    while let Some(way) = search.left.pop() {
        search.follow(way)?;
    }
    Ok(())
}

/// A list for each instruction that a jump leads to. Every loop has one.
fn meetings(ops: &[Op]) -> Vec<Option<Vec<usize>>> {
    let mut known = alloc::vec![None; ops.len()];
    for op in ops {
        if let Op::Jump(target) | Op::Branch { target, .. } = *op {
            known[target] = Some(Vec::new());
        }
    }
    known
}

/// The register that has to hold the packet for a load from it.
const PACKET: usize = 6;
/// The registers that a call takes away, a bit for each.
const CALLERS: u16 = 0b11_1111;

/// The registers that an instruction reads and those that it sets.
fn uses(op: &Op) -> (u16, u16) {
    let bit = |register: usize| 1u16 << register;
    let operand = |operand: Operand| match operand {
        Operand::Register(register) => bit(register),
        Operand::Value(_) => 0,
    };
    match *op {
        Op::Second | Op::Jump(_) => (0, 0),
        Op::Set { to, .. } | Op::Map { to, .. } | Op::Value { to, .. } => (0, bit(to)),
        Op::Copy { to, from } | Op::Load { to, from, .. } => (bit(from), bit(to)),
        Op::Math { what, to, with, .. } => match what {
            Math::Move => (operand(with), bit(to)),
            _ => (operand(with) | bit(to), bit(to)),
        },
        Op::Swap { to, .. } => (bit(to), bit(to)),
        Op::Packet { index, .. } => {
            let index = index.map_or(0, bit);
            (bit(PACKET) | index, CALLERS)
        }
        Op::Store { to, with, .. } => (bit(to) | operand(with), 0),
        Op::Add { to, from, .. } => (bit(to) | bit(from), 0),
        Op::Branch { left, right, .. } => (bit(left) | operand(right), 0),
        Op::Call(helper) => {
            let reads = match helper {
                Helper::Lookup => bit(1) | bit(2),
                Helper::GetOutcome => 0,
                Helper::SetOutcome => bit(1),
                Helper::LoadBytes => bit(1) | bit(2) | bit(3) | bit(4),
            };
            (reads, CALLERS)
        }
        Op::Exit => (bit(0), 0),
    }
}

fn needed(ops: &[Op]) -> Vec<u16> {
    /// Each pass carries what is read once more round every loop. Programs
    /// that need more passes keep registers that they could drop.
    const PASSES: usize = 64;
    let mut needed = alloc::vec![0; ops.len()];
    for _ in 0..PASSES {
        let mut changed = false;
        for (at, op) in ops.iter().enumerate().rev() {
            let after = op.next(at).fold(0, |all, next| all | needed[next]);
            let (reads, sets) = uses(op);
            let now = reads | after & !sets;
            changed |= needed[at] != now;
            needed[at] = now;
        }
        if !changed {
            return needed;
        }
    }
    alloc::vec![u16::MAX; ops.len()]
}

impl Search<'_> {
    fn spend(&mut self) -> Result<(), Refused> {
        self.work = self.work.checked_sub(1).ok_or(Refused::Complex)?;
        Ok(())
    }

    /// Follows a way to its end. The other ways it comes past are left for
    /// later.
    fn follow(&mut self, way: Way) -> Result<(), Refused> {
        let Way {
            mut at,
            mut state,
            mut kept,
        } = way;
        loop {
            self.spend()?;
            if self.known[at].is_some() {
                for (register, holds) in state.registers.iter_mut().enumerate() {
                    if self.needed[at] >> register & 1 == 0 {
                        *holds = Holds::Nothing;
                    }
                }
                if self.is_known(at, &state)? {
                    break;
                }
                if self.kept.len() == STATES {
                    return Err(Refused::Complex);
                }
                self.kept.push(Kept {
                    state: state.clone(),
                    before: kept,
                    open: 1,
                });
                kept = Some(self.kept.len() - 1);
                self.known[at].get_or_insert_default().extend(kept);
            }
            match self.step(at, &mut state, kept)? {
                Some(next) => at = next,
                None => break,
            }
        }
        // The way ended, and so did the ones that led to it alone.
        while let Some(index) = kept {
            let state = &mut self.kept[index];
            state.open -= 1;
            if state.open > 0 {
                break;
            }
            kept = state.before;
        }
        Ok(())
    }

    /// Whether a way like this was followed to its end. One that is still
    /// being followed led to this one, because ways are followed one after
    /// the other from the latest branch.
    fn is_known(&mut self, at: usize, state: &State) -> Result<bool, Refused> {
        let count = self.known[at].as_ref().map_or(0, Vec::len);
        for nth in (0..count).rev() {
            self.spend()?;
            let Some(index) = self.known[at].as_ref().map(|known| known[nth]) else {
                break;
            };
            let kept = &self.kept[index];
            if kept.open > 0 && kept.state == *state {
                return Err(Refused::Loop(at));
            }
            if kept.open == 0 && kept.state.covers(state) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Does what the instruction at `at` does to the state, and tells which
    /// one follows.
    fn step(
        &mut self,
        at: usize,
        state: &mut State,
        kept: Option<usize>,
    ) -> Result<Option<usize>, Refused> {
        let bad = Refused::Access(at);
        let operand = |state: &State, with: Operand, wide: bool| match with {
            Operand::Register(register) => state.registers[register],
            Operand::Value(value) if wide => Holds::Number(Range::one(value as u64)),
            Operand::Value(value) => Holds::Number(Range::one(value as u32 as u64)),
        };
        let mut next = at + 1;
        match self.ops[at] {
            Op::Second => {}
            Op::Set { to, value } => {
                state.registers[to] = Holds::Number(Range::one(value));
                next = at + 2;
            }
            Op::Map { to, slot } => {
                state.registers[to] = Holds::Map(slot);
                next = at + 2;
            }
            Op::Value { to, slot, offset } => {
                let map = &self.maps[slot];
                if map.only().is_none() || offset as usize >= map.value_size() {
                    return Err(Refused::Operation(at));
                }
                state.registers[to] = Holds::Value {
                    slot,
                    least: offset.into(),
                    most: offset.into(),
                };
                next = at + 2;
            }
            Op::Copy { to, from } => {
                let holds = state.registers[from];
                if holds == Holds::Nothing {
                    return Err(bad);
                }
                state.registers[to] = holds;
            }
            Op::Math {
                what,
                wide,
                to,
                with,
            } => {
                let by = operand(state, with, wide);
                let from = state.registers[to];
                let result = match (what, from, by) {
                    (Math::Move, _, Holds::Number(by)) => {
                        Some(Holds::Number(reckon(Math::Move, wide, Range::one(0), by)))
                    }
                    (_, Holds::Number(left), Holds::Number(right)) => {
                        Some(Holds::Number(reckon(what, wide, left, right)))
                    }
                    (Math::Add, Holds::Number(by), pointer) if wide => pointer.moved(by, false),
                    (Math::Add, pointer, Holds::Number(by)) if wide => pointer.moved(by, false),
                    (Math::Subtract, pointer, Holds::Number(by)) if wide => pointer.moved(by, true),
                    _ => None,
                };
                state.registers[to] = result.ok_or(bad)?;
            }
            Op::Swap { to, bits, .. } => {
                state.registers[to].number().ok_or(bad)?;
                state.registers[to] = Holds::Number(numbers(bits as usize / 8));
            }
            Op::Load {
                to,
                from,
                offset,
                size,
            } => {
                let start = usize::try_from(offset).ok();
                state.registers[to] = match state.registers[from] {
                    Holds::Context => {
                        let loads = start.and_then(|start| self.kind.loads(start, size));
                        loads.map(|loads| match loads {
                            Loads::Socket => Holds::Socket,
                            Loads::Number => Holds::Number(numbers(size)),
                        })
                    }
                    Holds::Socket => start
                        .filter(|&start| socket_loads(start, size))
                        .map(|_| Holds::Number(numbers(size))),
                    Holds::Stack(base) => {
                        stack_place(base, offset, size).and_then(|start| state.load(start, size))
                    }
                    pointer => self
                        .is_in_value(pointer, offset, size)
                        .then_some(Holds::Number(numbers(size))),
                }
                .ok_or(bad)?;
            }
            Op::Packet { size, index, .. } => {
                if self.kind != Kind::Filter {
                    return Err(Refused::Operation(at));
                }
                let is_number = |index: usize| state.registers[index].number().is_some();
                if state.registers[PACKET] != Holds::Context || !index.is_none_or(is_number) {
                    return Err(bad);
                }
                state.registers[..PACKET].fill(Holds::Nothing);
                state.registers[0] = Holds::Number(numbers(size.bytes()));
            }
            Op::Store {
                to,
                offset,
                size,
                with,
            } => {
                let with = operand(state, with, true);
                let is_number = with.number().is_some();
                let stored = match state.registers[to] {
                    Holds::Context => usize::try_from(offset)
                        .is_ok_and(|start| is_number && self.kind.stores(start, size)),
                    Holds::Stack(base) => stack_place(base, offset, size)
                        .and_then(|start| state.store(start, size, with))
                        .is_some(),
                    pointer => is_number && self.is_writable(pointer, offset, size),
                };
                if !stored {
                    return Err(bad);
                }
            }
            Op::Add {
                to,
                offset,
                size,
                from,
            } => {
                let is_number = state.registers[from].number().is_some();
                let added = match state.registers[to] {
                    Holds::Stack(base) => stack_place(base, offset, size)
                        .is_some_and(|start| state.is_written(start, size)),
                    pointer @ Holds::Value { least, most, .. } => {
                        // Only a known place is known to be aligned.
                        let start = least + i64::from(offset);
                        least == most
                            && start % size as i64 == 0
                            && self.is_writable(pointer, offset, size)
                    }
                    _ => false,
                };
                if !is_number || !added {
                    return Err(bad);
                }
            }
            Op::Branch {
                test,
                wide,
                left,
                right,
                target,
            } => {
                let with = operand(state, right, wide);
                let (yes, no) = match (state.registers[left], with) {
                    (Holds::Number(one), Holds::Number(other)) => {
                        let part = |ranges: Option<(Range, Range)>| {
                            ranges.map(|(one, other)| {
                                let mut state = state.clone();
                                if let Operand::Register(right) = right {
                                    state.registers[right] = Holds::Number(other);
                                }
                                state.registers[left] = Holds::Number(one);
                                state
                            })
                        };
                        let (yes, no) = split(test, wide, one, other);
                        (part(yes), part(no))
                    }
                    (pointer, Holds::Number(null))
                        if wide
                            && null.only() == Some(0)
                            && pointer != Holds::Nothing
                            && matches!(test, Test::Equal | Test::NotEqual) =>
                    {
                        let (null, other) = match pointer {
                            Holds::Found { slot, from } => {
                                let mut null = state.clone();
                                null.settle(from, Holds::Number(Range::one(0)));
                                let mut other = state.clone();
                                let value = Holds::Value {
                                    slot,
                                    least: 0,
                                    most: 0,
                                };
                                other.settle(from, value);
                                (Some(null), other)
                            }
                            _ => (None, state.clone()),
                        };
                        match test {
                            Test::Equal => (null, Some(other)),
                            _ => (Some(other), null),
                        }
                    }
                    _ => return Err(bad),
                };
                match (yes, no) {
                    (Some(yes), Some(no)) => {
                        self.left.push(Way {
                            at: target,
                            state: yes,
                            kept,
                        });
                        if let Some(kept) = kept {
                            self.kept[kept].open += 1;
                        }
                        *state = no;
                    }
                    (Some(yes), None) => {
                        *state = yes;
                        next = target;
                    }
                    (None, Some(no)) => *state = no,
                    (None, None) => return Ok(None),
                }
            }
            Op::Jump(target) => next = target,
            Op::Call(helper) => {
                let result = match helper {
                    Helper::Lookup => {
                        let Holds::Map(slot) = state.registers[1] else {
                            return Err(bad);
                        };
                        if !self.is_key(state, state.registers[2], self.maps[slot].key_size()) {
                            return Err(bad);
                        }
                        // What an earlier round of a loop found here and did
                        // not look at is not what this one finds.
                        state.settle(at, Holds::Nothing);
                        Holds::Found { slot, from: at }
                    }
                    Helper::LoadBytes if self.kind != Kind::Filter => {
                        return Err(Refused::Operation(at));
                    }
                    Helper::LoadBytes => {
                        let [_, packet, from, to, length, ..] = state.registers;
                        let length = length.number().filter(|length| length.least > 0);
                        let is_right = packet == Holds::Context && from.number().is_some();
                        let length = length.filter(|_| is_right).ok_or(bad)?;
                        let whole = length.only().and_then(|length| i64::try_from(length).ok());
                        if let (Holds::Stack(start), Some(length)) = (to, whole) {
                            if start < 0 || start.saturating_add(length) > STACK as i64 {
                                return Err(Refused::Room(at));
                            }
                        }
                        self.fill(state, to, length).ok_or(bad)?;
                        Holds::Number(Range::ANY)
                    }
                    _ if !self.kind.has_outcome() => return Err(Refused::Operation(at)),
                    Helper::GetOutcome => Holds::Number(Range::ANY),
                    Helper::SetOutcome => {
                        state.registers[1].number().ok_or(bad)?;
                        Holds::Number(Range::one(0))
                    }
                };
                state.registers[..6].fill(Holds::Nothing);
                state.registers[0] = result;
            }
            Op::Exit => {
                let result = state.registers[0].number().ok_or(bad)?;
                return match result.most <= self.kind.most() {
                    true => Ok(None),
                    false => Err(Refused::Result(at)),
                };
            }
        }
        Ok(Some(next))
    }

    /// Whether `size` bytes at `offset` from `pointer` are in a value,
    /// wherever in it that points.
    fn is_in_value(&self, pointer: Holds, offset: i16, size: usize) -> bool {
        let Holds::Value { slot, least, most } = pointer else {
            return false;
        };
        let offset = i64::from(offset);
        let end = usize::try_from(most + offset).map(|start| start + size);
        least + offset >= 0 && end.is_ok_and(|end| end <= self.maps[slot].value_size())
    }

    fn is_writable(&self, pointer: Holds, offset: i16, size: usize) -> bool {
        let writable = matches!(pointer, Holds::Value { slot, .. } if self.maps[slot].writable());
        writable && self.is_in_value(pointer, offset, size)
    }

    /// Has the kernel write a number of bytes in `length` where `pointer`
    /// points, if there is room for them.
    fn fill(&self, state: &mut State, pointer: Holds, length: Range) -> Option<()> {
        let most = usize::try_from(length.most).ok()?;
        match pointer {
            Holds::Stack(at) => {
                // With fewer, the rest might never have been written.
                length.only()?;
                let start = usize::try_from(at).ok()?;
                start.checked_add(most).filter(|&end| end <= STACK)?;
                state.store(start, most, Holds::Number(Range::ANY))
            }
            pointer => self.is_writable(pointer, 0, most).then_some(()),
        }
    }

    /// Whether a key of `size` bytes is where `pointer` points.
    fn is_key(&self, state: &State, pointer: Holds, size: usize) -> bool {
        match pointer {
            Holds::Stack(at) => {
                usize::try_from(at).is_ok_and(|start| state.is_written(start, size))
            }
            pointer => self.is_in_value(pointer, 0, size),
        }
    }
}

/// The numbers that an operation on numbers in `left` and `right` may give.
fn reckon(what: Math, wide: bool, left: Range, right: Range) -> Range {
    let all = if wide { Range::ANY } else { Range::NARROW };
    // A shift takes the rest of the number divided by the width.
    let bits = if wide { 64 } else { 32 };
    let cut = |range: Range| match wide || range.is_narrow() {
        true => range,
        // A known number has a known lower half.
        false => range
            .only()
            .map_or(all, |number| Range::one(number as u32 as u64)),
    };
    let (left, right) = (cut(left), cut(right));
    if let (Some(left), Some(right)) = (left.only(), right.only()) {
        return Range::one(math(what, wide, left, right));
    }
    let ends = |least: Option<u64>, most: Option<u64>| match (least, most) {
        (Some(least), Some(most)) if most <= all.most => Range { least, most },
        _ => all,
    };
    match what {
        Math::Move => right,
        Math::Add => ends(
            left.least.checked_add(right.least),
            left.most.checked_add(right.most),
        ),
        Math::Subtract => ends(
            left.least.checked_sub(right.most),
            left.most.checked_sub(right.least),
        ),
        Math::Multiply => ends(
            left.least.checked_mul(right.least),
            left.most.checked_mul(right.most),
        ),
        Math::And => Range::to(left.most.min(right.most)),
        Math::Or | Math::Xor => {
            let bits = (left.most | right.most).leading_zeros();
            Range::to(u64::MAX.checked_shr(bits).unwrap_or(0))
        }
        Math::Right => match right.only() {
            Some(by) => Range {
                least: left.least >> (by % bits),
                most: left.most >> (by % bits),
            },
            _ => Range::to(left.most),
        },
        Math::Left => match right.only() {
            Some(by) if left.most <= all.most >> (by % bits) => Range {
                least: left.least << (by % bits),
                most: left.most << (by % bits),
            },
            _ => all,
        },
        Math::Divide => Range::to(left.most),
        Math::Remainder => match right.only() {
            Some(by) if by > 0 => Range::to(left.most.min(by - 1)),
            _ => Range::to(left.most),
        },
        Math::Negate | Math::RightSigned => all,
    }
}

type Pair = (Range, Range);

/// The numbers in `left` and `right` of which the test holds, and those of
/// which it does not. Nothing stands for a branch that is never taken.
fn split(test: Test, wide: bool, left: Range, right: Range) -> (Option<Pair>, Option<Pair>) {
    let both = Some((left, right));
    if let (Some(left), Some(right)) = (left.only(), right.only()) {
        return match holds(test, wide, left, right) {
            true => (both, None),
            false => (None, both),
        };
    }
    if !wide && !(left.is_narrow() && right.is_narrow()) {
        return (both, both);
    }
    // Below this, a number is the same with a sign.
    let half = if wide {
        i64::MAX as u64
    } else {
        i32::MAX as u64
    };
    let is_bare = left.most <= half && right.most <= half;
    let swap = |pair: Option<Pair>| pair.map(|(right, left)| (left, right));
    let (yes, no) = match test {
        Test::Equal => (equal(left, right), unequal(left, right)),
        Test::NotEqual => (unequal(left, right), equal(left, right)),
        Test::AnyBit => return (both, both),
        Test::GreaterSigned
        | Test::GreaterEqualSigned
        | Test::LessSigned
        | Test::LessEqualSigned
            if !is_bare =>
        {
            return (both, both);
        }
        Test::Less | Test::LessSigned => (less(left, right), swap(most(right, left))),
        Test::LessEqual | Test::LessEqualSigned => (most(left, right), swap(less(right, left))),
        Test::Greater | Test::GreaterSigned => (swap(less(right, left)), most(left, right)),
        Test::GreaterEqual | Test::GreaterEqualSigned => {
            (swap(most(right, left)), less(left, right))
        }
    };
    (yes, no)
}

fn equal(left: Range, right: Range) -> Option<Pair> {
    let both = Range {
        least: left.least.max(right.least),
        most: left.most.min(right.most),
    };
    both.some().map(|both| (both, both))
}

fn unequal(left: Range, right: Range) -> Option<Pair> {
    let without = |range: Range, number: Option<u64>| {
        let mut range = range;
        if number == Some(range.least) {
            range.least = range.least.checked_add(1)?;
        } else if number == Some(range.most) {
            range.most = range.most.checked_sub(1)?;
        }
        range.some()
    };
    Some((without(left, right.only())?, without(right, left.only())?))
}

/// `left < right`
fn less(left: Range, right: Range) -> Option<Pair> {
    let one = Range {
        most: left.most.min(right.most.checked_sub(1)?),
        ..left
    };
    let other = Range {
        least: right.least.max(left.least.checked_add(1)?),
        ..right
    };
    Some((one.some()?, other.some()?))
}

/// `left <= right`
fn most(left: Range, right: Range) -> Option<Pair> {
    let one = Range {
        most: left.most.min(right.most),
        ..left
    };
    let other = Range {
        least: right.least.max(left.least),
        ..right
    };
    Some((one.some()?, other.some()?))
}

#[cfg(test)]
#[path = "../../tests/all/random/mod.rs"]
mod random;

#[cfg(test)]
mod tests {
    use super::{random::Random, *};

    const CASES: u64 = 1_000_000;

    impl Random {
        /// A number of any length, often next to one where something changes.
        fn number(&mut self) -> u64 {
            const EDGES: [u64; 9] = [
                0,
                32,
                64,
                1 << 16,
                1 << 31,
                1 << 32,
                1 << 33,
                1 << 63,
                0xffff_ffff_8000_0000,
            ];
            match self.below(4) {
                0 => self.next() >> self.below(64),
                1 => self.below(70),
                _ => {
                    let edge = EDGES[self.below(EDGES.len() as u64) as usize];
                    edge.wrapping_add(self.below(5)).wrapping_sub(2)
                }
            }
        }

        /// Some numbers, and one of them.
        fn range(&mut self) -> (Range, u64) {
            let one = self.number();
            let other = match self.below(3) {
                0 => one,
                1 => one.saturating_add(self.below(100)),
                _ => self.number(),
            };
            let range = Range {
                least: one.min(other),
                most: one.max(other),
            };
            let number = match self.below(4) {
                0 => range.least,
                1 => range.most,
                _ => match (range.most - range.least).checked_add(1) {
                    Some(count) => range.least + self.next() % count,
                    None => self.next(),
                },
            };
            (range, number)
        }
    }

    fn is_in(number: u64, range: Range) -> bool {
        range.covers(Range::one(number))
    }

    #[test]
    fn results_lie_in_the_range_reckoned() {
        let all: Vec<_> = (0..16u8).filter_map(|n| Math::decode(n << 4)).collect();
        assert_eq!(all.len(), 13);
        random::each(CASES, |random| {
            let ((left, one), (right, other)) = (random.range(), random.range());
            for &what in &all {
                for wide in [false, true] {
                    let range = reckon(what, wide, left, right);
                    let result = math(what, wide, one, other);
                    assert!(
                        is_in(result, range),
                        "{what:?} wide: {wide} {one:#x} of {left:x?}, {other:#x} of {right:x?}: \
                         {result:#x} is not in {range:x?}"
                    );
                }
            }
        });
    }

    #[test]
    fn numbers_go_the_way_they_were_split() {
        let all: Vec<_> = (0..16u8).filter_map(|n| Test::decode(n << 4)).collect();
        assert_eq!(all.len(), 11);
        random::each(CASES, |random| {
            let ((left, one), (right, other)) = (random.range(), random.range());
            for &test in &all {
                for wide in [false, true] {
                    let (yes, no) = split(test, wide, left, right);
                    let holds = holds(test, wide, one, other);
                    let side = if holds { yes } else { no };
                    assert!(
                        side.is_some_and(|(left, right)| is_in(one, left) && is_in(other, right)),
                        "{test:?} wide: {wide} {one:#x} of {left:x?}, {other:#x} of {right:x?}: \
                         {holds}, but that leaves {side:x?}"
                    );
                }
            }
        });
    }
}
