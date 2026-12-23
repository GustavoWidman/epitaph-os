//! Linear scan within an instruction. Callers need no register save area.
//! The two operands and the state pointer have dedicated registers.
//! Temporaries use the remaining volatile registers, then the host stack.

mod arm;
#[cfg(feature = "profile")]
pub mod profile;
mod reuse;
mod scan;
use scan::Scan;
mod x86;
pub(super) use arm::addresses;
pub(super) use x86::arm_condition;

use crate::ir::{Arithmetic, Instruction, Op, Value};
use crate::{
    unit::{replay, Node, Replay},
    Arch, Block, Exit, Features, FlagSource, Link, Site, Unit, PC, VECTOR,
};
use alloc::{vec, vec::Vec};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    Register(u8),
    Stack(usize),
    State(u8),
    /// A vector register whose low lane is written and the rest cleared.
    Scalar(u8),
    Immediate(u64),
    Address(u64),
}

/// The step and register of an instruction that does nothing after a load
/// but fill the low lane with it and clear the rest.
fn scalar_load(i: &Instruction) -> Option<(usize, u8)> {
    let [(slot, Value::Temp(t)), (high, Value::Imm(0))] = *i.writes.as_slice() else {
        return None;
    };
    let vector = (VECTOR..VECTOR + 32).contains(&slot) && (slot - VECTOR).is_multiple_of(2);
    let load = matches!(
        i.steps[t].op,
        Op::Load(32 | 64, _) | Op::IndexedLoad(32 | 64, _)
    );
    let last = !i.steps[t + 1..].iter().any(|s| s.live);
    (vector && high == slot + 1 && load && last && i.arithmetic.is_none()).then_some((t, slot))
}

/// A jump to another node or out of the unit, by its offset, the address that
/// it leads to and the flags that are not ready there.
type Edge = (usize, u64, Option<Replay>);

#[derive(Default)]
struct Relocations {
    base: Option<usize>,
    fields: Vec<(usize, crate::unit::Fixup)>,
}

trait Machine {
    fn relocations(&mut self) -> &mut Relocations;
    #[cfg(feature = "profile")]
    fn iterations(&self) -> profile::Iterations {
        unreachable!()
    }
    fn temps(&self) -> &'static [u8];
    fn address_temp(&self) -> Option<Place> {
        None
    }
    fn frame(&mut self, size: usize, enter: bool);
    fn store_quad(&mut self, addr: Place, words: [Place; 2], features: Features);
    fn read(&mut self, second: bool, from: Place);
    fn write(&mut self, to: Place);
    fn apply(&mut self, op: Op, features: Features);
    fn specialized(&self, i: &Instruction) -> bool;
    /// Return the branch separating a numeric result from the NaN path.
    fn numeric(&mut self, scalar: crate::simd::Scalar) -> Option<usize>;
    /// Whether a load can go to `Place::Scalar`.
    fn scalar_loads(&self) -> bool {
        false
    }
    fn packed_number(&mut self, _i: &Instruction) -> Option<usize> {
        None
    }
    fn finish_numeric(&mut self, branch: usize, _start: usize) {
        let next = self.code().len();
        self.patch(branch, next);
    }
    fn instruction(&mut self, _i: &Instruction, _features: Features) -> bool {
        false
    }
    fn select(&mut self, _op: Op, _args: [Place; 2], _out: Place, _features: Features) -> bool {
        false
    }
    fn copy(&mut self, from: Place, to: Place) {
        if from != to {
            self.read(false, from);
            self.write(to);
        }
    }
    fn arithmetic(&mut self, _op: Arithmetic, _args: [Place; 2], _flags: FlagSource) {
        unreachable!()
    }
    fn defer_shift(&mut self, _i: &Instruction, _rest: &[Instruction]) -> Option<FlagSource> {
        None
    }
    fn fault_flags(&self, _op: Arithmetic, _rest: &[Instruction]) -> FlagSource {
        FlagSource::Inverted
    }
    fn condition(&mut self, _code: Option<u8>) -> usize {
        self.jump(true)
    }
    fn jump(&mut self, conditional: bool) -> usize;
    fn patch(&mut self, at: usize, to: usize);
    fn saves_rbx(&self) -> bool {
        false
    }
    fn environment(&mut self, enter: bool);
    fn arm_environment(&mut self, enter: bool);
    fn arm_next_lane(&mut self) {}
    fn compare_fast(&mut self, _: crate::simd::Comparison) -> Option<usize> {
        None
    }
    /// Returns the offset of the way out.
    fn enter(&mut self) -> usize;
    /// What follows enters the unit whose address the state holds.
    fn enter_target(&mut self);
    /// The unit goes without a way in and out of its own.
    fn share_gate(&mut self);
    /// The jumps to the way out of the gate.
    fn exits(&mut self) -> Vec<usize>;
    fn link(&mut self) -> usize;
    fn countdown(&mut self, address: u64, pc: u64);
    fn vector_run(
        &mut self,
        _insns: &[Instruction],
        _features: Features,
        _flags: FlagSource,
        _sites: &mut Vec<Site>,
    ) -> usize {
        0
    }
    fn arithmetic_trace(
        &mut self,
        _node: &Node,
        _nodes: &[Node],
        _features: Features,
        _sites: &mut Vec<Site>,
        _branches: &mut Vec<Edge>,
    ) {
    }
    fn guarded_prefix(
        &mut self,
        _insns: &[Instruction],
        _features: Features,
    ) -> Option<(usize, usize)> {
        None
    }
    fn finish_comparison(&mut self) {}
    fn fast_prefix(&mut self, _insns: &[Instruction], _sites: &mut Vec<Site>) {
        unreachable!()
    }
    fn loop_body(&mut self, _node: &Node, _features: Features, _sites: &mut Vec<Site>) -> bool {
        false
    }
    fn cache(&mut self, _load: bool) {}
    fn locals(&self) -> [Option<u8>; 2] {
        [None; 2]
    }
    fn jump_target(&mut self, from: Place);
    fn indirect(&mut self, signal: Option<u16>);
    fn poll(&mut self, offset: u16) -> usize;
    /// Makes the flags ready that a node has left out.
    fn replay(&mut self, _: Replay) {
        unreachable!()
    }
    fn internal_polls(&mut self, _exits: &mut Vec<Edge>) {}
    /// A combined lookup and call leaves a continuation branch to link.
    /// A miss falls through with the guest PC published.
    fn indirect_call(&mut self, next: u64) -> usize;
    /// Branches to the checked exit must leave the divisor in operand one.
    fn divide(&mut self, div: crate::Division) -> Vec<usize>;
    fn floating_stack(&mut self, _op: crate::x86::Inline) -> Vec<usize> {
        unreachable!()
    }
    fn fused(&mut self, _op: crate::Fma) -> Vec<usize> {
        unreachable!()
    }
    fn call(&mut self, next: u64) -> usize;
    /// A call without a prediction. The guest already has its return address.
    fn plain_call(&mut self) -> usize {
        self.jump(false)
    }
    fn matched_return(&mut self);
    fn fallbacks(&mut self, _: &mut Vec<Site>) -> Vec<(usize, [u8; 4])> {
        Vec::new()
    }
    fn leave(&mut self, token: usize);
    fn code(&mut self) -> &mut Vec<u8>;
}

pub(super) fn block(
    guest: Arch,
    host: Arch,
    features: Features,
    insns: &[Instruction],
    exit: Exit,
) -> Block {
    let sse = guest == Arch::X86
        && insns.iter().flat_map(|i| &i.steps).any(|s| {
            matches!(
                s.op,
                Op::Sse(..) | Op::Float(..) | Op::SignedFloat(_) | Op::ReadMxcsr | Op::WriteMxcsr
            )
        });
    match host {
        Arch::Arm => emit(arm::Arm::default().with_sse(sse), features, insns, exit),
        Arch::X86 => emit(x86::X86::default().with_sse(sse), features, insns, exit),
    }
}

fn emit<M: Machine>(mut m: M, features: Features, insns: &[Instruction], exit: Exit) -> Block {
    let mut sites = Vec::with_capacity(insns.len());
    m.environment(true);
    body(&mut m, features, insns, &mut sites, None);
    m.leave(0);
    Block {
        code: core::mem::take(m.code()),
        sites,
        exit,
    }
}

fn body<M: Machine>(
    m: &mut M,
    features: Features,
    insns: &[Instruction],
    sites: &mut Vec<Site>,
    exit: Option<Exit>,
) {
    let mut scan = Scan::default();
    let mut size = 0;
    let mut slots = 0;
    let ranges: Vec<_> = insns
        .iter()
        .map(|i| {
            let start = slots;
            if !m.specialized(i) {
                slots += i.steps.len();
            }
            start..slots
        })
        .collect();
    let mut maps = vec![Place::Immediate(0); slots];
    for (i, range) in insns.iter().zip(&ranges) {
        if !range.is_empty() {
            size = size.max(scan.allocate(i, m.temps(), &mut maps[range.clone()]));
        }
    }
    let size = size.next_multiple_of(16);
    m.frame(size, true);
    let mut flags = FlagSource::Inverted;
    let mut address = reuse::Address::default();
    let temp = m.address_temp();
    let mut emitted = 0;
    for (index, (i, range)) in insns.iter().zip(ranges).enumerate() {
        if index < emitted {
            continue;
        }
        if i.forms.wide.is_some() || i.forms.vector.is_some() {
            let count = m.vector_run(&insns[index..], features, flags, sites);
            if count > 0 {
                emitted = index + count;
                address = reuse::Address::default();
                continue;
            }
        }
        let map = &mut maps[range];
        sites.push(Site {
            flags,
            offset: m.code().len(),
            pc: i.pc,
        });
        if i.forms.shift.is_some() {
            if let Some(source) = m.defer_shift(i, &insns[index + 1..]) {
                flags = source;
                address = reuse::Address::default();
                continue;
            }
        }
        if m.instruction(i, features) {
            address = reuse::Address::default();
            // A standalone block includes the fallthrough PC among
            // the final instruction's writes. Linked direct edges do not.
            if let Some(&(_, Value::Imm(target))) = i.writes.iter().find(|w| w.0 == PC) {
                m.copy(Place::Immediate(target), Place::State(PC));
            }
            continue;
        }
        if i.arm_fp {
            m.arm_environment(true);
        }
        let number = i
            .forms
            .scalar
            .filter(|_| !i.writes.is_empty())
            .and_then(|s| m.numeric(s))
            .or_else(|| i.forms.comparison.and_then(|c| m.compare_fast(c)))
            .or_else(|| m.packed_number(i))
            .map(|jump| (jump, m.code().len()));
        // A sole result may land in its final register at the last
        // operation. Earlier operations still see the incoming value,
        // including on every fault path.
        if let [(r, Value::Temp(t))] = i.writes.as_slice() {
            if *r != PC && !i.steps[t + 1..].iter().any(|s| s.live) {
                map[*t] = Place::State(*r);
            }
        }
        // So may a scalar load that clears the rest of its register.
        let scalar = scalar_load(i).filter(|_| m.scalar_loads());
        if let Some((t, slot)) = scalar {
            map[t] = Place::Scalar(slot);
        }
        let repeated = temp.and_then(|slot| address.repeated(i, map, slot));
        let place = |v| match v {
            Value::Imm(x) => Place::Immediate(x),
            Value::Address(x) => Place::Address(x),
            Value::Reg(r) => Place::State(r),
            Value::Temp(t) => map[t],
        };
        let mut arithmetic = false;
        for (t, s) in i.steps.iter().enumerate().filter(|(_, s)| s.live) {
            if i.arm_fp && matches!(s.op, Op::Float(..) | Op::Sse(..) | Op::SignedFloat(_)) {
                if arithmetic {
                    m.arm_next_lane();
                }
                arithmetic = true;
            }
            if matches!(s.op, Op::MaskedStore { .. } | Op::ProbeWrite) {
                let (skip, op, data) = match s.op {
                    Op::MaskedStore { bits, disabled } => (disabled, Op::Store(bits, 0), s.args[1]),
                    Op::ProbeWrite => (
                        s.args[1],
                        Op::Atomic(8, crate::ir::Atomic::Add),
                        Value::Imm(0),
                    ),
                    _ => unreachable!(),
                };
                m.read(false, place(skip));
                let end = m.jump(true);
                m.read(false, place(s.args[0]));
                m.read(true, place(data));
                m.apply(op, features);
                let next = m.code().len();
                m.patch(end, next);
                continue;
            }
            if let Op::Commit(slot) = s.op {
                m.copy(place(s.args[0]), Place::State(slot));
                continue;
            }
            if let Op::StoreQuad(high) = s.op {
                m.store_quad(place(s.args[0]), [place(s.args[1]), place(high)], features);
                continue;
            }
            if repeated == Some(t) || m.select(s.op, s.args.map(place), map[t], features) {
                continue;
            }
            m.read(false, place(s.args[0]));
            if !matches!(s.op, Op::Load(..) | Op::Transfer { .. }) {
                m.read(true, place(s.args[1]));
            }
            if let Op::SkipZero(status) = s.op {
                let skip = m.jump(true);
                m.read(false, place(s.args[1]));
                m.write(Place::State(PC));
                if let Some(r) = status {
                    m.read(false, Place::Immediate(0));
                    m.write(Place::State(crate::RESERVATION));
                    if r != 31 {
                        m.read(false, Place::Immediate(1));
                        m.write(Place::State(r));
                    }
                }
                m.frame(size, false);
                m.cache(false);
                m.leave(0);
                let next = m.code().len();
                m.patch(skip, next);
                continue;
            }
            if matches!(s.op, Op::StoreExclusivePair(..)) && m.saves_rbx() {
                // No guest access precedes this store in the instruction.
                sites.last_mut().unwrap().flags = FlagSource::SavedRbx;
            }
            m.apply(s.op, features);
            if !matches!(
                s.op,
                Op::Store(..)
                    | Op::SkipZero(_)
                    | Op::Fence { .. }
                    | Op::ComparePair(_)
                    | Op::Transfer { .. }
            ) {
                m.write(map[t]);
            }
        }
        if let Some(op) = i.arithmetic.filter(|a| a.live != 0) {
            flags = m.fault_flags(op, &insns[index + 1..]);
            m.arithmetic(op, op.args.map(place), flags)
        }
        let mut target = None;
        for &(r, v) in i.writes.iter().filter(|_| scalar.is_none()) {
            match (r, exit) {
                (PC, Some(Exit::Branch(..) | Exit::Divide(_))) => m.read(false, place(v)),
                (PC, Some(Exit::Indirect | Exit::Return | Exit::Call(_))) => {
                    target = Some(place(v))
                }
                _ => m.copy(place(v), Place::State(r)),
            }
        }
        // An x86 RET also commits RSP. Finish every parallel write
        // before dedicating an operand register to the lookup.
        if let Some(from) = target {
            m.jump_target(from);
        }
        if let Some((jump, start)) = number {
            m.finish_numeric(jump, start);
        }
        if i.arm_fp {
            m.arm_environment(false);
        }
    }
    m.frame(size, false);
}

pub(super) fn unit(
    guest: Arch,
    host: Arch,
    features: Features,
    base: usize,
    nodes: &[Node],
    remaining: Option<alloc::boxed::Box<core::sync::atomic::AtomicU64>>,
) -> Unit {
    let sse = guest == Arch::X86;
    let native = sse && host == Arch::Arm;
    match host {
        Arch::Arm => graph(
            arm::Arm::new(native, features.flagm).with_sse(sse),
            features,
            base,
            nodes,
            native,
            guest,
            remaining,
        ),
        Arch::X86 => graph(
            x86::X86::new(nodes).with_sse(sse),
            features,
            base,
            nodes,
            native,
            guest,
            remaining,
        ),
    }
}

/// The way from the C ABI into generated code and back. It saves the host's
/// registers and loads the guest's, which takes more code than most units
/// do, and is the same for every unit of a guest.
#[derive(Debug)]
pub struct Gate {
    /// Machine code with the signature `extern "C" fn(*mut State, *const Table)`,
    /// which goes on at the unit in [`State::target`](crate::State).
    pub code: Vec<u8>,
    /// Offset of the way out, where units with an exit token jump to.
    pub leave: usize,
}

/// Makes the gate for units with [`Features::gated`].
pub fn gate(guest: Arch, host: Arch, features: Features) -> Gate {
    fn make(mut m: impl Machine) -> Gate {
        let leave = m.enter();
        m.enter_target();
        Gate {
            code: core::mem::take(m.code()),
            leave,
        }
    }
    let sse = guest == Arch::X86;
    match host {
        Arch::Arm => make(arm::Arm::new(sse, features.flagm).with_sse(sse)),
        Arch::X86 => make(x86::X86::new(&[]).with_sse(sse)),
    }
}

fn graph<M: Machine>(
    mut m: M,
    features: Features,
    base: usize,
    nodes: &[Node],
    native_flags: bool,
    guest: Arch,
    remaining: Option<alloc::boxed::Box<core::sync::atomic::AtomicU64>>,
) -> Unit {
    let mut sites = Vec::new();
    m.relocations().base = features.relocatable.then_some(base);
    if features.gated {
        m.share_gate();
    } else {
        m.enter();
    }
    // A cold entry has a dedicated fallthrough jump. Promotion may
    // redirect it while a different CPU is executing the countdown.
    let entry = if let Some(counter) = &remaining {
        let at = m.link();
        m.countdown(counter.as_ptr() as u64, nodes[0].pc);
        at
    } else {
        m.code().len()
    };
    m.cache(true);
    let mut labels = Vec::new();
    let mut branches = Vec::new();
    let mut links = Vec::new();
    let mut stops = Vec::new();
    let mut slow = Vec::new();
    let mut notifications = Vec::new();
    let poll = |pc| {
        features
            .signal
            .filter(|_| nodes.iter().any(|n| n.back_edges().any(|to| to == pc)))
    };
    let apart = crate::unit::apart(features, nodes);
    // Only an edge inside the unit can fall through to the next node.
    let falls = |index: usize, pc| {
        let next = nodes.get(index + 1);
        next.is_some_and(|n| n.pc == pc && fits(nodes[index].leaves, n)) && !apart.contains(&pc)
    };
    #[cfg(feature = "profile")]
    let mut layout = profile::Layout::default();
    for (index, node) in nodes.iter().enumerate() {
        #[cfg(feature = "profile")]
        layout.nodes.push((sites.len(), m.code().len()));
        labels.push((node, m.code().len()));
        let first = sites.len();
        let leaves = node.leaves;
        if let Some(offset) = poll(node.pc) {
            notifications.push((m.poll(offset), node.pc, node.arrives));
        }
        if features.signal.is_none()
            && !features.checked
            && node.targets.get(1) == Some(&node.pc)
            && m.loop_body(node, features, &mut sites)
        {
            let next = node.targets[0];
            if !falls(index, next) {
                branches.push((m.jump(false), next, None));
            }
            continue;
        }
        if native_flags
            && node
                .instructions
                .first()
                .is_some_and(|i| i.forms.scalar.is_some() || i.forms.vector.is_some())
        {
            m.arithmetic_trace(node, nodes, features, &mut sites, &mut branches);
        }
        let mut instructions = &node.instructions[..];
        if let Some((count, fast)) = m.guarded_prefix(instructions, features) {
            // Both arms publish the same register and flag homes. A
            // failed guard executes the unmodified instruction sequence.
            body(&mut m, features, &instructions[..count], &mut sites, None);
            // A pending comparison may need operand corrections on
            // this arm alone. Both paths join with final host flags.
            m.finish_comparison();
            let done = m.jump(false);
            let start = m.code().len();
            m.patch(fast, start);
            m.fast_prefix(&instructions[..count], &mut sites);
            let end = m.code().len();
            m.patch(done, end);
            instructions = &instructions[count..];
        }
        body(&mut m, features, instructions, &mut sites, Some(node.exit));
        if let Some(recipe) = node.arrives {
            let end = replay::end(node, recipe).unwrap();
            for site in &mut sites[first..] {
                if (node.pc..=end).contains(&site.pc) {
                    site.flags = FlagSource::Replay(recipe);
                }
            }
        }
        if let Exit::Divide(div) = node.exit {
            let checks = m.divide(div);
            let pc = node.instructions.last().unwrap().pc;
            stops.push(node.exit);
            slow.push((checks, pc, base + stops.len(), true));
        }
        if let Exit::X87(op) = node.exit {
            if let Some(&next) = node.targets.first() {
                let checks = m.floating_stack(op.inline().unwrap());
                stops.push(node.exit);
                slow.push((checks, next, base + stops.len(), false));
            }
        }
        if let Exit::Fma(op) = node.exit {
            if let Some(&next) = node.targets.first() {
                let checks = m.fused(op);
                stops.push(node.exit);
                slow.push((checks, next, base + stops.len(), false));
            }
        }
        if let Exit::Call(next) = node.exit {
            if features.checked {
                if let Some(&target) = node.targets.first() {
                    branches.push((m.plain_call(), target, None));
                } else {
                    m.cache(false);
                    m.indirect(None);
                    #[cfg(feature = "profile")]
                    layout.misses.push(m.code().len());
                    m.leave(0);
                }
            } else if let Some(&target) = node.targets.first() {
                branches.push((m.call(next), target, None));
                // Matched returns publish the callee's locals. The
                // caller can cache different slots in those registers.
                m.cache(true);
                branches.push((m.jump(false), next, None));
            } else {
                branches.push((m.indirect_call(next), next, None));
                #[cfg(feature = "profile")]
                layout.misses.push(m.code().len());
                m.leave(0);
            }
        } else if let Some(&first) = node.targets.first() {
            if let Some(&taken) = node.targets.get(1) {
                let last = node.instructions.last().unwrap();
                if native_flags && last.forms.repeat.is_some() {
                    // The string loop tests RCX at its own back edge.
                    #[cfg(feature = "profile")]
                    layout.repeats.push((sites.len() - 1, m.iterations()));
                } else {
                    // Put the more frequent successor on the fallthrough
                    // path. Predicate-register branches lack an inverse
                    // condition code, so retain their original polarity.
                    if let Some(code) = last.condition.filter(|_| falls(index, taken)) {
                        branches.push((m.condition(Some(code ^ 1)), first, leaves));
                        continue;
                    }
                    branches.push((m.condition(last.condition), taken, leaves));
                }
            }
            if !falls(index, first) {
                branches.push((m.jump(false), first, leaves));
            }
        } else {
            m.cache(false);
            let token = match node.exit {
                Exit::Trap
                | Exit::Breakpoint
                | Exit::Counter(_)
                | Exit::Flush(_)
                | Exit::X87(_)
                | Exit::Fma(_) => {
                    stops.push(node.exit);
                    base + stops.len()
                }
                _ => {
                    if node.exit == Exit::Return {
                        m.matched_return()
                    }
                    m.indirect(if node.exit == Exit::Indirect {
                        features.signal
                    } else {
                        None
                    });
                    #[cfg(feature = "profile")]
                    layout.misses.push(m.code().len());
                    0
                }
            };
            m.leave(token);
        }
    }
    #[cfg(feature = "profile")]
    layout.nodes.push((sites.len(), m.code().len()));
    for (checks, pc, token, divisor) in slow {
        let target = m.code().len();
        for at in checks {
            m.patch(at, target);
        }
        if divisor {
            m.write(Place::State(crate::DIVISOR));
        }
        m.read(false, Place::Address(pc));
        m.write(Place::State(PC));
        m.cache(false);
        m.leave(token);
    }
    m.internal_polls(&mut notifications);
    for (at, pc, recipe) in notifications {
        let stub = m.code().len();
        m.patch(at, stub);
        if let Some(recipe) = recipe {
            m.replay(recipe);
        }
        m.cache(false);
        m.read(false, Place::Address(pc));
        m.write(Place::State(PC));
        m.leave(0);
    }
    for (at, target, recipe) in branches {
        let label = |wanted: &dyn Fn(&Node) -> bool| {
            let to = |(n, _): &&(&Node, usize)| n.pc == target && wanted(n);
            let found = labels.iter().find(to).map(|l| l.1);
            found.filter(|_| !apart.contains(&target))
        };
        // A copy that expects this recipe comes before the original.
        let direct = label(&|n| n.arrives == recipe).or_else(|| label(&|n| fits(recipe, n)));
        if let Some(offset) = direct {
            m.patch(at, offset);
            continue;
        }
        let offset = m.code().len();
        m.patch(at, offset);
        if let Some(recipe) = recipe {
            m.replay(recipe);
        }
        if let Some(offset) = label(&|n| n.arrives.is_none()) {
            let at = m.jump(false);
            m.patch(at, offset);
        } else {
            m.cache(false);
            let pending = poll(target).map(|offset| m.poll(offset));
            links.push(Link {
                offset: m.link(),
                target,
            });
            if let Some(at) = pending {
                let stub = m.code().len();
                m.patch(at, stub);
            }
            m.read(false, Place::Address(target));
            m.write(Place::State(PC));
            m.leave(0);
        }
    }
    let alignment = m.fallbacks(&mut sites);
    Unit {
        sources: Vec::new(),
        fixups: core::mem::take(&mut m.relocations().fields),
        remaining,
        #[cfg(feature = "profile")]
        layout,
        alignment,
        guest,
        locals: m.locals(),
        text: Block {
            code: core::mem::take(m.code()),
            sites,
            exit: nodes[0].exit,
        },
        entry,
        links,
        exits: m.exits(),
        stops,
    }
}

/// Whether an edge that leaves the flags to a recipe can lead straight to a
/// node: it expects the same one, or never reads what the recipe is for.
fn fits(leaves: Option<Replay>, to: &Node) -> bool {
    let unread = to.inputs & replay::CALCULATED == 0;
    to.arrives == leaves || to.arrives.is_none() && unread && leaves.is_some_and(|r| !r.whole)
}

impl Link {
    /// Encode a direct jump between executable addresses. None as a
    /// destination restores the dispatcher stub. Out-of-range jumps
    /// cannot be installed.
    pub fn encoding(self, host: Arch, from: usize, to: Option<usize>) -> Option<Vec<u8>> {
        let bytes = self.field(host, from, to)?;
        let mut code = Vec::with_capacity(5);
        if host == Arch::X86 {
            code.push(0xe9);
        }
        code.extend(bytes);
        Some(code)
    }

    /// The aligned four-byte field that changes when linking a published unit.
    pub fn field(self, host: Arch, from: usize, to: Option<usize>) -> Option<[u8; 4]> {
        match host {
            Arch::Arm => arm::direct(from, to),
            Arch::X86 => x86::direct(from, to),
        }
    }
}

#[test]
fn spill_frame_depends_on_simultaneous_lifetimes() {
    use crate::ir::{Alu, Builder};
    let builder = Builder::new(Arch::X86);
    let mut sum = Value::Reg(0);
    for _ in 0..1024 {
        let input = builder.alu(Alu::Add, Value::Reg(1), Value::Reg(2));
        sum = builder.alu(Alu::Xor, sum, input);
    }
    builder.write(0, sum);
    let mut i = builder.finish(0);
    for step in &mut i.steps {
        step.live = true
    }
    let mut scan = Scan::default();
    let mut places = vec![Place::Immediate(0); i.steps.len()];
    assert_eq!(scan.allocate(&i, &[], &mut places), 16);
    assert_eq!(scan.allocate(&i, &[1], &mut places), 8);
    assert_eq!(scan.allocate(&i, &[1, 2], &mut places), 0);
}
