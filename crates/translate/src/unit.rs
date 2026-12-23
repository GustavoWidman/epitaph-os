//! A bounded graph of direct successors. A speculative fetch never
//! faults the guest: an unreadable target remains a dispatcher exit.

use crate::{decode_for, emit, ir, Arch, Block, Exit, Features, Illegal, Instruction, Value, PC};
use alloc::{boxed::Box, vec, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};

mod incoming;
mod relocate;
pub(crate) mod replay;

pub use incoming::Incoming;
pub(crate) use replay::Replay;

pub(crate) const THRESHOLD: u64 = 32;

/// Cold entries count visits before loading local registers. A promoted
/// graph follows the most frequently entered successors first.
#[derive(Clone, Copy)]
pub enum Tier<'a> {
    Eager,
    Cold,
    Hot(&'a dyn Fn(u64) -> u64),
}

impl Unit {
    pub fn visits(&self) -> u64 {
        self.remaining.as_ref().map_or(THRESHOLD, |c| {
            THRESHOLD.saturating_sub(c.load(Ordering::Relaxed))
        })
    }
    pub fn promote(&self) -> bool {
        self.remaining
            .as_ref()
            .is_some_and(|c| c.load(Ordering::Relaxed) == 0)
    }
}

pub(crate) const MAX_NODES: usize = 16;
const BUDGET: usize = 192;

/// An external direct edge. The original bytes fall through to a stub
/// which writes the destination PC and returns to the dispatcher.
#[derive(Debug, Clone, Copy)]
pub struct Link {
    /// Offset of the host jump.
    pub offset: usize,
    /// Guest entry address to resolve.
    pub target: u64,
}

/// Generated control flow, including every synchronous fault site.
#[derive(Debug)]
pub struct Unit {
    /// Original bytes of each decoded basic block in a relocatable or
    /// checked unit.
    pub sources: Vec<(u64, Vec<u8>)>,
    pub(crate) fixups: Vec<(usize, Fixup)>,
    // The address is embedded in code, so the allocation must outlive
    // all links. The emitted load and store are individually aligned.
    // A lost decrement can delay promotion and has no other effect.
    pub(crate) remaining: Option<Box<AtomicU64>>,
    /// Code and sites. The exit describes the entry basic block only.
    pub text: Block,
    /// Offset of the entry after the C ABI prologue.
    pub entry: usize,
    /// Direct edges that leave the unit.
    pub links: Vec<Link>,
    /// Offsets of the jumps to the way out of the [gate](crate::Gate), in a
    /// unit made for one.
    pub exits: Vec<usize>,
    /// Ordered Arm access offsets and replacement branches. The target
    /// performs the same transfer with ordinary alignment and barriers.
    pub alignment: Vec<(usize, [u8; 4])>,
    /// Identifies the register and floating-point conventions in
    /// a synchronous signal frame.
    pub guest: Arch,
    /// Additional guest slots cached in R10 and R11 inside this unit.
    /// Their identities can change only at external links.
    pub locals: [Option<u8>; 2],
    /// Trap and division exits in the order of their return tokens.
    pub stops: Vec<Exit>,
    /// Boundaries used only when installing execution counters.
    #[cfg(feature = "profile")]
    pub(crate) layout: emit::profile::Layout,
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum Fixup {
    Guest(u64),
    Counter,
    Token(usize),
}

#[derive(Clone)]
pub(super) struct Node {
    /// Empty in the second copy of a node.
    pub source: Vec<u8>,
    pub pc: u64,
    pub instructions: Vec<Instruction>,
    pub exit: Exit,
    pub targets: Vec<u64>,
    /// The registers and flags that something reads from here on.
    pub inputs: u128,
    /// How to calculate the flags on entry, if they are not ready.
    pub arrives: Option<Replay>,
    /// The same for the flags that the node leaves behind.
    pub leaves: Option<replay::Deferred>,
}

impl Node {
    pub fn back_edges(&self) -> impl Iterator<Item = u64> + '_ {
        self.targets.iter().copied().filter(|&to| {
            matches!(self.exit, Exit::Direct(_) | Exit::Branch(..))
                && to <= self.instructions.last().unwrap().pc
        })
    }
}

/// Targets that a checked unit reaches only through an external edge.
/// Every cycle has a back edge and every return follows a call, so no
/// path inside the unit runs the same bytes twice.
pub(super) fn apart(features: Features, nodes: &[Node]) -> Vec<u64> {
    if !features.checked {
        return Vec::new();
    }
    nodes
        .iter()
        .flat_map(|n| {
            let call = matches!(n.exit, Exit::Call(_)).then_some(&n.targets);
            n.back_edges().chain(call.into_iter().flatten().copied())
        })
        .collect()
}

fn graph<B: AsRef<[u8]>>(
    guest: Arch,
    host: Arch,
    features: Features,
    start: u64,
    tier: Tier<'_>,
    fetch: impl Fn(u64) -> Option<B>,
) -> Result<Vec<Node>, Illegal> {
    let mut nodes = Vec::new();
    let mut queue = vec![start];
    let mut count = 0;
    let mut cursor = 0;
    let limit = if matches!(tier, Tier::Cold) {
        1
    } else {
        MAX_NODES
    };
    while cursor < queue.len() && nodes.len() < limit && count < BUDGET {
        let pc = queue[cursor];
        cursor += 1;
        let bytes = fetch(pc);
        let Some((mut instructions, exit, len)) = bytes
            .as_ref()
            .and_then(|b| decode_for(guest, host, features, pc, b.as_ref()).ok())
        else {
            if pc == start {
                return Err(Illegal { pc });
            }
            continue;
        };
        count += instructions.len();
        let last = instructions.last_mut().unwrap();
        let mut targets = Vec::new();
        match exit {
            Exit::Direct(target) => targets.push(target),
            Exit::Divide(div) => targets.push(div.next),
            Exit::Fma(op) if host == Arch::X86 && features.fma && op.scalar_arm() => {
                targets.push(last.pc.wrapping_add(4))
            }
            Exit::X87(op) if host == Arch::Arm && op.inline().is_some() => {
                if let Some(&(_, Value::Imm(next))) = last.writes.iter().find(|w| w.0 == PC) {
                    targets.push(next);
                }
            }
            Exit::Branch(yes, no) => targets.extend([no, yes]),
            Exit::Call(_) => {
                if let Some(&(_, Value::Imm(target))) = last.writes.iter().find(|w| w.0 == PC) {
                    targets.push(target);
                }
            }
            _ => {}
        }
        if !targets.is_empty() {
            // Keep the decision as a live result but avoid materializing
            // either address along an internal edge.
            last.writes.retain(|w| w.0 != PC);
            if matches!(exit, Exit::Divide(_)) {
                // Pass the fetched divisor in the branch operand register.
                // Only the slow path needs its memory home.
                assert_eq!(last.writes[0].0, crate::DIVISOR);
                last.writes[0].0 = PC;
            }
            if let Some(cond) = last.predicate {
                last.writes.push((PC, cond));
            }
            if !matches!(exit, Exit::Call(_)) {
                let mut next = cursor;
                for &target in &targets {
                    // A checked unit never enters a back edge's target from here.
                    if queue.contains(&target) || features.checked && target <= last.pc {
                        continue;
                    }
                    if let Tier::Hot(visits) = tier {
                        let hits = visits(target);
                        if hits == 0 {
                            continue;
                        }
                        if next > cursor && hits > visits(queue[cursor]) {
                            queue.insert(cursor, target);
                        } else {
                            queue.insert(next, target);
                        }
                        next += 1;
                    } else if matches!(tier, Tier::Eager) {
                        queue.push(target);
                    }
                }
            }
        }
        // Direct targets have become graph edges. The remaining
        // immediate PC writes are continuations of dispatcher exits.
        if features.relocatable
            && matches!(
                exit,
                Exit::Trap
                    | Exit::Breakpoint
                    | Exit::Counter(_)
                    | Exit::Flush(_)
                    | Exit::X87(_)
                    | Exit::Fma(_)
            )
        {
            for (slot, v) in &mut last.writes {
                if *slot == PC {
                    if let Value::Imm(pc) = *v {
                        *v = Value::Address(pc);
                    }
                }
            }
        }
        nodes.push(Node {
            source: if features.relocatable || features.checked {
                bytes.unwrap().as_ref()[..len].to_vec()
            } else {
                Vec::new()
            },
            pc,
            instructions,
            exit,
            targets,
            inputs: ir::ALL,
            arrives: None,
            leaves: None,
        });
    }
    // A poll can expose all registers to a handler before the next node.
    // Make the predecessors of such a label keep even immediately overwritten
    // registers live. Calls and returns have a separate continuation path.
    let mut exposed = apart(features, &nodes);
    if features.signal.is_some() {
        exposed.extend(nodes.iter().flat_map(Node::back_edges));
    }
    let mut inputs: Vec<u128> = vec![0; nodes.len()];
    let mut outputs = vec![0; nodes.len()];
    let pcs: Vec<_> = nodes.iter().map(|n| n.pc).collect();
    loop {
        let mut changed = false;
        for (idx, node) in nodes.iter_mut().enumerate().rev() {
            let mut live = if node.targets.is_empty()
                || matches!(node.exit, Exit::Divide(_) | Exit::Fma(_) | Exit::X87(_))
            {
                ir::ALL
            } else {
                1 << PC
            };
            for target in &node.targets {
                if exposed.contains(target) {
                    live = ir::ALL;
                    break;
                }
                live |= pcs
                    .iter()
                    .position(|p| p == target)
                    .map_or(ir::ALL, |n| inputs[n]);
            }
            outputs[idx] = live;
            let input = ir::liveness(&mut node.instructions, live, false);
            changed |= inputs[idx] != input;
            inputs[idx] = input;
        }
        if !changed {
            break;
        }
    }
    for (at, node) in nodes.iter_mut().enumerate() {
        // A handler can read what the node itself does not.
        node.inputs = if exposed.contains(&node.pc) {
            ir::ALL
        } else {
            inputs[at]
        };
        ir::liveness(&mut node.instructions, outputs[at], true);
        if guest == Arch::X86 && matches!(node.exit, Exit::Branch(..)) {
            let reads = |pc: &u64| {
                let known = pcs.iter().position(|p| p == pc);
                exposed.contains(pc) || known.is_none_or(|n| inputs[n] & replay::FLAGS != 0)
            };
            let some = node.targets.iter().any(reads);
            let all = node.targets.iter().all(reads);
            if !some || !all && host == Arch::Arm && !features.checked {
                let comparison = float_branch(&mut node.instructions).filter(|_| some);
                node.leaves = comparison.map(replay::Deferred::Comparison);
            }
        }
    }
    Ok(nodes)
}

/// FCMP makes LT true for less or unordered, and GT true only for
/// ordered greater. Select the corresponding signed branch condition
/// if a successor never observes the x86 flags, even at a fault. The
/// others need the comparison that this returns.
fn float_branch(block: &mut [Instruction]) -> Option<crate::simd::Comparison> {
    let [.., cmp, jump] = block else { return None };
    let (Some(c), Some(code)) = (&mut cmp.forms.comparison, jump.condition) else {
        return None;
    };
    jump.condition = Some(match code {
        2 | 3 => 12 | (code & 1), // JB/JAE use LT/GE
        6 | 7 => 14 | (code & 1), // JBE/JA use LE/GT
        _ => return None,
    });
    let whole = *c;
    c.branch_only = true;
    Some(whole)
}

/// Translate a graph rooted at `pc`. Fetch returns a slice beginning at
/// the requested address, or None outside executable file contents.
/// The function returns zero for a dispatch, or a one-based index into
/// the caller's exit table, which must append `stops` at `base`.
pub fn unit<'a>(
    guest: Arch,
    host: Arch,
    features: Features,
    pc: u64,
    base: usize,
    fetch: impl Fn(u64) -> Option<&'a [u8]>,
) -> Result<Unit, Illegal> {
    tiered_unit(guest, host, features, pc, base, Tier::Eager, fetch)
}

/// Translate with an entry countdown or a snapshot of successor counts.
/// When a countdown reaches zero, execution returns before the first
/// instruction, with the PC identifying the unit to replace.
pub fn tiered_unit<B: AsRef<[u8]>>(
    guest: Arch,
    host: Arch,
    mut features: Features,
    pc: u64,
    base: usize,
    tier: Tier<'_>,
    fetch: impl Fn(u64) -> Option<B>,
) -> Result<Unit, Illegal> {
    let mut nodes = graph(guest, host, features, pc, tier, fetch)?;
    let native = guest == Arch::X86 && host == Arch::Arm;
    features.tso |= features.private_memory || guest == Arch::Arm;
    for node in &mut nodes {
        if guest == Arch::Arm && host == Arch::X86 {
            schedule_compare(&mut node.instructions);
        }
        let mut previous = None;
        for i in &mut node.instructions {
            if i.forms.vector.is_some_and(|v| match v.op {
                crate::simd::Packed::Carryless(_) => !features.carryless,
                crate::simd::Packed::Aes(_) => !features.aes,
                crate::simd::Packed::Sha(kind) => {
                    !features.sha || host == Arch::Arm && matches!(kind, crate::simd::Sha::Next)
                }
                _ => false,
            }) {
                i.forms.vector = None;
            }
            if guest == host {
                i.condition = None;
                continue;
            }
            if !native {
                // x86 arithmetic can clobber host flags. Fuse only the
                // immediate consumer and materialize the other uses.
                i.condition = i
                    .condition
                    .and_then(|code| emit::arm_condition(previous?, code));
            }
            previous = i.arithmetic.map(|a| a.op);
            ir::native_flags(i);
            if !native {
                if let Some(ir::ArmForm::Test { bit, nonzero, .. }) = i.forms.arm {
                    // BT sets CF to the selected bit. CMP with zero sets
                    // ZF for a zero input. Flip the low bit for JNC/JNZ.
                    i.condition = Some(if bit.is_some() {
                        2 + u8::from(!nonzero)
                    } else {
                        4 + u8::from(nonzero)
                    });
                }
            }
            if native {
                emit::addresses(i, features)
            }
        }
    }
    if native && !features.checked {
        replay::defer(&mut nodes);
    }
    let remaining = matches!(tier, Tier::Cold).then(|| Box::new(AtomicU64::new(THRESHOLD)));
    let mut unit = emit::unit(guest, host, features, base, &nodes, remaining);
    if features.relocatable || features.checked {
        let originals = nodes.into_iter().filter(|n| !n.source.is_empty());
        unit.sources = originals.map(|n| (n.pc, n.source)).collect();
    }
    Ok(unit)
}

/// Put an independent comparison next to its branch so x86 can
/// consume RFLAGS even when the guest scheduled other ALU work between
/// them. Never move it across a fault or a use of the guest flags.
fn schedule_compare(block: &mut [Instruction]) {
    use ir::{Alu, Op};
    let Some((branch, body)) = block.split_last_mut() else {
        return;
    };
    if branch.condition.is_none() {
        return;
    }
    let Some(at) = body.iter().rposition(|i| i.arithmetic.is_some()) else {
        return;
    };
    let cmp = body[at].arithmetic.unwrap();
    if at + 1 == body.len()
        || cmp.op != Alu::Sub
        || cmp.dst.is_some()
        || cmp.args.iter().any(|arg| matches!(arg, Value::Temp(_)))
    {
        return;
    }
    for i in &body[at + 1..] {
        if i.writes.iter().any(|&(r, v)| {
            r >= 32
                || cmp.args.contains(&Value::Reg(r))
                || matches!(v, Value::Reg(crate::C..=crate::V))
        }) || i.steps.iter().filter(|s| s.live).any(|s| {
            !matches!(s.op, Op::Compute(_))
                || s.args
                    .iter()
                    .any(|v| matches!(v, Value::Reg(crate::C..=crate::V)))
        }) {
            return;
        }
    }
    body[at..].rotate_left(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Arch::*, C, Z};

    #[test]
    fn decrement_loop_recovers_subtraction_flags_only_after_the_first_iteration() {
        let bytes = [0xb86358c2u32, 0xf1000421, 0x54ffffc1]
            .map(u32::to_le_bytes)
            .concat();
        let text = unit(Arm, X86, Features::default(), 0, 0, |p| {
            bytes.get(p as usize..)
        })
        .unwrap()
        .text;
        let flags: Vec<_> = text
            .sites
            .iter()
            .filter(|s| s.pc == 0)
            .map(|s| s.flags)
            .collect();
        assert_eq!(
            flags,
            [crate::FlagSource::Inverted, crate::FlagSource::ArmCompare]
        );
    }

    #[test]
    fn loop_load_faults_distinguish_first_and_later_iterations() {
        let bytes = [0xb86168c2u32, 0x91001021, 0xf101003f, 0x54ffffa1]
            .map(u32::to_le_bytes)
            .concat();
        let text = unit(Arm, X86, Features::default(), 0, 0, |p| {
            bytes.get(p as usize..)
        })
        .unwrap()
        .text;
        let mut loads = text.sites.iter().filter(|s| s.pc == 0);
        let first = loads.next().unwrap();
        let next = loads.next().unwrap();
        assert!(first.offset < next.offset);
        assert_eq!(first.flags.arm_flags(0), None);
        for mask in 0..16 {
            let [c, z, n, v] = [0, 1, 2, 3].map(|b| (mask >> b) & 1u64);
            let eflags = (c ^ 1) | (z << 6) | (n << 7) | (v << 11);
            assert_eq!(next.flags.arm_flags(eflags), Some([c, z, n, v]));
        }
    }

    #[test]
    fn float_branches_preserve_status_before_a_fault() {
        for fault in [false, true] {
            // UCOMISD XMM0,XMM1; JA next; [MOV EAX,[RSI]]; CMP EAX,EDX
            let mut bytes = vec![0x66, 0x0f, 0x2e, 0xc1, 0x77, 0];
            if fault {
                bytes.extend([0x8b, 0x06]);
            }
            bytes.extend([0x39, 0xd0, 0x0f, 0x05]);
            let code = unit(X86, Arm, Features::default(), 0, 0, |p| {
                bytes.get(p as usize..)
            })
            .unwrap()
            .text;
            let at = |pc| code.sites.iter().find(|s| s.pc == pc).unwrap().offset;
            assert_eq!(at(4) - at(0) == 4, !fault);
        }
    }

    #[test]
    fn a_comparison_leaves_its_flags_to_the_side_that_reads_them() {
        // UCOMISD XMM0,XMM1; JA out; XOR EAX,EAX; SYSCALL; out: MOV EAX,[RSI]
        let bytes = [
            0x66, 0x0f, 0x2e, 0xc1, 0x77, 4, 0x31, 0xc0, 0x0f, 0x05, 0x8b, 6,
        ];
        let fetch = |pc| bytes.get(pc as usize..).filter(|b| !b.is_empty());
        let nodes = graph(X86, Arm, Features::default(), 0, Tier::Eager, fetch).unwrap();
        let Some(replay::Deferred::Comparison(c)) = nodes[0].leaves else {
            panic!("{:?}", nodes[0].leaves);
        };
        assert!(!c.branch_only);
        assert!(
            nodes[0].instructions[0]
                .forms
                .comparison
                .unwrap()
                .branch_only
        );
        let [dead, read] = [6, 10].map(|pc| nodes.iter().find(|n| n.pc == pc).unwrap());
        assert!(replay::fits(nodes[0].leaves, dead));
        assert!(!replay::fits(nodes[0].leaves, read));
        let code = unit(X86, Arm, Features::default(), 0, 0, fetch)
            .unwrap()
            .text;
        let at = |pc| code.sites.iter().find(|s| s.pc == pc).unwrap().offset;
        assert_eq!(at(4) - at(0), 4);
    }

    #[test]
    fn self_test_and_branch_use_two_instructions_when_flags_die() {
        // TEST EAX,EAX; JZ next; ADD EAX,1; SYSCALL
        let bytes = [0x85, 0xc0, 0x74, 0, 0x83, 0xc0, 1, 0x0f, 0x05];
        let code = unit(X86, Arm, Features::default(), 0, 0, |p| {
            bytes.get(p as usize..)
        })
        .unwrap()
        .text;
        let at = |pc| code.sites.iter().find(|s| s.pc == pc).unwrap().offset;
        assert_eq!(at(2) - at(0), 4);
        assert_eq!(at(4) - at(2), 4);
    }

    #[test]
    fn compare_scheduling_respects_sources_and_faults() {
        for (middle, moves) in [
            (0x910005efu32, true),
            (0x910005ce, false),
            (0xf94001ef, false),
            (0x9a810000, false),
        ] {
            // CMP X14,#384; independent ADD, dependent ADD, LDR or CSEL; B.NE
            let bytes = [0xf10601df, middle, 0x54ffffc1]
                .map(u32::to_le_bytes)
                .concat();
            let mut nodes = graph(Arm, X86, Features::default(), 0, Tier::Eager, |pc| {
                bytes.get(pc as usize..)
            })
            .unwrap();
            let insns = &mut nodes[0].instructions;
            schedule_compare(insns);
            assert_eq!(insns[1].pc == 0, moves, "{middle:08x}");
        }
    }

    #[test]
    fn branch_liveness_crosses_a_back_edge() {
        // CMP EAX,EBX; JNE start; XOR ECX,ECX; SYSCALL
        let bytes = [0x39, 0xd8, 0x75, 0xfc, 0x31, 0xc9, 0x0f, 0x05];
        let nodes = graph(X86, Arm, Features::default(), 0, Tier::Eager, |p| {
            bytes.get(p as usize..)
        })
        .unwrap();
        assert_eq!(nodes.len(), 2);
        let cmp = &nodes[0].instructions[0];
        assert_eq!(cmp.writes.len(), 1);
        assert_eq!(cmp.writes[0].0, Z);
        assert_eq!(nodes[0].targets, [4, 0]);
    }

    #[test]
    fn shift_recovery_requires_the_original_count() {
        for change_count in [false, true] {
            // SHR EAX,CL; MOV ECX or EBX,EDX; MOV EBX,[RSI]; CMP EAX,EDX
            let dst = if change_count { 0xd1 } else { 0xd3 };
            let bytes = [0xd3, 0xe8, 0x89, dst, 0x8b, 0x1e, 0x39, 0xd0, 0x0f, 0x05];
            let code = unit(X86, Arm, Features::default(), 0, 0, |p| {
                bytes.get(p as usize..)
            })
            .unwrap()
            .text;
            let load = code.sites.iter().find(|s| s.pc == 4).unwrap();
            assert_eq!(
                matches!(load.flags, crate::FlagSource::Shift(_)),
                !change_count
            );
        }
    }

    #[test]
    fn deferred_flags_cover_faults_and_alignment_stubs() {
        use crate::FlagSource::*;
        // IMUL EAX,ECX; MOV EBX,[RSI]; ADD EAX,EDX; MOV EBX,[RSI];
        // CMP EAX,ECX; SYSCALL
        let bytes = [
            0x0f, 0xaf, 0xc1, 0x8b, 0x1e, 0x01, 0xd0, 0x8b, 0x1e, 0x39, 0xc8, 0x0f, 0x05,
        ];
        let u = unit(
            X86,
            Arm,
            Features {
                rcpc: true,
                ..Features::default()
            },
            0,
            0,
            |pc| bytes.get(pc as usize..),
        )
        .unwrap();
        for (pc, source) in [(3, Product), (7, Direct), (11, Inverted)] {
            let sites: Vec<_> = u.text.sites.iter().filter(|s| s.pc == pc).collect();
            assert_eq!(sites.len(), if pc == 11 { 1 } else { 2 });
            for s in sites {
                assert_eq!(u.text.site(s.offset).unwrap().flags, source);
            }
        }
        let mut regs = [0; 31];
        regs[27] = 0b101;
        regs[28] = 16;
        for product in [
            i64::MIN,
            -2147483649,
            -2147483648,
            0,
            2147483647,
            2147483648,
            i64::MAX,
        ] {
            regs[4] = product as u64;
            let overflow = u64::from(product as i32 as i64 != product);
            assert_eq!(
                Product.recover(1 << 30, &regs),
                [overflow, 1, 0, overflow, 1, 1]
            );
        }
        assert_eq!(Direct.recover(1 << 29, &regs)[0], 1);
        assert_eq!(Inverted.recover(1 << 29, &regs)[0], 0);
    }

    #[test]
    fn unit_locals_never_alias_fixed_registers() {
        // ADD X4,X4,X5; ADD X5,X4,X5; ADD X0,X0,X4; SVC #0.
        let bytes = [0x8b050084u32, 0x8b050085, 0x8b040000, 0xd4000001]
            .map(u32::to_le_bytes)
            .concat();
        let u = unit(Arm, X86, Features::default(), 0, 0, |pc| {
            bytes.get(pc as usize..)
        })
        .unwrap();
        assert!(u.locals.contains(&Some(4)));
        for &(g, h) in crate::registers(X86) {
            assert!(!u.locals.contains(&Some(g)));
            assert!(!matches!(h, 10 | 11));
        }
        assert!(u.entry < u.text.sites[0].offset);
    }

    #[test]
    fn a_faulting_successor_observes_all_flags() {
        // CMP EAX,EBX; JNE start; MOV EAX,[RCX]; XOR ECX,ECX
        let bytes = [0x39, 0xd8, 0x75, 0xfc, 0x8b, 0x01, 0x31, 0xc9];
        let nodes = graph(X86, Arm, Features::default(), 0, Tier::Eager, |p| {
            bytes.get(p as usize..)
        })
        .unwrap();
        assert!(nodes[0].instructions[0].writes.iter().any(|w| w.0 == C));
        for host in [Arm, X86] {
            let u = unit(X86, host, Features::default(), 0, 0, |p| {
                bytes.get(p as usize..)
            })
            .unwrap();
            let site = u.text.sites.iter().find(|s| s.pc == 4).unwrap();
            assert_eq!(u.text.guest_pc(site.offset), Some(4));
            assert_eq!(u.links.len(), 1);
            assert_eq!(u.links[0].target, 8);
        }
    }

    #[test]
    fn a_checked_unit_leaves_at_every_loop_call_and_return() {
        // DEC EAX; JNE start; CALL 0x20; SYSCALL
        let x86 = [
            0xff, 0xc8, 0x75, 0xfc, 0xe8, 0x17, 0, 0, 0, 0x0f, 0x05, 0, 0, 0,
        ];
        // SUBS W0,W0,#1; B.NE start; BL 0x20; SVC #0
        let arm = [0x71000400u32, 0x54ffffe1, 0x94000006, 0xd4000001]
            .map(u32::to_le_bytes)
            .concat();
        for (guest, bytes, call) in [(X86, &x86[..], 4), (Arm, &arm[..], 8)] {
            for host in [Arm, X86] {
                for signal in [None, Some(4096)] {
                    let translate = |checked| {
                        let features = Features {
                            checked,
                            signal,
                            ..Features::default()
                        };
                        unit(guest, host, features, 0, 0, |pc| bytes.get(pc as usize..)).unwrap()
                    };
                    let targets = |u: &Unit| u.links.iter().map(|l| l.target).collect::<Vec<_>>();
                    let plain = translate(false);
                    assert!(!targets(&plain).contains(&0));
                    assert!(plain.sources.is_empty());
                    let checked = translate(true);
                    assert_eq!(targets(&checked), [0, 0x20], "{guest:?} on {host:?}");
                    let spans: Vec<_> = checked.sources.iter().map(|s| s.0).collect();
                    assert_eq!(spans, [0, call]);
                    for (pc, source) in &checked.sources {
                        assert!(bytes[*pc as usize..].starts_with(source));
                    }
                }
            }
        }
    }

    #[test]
    fn a_checked_back_edge_does_not_fall_into_its_target() {
        // 0: CBNZ X1,#16; 4: B #12; 8: SVC; 12: B #20; 16: B #12; 20: SVC.
        // The loop head at 12 follows the node at 16, which jumps back. Both
        // ways to it leave the unit.
        let bytes = [
            0xb5000081u32,
            0x14000002,
            0xd4000001,
            0x14000002,
            0x17ffffff,
            0xd4000001,
        ]
        .map(u32::to_le_bytes)
        .concat();
        let features = Features {
            checked: true,
            ..Features::default()
        };
        for host in [Arm, X86] {
            let u = unit(Arm, host, features, 0, 0, |pc| bytes.get(pc as usize..)).unwrap();
            let heads = u.links.iter().filter(|l| l.target == 12);
            assert_eq!(heads.count(), 2);
        }
    }

    #[test]
    fn an_instruction_cache_flush_ends_its_unit() {
        // IC IVAU,X3; SVC #0
        let bytes = [0xd50b7523u32, 0xd4000001].map(u32::to_le_bytes).concat();
        let u = unit(Arm, X86, Features::default(), 0, 0, |pc| {
            bytes.get(pc as usize..)
        })
        .unwrap();
        assert_eq!(u.stops, [Exit::Flush(3)]);
        assert!(u.text.sites.iter().all(|s| s.pc == 0));
    }

    #[test]
    fn cache_type_asks_for_both_kinds_of_maintenance() {
        // MRS X0,CTR_EL0; SVC #0
        let bytes = [0xd53b0020u32, 0xd4000001].map(u32::to_le_bytes).concat();
        let nodes = graph(Arm, X86, Features::default(), 0, Tier::Eager, |pc| {
            bytes.get(pc as usize..)
        })
        .unwrap();
        let [(0, Value::Imm(ctr))] = nodes[0].instructions[0].writes[..] else {
            panic!()
        };
        const IDC_AND_DIC: u64 = 3 << 28;
        assert_eq!(ctr & IDC_AND_DIC, 0);
        // Four words shifted by four is a line of 64 bytes.
        assert_eq!((ctr & 15, (ctr >> 16) & 15), (4, 4));
    }
}
