//! Linear scan within an instruction. Callers need no register save area.
//! The two operands and the state pointer have dedicated registers.
//! Temporaries use the remaining volatile registers, then the host stack.

mod arm;
mod x86;

use crate::ir::{Instruction, Op, Value};
use crate::{Arch, Block, Exit, Features, Site};
use alloc::{vec, vec::Vec};

#[derive(Clone, Copy)]
enum Place {
    Register(u8),
    Stack(usize),
    State(u8),
    Immediate(u64),
}

fn allocate(i: &Instruction, registers: &[u8]) -> (Vec<Place>, usize) {
    let mut end = vec![0; i.steps.len()];
    for (index, s) in i.steps.iter().enumerate().filter(|(_, s)| s.live) {
        for v in s.args {
            if let Value::Temp(t) = v {
                end[t] = index;
            }
        }
    }
    for &(_, v) in &i.writes {
        if let Value::Temp(t) = v {
            end[t] = i.steps.len()
        }
    }
    let mut busy = vec![0; registers.len()];
    let mut spill = 0;
    let mut places = vec![Place::Immediate(0); i.steps.len()];
    for (t, s) in i.steps.iter().enumerate() {
        if !s.live || matches!(s.op, Op::Store(_) | Op::SkipZero(_) | Op::Fence) {
            continue;
        }
        // Inputs have moved to the operand registers before the output
        // needs a home, so a last use can make room for the result.
        places[t] = if let Some(n) = busy.iter().position(|&until| until <= t) {
            busy[n] = end[t];
            Place::Register(registers[n])
        } else {
            spill += 8;
            Place::Stack(spill - 8)
        };
    }
    (places, spill)
}

trait Machine {
    const REGS: &'static [u8];
    fn frame(&mut self, size: usize, enter: bool);
    fn read(&mut self, second: bool, from: Place);
    fn write(&mut self, to: Place);
    fn apply(&mut self, op: Op, features: Features, frame: usize);
    fn code(&mut self) -> &mut Vec<u8>;
}

pub(super) fn block(host: Arch, features: Features, insns: &[Instruction], exit: Exit) -> Block {
    match host {
        Arch::Arm => emit(arm::Arm::default(), features, insns, exit),
        Arch::X86 => emit(x86::X86::default(), features, insns, exit),
    }
}

fn emit<M: Machine>(mut m: M, features: Features, insns: &[Instruction], exit: Exit) -> Block {
    let mut size = 0;
    let maps: Vec<_> = insns
        .iter()
        .map(|i| {
            let (map, bytes) = allocate(i, M::REGS);
            size = size.max(bytes);
            map
        })
        .collect();
    let size = size.next_multiple_of(16);
    m.frame(size, true);
    let mut sites = Vec::with_capacity(insns.len());
    for (i, map) in insns.iter().zip(maps) {
        sites.push(Site {
            offset: m.code().len(),
            pc: i.pc,
        });
        let place = |v| match v {
            Value::Imm(x) => Place::Immediate(x),
            Value::Reg(r) => Place::State(r),
            Value::Temp(t) => map[t],
        };
        for (t, s) in i.steps.iter().enumerate().filter(|(_, s)| s.live) {
            m.read(false, place(s.args[0]));
            if !matches!(s.op, Op::Load(_)) {
                m.read(true, place(s.args[1]));
            }
            m.apply(s.op, features, size);
            if !matches!(s.op, Op::Store(_) | Op::SkipZero(_) | Op::Fence) {
                m.write(map[t]);
            }
        }
        for &(r, v) in &i.writes {
            m.read(false, place(v));
            m.write(Place::State(r));
        }
    }
    m.frame(size, false);
    Block {
        code: core::mem::take(m.code()),
        sites,
        exit,
    }
}
