//! A writeback transfer commits guest RSP only when the access succeeds.
//! Ordered transfers need separate arithmetic and alignment fallback sites.

use super::{Arm, Machine, Place, Xor};
use crate::{ir::Stack, Features};

const SP: u32 = 10;
const TARGET: u32 = 1;
const NEXT: u32 = 2;

pub(super) enum Prepared {
    /// X2 holds the continuation. Keep the target in its pinned
    /// register unless the push itself would overwrite it.
    Call(Option<u32>),
    // Keep a computed target in its register until a lookup misses.
    Jump(u32),
    Return,
}

impl Arm {
    fn push_guest(&mut self, mut data: u32, features: Features) {
        if features.tso {
            // Writeback with identical base and source is unpredictable.
            if data == SP {
                self.mov(3, data);
                data = 3;
            }
            self.store_pre(data, SP, -8);
        } else if features.rcpc2 {
            self.access(features, 64, false, SP, data, -8);
            self.sub_immediate(SP, SP, 8);
        } else {
            self.sub_immediate(3, SP, 8);
            self.access(features, 64, false, 3, data, 0);
            self.mov(SP, 3);
        }
    }

    fn pop_guest(&mut self, data: u32, delta: u32, features: Features) {
        if features.tso && data != SP && delta < 256 {
            self.load_post(data, SP, delta);
        } else {
            self.access(features, 64, true, SP, data, 0);
            if data != SP {
                self.add_immediate(SP, SP, delta);
            }
        }
    }

    pub(super) fn stack_transfer(&mut self, op: Stack, features: Features) {
        match op {
            Stack::Push(r) => self.push_guest(self.reg(Place::State(r)).unwrap(), features),
            Stack::Pop(r) => self.pop_guest(self.reg(Place::State(r)).unwrap(), 8, features),
            Stack::Call { next, target } => {
                let target = target.map(|r| {
                    let r = self.reg(Place::State(r)).unwrap();
                    if r == SP {
                        self.mov(TARGET, r);
                        TARGET
                    } else {
                        r
                    }
                });
                self.constant(NEXT, next);
                self.push_guest(NEXT, features);
                self.stack = Some(Prepared::Call(target));
            }
            Stack::Return(delta) => {
                self.pop_guest(TARGET, delta, features);
                self.stack = Some(Prepared::Return);
            }
        }
    }

    pub(super) fn record_call(&mut self, next: u64) {
        // A prediction occupies 16 bytes. At 256 outstanding calls,
        // discard predictions without disturbing the guest stack.
        let room = self.return_stack_room();
        self.reset_returns();
        self.mov(30, 31);
        self.bind(room);
        if !matches!(self.stack, Some(Prepared::Call(_))) {
            self.read(true, Place::Immediate(next));
        }
        if matches!(self.stack, Some(Prepared::Call(None))) {
            self.stack = None;
        }
        self.push_pair(NEXT, 30);
    }

    pub(super) fn lookup(&mut self, call: bool) -> Option<usize> {
        let pending = self.stack.take();
        let pc = match pending {
            Some(Prepared::Call(Some(r)) | Prepared::Jump(r)) => r,
            Some(Prepared::Return) => TARGET,
            _ => {
                self.memory(true, TARGET, Place::State(crate::PC));
                TARGET
            }
        };
        self.extract(2, pc, 2, 12);
        self.add_shifted(2, 29, 2, 4);
        self.load_pair(3, 4, 2);
        self.logical(Xor, 64, 3, pc, 3);
        let miss = self.branch_zero(3, false);
        let empty = self.branch_zero(4, true);
        self.branch_register(4, call);
        let ret = call.then(|| self.jump(false));
        self.bind(empty);
        self.bind(miss);
        if pending.is_some() {
            self.memory(false, pc, Place::State(crate::PC));
        }
        ret
    }
}

impl Arm {
    // A paired transfer must not hide a fault on its second half.
    // Outside the boundary 64 bytes all eight words are on the same
    // page. Private memory excludes competing observers. Use a pair
    // only when the whole run also pays for its guard.
    pub(super) fn stack_guard(
        &mut self,
        insns: &[crate::ir::Instruction],
    ) -> Option<(usize, usize)> {
        let pop = matches!(insns[0].stack, Some(Stack::Pop(_)));
        let mut count = 0;
        for [a, b] in insns.as_chunks::<2>().0.iter().take(4) {
            match (a.stack, b.stack) {
                (Some(Stack::Push(x)), Some(Stack::Push(y))) if !pop && x != 4 && y != 4 => {}
                (Some(Stack::Pop(x)), Some(Stack::Pop(y))) if pop && x != 4 && y != 4 && x != y => {
                }
                _ => break,
            }
            count += 2;
        }
        if count < if pop { 8 } else { 6 } {
            return None;
        }
        self.alu(super::And, 1, SP, Place::Immediate(0xfc0));
        if pop {
            self.alu(Xor, 1, 1, Place::Immediate(0xfc0));
        }
        Some((count, self.branch_zero(1, false)))
    }

    pub(super) fn stack_run(
        &mut self,
        insns: &[crate::ir::Instruction],
        sites: &mut alloc::vec::Vec<crate::Site>,
    ) {
        let reg = |i: &crate::ir::Instruction| match i.stack {
            Some(Stack::Push(r) | Stack::Pop(r)) => r,
            _ => unreachable!(),
        };
        for [a, b] in insns.as_chunks::<2>().0 {
            let first = self.reg(Place::State(reg(a))).unwrap();
            let second = self.reg(Place::State(reg(b))).unwrap();
            let site = crate::Site {
                flags: crate::FlagSource::Inverted,
                pc: a.pc,
                offset: self.code.len(),
            };
            sites.push(site);
            self.stack_pair(matches!(a.stack, Some(Stack::Pop(_))), SP, first, second);
            // At the paired access only the first PC can fault.
            sites.push(crate::Site {
                pc: b.pc,
                offset: self.code.len(),
                ..site
            });
        }
    }
}
