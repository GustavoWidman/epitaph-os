//! A writeback transfer commits guest RSP only when the access succeeds.
//! Ordered transfers need separate arithmetic and alignment fallback sites.

use super::{Arm, Place};
use crate::{ir::Stack, Features};

const SP: u32 = 10;
const TARGET: u32 = 1;
const NEXT: u32 = 2;

pub(super) enum Prepared {
    /// X2 holds the guest continuation. An indirect call also has X1
    /// ready for the lookup, which only spills it on a miss.
    Call(bool),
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
                if let Some(r) = target {
                    self.mov(TARGET, self.reg(Place::State(r)).unwrap());
                }
                self.constant(NEXT, next);
                self.push_guest(NEXT, features);
                self.stack = Some(Prepared::Call(target.is_some()));
            }
            Stack::Return(delta) => {
                self.pop_guest(TARGET, delta, features);
                self.stack = Some(Prepared::Return);
            }
        }
    }
}
