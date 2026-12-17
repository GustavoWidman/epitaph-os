//! Pair private 64-bit transfers only when a single page check covers
//! the run. Crossing a page could make the second word fault after a
//! guest-visible update to the first register or memory location.

use super::{And, Arm, Place, Xor};
use crate::{
    ir::{Instruction, Op, Stack, Value::*},
    FlagSource, Site,
};
use alloc::vec::Vec;

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Push,
    Pop,
    Load,
    Store,
}

#[derive(Clone, Copy)]
struct Access {
    mode: Mode,
    base: u8,
    data: u8,
    offset: i16,
}

impl Access {
    fn decode(i: &Instruction) -> Option<Self> {
        let (mode, base, data, offset) = match i.forms.stack {
            Some(Stack::Push(r)) => (Mode::Push, 4, r, 0),
            Some(Stack::Pop(r)) => (Mode::Pop, 4, r, 0),
            None if i.arithmetic.is_none() => {
                let mut live = i.steps.iter().enumerate().filter(|(_, s)| s.live);
                let (t, s) = live.next()?;
                if live.next().is_some() {
                    return None;
                }
                match (s.op, s.args, i.writes.as_slice()) {
                    (Op::Load(64, d), [Reg(b), _], [(r, Temp(n))]) if *n == t => {
                        (Mode::Load, b, *r, d)
                    }
                    (Op::Store(64, d), [Reg(b), Reg(r)], []) => (Mode::Store, b, r, d),
                    _ => return None,
                }
            }
            _ => return None,
        };
        if base >= 16 || data >= 16 || base == data {
            return None;
        }
        Some(Self {
            mode,
            base,
            data,
            offset,
        })
    }

    fn at(self, first: Self, n: usize) -> bool {
        self.mode == first.mode
            && self.base == first.base
            && match self.mode {
                Mode::Push | Mode::Pop => true,
                Mode::Load | Mode::Store => self.offset == n as i16 * 8,
            }
    }
}

impl Arm {
    pub(super) fn pair_guard(&mut self, insns: &[Instruction]) -> Option<(usize, usize)> {
        if insns.len() < 6 {
            return None;
        }
        let first = Access::decode(&insns[0])?;
        let mut count = 0;
        for [a, b] in insns.as_chunks::<2>().0.iter().take(4) {
            let (Some(a), Some(b)) = (Access::decode(a), Access::decode(b)) else {
                break;
            };
            if !a.at(first, count)
                || !b.at(first, count + 1)
                || (matches!(first.mode, Mode::Pop | Mode::Load) && a.data == b.data)
            {
                break;
            }
            count += 2;
        }
        // Guard overhead is two instructions for a descending stack
        // and three for ascending addresses. Require a net saving.
        let descending = first.mode == Mode::Push;
        if count < if descending { 6 } else { 8 } {
            return None;
        }
        let base = self.reg(Place::State(first.base))?;
        const PAGE_LINES: u64 = 0xfc0;
        self.alu(And, 1, base, Place::Immediate(PAGE_LINES));
        if !descending {
            self.alu(Xor, 1, 1, Place::Immediate(PAGE_LINES));
        }
        Some((count, self.branch_zero(1, false)))
    }

    pub(super) fn paired(&mut self, insns: &[Instruction], sites: &mut Vec<Site>) {
        for [a, b] in insns.as_chunks::<2>().0 {
            let access = Access::decode(a).unwrap();
            let reg = |r| self.reg(Place::State(r)).unwrap();
            let base = reg(access.base);
            let first = reg(access.data);
            let second = reg(Access::decode(b).unwrap().data);
            let site = Site {
                flags: FlagSource::Inverted,
                pc: a.pc,
                offset: self.code.len(),
            };
            sites.push(site);
            match access.mode {
                Mode::Push | Mode::Pop => {
                    self.stack_pair(access.mode == Mode::Pop, base, first, second)
                }
                Mode::Load | Mode::Store => self.word_pair(
                    access.mode == Mode::Load,
                    base,
                    first,
                    second,
                    access.offset,
                ),
            }
            // Either access can fault. Both restart at a.pc so the
            // entire pair is retried before the next instruction.
            sites.push(Site {
                pc: b.pc,
                offset: self.code.len(),
                ..site
            });
        }
    }
}

#[test]
fn paired_accesses_require_private_memory_and_distinct_load_destinations() {
    use crate::{
        unit,
        Arch::{Arm, X86},
        Features,
    };
    for (op, dup, private, paired) in [
        (0x8b, false, true, true),
        (0x89, true, true, true),
        (0x8b, true, true, false),
        (0x89, false, false, false),
    ] {
        let mut code = Vec::new();
        for n in 0..8 {
            let r = if dup { 0 } else { n % 4 };
            code.extend([0x48, op, 0x46 | r << 3, n * 8]);
        }
        code.extend([0x0f, 0x05]);
        let u = unit(
            X86,
            Arm,
            Features {
                private_memory: private,
                tso: true,
                ..Default::default()
            },
            0,
            0,
            |pc| code.get(pc as usize..),
        )
        .unwrap();
        // A guarded run retains both the ordinary and paired sites.
        let sites = &u.text.sites;
        assert_eq!(sites.len(), if paired { 17 } else { 9 });
        if paired {
            assert_eq!(sites[16].offset - sites[8].offset, 16);
        }
    }
}
