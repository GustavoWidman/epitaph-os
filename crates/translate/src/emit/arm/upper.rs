//! XMM registers stay pinned. A run of register-only AVX operations
//! cannot fault or exit, so its high halves can occupy volatile NEON
//! registers until the next possible observation. V7 is always zero.

use super::{Arm, VECTOR};
use crate::{ir::Instruction, simd::Vector, FlagSource, Site};
use alloc::vec::Vec;

const BASE: u32 = 5;
const ZERO: u32 = 7;
const EMPTY: u32 = 16;

fn index(slot: u8) -> u32 {
    u32::from((slot - VECTOR) / 2)
}

#[derive(Clone)]
struct Upper {
    // Physical register to architectural YMM number.
    owner: [u32; 7],
    dirty: u16,
    zero: u16,
}

impl Upper {
    fn spill(&mut self, m: &mut Arm, reg: u32) {
        let n = self.owner[reg as usize];
        if n != EMPTY && self.dirty & (1 << n) != 0 {
            m.quad_offset(false, reg, BASE, n);
            self.dirty &= !(1 << n);
        }
    }

    fn find(&self, n: u32) -> Option<u32> {
        self.owner.iter().position(|&r| r == n).map(|r| r as u32)
    }

    fn assign(&mut self, m: &mut Arm, n: u32, avoid: u32, load: bool) -> u32 {
        if load && self.zero & (1 << n) != 0 {
            return ZERO;
        }
        if let Some(reg) = self.find(n) {
            return reg;
        }
        // A read must keep the first operand. A destination can
        // overwrite either source because NEON reads both first.
        let reg = self.find(EMPTY).unwrap_or_else(|| {
            (0..ZERO)
                .filter(|&r| r != avoid)
                .min_by_key(|&r| {
                    let old = self.owner[r as usize];
                    u8::from(self.dirty & (1 << old) != 0)
                })
                .unwrap()
        });
        self.spill(m, reg);
        self.owner[reg as usize] = n;
        if load {
            m.quad_offset(true, reg, BASE, n);
        }
        reg
    }

    fn apply(&mut self, m: &mut Arm, v: Vector, long: bool) {
        let n = index(v.dst);
        if long {
            let x = self.assign(m, index(v.x), ZERO, true);
            let y = self.assign(m, index(v.y), x, true);
            let dst = self.assign(m, n, ZERO, false);
            m.neon_registers(v, dst, x, y);
            self.zero &= !(1 << n);
        } else {
            if let Some(r) = self.find(n) {
                self.owner[r as usize] = EMPTY;
            }
            self.zero |= 1 << n;
        }
        self.dirty |= 1 << n;
    }
}

impl Arm {
    pub(super) fn upper_run(
        &mut self,
        insns: &[Instruction],
        flags: FlagSource,
        sites: &mut Vec<Site>,
    ) -> usize {
        if !self.native_flags {
            return 0;
        }
        let mut high = Upper {
            owner: [EMPTY; 7],
            dirty: 0,
            zero: 0,
        };
        let mut count = 0;
        for i in insns {
            let Some((v, long)) = i.forms.wide else {
                break;
            };
            sites.push(Site {
                pc: i.pc,
                flags,
                offset: self.code.len(),
            });
            if count == 0 {
                self.add_immediate(BASE, 0, u32::from(VECTOR + 32) * 8);
            }
            self.neon(v);
            high.apply(self, v, long);
            count += 1;
        }
        for reg in 0..ZERO {
            high.spill(self, reg);
        }
        while high.dirty != 0 {
            self.quad_offset(false, ZERO, BASE, high.dirty.trailing_zeros());
            high.dirty &= high.dirty - 1;
        }
        count
    }
}

#[test]
fn repeated_adds_keep_both_high_inputs_until_the_end() {
    use crate::{
        unit,
        Arch::{Arm, X86},
        Features,
    };
    for n in [1, 8] {
        // VPADDD YMM0,YMM0,YMM1
        let mut code = [0xc5, 0xfd, 0xfe, 0xc1].repeat(n);
        code.extend([0x0f, 0x05]);
        let u = unit(X86, Arm, Features::default(), 0, 0, |pc| {
            code.get(pc as usize..)
        })
        .unwrap();
        let sites = &u.text.sites;
        // Two operations per addition plus address, two loads and a store.
        assert_eq!(sites[n].offset - sites[0].offset, (2 * n + 4) * 4);
    }
}
