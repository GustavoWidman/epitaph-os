//! Register-only A64 inventory and deterministic hardware inputs.
//! The recorder can execute only the fixed instructions listed below.
#![no_std]

pub mod baseline;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Registers {
    pub r: [u64; 32],
    pub v: [[u64; 2]; 32],
    pub flags: [u64; 4],
    pub fpcr: u64,
    pub fpsr: u64,
}

impl Registers {
    pub fn input(word: u32, iteration: u64) -> Self {
        let mut seed = 0x9e3779b97f4a7c15 ^ u64::from(word) ^ iteration.wrapping_mul(0x100000001b3);
        let mut random = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let r = core::array::from_fn(|_| random());
        let flags = core::array::from_fn(|_| random() & 1);
        let mut lane = || match random() % 16 {
            0 => 0,
            1 => 1 << 63,
            2 => 0x7ff0000000000001,
            3 => 0x7ff8000000000002,
            4 => 0x7f8000017fc0000a,
            5 => 0x7ff0000000000000,
            6 => 1,
            7 => 0x8000000100000001,
            8 => 0x3fc00000bf400000,
            9 => 0x3ff0000000000000,
            _ => random(),
        };
        let v = core::array::from_fn(|_| [lane(), lane()]);
        Self {
            r,
            v,
            flags,
            fpcr: (iteration & 15) << 22,
            fpsr: random() & 0x0800009f,
        }
    }

    /// Include exact, halfway and just-below-normal products, quotients
    /// and differences. Keep a normal lane alongside each tiny result.
    pub fn boundaries(word: u32) -> impl Iterator<Item = Self> {
        let double = word & (1 << 22) != 0;
        let (min, one, sign) = if double {
            (1u64 << 52, 1023u64 << 52, 1u64 << 63)
        } else {
            (1 << 23, 127 << 23, 1 << 31)
        };
        let pairs = match word & !(1 << 22) {
            0x1e220820 | 0x2e22dc20 | 0x6e22dc20 | 0x1f020c20 | 0x1f028c20 | 0x4e22cc20 => {
                [(one - 1, min), (one - 2, min + 1), (one, min), (1, one)]
            }
            0x1e221820 | 0x6e22fc20 => [
                (2 * min - 1, one + min),
                (min, one + 1),
                (min, one),
                (1, one),
            ],
            0x1e222820 | 0x4e22d420 => [
                (2 * min - 1, sign | min),
                (min, sign | 1),
                (min, 0),
                (1, one),
            ],
            0x1e223820 | 0x4ea2d420 => [(2 * min - 1, min), (min, 1), (min, 0), (1, one)],
            0x1e224020 if double => [
                (0x380fffffe0000000, 0),
                (0x380fffffffffffff, 0),
                (0x3810000000000000, 0),
                (1, 0),
            ],
            _ => [(0, 0); 4],
        };
        let count = if pairs[0].0 == 0 { 0 } else { 64 };
        (0..count).map(move |i| {
            let (a, b) = pairs[i / 16];
            let mut r = Self {
                fpcr: ((i & 7) as u64) << 22,
                ..Self::default()
            };
            let lane = |x| {
                if double {
                    [x, one]
                } else {
                    [x | (one << 32), one | (one << 32)]
                }
            };
            r.v[1] = lane(a ^ if i & 8 != 0 { sign } else { 0 });
            r.v[2] = lane(b);
            r
        })
    }

    pub fn digest(&self, seed: u64) -> u64 {
        self.r
            .into_iter()
            .chain(self.flags)
            .chain(self.v.into_iter().flatten())
            .chain([self.fpcr, self.fpsr])
            .fold(seed, |h, x| (h ^ x).wrapping_mul(0x100000001b3))
    }
}

macro_rules! instructions {
    ($($word:literal => $text:literal,)*) => {
        pub const INVENTORY:&[(u32,&str)]=&[$(($word,$text),)*];
        #[cfg(target_arch="aarch64")]
        impl Registers {
            pub fn execute(&mut self,word:u32) {
                let mut flags=self.flags.into_iter().zip([29,30,31,28]).fold(0,|a,(x,n)|a|((x&1)<<n));
                let mut control=self.fpcr & 0x03c00000;
                let mut status=self.fpsr;
                // SAFETY: each listed instruction is register-only, touches
                // at most X0..3 and V0..3, and cannot change control flow.
                // The pointer covers four vector registers. Early outputs
                // keep saved control words separate from all inputs. Mask
                // exception enables and restore the caller's FP environment.
                unsafe {
                    match word {
                        $($word=>core::arch::asm!(
                            "mrs {old_control},fpcr","mrs {old_status},fpsr",
                            "msr fpcr,{control}","msr fpsr,{status}","msr nzcv,{flags}",
                            "ldp q0,q1,[{v}]","ldp q2,q3,[{v},#32]",
                            ".inst {opcode}",
                            "stp q0,q1,[{v}]","stp q2,q3,[{v},#32]",
                            "mrs {flags},nzcv","mrs {status},fpsr","mrs {control},fpcr",
                            "msr fpsr,{old_status}","msr fpcr,{old_control}",
                            opcode=const $word, v=in(reg)self.v.as_mut_ptr(),
                            control=inout(reg)control,status=inout(reg)status,flags=inout(reg)flags,
                            old_control=out(reg)_,old_status=out(reg)_,
                            inout("x0")self.r[0],inout("x1")self.r[1],inout("x2")self.r[2],inout("x3")self.r[3],
                            out("v0")_,out("v1")_,out("v2")_,out("v3")_,options(nostack)
                        ),)*
                        _=>panic!("unknown A64 encoding {word:x}")
                    }
                }
                self.flags=[29,30,31,28].map(|n|(flags>>n)&1);
                self.fpcr=control;
                self.fpsr=status;
            }
        }
    }
}

instructions! {
    0x8b020c20u32 => "add x0, x1, x2, lsl #3",
    0x6b020020u32 => "subs w0, w1, w2",
    0xab22c420u32 => "adds x0, x1, w2, sxtw #1",
    0xcb224020u32 => "sub x0, x1, w2, uxtw",
    0x9a020020u32 => "adc x0, x1, x2",
    0x7a020020u32 => "sbcs w0, w1, w2",
    0x8ac21420u32 => "and x0, x1, x2, ror #5",
    0x4a020020u32 => "eor w0, w1, w2",
    0xb2089c20u32 => "orr x0, x1, #0xff00ff00ff00ff00",
    0x0a220020u32 => "bic w0, w1, w2",
    0xf2401820u32 => "ands x0, x1, #0x7f",
    0xd3437c20u32 => "ubfx x0, x1, #3, #29",
    0xb36f3020u32 => "bfi x0, x1, #17, #13",
    0x13044020u32 => "sbfx w0, w1, #4, #13",
    0x93c21c20u32 => "extr x0, x1, x2, #7",
    0x9ac22c20u32 => "ror x0, x1, x2",
    0x1ac22020u32 => "lsl w0, w1, w2",
    0x9ac22420u32 => "lsr x0, x1, x2",
    0x9ac22820u32 => "asr x0, x1, x2",
    0xdac00020u32 => "rbit x0, x1",
    0xdac00c20u32 => "rev x0, x1",
    0x5ac00420u32 => "rev16 w0, w1",
    0xdac00820u32 => "rev32 x0, x1",
    0xdac01420u32 => "cls x0, x1",
    0x5ac01020u32 => "clz w0, w1",
    0x9b027c20u32 => "mul x0, x1, x2",
    0x9b028c20u32 => "msub x0, x1, x2, x3",
    0x9bc27c20u32 => "umulh x0, x1, x2",
    0x9b427c20u32 => "smulh x0, x1, x2",
    0x9ba20c20u32 => "umaddl x0, w1, w2, x3",
    0x9b220c20u32 => "smaddl x0, w1, w2, x3",
    0x9ac20c20u32 => "sdiv x0, x1, x2",
    0x1ac20820u32 => "udiv w0, w1, w2",
    0xfa42b027u32 => "ccmp x1, x2, #7, lt",
    0x3a450824u32 => "ccmn w1, #5, #4, eq",
    0x9a82c020u32 => "csel x0, x1, x2, gt",
    0x5a825420u32 => "csneg w0, w1, w2, pl",
    0xf2a1ffe0u32 => "movk x0, #4095, lsl #16",
    0x529fffe0u32 => "mov w0, #65535",
    0x92801fe0u32 => "mov x0, #-256",
    0x1e622820u32 => "fadd d0, d1, d2",
    0x1e623820u32 => "fsub d0, d1, d2",
    0x1e620820u32 => "fmul d0, d1, d2",
    0x1e621820u32 => "fdiv d0, d1, d2",
    0x1e61c040u32 => "fsqrt d0, d2",
    0x1e222820u32 => "fadd s0, s1, s2",
    0x1e223820u32 => "fsub s0, s1, s2",
    0x1e220820u32 => "fmul s0, s1, s2",
    0x1e221820u32 => "fdiv s0, s1, s2",
    0x1e21c040u32 => "fsqrt s0, s2",
    0x1e22c020u32 => "fcvt d0, s1",
    0x1e624020u32 => "fcvt s0, d1",
    0x9e620020u32 => "scvtf d0, x1",
    0x9e220020u32 => "scvtf s0, x1",
    0x9e230020u32 => "ucvtf s0, x1",
    0x9e630020u32 => "ucvtf d0, x1",
    0x9e780020u32 => "fcvtzs x0, d1",
    0x1e390020u32 => "fcvtzu w0, s1",
    0x9e600020u32 => "fcvtns x0, d1",
    0x1e280020u32 => "fcvtps w0, s1",
    0x9e700020u32 => "fcvtms x0, d1",
    0x9e640020u32 => "fcvtas x0, d1",
    0x9e670020u32 => "fmov d0, x1",
    0x9e660020u32 => "fmov x0, d1",
    0x1e620c20u32 => "fcsel d0, d1, d2, eq",
    0x1e60c020u32 => "fabs d0, d1",
    0x1e214020u32 => "fneg s0, s1",
    0x1e225820u32 => "fmin s0, s1, s2",
    0x1e624820u32 => "fmax d0, d1, d2",
    0x1e627820u32 => "fminnm d0, d1, d2",
    0x1e226820u32 => "fmaxnm s0, s1, s2",
    0x1e644020u32 => "frintn d0, d1",
    0x1e67c020u32 => "frinti d0, d1",
    0x1e674020u32 => "frintx d0, d1",
    0x1e24c020u32 => "frintp s0, s1",
    0x1e254020u32 => "frintm s0, s1",
    0x1e664020u32 => "frinta d0, d1",
    0x1e65c020u32 => "frintz d0, d1",
    0x1e622020u32 => "fcmp d1, d2",
    0x1e222030u32 => "fcmpe s1, s2",
    0x1e220425u32 => "fccmp s1, s2, #5, eq",
    0x1e621436u32 => "fccmpe d1, d2, #6, ne",
    0x1f020c20u32 => "fmadd s0, s1, s2, s3",
    0x1f428c20u32 => "fmsub d0, d1, d2, d3",
    0x1f220c20u32 => "fnmadd s0, s1, s2, s3",
    0x1f628c20u32 => "fnmsub d0, d1, d2, d3",
    0x4e22cc20u32 => "fmla v0.4s, v1.4s, v2.4s",
    0x4fc25820u32 => "fmls v0.2d, v1.2d, v2.d[1]",
    0x5fa21820u32 => "fmla s0, s1, v2.s[3]",
    0x4e22d420u32 => "fadd v0.4s, v1.4s, v2.4s",
    0x4ee2d420u32 => "fsub v0.2d, v1.2d, v2.2d",
    0x2e22dc20u32 => "fmul v0.2s, v1.2s, v2.2s",
    0x6e22dc20u32 => "fmul v0.4s, v1.4s, v2.4s",
    0x6e62dc20u32 => "fmul v0.2d, v1.2d, v2.2d",
    0x6e22fc20u32 => "fdiv v0.4s, v1.4s, v2.4s",
    0x6e62fc20u32 => "fdiv v0.2d, v1.2d, v2.2d",
    0x4e22e420u32 => "fcmeq v0.4s, v1.4s, v2.4s",
    0x6ee2e420u32 => "fcmgt v0.2d, v1.2d, v2.2d",
    0x4ea1b820u32 => "fcvtzs v0.4s, v1.4s",
    0x4e61d820u32 => "scvtf v0.2d, v1.2d",
    0x4e228420u32 => "add v0.16b, v1.16b, v2.16b",
    0x6e628420u32 => "sub v0.8h, v1.8h, v2.8h",
    0x4ea29c20u32 => "mul v0.4s, v1.4s, v2.4s",
    0x2e22c020u32 => "umull v0.8h, v1.8b, v2.8b",
    0x0e628020u32 => "smlal v0.4s, v1.4h, v2.4h",
    0x6e22a420u32 => "umaxp v0.16b, v1.16b, v2.16b",
    0x6e30a820u32 => "umaxv b0, v1.16b",
    0x4e31b820u32 => "addv b0, v1.16b",
    0x4ea2bc20u32 => "addp v0.4s, v1.4s, v2.4s",
    0x4e209820u32 => "cmeq v0.16b, v1.16b, #0",
    0x4ea23420u32 => "cmgt v0.4s, v1.4s, v2.4s",
    0x0f0c8420u32 => "shrn v0.8b, v1.8h, #4",
    0x4e023820u32 => "zip1 v0.16b, v1.16b, v2.16b",
    0x4e427820u32 => "zip2 v0.8h, v1.8h, v2.8h",
    0x4e021820u32 => "uzp1 v0.16b, v1.16b, v2.16b",
    0x4e825820u32 => "uzp2 v0.4s, v1.4s, v2.4s",
    0x0e020020u32 => "tbl v0.8b, { v1.16b }, v2.8b",
    0x4e032020u32 => "tbl v0.16b, { v1.16b, v2.16b }, v3.16b",
    0x4e034000u32 => "tbl v0.16b, { v0.16b, v1.16b, v2.16b }, v3.16b",
    0x4e026000u32 => "tbl v0.16b, { v0.16b, v1.16b, v2.16b, v3.16b }, v2.16b",
    0x4e025820u32 => "uzp2 v0.16b, v1.16b, v2.16b",
    0x4e020020u32 => "tbl v0.16b, { v1.16b }, v2.16b",
    0x6e022820u32 => "ext v0.16b, v1.16b, v2.16b, #5",
    0x4e205820u32 => "cnt v0.16b, v1.16b",
    0x6ea0b820u32 => "neg v0.4s, v1.4s",
    0x4e040c20u32 => "dup v0.4s, w1",
    0x4e141c20u32 => "mov v0.s[2], w1",
    0x0e193c20u32 => "umov w0, v1.b[12]",
    0x4f390420u32 => "sshr v0.4s, v1.4s, #7",
    0x4f255420u32 => "shl v0.4s, v1.4s, #5",
    0x4e221c20u32 => "and v0.16b, v1.16b, v2.16b",
    0x4ea21c20u32 => "orr v0.16b, v1.16b, v2.16b",
    0x6e221c20u32 => "eor v0.16b, v1.16b, v2.16b",
    0x4e20b820u32 => "abs v0.16b, v1.16b",
    0x5ee0b820u32 => "abs d0, d1",
    0x4ea04820u32 => "cls v0.4s, v1.4s",
    0x4ea20c20u32 => "sqadd v0.4s, v1.4s, v2.4s",
    0x7ee20c20u32 => "uqadd d0, d1, d2",
    0x0e214820u32 => "sqxtn v0.8b, v1.8h",
    0x4ea14820u32 => "sqxtn2 v0.4s, v1.2d",
    0x5ea14820u32 => "sqxtn s0, d1",
    0x4e22c420u32 => "fmaxnm v0.4s, v1.4s, v2.4s",
    0x4ee2c420u32 => "fminnm v0.2d, v1.2d, v2.2d",
    0x4e22f420u32 => "fmax v0.4s, v1.4s, v2.4s",
    0x6e22d420u32 => "faddp v0.4s, v1.4s, v2.4s",
    0x7e70d820u32 => "faddp d0, v1.2d",
    0x0e617820u32 => "fcvtl v0.2d, v1.2s",
    0x0e616820u32 => "fcvtn v0.2s, v1.2d",
    0x4e218820u32 => "frintn v0.4s, v1.4s",
    0x4e219820u32 => "frintm v0.4s, v1.4s",
    0x4ea18820u32 => "frintp v0.4s, v1.4s",
    0x4ea19820u32 => "frintz v0.4s, v1.4s",
    0x6e218820u32 => "frinta v0.4s, v1.4s",
    0x6e219820u32 => "frintx v0.4s, v1.4s",
    0x6ea19820u32 => "frinti v0.4s, v1.4s",
    0x4ea0d820u32 => "fcmeq v0.4s, v1.4s, #0.0",
    0x6ea0c820u32 => "fcmge v0.4s, v1.4s, #0.0",
    0x4ea0c820u32 => "fcmgt v0.4s, v1.4s, #0.0",
    0x6ea0d820u32 => "fcmle v0.4s, v1.4s, #0.0",
    0x4ea0e820u32 => "fcmlt v0.4s, v1.4s, #0.0",
    0x9e58bc20u32 => "fcvtzs x0, d1, #17",
    0x1e19ec20u32 => "fcvtzu w0, s1, #5",
    0x4f74fc20u32 => "fcvtzs v0.2d, v1.2d, #12",
    0x7f3dfc20u32 => "fcvtzu s0, s1, #3",
}
