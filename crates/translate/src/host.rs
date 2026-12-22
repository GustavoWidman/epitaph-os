//! What a host instruction was doing when it faulted.

/// Whether an A64 load, store or atomic asks for write access, as x86 tells
/// in the error code of a page fault. An exclusive load counts: only the
/// loops for locked instructions use it, and those write.
pub fn arm_writes(word: u32) -> bool {
    let bit = |n: u32| word >> n & 1 != 0;
    let load = bit(22);
    match word >> 24 & 0x3f {
        // Exclusive and ordered accesses. Bit 23 tells the ordered ones,
        // and with bit 21 it is a compare and swap.
        0x08 => !load || !bit(23) || bit(21),
        // Vector structures, literals and pairs.
        0x0c | 0x0d | 0x2c | 0x2d | 0x28 | 0x29 => !load,
        0x18 | 0x1c => false,
        // Unscaled ordered accesses, and single registers in all modes.
        // LDAPR shares its class with the atomic operations.
        0x19 | 0x38 | 0x39 => {
            let atomic = word >> 24 & 0x3f == 0x38 && bit(21) && word >> 10 & 3 == 0;
            let ordered_load = word & 0x3fff_fc00 == 0x38bf_c000;
            if atomic {
                !ordered_load
            } else {
                word >> 22 & 3 == 0
            }
        }
        0x3c | 0x3d => !load,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::arm_writes;

    #[test]
    fn write_access_of_a64_instructions() {
        for (word, name) in [
            (0xf900_0020u32, "str x0,[x1]"),
            (0x3900_0020, "strb w0,[x1]"),
            (0xf820_6820, "str x0,[x1,x0]"),
            (0xf81f_8c20, "str x0,[x1,#-8]!"),
            (0xf800_0020, "stur x0,[x1]"),
            (0x3d80_0020, "str q0,[x1]"),
            (0xfd00_0020, "str d0,[x1]"),
            (0xa900_0420, "stp x0,x1,[x1]"),
            (0xa88f_fc20, "stp x0,xzr,[x1],#248"),
            (0xad00_0420, "stp q0,q1,[x1]"),
            (0x4c00_7020, "st1 {v0.16b},[x1]"),
            (0x0d00_0020, "st1 {v0.b}[0],[x1]"),
            (0xc89f_fc20, "stlr x0,[x1]"),
            (0x889f_fc20, "stlr w0,[x1]"),
            (0x0800_7c20, "stxrb w0,w0,[x1]"),
            (0xc85f_7c20, "ldxr x0,[x1]"),
            (0xc85f_fc20, "ldaxr x0,[x1]"),
            (0xc87f_0420, "ldxp x0,x1,[x1]"),
            (0xc8e0_fc20, "casal x0,x0,[x1]"),
            (0x4860_fc20, "caspal x0,x1,x0,x1,[x1]"),
            (0xf8e0_0020, "ldaddal x0,x0,[x1]"),
            (0xb8e0_8020, "swpal w0,w0,[x1]"),
            (0xd900_0020, "stlur x0,[x1]"),
        ] {
            assert!(arm_writes(word), "{name}");
        }
        for (word, name) in [
            (0xf940_0020u32, "ldr x0,[x1]"),
            (0x3940_0020, "ldrb w0,[x1]"),
            (0x3980_0020, "ldrsb x0,[x1]"),
            (0x39c0_0020, "ldrsb w0,[x1]"),
            (0xf860_6820, "ldr x0,[x1,x0]"),
            (0xb8a0_6820, "ldrsw x0,[x1,x0]"),
            (0xf840_8420, "ldr x0,[x1],#8"),
            (0x3dc0_0020, "ldr q0,[x1]"),
            (0xfd40_0020, "ldr d0,[x1]"),
            (0xa940_0420, "ldp x0,x1,[x1]"),
            (0xad40_0420, "ldp q0,q1,[x1]"),
            (0x4c40_7020, "ld1 {v0.16b},[x1]"),
            (0xc8df_fc20, "ldar x0,[x1]"),
            (0x08df_fc20, "ldarb w0,[x1]"),
            (0xf8bf_c020, "ldapr x0,[x1]"),
            (0x38bf_c020, "ldaprb w0,[x1]"),
            (0xd940_0020, "ldapur x0,[x1]"),
            (0x9980_0020, "ldapursw x0,[x1]"),
            (0xd503_201f, "nop"),
        ] {
            assert!(!arm_writes(word), "{name}");
        }
    }
}
