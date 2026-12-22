//! `CTR_EL0`, from which programs learn what they have to do for the caches
//! after they write code.

/// `DIC`: the instruction caches see every store, so that nothing has to be
/// invalidated.
pub const DIC: u64 = 1 << 29;
/// `IminLine`: the base 2 logarithm of the words in the smallest line of the
/// instruction caches.
const IMINLINE: u64 = 0xf;
/// The `IminLine` of a page of 4 KiB.
const PAGE_LINE: u64 = 10;

/// What programs are to read from `CTR_EL0` on a CPU whose `MIDR_EL1` is
/// `midr`, where the register itself has `ctr`. If it is something else, their
/// reads have to trap.
///
/// Arm's erratum 1542419: a Neoverse N1 with `DIC` may run an old instruction
/// after a new one. The firmware makes up for it when a program runs
/// `IC IVAU`, which one that sees `DIC` leaves out. So it is hidden, and one
/// `IC IVAU` a page is enough, as each may be a trap.
pub const fn for_programs(ctr: u64, midr: u64) -> u64 {
    const NEOVERSE_N1: (u64, u64) = (0x41, 0xd0c);
    let (implementer, part) = (midr >> 24 & 0xff, midr >> 4 & 0xfff);
    let is_affected = implementer == NEOVERSE_N1.0 && part == NEOVERSE_N1.1 && ctr & DIC != 0;
    match is_affected {
        true => ctr & !(DIC | IMINLINE) | PAGE_LINE,
        false => ctr,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Lines of 64 bytes, with both `IDC` and `DIC`.
    const COHERENT: u64 = 0xb444_c004;

    #[test]
    fn a_neoverse_n1_hides_that_its_caches_see_stores() {
        for revision in [0x413f_d0c1, 0x414f_d0c1, 0x410f_d0c0] {
            assert_eq!(for_programs(COHERENT, revision), 0x9444_c00a);
        }
    }

    #[test]
    fn nothing_else_is_changed() {
        // An N1 without `DIC`, a Neoverse V1, and another maker's part with
        // the number of the N1.
        assert_eq!(for_programs(COHERENT & !DIC, 0x413f_d0c1), 0x9444_c004);
        assert_eq!(for_programs(COHERENT, 0x411f_d401), COHERENT);
        assert_eq!(for_programs(COHERENT, 0x613f_d0c1), COHERENT);
    }
}
