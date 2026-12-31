//! The codes of a sequence. Each stands for some numbers that follow each other,
//! and bits after it say which it is.

/// Some numbers that have a code in common.
#[derive(Clone, Copy)]
pub struct Range {
    /// The least of them.
    pub base: u32,
    /// How many bits say which it is.
    pub bits: u8,
}

/// Those from `from` on, whose ranges have as many `bits` each.
const fn ranges<const N: usize>(from: u32, bits: [u8; N]) -> [Range; N] {
    let mut all = [Range { base: 0, bits: 0 }; N];
    let (mut code, mut base) = (0, from);
    while code < N {
        let bits = bits[code];
        all[code] = Range { base, bits };
        base += 1 << bits;
        code += 1;
    }
    all
}

/// How many literals come before a match.
pub const LITERALS: [Range; 36] = ranges(
    0,
    [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10,
        11, 12, 13, 14, 15, 16,
    ],
);

/// The shortest match.
pub const LEAST: u32 = 3;

/// How long a match is.
pub const LENGTHS: [Range; 53] = ranges(
    LEAST,
    [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
    ],
);

/// How far back a match is, where the first three stand for one of the last
/// ones. Those behind the last are for more than a page.
pub const OFFSETS: [Range; 32] = {
    let mut all = [Range { base: 0, bits: 0 }; 32];
    let mut code = 0;
    while code < 32 {
        all[code] = Range {
            base: 1 << code,
            bits: code as u8,
        };
        code += 1;
    }
    all
};

/// The most codes of one kind.
pub const MOST: usize = LENGTHS.len();

/// How often each code comes where a block has no table of its own, with the
/// logarithm of the sum. Less than once is -1, which has a place too.
pub const USUAL_LITERALS: ([i16; 36], u32) = (
    [
        4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1,
        1, 1, -1, -1, -1, -1,
    ],
    6,
);
pub const USUAL_LENGTHS: ([i16; 53], u32) = (
    [
        1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
        1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1,
    ],
    6,
);
pub const USUAL_OFFSETS: ([i16; 29], u32) = (
    [
        1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1,
    ],
    5,
);
