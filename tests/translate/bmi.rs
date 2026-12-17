//! Shared by the independent decoder inventory and CPU differential tests.

pub const BMI: [(u8, u8, usize); 13] = [
    (0xf2, 0, 0),
    (0xf3, 0, 1),
    (0xf3, 0, 2),
    (0xf3, 0, 3),
    (0xf7, 0, 0),
    (0xf5, 0, 0),
    (0xf5, 2, 0),
    (0xf5, 3, 0),
    (0xf6, 3, 0),
    (0xf7, 1, 0),
    (0xf7, 2, 0),
    (0xf7, 3, 0),
    (0xf0, 3, 0),
];

pub const COUNTS: [(u32, &[u8]); 3] = [
    (16, &[0x66, 0xf3, 0x0f]),
    (32, &[0xf3, 0x0f]),
    (64, &[0xf3, 0x48, 0x0f]),
];

pub fn vex(op: u8, prefix: u8, bits: u64, v: usize, r: usize, rm: u8) -> [u8; 5] {
    let control = ((bits == 64) as u8) << 7 | ((!v as u8 & 15) << 3) | prefix;
    [
        0xc4,
        if op == 0xf0 { 0xe3 } else { 0xe2 },
        control,
        op,
        rm | (r as u8) << 3,
    ]
}
