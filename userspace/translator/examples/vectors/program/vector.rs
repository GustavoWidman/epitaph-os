//! Faults before and during a multi-lane operation.
use super::*;

/// A fault in the high lane precedes even an invalid operation in
/// the low one. Neither the destination nor MXCSR may have changed.
pub(crate) fn upper_fault() {
    let mut rng = Random(SEED ^ 0x256);
    let fill = u64::from_le_bytes([SENTINEL; 8]);
    for op in [0x10, 0x58] {
        for r in 0..16 {
            let mut c = crate::integer::sample(Arch::X86, &mut rng);
            let mut snapshot = State::default();
            c.before.r[6] = (GUARD - 16) as u64;
            c.before.v[r] = [0x7ff0000000000001, rng.next()];
            let v = if op == 0x10 { 0 } else { r as u8 };
            c.bytes.extend([
                0xc4,
                if r < 8 { 0xe1 } else { 0x61 },
                (!v & 15) << 3 | 5,
                op,
                6 | ((r as u8 & 7) << 3),
            ]);
            protect(&mut snapshot);
            let (after, _) = c.linked_with(host::features());
            completed(16, [fill; 2]);
            assert_eq!(snapshot, c.before);
            if op == 0x10 {
                assert_eq!(after.v[r], [fill; 2]);
                assert_eq!(after.v[r + 16], [fill; 2]);
            } else {
                assert_eq!(after.mxcsr.0 & 1, 1);
            }
        }
    }
    fault::install().unwrap();
}

pub(crate) fn masked_faults() {
    let mut rng = Random(SEED ^ 0xc67);
    let fill = u64::from_le_bytes([SENTINEL; 8]);
    for (control, op) in [(0x75, 0x2c), (0x75, 0x2d), (0x75, 0x8c), (0xf5, 0x8c)] {
        for enabled in [false, true] {
            let mut c = crate::integer::sample(Arch::X86, &mut rng);
            c.before.r[6] = (GUARD - 16) as u64;
            c.before.v[1] = [u64::MAX; 2];
            c.before.v[17] = [if enabled { u64::MAX } else { 0 }; 2];
            // Either the high lane faults, or the next load is the
            // first to touch the guard and sees a cleared high lane.
            c.bytes
                .extend([0xc4, 0xe2, control, op, 6, 0x0f, 0x10, 0x56, 16]);
            let mut snapshot = State::default();
            protect(&mut snapshot);
            c.linked();
            completed(16, [fill; 2]);
            let mut expected = c.before;
            if !enabled {
                expected.pc = 5;
                expected.v[0] = [fill; 2];
                expected.v[16] = [0, 0];
            }
            assert_eq!(snapshot, expected);
        }
    }
    fault::install().unwrap();
}

pub(crate) fn half_faults() {
    let mut rng = Random(SEED ^ 0x1d);
    for split in 1..16 {
        let mut c = crate::integer::sample(Arch::X86, &mut rng);
        c.before.r[6] = (GUARD - split) as u64;
        c.before.v[0] = [0x3f800001_3f800001; 2];
        c.before.v[16] = c.before.v[0];
        c.bytes.extend([0xc4, 0xe3, 0x7d, 0x1d, 6, 0]);
        let mut snapshot = State::default();
        protect(&mut snapshot);
        let (after, _) = c.linked_with(host::features());
        completed(split, [0x3c003c00_3c003c00; 2]);
        assert_eq!(snapshot, c.before);
        assert_ne!(after.mxcsr.0 & 32, 0);
    }
    fault::install().unwrap();
}

pub(crate) fn gather_faults() {
    let mut rng = Random(SEED ^ 0x90);
    let fill = u64::from_le_bytes([SENTINEL; 8]);
    for (fault_at, sparse) in (0..8).flat_map(|i| [(i, false), (i, true)]) {
        let mut c = crate::integer::sample(Arch::X86, &mut rng);
        c.before.r[6] = DATA as u64;
        // VPGATHERDD YMM0, [RSI+YMM3], YMM2
        c.bytes.extend([0xc4, 0xe2, 0x6d, 0x90, 4, 0x1e]);
        for i in 0..8 {
            let lane = (i / 4) * 16;
            let word = (i / 2) % 2;
            let shift = 32 * (i % 2);
            let index = if i == fault_at { PAGE } else { i * 4 };
            let active = i == fault_at || i % 3 != 1;
            let field = if sparse {
                (rng.next() & 0x7fff_ffff) | (u64::from(active) << 31)
            } else {
                0xffff_ffff
            };
            let masks = &mut c.before.v[lane + 2][word];
            *masks = (*masks & !(0xffff_ffffu64 << shift)) | field << shift;
            let indices = &mut c.before.v[lane + 3][word];
            *indices = (*indices & !(0xffff_ffffu64 << shift)) | (index as u64) << shift;
        }
        let mut snapshot = State::default();
        protect(&mut snapshot);
        let (after, _) = c.linked_with(host::features());
        completed(16, [fill; 2]);
        let mut expected = c.before;
        for lane in [2, 18] {
            for word in &mut expected.v[lane] {
                let expand = |x: u64| ((x as i32 >> 31) as u32) as u64;
                *word = expand(*word) | (expand(*word >> 32) << 32);
            }
        }
        for i in 0..8 {
            if i == fault_at {
                assert_eq!(snapshot, expected);
            }
            let lane = (i / 4) * 16;
            let word = (i / 2) % 2;
            let mask = 0xffff_ffffu64 << (32 * (i % 2));
            if expected.v[lane + 2][word] & mask == 0 {
                continue;
            }
            let data = if i == fault_at { fill } else { c.memory[i / 2] };
            let out = &mut expected.v[lane][word];
            *out = (*out & !mask) | (data & mask);
            expected.v[lane + 2][word] &= !mask;
        }
        expected.pc = c.bytes.len() as u64;
        assert_eq!(after, expected);
    }
    fault::install().unwrap();
}

pub(crate) fn store_faults() {
    let mut rng = Random(SEED ^ 0x8e);
    for split in 1..32 {
        for (map, control, op) in [(0xe1, 0x7c, 0x11), (0xe2, 0x75, 0x2e), (0xe2, 0xf5, 0x8e)] {
            let mut c = crate::integer::sample(Arch::X86, &mut rng);
            c.before.r[6] = (GUARD - split) as u64;
            c.before.v[1] = [u64::MAX; 2];
            c.before.v[17] = [u64::MAX; 2];
            c.bytes.extend([0xc4, map, control, op, 6]);
            let mut snapshot = State::default();
            protect(&mut snapshot);
            c.linked_with(host::features());
            let [a, b] = c.before.v[0];
            let [c0, d] = c.before.v[16];
            completed(split, [a, b, c0, d]);
            assert_eq!(snapshot, c.before);
        }
    }
    // The entire address range is inaccessible. A zero mask must
    // suppress even the permission probes before the following load.
    let mut c = crate::integer::sample(Arch::X86, &mut rng);
    c.before.r[6] = GUARD as u64;
    c.before.v[1] = [0; 2];
    c.before.v[17] = [0; 2];
    c.bytes.extend([0xc4, 0xe2, 0x75, 0x8e, 6, 0x8b, 6]);
    let mut snapshot = State::default();
    protect(&mut snapshot);
    c.linked();
    completed(0, [u64::from_le_bytes([SENTINEL; 8]); 4]);
    assert_eq!(snapshot.pc, 5);
    fault::install().unwrap();
}

pub(crate) fn fused_faults() {
    let mut rng = Random(SEED ^ 0xfaa);
    let mut cache = Cache::reserved();
    for split in [1, 8, 16, 24, 31] {
        let mut c = crate::integer::sample(Arch::X86, &mut rng);
        c.before.r[6] = (GUARD - split) as u64;
        c.before.v[0][0] = 0x7ff0000000000001;
        c.bytes.extend([0xc4, 0xe2, 0xf5, 0x98, 6]);
        let mut snapshot = State::default();
        protect(&mut snapshot);
        let (after, _) = crate::x87::translated(&c, &mut cache);
        completed(split, [u64::from_le_bytes([SENTINEL; 8]); 4]);
        assert_eq!(snapshot, c.before);
        assert_eq!(after.mxcsr.0 & 1, 1);
        assert_eq!(after.v[0][0], 0x7ff8000000000001);
    }
    fault::install().unwrap();
}
