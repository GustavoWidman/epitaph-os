use crate::bitmap::{bits_of, bytes_for, free_runs};

/// The start and the end of each.
fn runs(words: &[u64]) -> Vec<[usize; 2]> {
    free_runs(words.iter().copied())
        .map(|run| [run.start, run.end])
        .collect()
}

#[test]
fn finds_each_run_once() {
    assert!(runs(&[]).is_empty());
    assert!(runs(&[u64::MAX; 3]).is_empty());
    assert_eq!(runs(&[0; 3]), [[0, 192]]);
    assert_eq!(runs(&[1, 1 << 63]), [[1, 127]]);
    assert_eq!(runs(&[!(1 << 63), !1]), [[63, 65]]);
    assert_eq!(runs(&[!0b0110, u64::MAX, 0]), [[1, 3], [128, 192]]);
}

/// Compared with a look at each bit.
#[test]
fn agrees_with_the_bits() {
    let mut state = 1u64;
    let mut next = || {
        // splitmix64
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mixed = (state ^ (state >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^ (mixed >> 31)
    };
    for _ in 0..200 {
        let words: Vec<u64> = (0..next() % 9)
            .map(|_| match next() % 4 {
                0 => 0,
                1 => u64::MAX,
                2 => next() & next() & next(),
                _ => next() | next() | next(),
            })
            .collect();
        let mut free = vec![false; words.len() * 64];
        let mut end = None;
        for [start, stop] in runs(&words) {
            assert!(start < stop && end.is_none_or(|end| end < start));
            end = Some(stop);
            free[start..stop].fill(true);
        }
        for (frame, free) in free.into_iter().enumerate() {
            let is_set = words[frame / 64] >> (frame % 64) & 1 == 1;
            assert_eq!(free, !is_set, "frame {frame} of {words:x?}");
        }
    }
}

#[test]
fn marks_what_it_is_told() {
    for start in [0, 1, 63, 64, 65] {
        for len in [0, 1, 2, 63, 64, 65, 128, 200] {
            let mut words = [0; 5];
            for (word, bits) in bits_of(start..start + len) {
                assert_ne!(bits, 0);
                assert_eq!(words[word] & bits, 0, "the same frame twice");
                words[word] |= bits;
            }
            let [first, end] = [start, start + len].map(|frame| frame as usize);
            let wanted = [[0, first], [end, 320]].into_iter();
            let wanted = wanted.filter(|[start, end]| start < end && len != 0);
            let wanted: Vec<_> = wanted.collect();
            match len {
                0 => assert_eq!(words, [0; 5]),
                _ => assert_eq!(runs(&words), wanted),
            }
        }
    }
    assert_eq!([0, 1, 64, 65].map(bytes_for), [0, 8, 8, 16]);
}
