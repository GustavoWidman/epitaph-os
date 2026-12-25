use alloc::vec::Vec;

use crate::order::sort_by_key;

/// Numbers with no order, some of them several times.
fn mixed(len: usize) -> Vec<u32> {
    let mut state = 1_u32;
    let next = |_| {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        (state >> 8) % 1000
    };
    (0..len).map(next).collect()
}

#[test]
fn a_list_of_any_length_is_sorted() {
    for len in (0..70).chain([1000, 100_000]) {
        let mut rises = mixed(len);
        rises.sort_unstable();
        let falls = rises.iter().rev().copied().collect();
        for mut list in [mixed(len), rises.clone(), falls] {
            sort_by_key(&mut list, |number| *number);
            assert_eq!(list, rises, "{len}");
        }
    }
}

#[test]
fn the_key_makes_the_order() {
    let mut list = [(1, 'c'), (3, 'a'), (2, 'b')];
    sort_by_key(&mut list, |(_, letter)| *letter);
    assert_eq!(list, [(3, 'a'), (2, 'b'), (1, 'c')]);
}
