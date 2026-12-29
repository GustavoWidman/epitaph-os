use alloc::vec::Vec;
use core::iter;

use crate::order::{sort_by_key, ByKey};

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

#[test]
fn those_with_a_key_are_found_in_their_order() {
    let keys = mixed(5000);
    let all = ByKey::of(keys.iter().copied().zip(0_usize..)).unwrap();
    for key in 0..1001 {
        let found: Vec<_> = all.with(key).collect();
        let wanted: Vec<_> = (0..keys.len()).filter(|&at| keys[at] == key).collect();
        assert_eq!(found, wanted, "{key}");
    }
    let none = ByKey::<u32, u32>::of(iter::empty()).unwrap();
    assert_eq!(none.with(0).count(), 0);
}
