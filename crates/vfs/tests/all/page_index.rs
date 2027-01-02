//! [`PageSet`] and [`PageMap`] against the standard containers they stand
//! in for, over ranges that cross their nodes' edges.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use vfs::{PageMap, PageSet};

/// Small deterministic pseudo-random numbers (xorshift).
struct Random(u64);

impl Random {
    fn below(&mut self, limit: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % limit
    }
}

fn pages(set: &PageSet) -> Vec<u64> {
    set.runs(0..u64::MAX).flatten().collect()
}

#[test]
fn a_set_holds_what_was_inserted() {
    let mut random = Random(0x9e37_79b9_7f4a_7c15);
    let (mut set, mut model) = (PageSet::new(), BTreeSet::new());
    for _ in 0..4000 {
        let start = random.below(400);
        let range = start..start + random.below(150);
        if random.below(2) == 0 {
            let added = range.clone().filter(|&index| model.insert(index)).count();
            assert_eq!(set.insert(range), added);
        } else {
            let removed = range.clone().filter(|index| model.remove(index)).count();
            assert_eq!(set.remove(range), removed);
        }
        assert_eq!(set.len(), model.len());
        assert_eq!(set.is_empty(), model.is_empty());
        assert!(pages(&set).iter().eq(&model));
        let index = random.below(600);
        assert_eq!(set.contains(index), model.contains(&index));
    }
}

#[test]
fn pages_taken_out_leave_the_rest() {
    let mut random = Random(0x2545_f491_4f6c_dd1d);
    for _ in 0..500 {
        let (mut set, mut other) = (PageSet::new(), PageSet::new());
        for _ in 0..random.below(20) {
            let start = random.below(1000);
            set.insert(start..start + random.below(90));
            let start = random.below(1000);
            other.insert(start..start + random.below(90));
        }
        let all = pages(&set);
        let mut rest = set.clone();
        let count = random.below(700) as usize;
        let first = rest.take_first(count);
        let (head, tail) = all.split_at(count.min(all.len()));
        assert_eq!((pages(&first), pages(&rest)), (head.into(), tail.into()));
        assert_eq!((first.len(), rest.len()), (head.len(), tail.len()));
        assert_eq!(set.first_pages(count), first);

        let mut rest = set.clone();
        let common = rest.take_common(&other);
        let (both, own): (Vec<u64>, Vec<u64>) =
            all.iter().partition(|&&index| other.contains(index));
        assert_eq!((common.len(), rest.len()), (both.len(), own.len()));
        assert_eq!((pages(&common), pages(&rest)), (both, own));

        let mut more = set.clone();
        let start = random.below(1000);
        let range = match random.below(4) {
            0 => start..u64::MAX,
            _ => start..start + random.below(300),
        };
        let mut rest = set.clone();
        let inside = rest.take_in(range.clone());
        let (of, out): (Vec<u64>, Vec<u64>) = all.iter().partition(|&index| range.contains(index));
        assert_eq!((inside.len(), rest.len()), (of.len(), out.len()));
        assert_eq!((pages(&inside), pages(&rest)), (of, out));

        more.union_in(&other, range.clone());
        let mut model: BTreeSet<u64> = all.into_iter().collect();
        model.extend(pages(&other).iter().filter(|index| range.contains(index)));
        assert!(pages(&more).iter().eq(&model));
        assert_eq!(more.len(), model.len());
    }
}

/// The runs of `set` inside `range`, as their starts and ends.
fn runs(set: &PageSet, range: Range<u64>) -> Vec<(u64, u64)> {
    set.runs(range).map(|run| (run.start, run.end)).collect()
}

#[test]
fn runs_join_across_words_and_stop_at_the_range() {
    let far = 1 << 40;
    let mut set = PageSet::new();
    set.insert(60..200);
    set.insert(201..202);
    set.insert(far..far + 3);
    assert_eq!(
        runs(&set, 0..u64::MAX),
        [(60, 200), (201, 202), (far, far + 3)]
    );
    assert_eq!(runs(&set, 64..128), [(64, 128)]);
    assert_eq!(runs(&set, 199..202), [(199, 200), (201, 202)]);
    assert_eq!(runs(&set, 200..201), []);
    assert_eq!(runs(&set, 5..5), []);
}

#[test]
fn a_set_empties_over_an_open_range() {
    let mut set = PageSet::new();
    set.insert(3..5);
    set.insert(1 << 40..(1 << 40) + 100);
    assert_eq!(set.remove(4..u64::MAX), 101);
    assert_eq!(pages(&set), [3]);
    assert_eq!(set.remove(0..u64::MAX), 1);
    assert_eq!(set, PageSet::new());
}

#[test]
fn a_set_holds_the_last_pages_there_are() {
    let mut set = PageSet::new();
    assert_eq!(set.insert(u64::MAX - 2..u64::MAX), 2);
    assert_eq!(pages(&set), [u64::MAX - 2, u64::MAX - 1]);
    assert_eq!(set.remove(u64::MAX - 1..u64::MAX), 1);
    assert_eq!(set.first(0), Some(u64::MAX - 2));
}

#[test]
fn a_union_counts_shared_pages_once() {
    let (mut one, mut other) = (PageSet::new(), PageSet::new());
    one.insert(0..70);
    other.insert(60..130);
    one.union(&other);
    assert_eq!(one.len(), 130);
    assert_eq!(runs(&one, 0..u64::MAX), [(0, 130)]);
}

#[test]
fn a_map_holds_what_was_inserted() {
    // Of small files, whose map goes from one form to another and back.
    for pages in [1, 2, 5, 18, 40, 300] {
        check_map_of(pages);
    }
}

/// Changes a map of the first `pages` indexes and its model alike.
fn check_map_of(pages: u64) {
    let mut random = Random(0x2545_f491_4f6c_dd1d);
    let (mut map, mut model) = (PageMap::new(), BTreeMap::new());
    for round in 0..20_000 {
        let index = random.below(pages);
        match random.below(9) {
            8 => {
                let mut wanted = model.get(&index).copied().filter(|value| value % 2 == 0);
                if wanted.is_none() {
                    model.remove(&index);
                }
                let got = map.get_if(index, |value| *value % 2 == 0);
                assert_eq!(got, wanted.as_mut());
            }
            0..=4 => {
                let vacant = !model.contains_key(&index);
                model.entry(index).or_insert(round);
                assert_eq!(map.insert(index, round), vacant);
            }
            5 | 6 => assert_eq!(map.remove(index), model.remove(&index)),
            _ => {
                let range = index..index + random.below(60);
                let keep = |index: u64| index % 3 == round % 3;
                model.retain(|index, _| !range.contains(index) || keep(*index));
                map.retain(range, |index, _| keep(index));
            }
        }
        assert_eq!(map.get(index), model.get(&index));
        assert_eq!(map.get_mut(index), model.get_mut(&index));
        assert_eq!(map.len(), model.len());
        let near: Vec<_> = map.near_mut(index).map(|value| value.copied()).collect();
        let wanted: Vec<_> = (index..(index / 16 + 1) * 16)
            .map(|index| model.get(&index).copied())
            .collect();
        assert_eq!(near, wanted);
        let range = index..index + random.below(60);
        assert!(map
            .range(range.clone())
            .eq(model.range(range).map(|(&index, value)| (index, value))));
    }
    assert!(map
        .range(0..u64::MAX)
        .eq(model.iter().map(|(&index, value)| (index, value))));
    map.retain(0..u64::MAX, |_, _| false);
    assert!(map.is_empty());
}
