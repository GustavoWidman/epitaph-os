//! Puts long lists in order on the small stack of a kernel, and finds what is in
//! them.

use alloc::vec::Vec;

use crate::Why;

/// Sorts `list` by `key`. Two of the same key end up in any order.
///
/// Unlike the sorts of the standard library it takes the same few words of
/// the stack for a list of any length: theirs call themselves for each part
/// and keep a buffer in each call.
pub fn sort_by_key<T, K: Ord>(list: &mut [T], key: impl Fn(&T) -> K) {
    if list.is_sorted_by_key(&key) {
        return;
    }
    let len = list.len();
    // The first half of the steps makes a heap, with the greatest in front.
    // Each of the others moves that behind all that are still to be sorted.
    for step in (0..len + len / 2).rev() {
        let (mut parent, end) = match step.checked_sub(len) {
            Some(parent) => (parent, len),
            None => {
                list.swap(0, step);
                (0, step)
            }
        };
        loop {
            let mut child = 2 * parent + 1;
            if child >= end {
                break;
            }
            if child + 1 < end && key(&list[child]) < key(&list[child + 1]) {
                child += 1;
            }
            if key(&list[parent]) >= key(&list[child]) {
                break;
            }
            list.swap(parent, child);
            parent = child;
        }
    }
}

/// Items by a key that several of them may have, for one who asks for those of
/// many keys. To go through all items for each key takes as long as there are
/// items and keys, one times the other.
pub struct ByKey<K, T>(Vec<(K, usize, T)>);

impl<K: Ord + Copy, T: Copy> ByKey<K, T> {
    pub fn of(items: impl Iterator<Item = (K, T)> + Clone) -> Result<Self, Why> {
        let mut all = Vec::new();
        let room = all.try_reserve_exact(items.clone().count());
        room.map_err(|_| Why::NoMemory)?;
        all.extend(
            (0..)
                .zip(items)
                .map(|(place, (key, item))| (key, place, item)),
        );
        sort_by_key(&mut all, |&(key, place, _)| (key, place));
        Ok(Self(all))
    }

    /// Those with `key`, in the order that they came in.
    pub fn with(&self, key: K) -> impl Iterator<Item = T> + Clone + '_ {
        let from = self.0.partition_point(|(own, ..)| *own < key);
        let (_, from) = self.0.split_at(from);
        let (own, _) = from.split_at(from.partition_point(|(own, ..)| *own == key));
        own.iter().map(|(.., item)| *item)
    }
}
