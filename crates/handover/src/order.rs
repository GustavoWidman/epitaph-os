//! Puts long lists in order on the small stack of a kernel.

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
