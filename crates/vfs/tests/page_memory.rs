//! What memory a [`PageMap`] and a [`PageSet`] take beside themselves.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::Arc;

use vfs::{PageMap, PageSet};

thread_local! {
    /// The pieces of memory in use, and the bytes they have.
    static USED: Cell<(isize, isize)> = const { Cell::new((0, 0)) };
}

struct Counted;

impl Counted {
    fn count(pieces: isize, bytes: usize) {
        let (count, used) = USED.get();
        USED.set((count + pieces, used + pieces * bytes as isize));
    }
}

// SAFETY: all of it is the system's.
unsafe impl GlobalAlloc for Counted {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        Counted::count(1, layout.size());
        // SAFETY: the caller's promise.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, start: *mut u8, layout: Layout) {
        Counted::count(-1, layout.size());
        // SAFETY: the caller's promise.
        unsafe { System.dealloc(start, layout) }
    }
}

#[global_allocator]
static MEMORY: Counted = Counted;

/// The pieces of memory in use since `before`.
fn pieces(before: (isize, isize)) -> isize {
    USED.get().0 - before.0
}

#[test]
fn a_first_page_takes_no_memory() {
    let page = Arc::new(0);
    let before = USED.get();
    let mut map = PageMap::new();
    assert!(map.insert(0, page.clone()));
    assert_eq!(pieces(before), 0);
    // Refused, it leaves nothing either.
    assert!(!map.insert(0, page.clone()));
    assert!(map.get_if(0, |_| false).is_none());
    assert!(map.insert(0, page.clone()));
    assert_eq!(pieces(before), 0);
    assert!(map.remove(0).is_some());
    assert_eq!(pieces(before), 0);
}

#[test]
fn the_first_pages_share_one_piece() {
    let before = USED.get();
    let mut map = PageMap::new();
    for index in 0..16 {
        assert!(map.insert(index, Box::new(index)));
    }
    assert_eq!(pieces(before), 16 + 1);
    map.retain(0..16, |_, _| false);
    assert_eq!(pieces(before), 0);
    // The same without the first page.
    assert!(map.insert(15, Box::new(15)));
    assert_eq!(pieces(before), 1 + 1);
    drop(map.remove(15));
    assert_eq!(pieces(before), 0);
}

#[test]
fn a_map_gives_back_what_it_took() {
    let before = USED.get();
    for indexes in [[0, 16, 1 << 40], [1 << 40, 0, 16], [16, 1 << 40, 5]] {
        let mut map = PageMap::new();
        for index in indexes {
            assert!(map.insert(index, 0_u64));
        }
        for index in indexes {
            assert_eq!(map.remove(index), Some(0));
        }
        assert!(map.is_empty());
        assert_eq!(USED.get(), before, "{indexes:?}");
    }
}

#[test]
fn an_empty_set_has_no_memory() {
    let before = USED.get();
    let one = || {
        let mut set = PageSet::new();
        assert_eq!(set.insert(3..4), 1);
        set
    };
    let mut set = one();
    assert_eq!(set.remove(0..64), 1);
    assert_eq!(USED.get(), before);
    let mut set = one();
    drop(set.take_first(1));
    assert_eq!(USED.get(), before);
    let (mut set, other) = (one(), one());
    drop(set.take_common(&other));
    drop(other);
    assert_eq!(USED.get(), before);
    // It takes pages again.
    assert_eq!(set.insert(5..70), 65);
    assert_eq!(set.remove(5..69), 64);
    assert_eq!(set.len(), 1);
}

#[test]
fn a_map_is_as_small_as_a_list() {
    assert_eq!(size_of::<PageMap<Arc<u64>>>(), size_of::<Vec<u64>>());
}
