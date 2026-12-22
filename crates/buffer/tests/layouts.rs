//! Every buffer goes back to the allocator in the layout that it came in,
//! wherever the header and the bytes of it are.

use buffer::{Buffer, Bytes};
use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
};

#[global_allocator]
static ALLOCATOR: Downwards = Downwards;

/// For a thread with an [`Area`], every allocation ends where the one before
/// it begins, so that a header lies right before the bytes that a vector had.
struct Downwards;

const SIZE: usize = 1 << 16;
const UNIT: usize = 16;

/// Where a thread takes its memory from, and what it has in use there.
struct Area {
    first: usize,
    /// How much of it is left, from `first` on.
    left: Cell<usize>,
    /// The size of what begins at each unit.
    sizes: [Cell<usize>; SIZE / UNIT],
    in_use: Cell<usize>,
    /// How many came back in another layout.
    wrong: Cell<usize>,
}

thread_local! {
    static AREA: Cell<Option<&'static Area>> = const { Cell::new(None) };
}

// SAFETY: what is not of an area is the system's, and an area gives each part
// of it away once.
unsafe impl GlobalAlloc for Downwards {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let Some(area) = AREA.get() else {
            // SAFETY: the caller's promise.
            return unsafe { System.alloc(layout) };
        };
        let size = layout.size().next_multiple_of(UNIT);
        assert!(layout.align() <= UNIT && size <= area.left.get());
        let at = area.left.get() - size;
        area.left.set(at);
        area.sizes[at / UNIT].set(layout.size());
        area.in_use.set(area.in_use.get() + 1);
        (area.first + at) as *mut u8
    }

    unsafe fn dealloc(&self, data: *mut u8, layout: Layout) {
        let at = |area: &Area| (data as usize).checked_sub(area.first);
        let area = AREA.get().and_then(|area| Some((area, at(area)?)));
        let Some((area, at)) = area.filter(|(_, at)| *at < SIZE) else {
            // SAFETY: the caller's promise.
            return unsafe { System.dealloc(data, layout) };
        };
        // Nothing may unwind from here, so the test looks at the count.
        let wrong = area.sizes[at / UNIT].replace(0) != layout.size();
        area.wrong.set(area.wrong.get() + usize::from(wrong));
        area.in_use.set(area.in_use.get().wrapping_sub(1));
    }
}

/// How many allocations `work` keeps, and how many it gave back in another
/// layout.
fn left_by(work: impl FnOnce()) -> (usize, usize) {
    let memory: &'static mut [u128] = vec![0; SIZE / UNIT].leak();
    let area: &'static Area = Box::leak(Box::new(Area {
        first: memory.as_mut_ptr().expose_provenance(),
        left: Cell::new(SIZE),
        sizes: [const { Cell::new(0) }; SIZE / UNIT],
        in_use: Cell::new(0),
        wrong: Cell::new(0),
    }));
    AREA.set(Some(area));
    work();
    AREA.set(None);
    (area.in_use.get(), area.wrong.get())
}

#[test]
fn bytes_of_a_vector_right_behind_their_header() {
    for size in [1, 16, 100, 3000, 3056, 3057, 5000] {
        let left = left_by(|| {
            let bytes = Bytes::from_vec(vec![7; size]);
            let part = bytes.slice(0..1);
            drop(bytes);
            assert_eq!(part.as_slice(), [7]);
        });
        assert_eq!(left, (0, 0), "{size} bytes");
    }
}

#[test]
fn buffers_of_every_size() {
    for size in [1, 16, 100, 3000, 3056, 3057, 5000] {
        let left = left_by(|| {
            let mut buffer = Buffer::new(size);
            buffer.extend(&[7]);
            assert_eq!(buffer.freeze().capacity(), size);
        });
        assert_eq!(left, (0, 0), "{size} bytes");
    }
}
