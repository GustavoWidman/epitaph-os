//! Lines of those that wait, which take no memory: each member brings its
//! [`Place`], on its stack or in what it is part of, and the line goes through
//! those. So a member can come under a spin lock when no memory is left, and
//! it leaves from anywhere in the same time however many there are.
//!
//! # Rules
//!
//! The `unsafe` code here rests on these. The types see to all but the first.
//!
//! 1. A place does not move while it is in a line, which has a pointer to it:
//!    [`Line::push`] takes it pinned. What has a place in itself is therefore
//!    made in its `Arc` and never leaves that, which is what whoever pins the
//!    place has to promise.
//! 2. The links and the member of a place belong to the line that it is in: who
//!    has a reference to the line may read them, and who has it to change may
//!    write them. Where many share a line, it is in a lock, and this is up to
//!    whoever has the lock.
//! 3. A place says which line it is in, by a number that no other line ever gets
//!    and that stays with the line and its members wherever that is moved. So a
//!    line that comes to where another was does not take its members for its
//!    own. A place that is in none is given to a line by an atomic exchange, so
//!    that of two who try one gets it. It is given back by who has the line to
//!    change, and that is the last access to it.
//! 4. A place ends only while it is in no line, or everything stops. So who
//!    waits takes itself out first, for which it needs the lock. A waker on
//!    another CPU that is still reading the entry has that lock, and the waiter,
//!    with its stack, stays until it is through.
//! 5. A waker may also take the member out, and use it without the lock. Then the
//!    waiter finds its place free ([`Place::is_free`]), by rule 3 not before the
//!    waker is done with it. What the waker needs later, such as the task to
//!    wake, is in the member, which it has for itself, and not in the place.

#![no_std]

use core::{
    cell::{Cell, UnsafeCell},
    iter,
    marker::PhantomPinned,
    pin::Pin,
    ptr,
    sync::atomic::{AtomicU64, Ordering},
};

/// How many counters give numbers to lines, each every `WAYS`th.
const WAYS: usize = 64;

/// In cache lines of their own, as CPUs that begin lines at the same time would
/// wait for each other at a single one.
#[repr(align(128))]
struct Counter(AtomicU64);

static COUNTERS: [Counter; WAYS] = [const { Counter(AtomicU64::new(0)) }; WAYS];

/// A number that no line has had. The page of its first `place` chooses the
/// counter: what different CPUs put there at the same time is on different
/// stacks, or in memory that each has for itself.
fn next_number(place: usize) -> u64 {
    // Spreads neighbouring pages evenly (Fibonacci hashing).
    let spread = (place as u64 >> 12).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let way = spread >> (u64::BITS - WAYS.ilog2());
    let count = COUNTERS[way as usize].0.fetch_add(1, Ordering::Relaxed);
    FREE + 1 + count * WAYS as u64 + way
}

/// What a place that is in no line has for the number of one.
const FREE: u64 = 0;

/// Where a member is in a [`Line`], one at a time.
pub struct Place<T> {
    /// The number of the line that it is in, or `FREE` (rule 3).
    line: AtomicU64,
    /// Null for the first.
    before: Cell<*const Place<T>>,
    /// Null for the last.
    behind: Cell<*const Place<T>>,
    member: UnsafeCell<Option<T>>,
    _pinned: PhantomPinned,
}

// SAFETY: a member goes to whoever takes it out, on any thread, so it has to be
// `Send`. A shared place gives nobody its other fields without its line (rules
// 2 and 3).
unsafe impl<T: Send> Send for Place<T> {}
// SAFETY: as above.
unsafe impl<T: Send> Sync for Place<T> {}

impl<T> Place<T> {
    pub const fn new() -> Place<T> {
        Place {
            line: AtomicU64::new(FREE),
            before: Cell::new(ptr::null()),
            behind: Cell::new(ptr::null()),
            member: UnsafeCell::new(None),
            _pinned: PhantomPinned,
        }
    }

    /// Whether it is in no line. Who put a member in may ask without the lock
    /// of the line: once somebody took that out, they are done with the place.
    pub fn is_free(&self) -> bool {
        self.line.load(Ordering::Acquire) == FREE
    }
}

impl<T> Default for Place<T> {
    fn default() -> Place<T> {
        Place::new()
    }
}

impl<T> Drop for Place<T> {
    fn drop(&mut self) {
        if !self.is_free() {
            still_leads_here();
        }
    }
}

/// Stops for good, also where a panic could be caught.
#[cold]
extern "C" fn still_leads_here() -> ! {
    panic!("a place went away while a line led to it");
}

/// Members in the order they came.
pub struct Line<T> {
    /// `FREE` until it has its first member, so that `new` is for constants too.
    number: u64,
    first: *const Place<T>,
    last: *const Place<T>,
    len: usize,
}

// SAFETY: the line has its members as a `Vec` would.
unsafe impl<T: Send> Send for Line<T> {}
// SAFETY: a shared line gives only shared references to its members.
unsafe impl<T: Sync> Sync for Line<T> {}

impl<T> Line<T> {
    pub const fn new() -> Line<T> {
        Line {
            number: FREE,
            first: ptr::null(),
            last: ptr::null(),
            len: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.first.is_null()
    }

    /// Puts `member` at the end, in `place`, which is in no line.
    pub fn push(&mut self, place: Pin<&Place<T>>, member: T) {
        let place = place.get_ref();
        if self.number == FREE {
            self.number = next_number(ptr::from_ref(place).addr());
        }
        let taken =
            place
                .line
                .compare_exchange(FREE, self.number, Ordering::Acquire, Ordering::Relaxed);
        assert!(taken.is_ok(), "a place is in one line, and once");
        place.before.set(self.last);
        place.behind.set(ptr::null());
        // SAFETY: the place was in no line, and is in this one (rules 2 and 3).
        unsafe { *place.member.get() = Some(member) };
        // SAFETY: a place in the line stays there (rules 1 and 4).
        match unsafe { self.last.as_ref() } {
            Some(last) => last.behind.set(place),
            None => self.first = place,
        }
        self.last = place;
        self.len += 1;
    }

    /// Takes the member out of `place`, if that is in this line.
    pub fn remove(&mut self, place: Pin<&Place<T>>) -> Option<T> {
        // Only who has this line to change makes it so, or ends it. An empty one
        // may have no number.
        let is_here = !self.is_empty() && place.line.load(Ordering::Relaxed) == self.number;
        is_here.then(|| self.unlink(place.get_ref()))
    }

    /// Takes out the first.
    pub fn take_first(&mut self) -> Option<T> {
        // SAFETY: as in `push`.
        let first = unsafe { self.first.as_ref() };
        first.map(|first| self.unlink(first))
    }

    /// Takes the member out of `place`, which is in this line.
    fn unlink(&mut self, place: &Place<T>) -> T {
        let (before, behind) = (place.before.get(), place.behind.get());
        // SAFETY: neighbours are in the line, as in `push`.
        match unsafe { before.as_ref() } {
            Some(before) => before.behind.set(behind),
            None => self.first = behind,
        }
        // SAFETY: as above.
        match unsafe { behind.as_ref() } {
            Some(behind) => behind.before.set(before),
            None => self.last = before,
        }
        self.len -= 1;
        // SAFETY: the place is in this line, which is the caller's (rule 2).
        let member = unsafe { (*place.member.get()).take() };
        // The last access, which pairs with `Place::is_free`: the place may be
        // gone right after, or in another line.
        place.line.store(FREE, Ordering::Release);
        member.expect("a place in a line has a member")
    }

    /// Hands the first `most` members that `is_meant`, which leave, to `each`
    /// in order, and returns how many that were.
    pub fn extract(
        &mut self,
        most: u32,
        is_meant: impl Fn(&T) -> bool,
        mut each: impl FnMut(T),
    ) -> u32 {
        let mut count = 0;
        let mut next = self.first;
        while count < most {
            // SAFETY: as in `push`. `each` cannot get at this line.
            let Some(place) = (unsafe { next.as_ref() }) else {
                break;
            };
            next = place.behind.get();
            // SAFETY: as in `unlink`.
            let member = unsafe { &*place.member.get() };
            if member.as_ref().is_some_and(&is_meant) {
                count += 1;
                each(self.unlink(place));
            }
        }
        count
    }

    /// The members in order.
    pub fn iter(&self) -> impl Iterator<Item = &T> {
        // SAFETY: as in `push`, and none leaves while the line is borrowed.
        let place = |at: *const Place<T>| unsafe { at.as_ref() };
        let places = iter::successors(place(self.first), move |at| place(at.behind.get()));
        // SAFETY: whoever changes a member has the line to change.
        places.filter_map(|place| unsafe { (*place.member.get()).as_ref() })
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut T> {
        // SAFETY: as in `iter`.
        let place = |at: *const Place<T>| unsafe { at.as_ref() };
        let places = iter::successors(place(self.first), move |at| place(at.behind.get()));
        // SAFETY: the line is borrowed to change, and each place comes once.
        places.filter_map(|place| unsafe { (*place.member.get()).as_mut() })
    }
}

impl<T> Default for Line<T> {
    fn default() -> Line<T> {
        Line::new()
    }
}

impl<T> Drop for Line<T> {
    /// Its members go, and their places are free.
    fn drop(&mut self) {
        while self.take_first().is_some() {}
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::{collections::BTreeSet, thread, vec::Vec};

    use super::*;

    /// Also where the first places are on the same page, or one is where another
    /// was.
    #[test]
    fn no_number_is_given_twice() {
        const THREADS: usize = 4;
        const EACH: usize = if cfg!(miri) { 100 } else { 10_000 };
        let numbers = || -> Vec<u64> { (0..EACH).map(|at| next_number(at % 512 * 512)).collect() };
        let given: BTreeSet<u64> = thread::scope(|scope| {
            let threads = [(); THREADS].map(|()| scope.spawn(numbers));
            let given = threads.into_iter().flat_map(|one| one.join().unwrap());
            given.collect()
        });
        assert_eq!(given.len(), THREADS * EACH);
        assert!(!given.contains(&FREE));
    }
}
