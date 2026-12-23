//! Lists of interests that take no memory of their own: an interest has a
//! [`Link`] for each list it can be on. So an event can put one on a list in
//! an interrupt handler without allocating, and no list is ever copied.

use alloc::sync::Arc;
use core::{
    marker::PhantomData,
    mem, ptr,
    sync::atomic::{AtomicPtr, Ordering},
};

use super::Interest;

/// The place of an interest on a list. While it is on one, only who has that
/// list to change looks at its neighbours.
pub(super) struct Link {
    /// Null for the first on a list, and [`OUT`] for one on no list.
    before: AtomicPtr<Interest>,
    after: AtomicPtr<Interest>,
}

/// Where no interest is.
const OUT: *mut Interest = ptr::dangling_mut();

impl Default for Link {
    fn default() -> Link {
        Link {
            before: AtomicPtr::new(OUT),
            after: AtomicPtr::new(ptr::null_mut()),
        }
    }
}

impl Link {
    /// Whether the interest is on a list with this link.
    pub fn is_in(&self) -> bool {
        self.before.load(Ordering::Relaxed) != OUT
    }
}

/// Which of its links the interests of a list are on it with.
pub(super) trait Kind {
    fn link(interest: &Interest) -> &Link;
}

/// Interests in the order they came. The list has a count of each, as an
/// `Arc` would, so that the pointers to them are good while they are on it.
pub(super) struct List<K: Kind> {
    first: AtomicPtr<Interest>,
    last: AtomicPtr<Interest>,
    kind: PhantomData<fn() -> K>,
}

impl<K: Kind> List<K> {
    pub const fn new() -> List<K> {
        List {
            first: AtomicPtr::new(ptr::null_mut()),
            last: AtomicPtr::new(ptr::null_mut()),
            kind: PhantomData,
        }
    }

    pub fn first(&self) -> Option<&Interest> {
        // SAFETY: the list has a count of its first interest, which stays on
        // it for as long as the list is borrowed.
        unsafe { self.first.load(Ordering::Relaxed).as_ref() }
    }

    /// Puts `interest`, which is on no list of this kind, at the end.
    pub fn push(&mut self, interest: Arc<Interest>) {
        let link = K::link(&interest);
        let last = *self.last.get_mut();
        let before = link.before.swap(last, Ordering::Relaxed);
        assert!(
            before == OUT,
            "an interest is on one list of a kind, and once"
        );
        link.after.store(ptr::null_mut(), Ordering::Relaxed);
        let new = Arc::into_raw(interest).cast_mut();
        // SAFETY: the list has a count of its last interest, if there is one.
        match unsafe { last.as_ref() } {
            Some(last) => K::link(last).after.store(new, Ordering::Relaxed),
            None => *self.first.get_mut() = new,
        }
        *self.last.get_mut() = new;
    }

    pub fn pop(&mut self) -> Option<Arc<Interest>> {
        let first = *self.first.get_mut();
        // SAFETY: the first interest is on this list.
        (!first.is_null()).then(|| unsafe { self.take_out(first) })
    }

    /// Takes `interest` out if it is on the list.
    ///
    /// # Safety
    ///
    /// It is on no other list of this kind.
    pub unsafe fn remove(&mut self, interest: &Arc<Interest>) {
        if K::link(interest).is_in() {
            // SAFETY: it is on a list, and by the caller's promise on this.
            drop(unsafe { self.take_out(Arc::as_ptr(interest)) });
        }
    }

    /// Takes out `interest`, and gives the list's count of it to the caller.
    ///
    /// # Safety
    ///
    /// It is on this list.
    unsafe fn take_out(&mut self, interest: *const Interest) -> Arc<Interest> {
        // SAFETY: `push` made the list's count of it with `Arc::into_raw`.
        // The list forgets the interest here, so the count is used once.
        let interest = unsafe { Arc::from_raw(interest) };
        let link = K::link(&interest);
        let before = link.before.load(Ordering::Relaxed);
        let after = link.after.load(Ordering::Relaxed);
        // SAFETY: neighbours are on the list, which has a count of each.
        let neighbours = unsafe { (before.as_ref(), after.as_ref()) };
        match neighbours.0 {
            Some(neighbour) => K::link(neighbour).after.store(after, Ordering::Relaxed),
            None => *self.first.get_mut() = after,
        }
        match neighbours.1 {
            Some(neighbour) => K::link(neighbour).before.store(before, Ordering::Relaxed),
            None => *self.last.get_mut() = before,
        }
        link.before.store(OUT, Ordering::Relaxed);
        interest
    }

    /// Takes out the first `most`, of `count` that there are.
    pub fn split(&mut self, count: usize, most: usize) -> List<K> {
        if count <= most {
            return mem::replace(self, List::new());
        }
        let mut some = List::new();
        for _ in 0..most {
            let Some(interest) = self.pop() else { break };
            some.push(interest);
        }
        some
    }
}

impl<K: Kind> Drop for List<K> {
    fn drop(&mut self) {
        while self.pop().is_some() {}
    }
}
