//! Locks for a filesystem of a test, which watch over their order.

#![allow(dead_code)]

use std::cell::RefCell;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Mutex, TryLockError};

use ext4::{Lock, Locks, Rank};

pub struct Checked;

impl Locks for Checked {
    type Mutex<T: Send> = Ordered<T>;
    type Spin<T: Send> = Ordered<T>;
}

struct Hook {
    /// Whether it runs while the thread holds the locks of these ranks.
    at: fn(&[Rank]) -> bool,
    run: Box<dyn FnMut()>,
}

thread_local! {
    /// What the locks guard that the thread holds, in the order it took them.
    static HELD: RefCell<Vec<Rank>> = const { RefCell::new(Vec::new()) };
    static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
    /// Who hears that the thread has to wait for a lock.
    static WAITS: RefCell<Option<Sender<()>>> = const { RefCell::new(None) };
}

/// Runs `call`, and `beside` each time that the thread lets go of the last
/// lock it holds: there others may come in between.
pub fn with_beside<R>(beside: impl FnMut() + 'static, call: impl FnOnce() -> R) -> R {
    with_hook(<[Rank]>::is_empty, beside, call)
}

/// The same for the spots where the thread lets go of a lock and has none but
/// the layout of a directory. Who takes that one in `beside` waits forever.
pub fn with_beside_a_layout<R>(beside: impl FnMut() + 'static, call: impl FnOnce() -> R) -> R {
    with_hook(|held| held == [Rank::Layout], beside, call)
}

fn with_hook<R>(
    at: fn(&[Rank]) -> bool,
    run: impl FnMut() + 'static,
    call: impl FnOnce() -> R,
) -> R {
    let run = Box::new(run);
    HOOK.set(Some(Hook { at, run }));
    let done = call();
    HOOK.set(None);
    done
}

/// Tells who has the other end when the thread first waits for a lock, or is
/// at its end.
pub fn tell_of_waits() -> (impl FnOnce(), Receiver<()>) {
    let (tell, told) = channel();
    (move || WAITS.set(Some(tell)), told)
}

/// A lock that a thread may take only if it comes after all that it holds.
pub struct Ordered<T> {
    value: Mutex<T>,
    rank: Rank,
}

impl<T> Lock<T> for Ordered<T> {
    fn new(value: T, rank: Rank) -> Self {
        let value = Mutex::new(value);
        Self { value, rank }
    }

    fn with<R>(&self, use_it: impl FnOnce(&mut T) -> R) -> R {
        HELD.with_borrow_mut(|held| {
            let rank = self.rank;
            assert!(
                held.last().is_none_or(|&last| last < rank),
                "a lock of {rank:?} taken by who holds {held:?}"
            );
            held.push(rank);
        });
        let mut value = match self.value.try_lock() {
            Err(TryLockError::WouldBlock) => {
                if let Some(tell) = WAITS.take() {
                    let _ = tell.send(());
                }
                self.value.lock().unwrap()
            }
            value => value.unwrap(),
        };
        let done = use_it(&mut value);
        drop(value);
        HELD.with_borrow_mut(|held| held.pop());
        // Not for what the hook does itself.
        if let Some(mut hook) = HOOK.take() {
            if HELD.with_borrow(|held| (hook.at)(held)) {
                (hook.run)();
            }
            HOOK.set(Some(hook));
        }
        done
    }
}

/// Fails for a read while the thread holds a spinlock.
pub fn may_read() {
    HELD.with_borrow(|held| {
        assert!(!held.contains(&Rank::Leaf), "a read under a spinlock");
    });
}
