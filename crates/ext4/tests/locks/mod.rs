//! Locks for a filesystem of a test, which watch over their order.

#![allow(dead_code)]

use std::cell::{Cell, RefCell};
use std::sync::Mutex;

use ext4::{Lock, Locks};

pub struct Checked;

impl Locks for Checked {
    type Mutex<T: Send> = Ordered<T, false>;
    type Spin<T: Send> = Ordered<T, true>;
}

type Hook = Box<dyn FnMut()>;

thread_local! {
    static HOLDS_SPIN: Cell<bool> = const { Cell::new(false) };
    /// How many locks the thread holds.
    static HELD: Cell<usize> = const { Cell::new(0) };
    static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
}

/// Runs `call`, and `beside` each time that the thread lets go of the last
/// lock it holds: there others may come in between.
pub fn with_beside<R>(beside: impl FnMut() + 'static, call: impl FnOnce() -> R) -> R {
    HOOK.set(Some(Box::new(beside)));
    let done = call();
    HOOK.set(None);
    done
}

/// A lock that nobody may take who holds one for a few instructions, as those
/// with `SPIN` are.
pub struct Ordered<T, const SPIN: bool>(Mutex<T>);

impl<T, const SPIN: bool> Lock<T> for Ordered<T, SPIN> {
    fn new(value: T) -> Self {
        Self(Mutex::new(value))
    }

    fn with<R>(&self, use_it: impl FnOnce(&mut T) -> R) -> R {
        assert!(!HOLDS_SPIN.get(), "a lock taken under a spinlock");
        let mut value = self.0.lock().unwrap();
        HOLDS_SPIN.set(SPIN);
        HELD.set(HELD.get() + 1);
        let done = use_it(&mut value);
        HOLDS_SPIN.set(false);
        HELD.set(HELD.get() - 1);
        drop(value);
        if HELD.get() == 0 {
            // Not for what the hook does itself.
            if let Some(mut hook) = HOOK.take() {
                hook();
                HOOK.set(Some(hook));
            }
        }
        done
    }
}

/// Fails for a read while the thread holds a spinlock.
pub fn may_read() {
    assert!(!HOLDS_SPIN.get(), "a read under a spinlock");
}
