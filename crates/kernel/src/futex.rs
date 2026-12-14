//! Futexes: threads sleep on a 32-bit word of user memory until another
//! thread wakes the word.
//!
//! A word is known by a key. A private futex, or any word in a private
//! mapping, is the pair of its address space and its address; a word in a
//! shared mapping is its physical address, so every process that maps the
//! page meets on it. Waiters sit in one list: the kernel runs few threads,
//! and a list keeps `requeue` a matter of changing a key.

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};

use abi::Errno;

use crate::{
    mm::VirtAddr,
    process::{
        signal::{self, Restart},
        Mm,
    },
    sched::{self, Task},
    sync::IrqSpinLock,
    time::Instant,
};

/// `FUTEX_BITSET_MATCH_ANY`.
pub const MATCH_ANY: u32 = u32::MAX;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key {
    Private { mm: usize, address: u64 },
    Shared { physical: u64 },
}

struct Waiter {
    id: u64,
    key: Key,
    bitset: u32,
    task: Arc<Task>,
}

static WAITERS: IrqSpinLock<Vec<Waiter>> = IrqSpinLock::new(Vec::new());

/// The key of the word at `address` in `mm`. `private` is the
/// `FUTEX_PRIVATE_FLAG`: the caller promises only its own address space
/// uses the word.
pub fn key(mm: &Arc<Mm>, address: u64, private: bool) -> Result<Key, Errno> {
    if !address.is_multiple_of(4) {
        return Err(Errno::EINVAL);
    }
    let private_key = Key::Private {
        mm: Arc::as_ptr(mm) as usize,
        address,
    };
    if private {
        return Ok(private_key);
    }
    match mm.with(|space| space.shared_frame(VirtAddr::new(address)))? {
        Some(frame) => Ok(Key::Shared {
            physical: frame.as_u64() + address % crate::mm::PAGE_SIZE as u64,
        }),
        None => Ok(private_key),
    }
}

fn read_word(mm: &Mm, address: u64) -> Result<u32, Errno> {
    let mut bytes = [0u8; 4];
    mm.with(|space| space.copy_from_user(VirtAddr::new(address), &mut bytes))?;
    Ok(u32::from_ne_bytes(bytes))
}

/// `FUTEX_WAIT`: sleeps while the word at `address` holds `expected`,
/// until a wake that matches `bitset`, `deadline`, or a signal. A signal
/// restarts an untimed wait under `SA_RESTART`, and a timed one only when
/// no handler runs.
pub fn wait(
    mm: &Arc<Mm>,
    address: u64,
    key: Key,
    expected: u32,
    bitset: u32,
    deadline: Option<Instant>,
) -> Result<u64, Errno> {
    static NEXT_ID: AtomicU64 = AtomicU64::new(0);
    if bitset == 0 {
        return Err(Errno::EINVAL);
    }
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    {
        // The word is read under the lock a waker takes, so a waker that
        // changes it and then wakes cannot slip in between.
        let mut waiters = WAITERS.lock();
        if read_word(mm, address)? != expected {
            return Err(Errno::EAGAIN);
        }
        waiters.push(Waiter {
            id,
            key,
            bitset,
            task: sched::current(),
        });
    }
    let queued = || WAITERS.lock().iter().any(|waiter| waiter.id == id);
    sched::sleep_until_woken(deadline, || !queued() || signal::pending());
    let still_queued = {
        let mut waiters = WAITERS.lock();
        match waiters.iter().position(|waiter| waiter.id == id) {
            Some(index) => {
                waiters.swap_remove(index);
                true
            }
            None => false,
        }
    };
    if !still_queued {
        Ok(0)
    } else if signal::pending() {
        let restart = match deadline {
            None => Restart::Sys,
            Some(_) => Restart::NoHandler,
        };
        Err(signal::interrupted(restart))
    } else {
        Err(Errno::ETIMEDOUT)
    }
}

/// `FUTEX_WAKE`: wakes up to `count` waiters on `key` whose bitset meets
/// `bitset`, oldest first, and returns how many.
pub fn wake(key: Key, count: u32, bitset: u32) -> Result<u64, Errno> {
    if bitset == 0 {
        return Err(Errno::EINVAL);
    }
    Ok(wake_locked(&mut WAITERS.lock(), key, count, bitset))
}

fn wake_locked(waiters: &mut Vec<Waiter>, key: Key, count: u32, bitset: u32) -> u64 {
    let mut woken = 0;
    let mut index = 0;
    while index < waiters.len() && woken < count {
        let waiter = &waiters[index];
        if waiter.key == key && waiter.bitset & bitset != 0 {
            let waiter = waiters.remove(index);
            sched::wake(&waiter.task);
            woken += 1;
        } else {
            index += 1;
        }
    }
    u64::from(woken)
}

/// `FUTEX_REQUEUE` and `FUTEX_CMP_REQUEUE`: wakes up to `wake_count`
/// waiters on `from` and moves up to `requeue_count` more to `to`. With
/// `expected`, fails with `EAGAIN` unless the word at `address` holds it.
/// Returns how many were woken or moved.
pub fn requeue(
    mm: &Mm,
    address: u64,
    from: Key,
    to: Key,
    wake_count: u32,
    requeue_count: u32,
    expected: Option<u32>,
) -> Result<u64, Errno> {
    let mut waiters = WAITERS.lock();
    if let Some(expected) = expected {
        if read_word(mm, address)? != expected {
            return Err(Errno::EAGAIN);
        }
    }
    let woken = wake_locked(&mut waiters, from, wake_count, MATCH_ANY);
    let mut moved = 0;
    for waiter in waiters.iter_mut() {
        if moved == requeue_count {
            break;
        }
        if waiter.key == from {
            waiter.key = to;
            moved += 1;
        }
    }
    Ok(woken + u64::from(moved))
}

/// Wakes `count` waiters on the word at `address`, for a thread's
/// `clear_child_tid` at its exit.
pub fn wake_address(mm: &Arc<Mm>, address: u64, count: u32) {
    if let Ok(key) = key(mm, address, false) {
        let _ = wake(key, count, MATCH_ANY);
    }
}
