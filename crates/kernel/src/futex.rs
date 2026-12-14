//! Futexes: threads sleep on a 32-bit word of user memory until another
//! thread wakes the word.
//!
//! A word is known by a key. A private futex, or any word in a private
//! mapping, is the pair of its address space and its address; a word in a
//! shared mapping is its physical address, so every process that maps the
//! page meets on it. Waiters sit in buckets by the hash of their key, each
//! under its own lock, so that futexes on different words do not contend.
//! Lock order: a bucket, then the bucket with the higher index (only
//! `requeue` holds two), then what `sched::wake` takes.

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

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

const BUCKETS: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key {
    Private { mm: usize, address: u64 },
    Shared { physical: u64 },
}

impl Key {
    fn bucket(self) -> usize {
        let (a, b) = match self {
            Key::Private { mm, address } => (mm as u64, address),
            Key::Shared { physical } => (0, physical),
        };
        let mixed = (a.rotate_left(29) ^ b).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        (mixed >> 56) as usize % BUCKETS
    }
}

/// What a waiting thread and the threads that wake or move it share.
struct Ticket {
    task: Arc<Task>,
    /// The bucket the waiter is in, which `requeue` changes under both
    /// buckets' locks.
    bucket: AtomicUsize,
    /// Cleared, under the bucket's lock, when a waker takes the waiter out.
    queued: AtomicBool,
}

struct Waiter {
    key: Key,
    bitset: u32,
    ticket: Arc<Ticket>,
}

static WAITERS: [IrqSpinLock<Vec<Waiter>>; BUCKETS] =
    [const { IrqSpinLock::new(Vec::new()) }; BUCKETS];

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
    match mm.with_faults(|space| space.shared_frame(VirtAddr::new(address)))? {
        Some(frame) => Ok(Key::Shared {
            physical: frame.as_u64() + address % crate::mm::PAGE_SIZE as u64,
        }),
        None => Ok(private_key),
    }
}

/// Reads the word under a bucket lock, so it does not read a file page in
/// from disk: `key` already brought in the page of a shared mapping, and a
/// private one holds the page its owner wrote.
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
    if bitset == 0 {
        return Err(Errno::EINVAL);
    }
    let bucket = key.bucket();
    let ticket = Arc::new(Ticket {
        task: sched::current(),
        bucket: AtomicUsize::new(bucket),
        queued: AtomicBool::new(true),
    });
    {
        // The word is read under the lock a waker takes, so a waker that
        // changes it and then wakes cannot slip in between.
        let mut waiters = WAITERS[bucket].lock();
        if read_word(mm, address)? != expected {
            return Err(Errno::EAGAIN);
        }
        waiters.push(Waiter {
            key,
            bitset,
            ticket: ticket.clone(),
        });
    }
    sched::sleep_until_woken(deadline, || {
        !ticket.queued.load(Ordering::Acquire) || signal::pending()
    });
    if !dequeue(&ticket) {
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

/// Takes a waiter that stopped waiting out of its bucket, and reports
/// whether it was still there, which means no wake took it.
fn dequeue(ticket: &Arc<Ticket>) -> bool {
    loop {
        let bucket = ticket.bucket.load(Ordering::Acquire);
        let mut waiters = WAITERS[bucket].lock();
        if !ticket.queued.load(Ordering::Acquire) {
            return false;
        }
        if ticket.bucket.load(Ordering::Acquire) != bucket {
            // Requeued to another bucket since the load above.
            continue;
        }
        let index = waiters
            .iter()
            .position(|waiter| Arc::ptr_eq(&waiter.ticket, ticket))
            .expect("a queued waiter is in its bucket");
        waiters.swap_remove(index);
        ticket.queued.store(false, Ordering::Release);
        return true;
    }
}

/// `FUTEX_WAKE`: wakes up to `count` waiters on `key` whose bitset meets
/// `bitset`, oldest first, and returns how many.
pub fn wake(key: Key, count: u32, bitset: u32) -> Result<u64, Errno> {
    if bitset == 0 {
        return Err(Errno::EINVAL);
    }
    Ok(wake_locked(
        &mut WAITERS[key.bucket()].lock(),
        key,
        count,
        bitset,
    ))
}

fn wake_locked(waiters: &mut Vec<Waiter>, key: Key, count: u32, bitset: u32) -> u64 {
    let mut woken = 0;
    let mut index = 0;
    while index < waiters.len() && woken < count {
        let waiter = &waiters[index];
        if waiter.key == key && waiter.bitset & bitset != 0 {
            let waiter = waiters.remove(index);
            waiter.ticket.queued.store(false, Ordering::Release);
            sched::wake(&waiter.ticket.task);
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
    let (from_bucket, to_bucket) = (from.bucket(), to.bucket());
    // Locked in index order, and released the other way round, which also
    // restores the interrupt state each lock saved.
    let mut low = WAITERS[from_bucket.min(to_bucket)].lock();
    let mut high = (from_bucket != to_bucket).then(|| WAITERS[from_bucket.max(to_bucket)].lock());
    let (source, mut target) = match high.as_mut() {
        Some(high) if from_bucket > to_bucket => (high, Some(&mut low)),
        high => (&mut low, high),
    };
    if let Some(expected) = expected {
        if read_word(mm, address)? != expected {
            return Err(Errno::EAGAIN);
        }
    }
    let woken = wake_locked(source, from, wake_count, MATCH_ANY);
    let mut moved = 0;
    let mut index = 0;
    while index < source.len() && moved < requeue_count {
        if source[index].key != from {
            index += 1;
            continue;
        }
        moved += 1;
        match target.as_mut() {
            None => {
                source[index].key = to;
                index += 1;
            }
            Some(target) => {
                let mut waiter = source.remove(index);
                waiter.key = to;
                waiter.ticket.bucket.store(to_bucket, Ordering::Release);
                target.push(waiter);
            }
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
