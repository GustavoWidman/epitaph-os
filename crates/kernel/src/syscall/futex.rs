//! `futex`.

use alloc::vec::Vec;

use abi::{futex::*, Errno};

use super::{
    time::{deadline_after, read_duration},
    Result,
};
use crate::{
    futex::{self, pi, Key, Wanted, MATCH_ANY},
    mm::VirtAddr,
    namespace::Clock,
    process::{with_mm, work, Restart, Resume},
    time::{wall::Deadline, Instant},
    uaccess,
};

const FUTEX_WAIT: u32 = 0;
const FUTEX_WAKE: u32 = 1;
const FUTEX_REQUEUE: u32 = 3;
const FUTEX_CMP_REQUEUE: u32 = 4;
const FUTEX_WAKE_OP: u32 = 5;
const FUTEX_LOCK_PI: u32 = 6;
const FUTEX_UNLOCK_PI: u32 = 7;
const FUTEX_TRYLOCK_PI: u32 = 8;
const FUTEX_WAIT_BITSET: u32 = 9;
const FUTEX_WAKE_BITSET: u32 = 10;
const FUTEX_LOCK_PI2: u32 = 13;
/// In the operation of `FUTEX_WAKE_OP`: the operand is the number of a bit.
const FUTEX_OP_OPARG_SHIFT: u32 = 8;
const FUTEX_PRIVATE_FLAG: u32 = 128;
const FUTEX_CLOCK_REALTIME: u32 = 256;
const FUTEX_CMD_MASK: u32 = !(FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME);

/// Whether a call of `futex` with `op` waits on one word until somebody wakes
/// it.
pub fn is_wait(op: u32) -> bool {
    matches!(op & FUTEX_CMD_MASK, FUTEX_WAIT | FUTEX_WAIT_BITSET)
}

/// `futex(address, op, val, timeout, address2, val3)`. `timeout` doubles
/// as the second count of the operations on two words, as on Linux.
pub fn futex(address: u64, op: u32, val: u32, timeout: u64, address2: u64, val3: u32) -> Result {
    let private = op & FUTEX_PRIVATE_FLAG != 0;
    let realtime = op & FUTEX_CLOCK_REALTIME != 0;
    let command = op & FUTEX_CMD_MASK;
    if realtime && !matches!(command, FUTEX_WAIT | FUTEX_WAIT_BITSET | FUTEX_LOCK_PI2) {
        return Err(Errno::ENOSYS);
    }
    if command == FUTEX_UNLOCK_PI {
        return pi::unlock(address, private);
    }
    let key = futex::key(address, private)?;
    match command {
        FUTEX_WAIT | FUTEX_WAIT_BITSET => {
            let bitset = if command == FUTEX_WAIT {
                MATCH_ANY
            } else {
                val3
            };
            let (deadline, restart) = match timeout {
                0 => (Deadline::Never, Restart::Sys),
                timeout if command == FUTEX_WAIT => {
                    let until = deadline_after(read_duration(timeout)?);
                    return wait_until(address, private, val, until);
                }
                timeout => (absolute_deadline(timeout, realtime)?, Restart::NoHandler),
            };
            work::through(|| futex::wait(address, key, val, bitset, deadline, restart))
        }
        FUTEX_WAKE | FUTEX_WAKE_BITSET => {
            let bitset = match command {
                FUTEX_WAKE => MATCH_ANY,
                _ => val3,
            };
            futex::wake(key, at_least_one(val), bitset)
        }
        FUTEX_REQUEUE | FUTEX_CMP_REQUEUE => {
            let requeue_count = timeout as u32;
            if (val as i32) < 0 || (requeue_count as i32) < 0 {
                return Err(Errno::EINVAL);
            }
            let to = futex::key(address2, private)?;
            let expected = (command == FUTEX_CMP_REQUEUE).then_some(val3);
            futex::requeue(address, key, to, val, requeue_count, expected)
        }
        FUTEX_WAKE_OP => {
            let second = futex::key(address2, private)?;
            let meets = change_word(address2, val3)?;
            let mut woken = futex::wake(key, at_least_one(val), MATCH_ANY)?;
            if meets {
                woken += futex::wake(second, at_least_one(timeout as u32), MATCH_ANY)?;
            }
            Ok(woken)
        }
        FUTEX_LOCK_PI | FUTEX_LOCK_PI2 => {
            let deadline = match timeout {
                0 => Deadline::Never,
                _ => absolute_deadline(timeout, realtime || command == FUTEX_LOCK_PI)?,
            };
            work::through(|| pi::lock(address, key, deadline, false))
        }
        FUTEX_TRYLOCK_PI => pi::lock(address, key, Deadline::Never, true),
        _ => Err(Errno::ENOSYS),
    }
}

/// How many a wake for `count` wakes. Linux compares after it woke one, so no
/// count is less than that.
fn at_least_one(count: u32) -> u32 {
    (count as i32).max(1) as u32
}

/// Changes the word at `address` as `FUTEX_WAKE_OP` has it in `encoded`, and
/// returns whether the value from before meets the comparison there.
///
/// No bucket is locked meanwhile, as the word may have to be read in. Who
/// waits for the new value before the wake that follows may thus wake for
/// nothing, as any waiter may.
fn change_word(address: u64, encoded: u32) -> Result<bool> {
    let signed = |value: u32| (value << 20) as i32 >> 20;
    let (operation, comparison) = (encoded >> 28, encoded >> 24 & 0xf);
    let (operand, with) = (signed(encoded >> 12), signed(encoded));
    let operand = match operation & FUTEX_OP_OPARG_SHIFT {
        0 => operand as u32,
        _ => 1 << (operand & 31),
    };
    let change: fn(u32, u32) -> u32 = match operation & !FUTEX_OP_OPARG_SHIFT {
        0 => |_, operand| operand,
        1 => u32::wrapping_add,
        2 => |word, operand| word | operand,
        3 => |word, operand| word & !operand,
        4 => |word, operand| word ^ operand,
        _ => return Err(Errno::ENOSYS),
    };
    let change = |word| Some(change(word, operand));
    let word =
        with_mm(|mm| mm.with_faults(|space| space.update_word(VirtAddr::new(address), change)))?;
    let old = word.unwrap_or_else(|word| word) as i32;
    match comparison {
        0 => Ok(old == with),
        1 => Ok(old != with),
        2 => Ok(old < with),
        3 => Ok(old <= with),
        4 => Ok(old > with),
        5 => Ok(old >= with),
        // The word has changed by then, as on Linux.
        _ => Err(Errno::ENOSYS),
    }
}

/// `FUTEX_WAIT` until `until`, which it keeps if a stop interrupts it.
pub(super) fn wait_until(address: u64, is_private: bool, expected: u32, until: Instant) -> Result {
    let key = futex::key(address, is_private)?;
    let restart = Restart::Resume(Resume::Futex {
        address,
        is_private,
        expected,
        until,
    });
    let deadline = Deadline::At(until);
    work::through(|| futex::wait(address, key, expected, MATCH_ANY, deadline, restart))
}

/// The absolute `timespec` at `timeout` on the chosen clock.
fn absolute_deadline(timeout: u64, realtime: bool) -> Result<Deadline> {
    let end = read_duration(timeout)?;
    let clock = match realtime {
        true => Clock::Realtime,
        false => Clock::Monotonic,
    };
    Ok(clock.deadline(end))
}

const CLOCK_REALTIME: i32 = 0;
const CLOCK_MONOTONIC: i32 = 1;

/// The key of the word that one of the `futex_*` calls names with `flags`,
/// which has to be of 32 bits.
fn key(address: u64, flags: u32) -> Result<Key> {
    check_flags(flags)?;
    let private = flags & FUTEX2_PRIVATE != 0;
    futex::key(address, private)
}

fn check_flags(flags: u32) -> Result<()> {
    match flags & !FUTEX2_PRIVATE == FUTEX2_SIZE_U32 {
        true => Ok(()),
        false => Err(Errno::EINVAL),
    }
}

/// A 32-bit value or bitset, which the calls take as one of 64.
fn word(value: u64) -> Result<u32> {
    u32::try_from(value).map_err(|_| Errno::EINVAL)
}

/// The absolute timeout at `timeout` on `clock`, if there is one.
fn deadline(timeout: u64, clock: i32) -> Result<Deadline> {
    match (timeout, clock) {
        (0, _) => Ok(Deadline::Never),
        (_, CLOCK_REALTIME | CLOCK_MONOTONIC) => {
            absolute_deadline(timeout, clock == CLOCK_REALTIME)
        }
        _ => Err(Errno::EINVAL),
    }
}

pub fn futex_wait(
    address: u64,
    expected: u64,
    bitset: u64,
    flags: u32,
    timeout: u64,
    clock: i32,
) -> Result {
    check_flags(flags)?;
    let (expected, bitset) = (word(expected)?, word(bitset)?);
    let deadline = deadline(timeout, clock)?;
    let key = key(address, flags)?;
    futex::wait(address, key, expected, bitset, deadline, Restart::Sys)
}

pub fn futex_wake(address: u64, bitset: u64, count: i32, flags: u32) -> Result {
    check_flags(flags)?;
    let bitset = word(bitset)?;
    futex::wake(key(address, flags)?, count.max(0) as u32, bitset)
}

/// The `count` words at `words`.
fn read_wanted(words: u64, count: u32) -> Result<Vec<FutexWaitv>> {
    let size = size_of::<FutexWaitv>() as u64;
    (0..u64::from(count))
        .map(|index| {
            let wanted: FutexWaitv = uaccess::read(words + index * size)?;
            check_flags(wanted.flags)?;
            word(wanted.val)?;
            match wanted.__reserved {
                0 => Ok(wanted),
                _ => Err(Errno::EINVAL),
            }
        })
        .collect()
}

/// Wakes waiters of the first of two words at `words` and moves more to the
/// second, if the first holds the value that comes with it.
pub fn futex_requeue(words: u64, flags: u32, wake: i32, moves: i32) -> Result {
    if flags != 0 || words == 0 {
        return Err(Errno::EINVAL);
    }
    let words = read_wanted(words, 2)?;
    let (Ok(wake), Ok(moves)) = (u32::try_from(wake), u32::try_from(moves)) else {
        return Err(Errno::EINVAL);
    };
    let from = key(words[0].uaddr, words[0].flags)?;
    let to = key(words[1].uaddr, words[1].flags)?;
    let expected = Some(word(words[0].val)?);
    futex::requeue(words[0].uaddr, from, to, wake, moves, expected)
}

pub fn futex_waitv(words: u64, count: u32, flags: u32, timeout: u64, clock: i32) -> Result {
    if flags != 0 || words == 0 || !(1..=FUTEX_WAITV_MAX).contains(&count) {
        return Err(Errno::EINVAL);
    }
    let deadline = deadline(timeout, clock)?;
    let wanted = read_wanted(words, count)?.into_iter().map(|wanted| {
        Ok(Wanted {
            address: wanted.uaddr,
            key: key(wanted.uaddr, wanted.flags)?,
            expected: word(wanted.val)?,
        })
    });
    let wanted = wanted.collect::<Result<Vec<_>>>()?;
    futex::wait_any(&wanted, deadline)
}
