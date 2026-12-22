//! `FUTEX_WAKE_OP`: changes a second word, wakes the waiters of the first,
//! and those of the second if its old value says so.

use std::sync::atomic::{AtomicU32, Ordering::SeqCst};
use std::thread;

use cases::identity::expect;
use cases::raw::{call, Sys, EFAULT, EINVAL, ENOSYS};
use cases::supervise::until;

const FUTEX_WAIT: u64 = 0;
const FUTEX_WAKE: u64 = 1;
const FUTEX_WAKE_OP: u64 = 5;
const PRIVATE: u64 = 128;

const SET: u32 = 0;
const ADD: u32 = 1;
const OR: u32 = 2;
const ANDN: u32 = 3;
const XOR: u32 = 4;
/// The operand is the number of a bit.
const SHIFT: u32 = 8;

const EQ: u32 = 0;
const NE: u32 = 1;
const LT: u32 = 2;
const LE: u32 = 3;
const GT: u32 = 4;
const GE: u32 = 5;

fn encoded(op: u32, operand: i32, compare: u32, with: i32) -> u64 {
    let twelve = |value: i32| value as u32 & 0xfff;
    u64::from(op << 28 | compare << 24 | twelve(operand) << 12 | twelve(with))
}

fn wake_op(words: &[AtomicU32; 2], counts: [u64; 2], op: u64) -> Result<u64, i32> {
    let [first, second] = words.each_ref().map(|word| word.as_ptr() as u64);
    let args = [
        first,
        FUTEX_WAKE_OP | PRIVATE,
        counts[0],
        counts[1],
        second,
        op,
    ];
    call(Sys::futex, args)
}

fn wake(word: &AtomicU32) -> Result<u64, i32> {
    call(
        Sys::futex,
        [word.as_ptr() as u64, FUTEX_WAKE | PRIVATE, 100],
    )
}

/// What becomes of the second word.
fn changes() {
    for (op, operand, old, new) in [
        (SET, 7, 1, 7),
        (SET, -1, 1, u32::MAX),
        (ADD, 5, u32::MAX, 4),
        (ADD, -2, 1, u32::MAX),
        (OR, 6, 3, 7),
        (ANDN, 6, 7, 1),
        (XOR, 6, 3, 5),
        (OR | SHIFT, 31, 1, 0x8000_0001),
        (ANDN | SHIFT, 4, 0x1f, 0xf),
        // Only the lower five bits of a number of a bit count.
        (SET | SHIFT, 33, 0, 2),
    ] {
        let words = [AtomicU32::new(9), AtomicU32::new(old)];
        let what = format!("operation {op} of {old:#x} with {operand}");
        let op = encoded(op, operand, EQ, 0);
        expect(wake_op(&words, [1, 1], op), Ok(0), &what);
        expect(words.map(AtomicU32::into_inner), [9, new], &what);
    }
}

/// Calls that fail.
fn refused() {
    let words = [AtomicU32::new(0), AtomicU32::new(3)];
    let op = encoded(5, 1, EQ, 0);
    expect(wake_op(&words, [1, 1], op), Err(ENOSYS), "no such change");
    expect(words[1].load(SeqCst), 3, "the word after no change");
    let op = encoded(ADD, 1, 6, 0);
    expect(wake_op(&words, [1, 1], op), Err(ENOSYS), "no such test");
    expect(words[1].load(SeqCst), 4, "the word after no test");
    let at = words[0].as_ptr() as u64;
    let op = encoded(ADD, 1, EQ, 0);
    let to = |second| call(Sys::futex, [at, FUTEX_WAKE_OP | PRIVATE, 1, 1, second, op]);
    expect(to(at + 2), Err(EINVAL), "a word across two");
    expect(to(8), Err(EFAULT), "a word at no memory");
    let constant: &'static u32 = &5;
    expect(
        to(constant as *const u32 as u64),
        Err(EFAULT),
        "a word that cannot be written",
    );
}

/// Has two threads wait for each of two words, of which the second is `old`,
/// and expects `woken` of them to wake.
fn wakes(old: i32, compare: u32, with: i32, counts: [u64; 2], woken: [u32; 2]) {
    let words = [AtomicU32::new(0), AtomicU32::new(old as u32)];
    let up = [AtomicU32::new(0), AtomicU32::new(0)];
    let ids = [(); 4].map(|()| AtomicU32::new(0));
    let what = format!("{old} compared by {compare} with {with}");
    thread::scope(|scope| {
        for (at, id) in ids.iter().enumerate() {
            let (word, up) = (&words[at % 2], &up[at % 2]);
            let value = word.load(SeqCst);
            scope.spawn(move || {
                id.store(call(Sys::gettid, []).unwrap() as u32, SeqCst);
                let args = [word.as_ptr() as u64, FUTEX_WAIT | PRIVATE, value.into(), 0];
                expect(call(Sys::futex, args), Ok(0), "a wait");
                up.fetch_add(1, SeqCst);
            });
        }
        for id in &ids {
            until("a thread that waits", || {
                let stat = format!("/proc/self/task/{}/stat", id.load(SeqCst));
                let stat = std::fs::read_to_string(stat).unwrap_or_default();
                stat.rsplit(')')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .starts_with('S')
            });
        }
        let op = encoded(XOR, 0, compare, with);
        let count = u64::from(woken[0] + woken[1]);
        expect(wake_op(&words, counts, op), Ok(count), &what);
        until(&what, || {
            [0, 1].iter().all(|&at| up[at].load(SeqCst) >= woken[at])
        });
        let left = woken.map(|woken| Ok(u64::from(2 - woken)));
        expect(words.each_ref().map(wake), left, &what);
    });
}

fn main() {
    changes();
    refused();
    for (old, compare, with, holds) in [
        (4, EQ, 4, true),
        (4, EQ, 5, false),
        (4, NE, 5, true),
        (4, NE, 4, false),
        (-2, LT, -1, true),
        (4, LT, -1, false),
        (4, LE, 4, true),
        (4, LE, 3, false),
        (4, GT, -5, true),
        (4, GT, 4, false),
        (4, GE, 4, true),
        (-3, GE, 1, false),
    ] {
        wakes(old, compare, with, [2, 1], [2, u32::from(holds)]);
    }
    wakes(1, EQ, 1, [1, 2], [1, 2]);
    // It wakes one at least.
    wakes(1, EQ, 1, [0, 0], [1, 1]);
}
