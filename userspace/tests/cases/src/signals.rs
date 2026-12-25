//! Signals the calling thread blocks and takes with `rt_sigtimedwait`.

use std::time::Duration;

use super::fail;
use super::identity::must;
use super::raw::{call, Sys, EAGAIN};
use super::sys;

const SIG_BLOCK: u64 = 0;
const SIG_UNBLOCK: u64 = 1;

pub const SI_TIMER: i32 = -2;
pub const SI_MESGQ: i32 = -3;

/// The kernel's `siginfo_t` of a signal that carries a value.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Taken {
    pub signo: i32,
    pub errno: i32,
    pub code: i32,
    _pad: i32,
    /// The timer and its overruns, or the sender's pid and uid.
    pub first: i32,
    pub second: i32,
    pub value: u64,
    rest: [u64; 12],
}

const _: () = assert!(size_of::<Taken>() == 128);

fn set_of(signals: &[i32]) -> u64 {
    signals.iter().fold(0, |set, it| set | 1 << (it - 1))
}

/// Blocks `signals` in the calling thread.
pub fn block(signals: &[i32]) {
    change_mask(SIG_BLOCK, signals);
}

pub fn unblock(signals: &[i32]) {
    change_mask(SIG_UNBLOCK, signals);
}

fn change_mask(how: u64, signals: &[i32]) {
    let set = set_of(signals);
    let args = [how, &raw const set as u64, 0, 8];
    must(call(Sys::rt_sigprocmask, args), "rt_sigprocmask");
}

/// Takes `signal`, which is blocked, if it comes within `timeout`.
pub fn take_within(signal: i32, timeout: Duration) -> Option<Taken> {
    take_any(&[signal], timeout)
}

/// Takes the first of `signals` that comes within `timeout`.
pub fn take_any(signals: &[i32], timeout: Duration) -> Option<Taken> {
    let set = set_of(signals);
    let mut taken = Taken::default();
    let timeout = [timeout.as_secs(), timeout.subsec_nanos().into()];
    let args = [
        &raw const set as u64,
        &raw mut taken as u64,
        timeout.as_ptr() as u64,
        8,
    ];
    match call(Sys::rt_sigtimedwait, args) {
        Ok(_) => Some(taken),
        Err(EAGAIN) => None,
        Err(errno) => fail(format!("rt_sigtimedwait failed with {errno}")),
    }
}

/// Takes `signal`, which is blocked, and fails the test if it does not
/// come.
pub fn take(signal: i32) -> Taken {
    let taken = take_within(signal, Duration::from_secs(20));
    taken.unwrap_or_else(|| fail(format!("signal {signal} did not come")))
}

/// Whether `signal` is pending for the calling thread or its process.
pub fn pending(signal: i32) -> bool {
    let mut set = 0u64;
    let args = [&raw mut set as u64, 8];
    must(call(Sys::rt_sigpending, args), "rt_sigpending");
    set & 1 << (signal - 1) != 0
}

/// Interrupts the call that the process waits in with a signal whose handler
/// does nothing, `delay` from the time of this call.
pub fn interrupt_after(delay: Duration) {
    const SIGALRM: i32 = 14;
    extern "C" fn nothing(_signal: i32) {}
    sys::set_handler(SIGALRM, nothing as extern "C" fn(i32) as usize, 0);
    let once = [0, 0, delay.as_secs(), delay.subsec_micros().into()];
    let args = [0, once.as_ptr() as u64, 0];
    must(call(Sys::setitimer, args), "setitimer");
}
