//! What the calls that send a signal say when there is nobody to get it, no
//! such signal, or a claim that the sender may not make.

use cases::identity::expect;
use cases::raw::{call, Sys, EINVAL, EPERM, ESRCH};
use cases::signals::SI_MESGQ;
use cases::sys;
use cases::trace::own_tid;

/// A number that is no signal's.
const NONE: u64 = 100;
/// More than any process has.
const NOBODY: u64 = 1 << 22;

/// Sends `signal` to process `pid` in every way that names it.
fn send(pid: u64, signal: u64) -> [Result<u64, i32>; 6] {
    let mut info = [0u32; 32];
    info[2] = SI_MESGQ as u32;
    let info = info.as_ptr() as u64;
    [
        call(Sys::kill, [pid, signal]),
        call(Sys::kill, [pid.wrapping_neg(), signal]),
        call(Sys::tkill, [pid, signal]),
        call(Sys::tgkill, [pid, pid, signal]),
        call(Sys::rt_sigqueueinfo, [pid, signal, info]),
        call(Sys::rt_tgsigqueueinfo, [pid, pid, signal, info]),
    ]
}

/// The calling thread claims that a `kill` is what sends no signal to `pid`
/// and to thread `tid` of it.
fn claim(pid: u64, tid: u64) -> [Result<u64, i32>; 2] {
    // The code 0 is `SI_USER`.
    let info = [0u32; 32];
    let info = info.as_ptr() as u64;
    [
        call(Sys::rt_sigqueueinfo, [pid, 0, info]),
        call(Sys::rt_tgsigqueueinfo, [pid, tid, 0, info]),
    ]
}

/// A thread may claim that only to itself, and not to others of its process.
fn claims(pid: u64) {
    expect(claim(pid, pid), [Ok(0); 2], "a claim to oneself");
    let other = std::thread::spawn(move || {
        let own = own_tid() as u64;
        expect(
            claim(pid, pid),
            [Err(EPERM); 2],
            "a claim to another thread",
        );
        expect(claim(pid, own)[1], Ok(0), "a claim to the thread itself");
        expect(
            claim(own, own)[0],
            Ok(0),
            "a claim to its process by its number",
        );
    });
    other.join().expect("the other thread");
}

fn main() {
    // SAFETY: plain libc call.
    let own = unsafe { sys::getpid() } as u64;
    // A group of its own, which is named like the process.
    expect(call(Sys::setpgid, [0, 0]), Ok(0), "setpgid");
    expect(send(own, 0), [Ok(0); 6], "whether somebody is there");
    expect(send(own, NONE), [Err(EINVAL); 6], "no signal");
    expect(send(NOBODY, 0), [Err(ESRCH); 6], "nobody");
    expect(send(NOBODY, NONE), [Err(ESRCH); 6], "no signal to nobody");
    claims(own);
}
