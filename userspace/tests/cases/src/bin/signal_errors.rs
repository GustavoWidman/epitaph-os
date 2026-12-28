//! What the calls that send a signal say when there is nobody to get it, or
//! no such signal.

use cases::identity::expect;
use cases::raw::{call, Sys, EINVAL, ESRCH};
use cases::signals::SI_MESGQ;
use cases::sys;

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

fn main() {
    // SAFETY: plain libc call.
    let own = unsafe { sys::getpid() } as u64;
    // A group of its own, which is named like the process.
    expect(call(Sys::setpgid, [0, 0]), Ok(0), "setpgid");
    expect(send(own, 0), [Ok(0); 6], "whether somebody is there");
    expect(send(own, NONE), [Err(EINVAL); 6], "no signal");
    expect(send(NOBODY, 0), [Err(ESRCH); 6], "nobody");
    expect(send(NOBODY, NONE), [Err(ESRCH); 6], "no signal to nobody");
}
