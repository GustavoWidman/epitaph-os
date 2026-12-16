//! The coarse clocks resolve to the tick that CPU time is counted in, and
//! the vDSO says the same of every clock as the system call.

use std::mem::transmute;

use cases::fail;
use cases::identity::{expect, must};
use cases::raw::{call, Sys};
use cases::vgetrandom::symbol;

/// The clock and where its resolution goes.
type Getres = unsafe extern "C" fn(i32, *mut [i64; 2]) -> i32;

fn resolution(clock: i32) -> [i64; 2] {
    let mut time = [-1i64; 2];
    let args = [clock as u64, time.as_mut_ptr() as u64];
    must(call(Sys::clock_getres, args), "clock_getres");
    time
}

fn main() {
    let tick = resolution(-8); // CPUCLOCK_PROF of the current process.
    expect(resolution(5), tick, "coarse realtime");
    expect(resolution(6), tick, "coarse monotonic");

    let name = if cfg!(target_arch = "x86_64") {
        c"__vdso_clock_getres"
    } else {
        c"__kernel_clock_getres"
    };
    let function = symbol(name).unwrap_or_else(|| fail(format!("the vDSO has no {name:?}")));
    // SAFETY: what the vDSO exports by that name has that type.
    let vdso = unsafe { transmute::<usize, Getres>(function) };
    for clock in [0, 1, 2, 3, 4, 5, 6, 7, 11] {
        let mut time = [-1i64; 2];
        // SAFETY: `time` has room for the answer.
        let status = unsafe { vdso(clock, &mut time) };
        expect((status, time), (0, resolution(clock)), "the vDSO");
    }
}
