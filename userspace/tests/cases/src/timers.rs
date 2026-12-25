//! `timer_create` and its relatives.

use super::identity::must;
use super::raw::{call, Sys};

pub const REALTIME: i32 = 0;
pub const MONOTONIC: i32 = 1;
pub const PROCESS_CPU: i32 = 2;
pub const THREAD_CPU: i32 = 3;
pub const MONOTONIC_RAW: i32 = 4;
pub const BOOTTIME: i32 = 7;
pub const TAI: i32 = 11;

pub const SIGEV_SIGNAL: i32 = 0;
pub const SIGEV_NONE: i32 = 1;
pub const SIGEV_THREAD_ID: i32 = 4;
pub const ABSTIME: u64 = 1;

pub const MS: i64 = 1_000_000;

/// The kernel's `struct sigevent`.
#[repr(C)]
struct Event {
    value: u64,
    signal: i32,
    notify: i32,
    thread: i32,
    rest: [i32; 11],
}

/// The interval, then the value.
pub type Setting = [i64; 4];

pub fn create_with(
    clock: i32,
    notify: i32,
    signal: i32,
    thread: i32,
    value: u64,
) -> Result<i32, i32> {
    let event = Event {
        value,
        signal,
        notify,
        thread,
        rest: [0; 11],
    };
    let mut id = -1i32;
    let args = [clock as u64, &raw const event as u64, &raw mut id as u64];
    call(Sys::timer_create, args).map(|_| id)
}

pub fn create(clock: i32, signal: i32, value: u64) -> i32 {
    must(
        create_with(clock, SIGEV_SIGNAL, signal, 0, value),
        "timer_create",
    )
}

pub fn set(id: i32, flags: u64, value: i64, interval: i64) -> Result<Setting, i32> {
    let split = |nanos: i64| [nanos / 1_000_000_000, nanos % 1_000_000_000];
    let ([a, b], [c, d]) = (split(interval), split(value));
    let new = [a, b, c, d];
    let mut old: Setting = [-1; 4];
    let args = [
        id as u64,
        flags,
        new.as_ptr() as u64,
        old.as_mut_ptr() as u64,
    ];
    call(Sys::timer_settime, args).map(|_| old)
}

pub fn start(id: i32, value: i64, interval: i64) {
    must(set(id, 0, value, interval), "timer_settime");
}

pub fn get(id: i32) -> Setting {
    let mut setting: Setting = [-1; 4];
    let args = [id as u64, setting.as_mut_ptr() as u64];
    must(call(Sys::timer_gettime, args), "timer_gettime");
    setting
}

pub fn overrun(id: i32) -> Result<u64, i32> {
    call(Sys::timer_getoverrun, [id as u64])
}

pub fn delete(id: i32) {
    must(call(Sys::timer_delete, [id as u64]), "timer_delete");
}

pub fn now(clock: i32) -> i64 {
    let mut time = [0i64; 2];
    let args = [clock as u64, time.as_mut_ptr() as u64];
    must(call(Sys::clock_gettime, args), "clock_gettime");
    time[0] * 1_000_000_000 + time[1]
}
