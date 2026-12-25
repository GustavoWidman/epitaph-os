//! `adjtimex`, which reads and steers the clock.

use crate::identity::must;
use crate::raw::{call, Sys};

pub const ADJ_OFFSET: u32 = 0x1;
pub const ADJ_FREQUENCY: u32 = 0x2;
pub const ADJ_MAXERROR: u32 = 0x4;
pub const ADJ_ESTERROR: u32 = 0x8;
pub const ADJ_STATUS: u32 = 0x10;
pub const ADJ_TIMECONST: u32 = 0x20;
pub const ADJ_TAI: u32 = 0x80;
pub const ADJ_SETOFFSET: u32 = 0x100;
pub const ADJ_MICRO: u32 = 0x1000;
pub const ADJ_NANO: u32 = 0x2000;
pub const ADJ_TICK: u32 = 0x4000;
/// What `adjtime` asks for, and to only read what is left.
pub const ADJTIME: u32 = 0x8001;
pub const ADJTIME_READ: u32 = 0xa001;
pub const STA_PLL: i32 = 0x1;
pub const STA_UNSYNC: i32 = 0x40;
pub const STA_NANO: i32 = 0x2000;
pub const TIME_OK: u64 = 0;
pub const TIME_ERROR: u64 = 5;

/// `struct timex`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Timex {
    pub modes: u32,
    pub offset: i64,
    pub freq: i64,
    pub maxerror: i64,
    pub esterror: i64,
    pub status: i32,
    pub constant: i64,
    pub precision: i64,
    pub tolerance: i64,
    pub time: [i64; 2],
    pub tick: i64,
    pub pps: [i64; 8],
    pub tai: i32,
    pad: [i32; 11],
}

const _: () = assert!(size_of::<Timex>() == 208);

/// Makes a request and returns the state after it, and what the call said.
pub fn adjust(modes: u32, change: impl FnOnce(&mut Timex)) -> Result<(Timex, u64), i32> {
    let mut timex = Timex {
        modes,
        ..Timex::default()
    };
    change(&mut timex);
    let stands = call(Sys::adjtimex, [&raw mut timex as u64])?;
    Ok((timex, stands))
}

pub fn adjusted(modes: u32, change: impl FnOnce(&mut Timex)) -> (Timex, u64) {
    must(adjust(modes, change), "adjtimex")
}
