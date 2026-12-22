//! Real-time clocks, as `linux/rtc.h` has them.

use crate::pod::pod;

pub const RD_TIME: u32 = 0x8024_7009;
pub const SET_TIME: u32 = 0x4024_700a;
/// To be told of an alarm, and of every second.
pub const AIE_ON: u32 = 0x7001;
pub const AIE_OFF: u32 = 0x7002;
pub const UIE_ON: u32 = 0x7003;
pub const UIE_OFF: u32 = 0x7004;
pub const ALM_SET: u32 = 0x4024_7007;
pub const ALM_READ: u32 = 0x8024_7008;
pub const WKALM_SET: u32 = 0x4028_700f;
pub const WKALM_RD: u32 = 0x8028_7010;

pod! {
    /// `struct rtc_time`: a month counts from 0 and a year from 1900.
    pub struct RtcTime {
        pub sec: i32,
        pub min: i32,
        pub hour: i32,
        pub mday: i32,
        pub mon: i32,
        pub year: i32,
        /// From Sunday, and from the first of January. Nobody has to set
        /// these or the next.
        pub wday: i32,
        pub yday: i32,
        /// Whether it is summer time, or less than zero if nobody knows.
        pub isdst: i32,
    }
    size = 36;
}
