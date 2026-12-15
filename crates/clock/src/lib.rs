//! The arithmetic of clocks and timers, in nanoseconds and without a
//! kernel: what a timer has left, and how often it ran out unheard.

#![no_std]

mod timer;

pub use self::timer::Timer;
