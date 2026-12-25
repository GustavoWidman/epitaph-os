//! The arithmetic of clocks and timers, in nanoseconds and without a
//! kernel: what a timer has left and how often it ran out unheard, and how
//! `adjtimex` steers the clock.

#![no_std]

mod steering;
mod timer;

pub use self::{
    steering::{Steering, FRACTION},
    timer::{Phase, Timer},
};
