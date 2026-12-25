//! The arithmetic of clocks and timers, in nanoseconds and without a
//! kernel: what a timer has left and how often it ran out unheard, how
//! `adjtimex` steers the clock, and how times that step stay in order.

#![no_std]

mod floor;
mod steering;
mod timer;

pub use self::{
    floor::Floor,
    steering::{Steering, FRACTION},
    timer::{Phase, Timer},
};
