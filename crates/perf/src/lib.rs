//! What the events of `perf_event_open` are apart from the kernel that counts
//! them: what a program asks for and whether it may, what a CPU counted, and
//! what a program reads of that.

#![no_std]

extern crate alloc;

mod attr;
mod pace;
mod read;
pub mod record;
mod rights;
mod ring;
mod share;
mod software;
mod tally;

pub use attr::{Attr, Clock, Flags, Size, Wakeup, SOFTWARE};
pub use pace::Pace;
pub use read::{Format, Value};
pub use rights::{Level, Wants};
pub use ring::{Ring, Room};
pub use share::Share;
pub use software::{Occurs, Software};
pub use tally::{Reading, Tally};
