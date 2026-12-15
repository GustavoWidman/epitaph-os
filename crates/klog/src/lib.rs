//! The kernel's log without a kernel: the last messages, each with a number,
//! a level and the time it came, in a ring of bytes. Readers copy one at a
//! time out of it and say where they go on.

#![no_std]

mod limit;
mod record;
mod ring;

pub use self::limit::RateLimit;
pub use self::record::{Level, Priority, Record, TEXT_MAX};
pub use self::ring::{Cursor, Ring};
