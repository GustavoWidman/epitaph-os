//! Mounts and names on their way to another kernel, which gives each file the
//! place that a mount or a program had it at, whether or not its name is
//! still there.

mod ahead;
mod arrive;
mod gone;
mod leave;

pub use ahead::{IsOnDisk, LookAhead, WithTree};
pub use arrive::{Arrived, Files, Mounts, Trees, NO_FILESYSTEM};
pub use gone::Gone;
pub use leave::{in_the_way, rule_in_the_way, Held, HeldFiles, Know, Known, Leaving, MADE};

use handover::Why;

use crate::Errno;

/// `ENOMEM` for the maker of a record; the few things here that fail, fail with
/// that.
fn no_memory(_: Errno) -> Why {
    Why::NoMemory
}
