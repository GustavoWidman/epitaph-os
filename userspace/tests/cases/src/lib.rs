//! Helpers shared by the test programs in `src/bin`.

use std::fmt::Display;

/// Ends the test as failed, with `message` as the last line of its output so
/// that it becomes the reason the runner reports.
pub fn fail(message: impl Display) -> ! {
    eprintln!("{message}");
    std::process::exit(1);
}
