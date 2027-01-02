//! One program for all of these tests, which takes less time to build than one
//! for each file. `cargo xtask lint` checks that the list below has every file.

mod common;

mod connections;
mod grace;
mod locks;
mod mountd;
mod onward;
mod serve;
mod state;
