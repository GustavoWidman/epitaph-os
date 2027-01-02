//! One program for all of these tests, which takes less time to build than one
//! for each file. `cargo xtask lint` checks that the list below has every file.

mod common;
mod rw;

mod bitmaps;
mod block_maps;
mod crash;
mod failures;
mod features;
mod grow;
mod hostile;
mod journal;
mod listing;
mod log;
mod mke2fs;
mod names;
mod orphans;
mod read;
mod removed_names;
mod rest;
mod resume;
mod runs;
mod shift;
mod split;
mod state;
mod steps;
mod together;
mod trim;
mod write;
