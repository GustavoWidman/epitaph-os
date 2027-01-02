//! One program for all of these tests, which takes less time to build than one
//! for each file. `cargo xtask lint` checks that the list below has every file.

mod common;

mod connlimit;
mod dumps;
mod extensions;
mod frames;
mod hostile;
mod ipset;
mod large;
mod legacy;
mod matches;
mod packets;
mod queues;
mod recent;
mod record;
mod replay;
mod reverse_path;
mod segments;
mod sets;
mod translated;
mod zones;
