//! `nfs_lost_locks` with Epitaph's server on the machine beside, which restarts
//! and forgets clients.

// The program with all tests has that one, too.
#[allow(clippy::duplicate_mod)]
#[path = "nfs_lost_locks.rs"]
mod same;

fn main() {
    same::main();
}
