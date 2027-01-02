//! One program for all of these tests, which takes less time to build than one
//! for each file. `cargo xtask lint` checks that the list below has every file.

mod common;
mod record;

mod acl;
mod ahead;
mod asking;
mod automount;
mod changes;
mod counted;
mod depth;
mod directories;
mod fanotify;
mod file_times;
mod files;
mod gate;
mod handles;
mod histories;
mod idmapped;
mod initramfs;
mod inotify;
mod listings;
mod lock_waiters;
mod locks;
mod lost_writes;
mod mounts;
mod names;
mod namespace;
mod page_index;
mod passing_on;
mod permissions;
mod places;
mod resolve;
mod sleepy;
mod stores;
mod stuck;
mod tmpfs_limits;
mod watchers;
mod write_errors;
