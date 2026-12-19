//! A writer for new, keyed, compact systemd journal files.

pub mod format;
pub mod hash;

#[cfg(target_os = "linux")]
mod disk;
#[cfg(target_os = "linux")]
pub use disk::{FileOptions, Mapping};

mod writer;
pub use writer::{Storage, WriteError, Writer};

#[cfg(target_os = "linux")]
pub mod directory;
pub mod history;

pub mod access;
pub mod config;
pub mod handoff;
#[cfg(target_os = "linux")]
mod permissions;
pub mod policy;
#[cfg(target_os = "linux")]
pub mod store;
#[cfg(target_os = "linux")]
pub mod vacuum;

/// Only the crash fixture builds the manager with these one-shot cut points.
#[cfg(all(target_os = "linux", feature = "crash-test"))]
fn crash_point(name: &str) {
    if std::fs::remove_file(format!("/run/systemd/journal/cut-{name}")).is_ok() {
        // SAFETY: signal the calling process, without running cleanup handlers.
        unsafe { libc::raise(libc::SIGKILL) };
    }
}
