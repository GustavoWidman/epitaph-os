//! systemd's unit files and what a service manager does with them, without
//! any I/O.

pub use manager::bus;
pub use manager::varlink;

pub mod calendar;
pub mod codec;
pub mod config;
pub mod defaults;
pub mod devices;
pub mod dynamic;
pub mod file;
pub mod generate;
pub mod install;
pub mod journal;
pub mod journalctl;
pub mod json;
pub mod load;
pub mod manager;
pub mod mount;
pub mod mount_table;
pub mod mounts;
pub mod name;
pub mod networks;
pub mod notify;
pub mod pattern;
pub mod quota;
pub mod root;
pub mod seccomp;
pub mod specifier;
pub mod systemctl;
pub mod tmpfiles;
pub mod turns;
pub mod value;
pub mod watchdog;
pub mod words;
pub mod zone;
