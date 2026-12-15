//! systemd's unit files and what a service manager does with them, without
//! any I/O.

pub mod calendar;
pub mod config;
pub mod defaults;
pub mod file;
pub mod generate;
pub mod load;
pub mod manager;
pub mod mount;
pub mod name;
pub mod seccomp;
pub mod specifier;
pub mod value;
pub mod words;
