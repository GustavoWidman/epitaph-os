//! One program for all of these tests. The manager is generic over where it
//! reads its units, so each program that runs one compiles all of it.
//!
//! A new file of tests goes beside this one and into the list below, which
//! `cargo xtask lint` checks.

mod common;

mod automounts;
mod bound;
mod bus;
mod bus_random;
mod clean;
mod command_line;
mod devices;
mod emergency;
mod entries;
mod freeze;
mod generators;
mod grammar;
mod install;
mod kill;
mod lines;
mod loading;
mod native_oneshot;
mod networks;
mod notifications;
mod queue_signal;
mod resources;
mod root;
mod sandbox;
mod seccomp;
mod services;
mod settled;
mod swaps;
mod system_bus;
mod system_conf;
mod systemctl;
mod tools;
mod transactions;
mod triggers;
mod turnover;
mod udev;
mod varlink;
mod virtualization;
mod zones;
