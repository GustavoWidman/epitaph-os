//! What the kernel knows of its programs, in the form that the next one reads.

use handover::{
    parts::{Clock, Machine},
    Bytes, Record,
};

use super::pid;
use crate::{namespace::UtsNs, random, time};

/// The record of a machine without a program, whose names are in `uts`.
pub fn record(uts: &UtsNs) -> Record {
    Record {
        machine: machine(uts),
        clock: clock(),
        objects: Default::default(),
        spaces: Default::default(),
        runs: Default::default(),
        terminals: Default::default(),
        files: Default::default(),
        credentials: Default::default(),
        processes: Default::default(),
        threads: Default::default(),
        x86_registers: Default::default(),
        aarch64_registers: Default::default(),
    }
}

fn machine(uts: &UtsNs) -> Machine {
    Machine {
        next_pid: pid::last() + 1,
        boot_id: random::boot_id(),
        host_name: Bytes(uts.host.get()),
        domain_name: Bytes(uts.domain.get()),
        random_generation: random::generation(),
    }
}

fn clock() -> Clock {
    let time::Params {
        base_ticks,
        base_nanos,
        nanos_per_tick,
        wall_offset,
    } = time::params();
    let (boot_ticks, boot_nanos_per_tick) = time::raw_params();
    Clock {
        base_ticks,
        base_nanos,
        nanos_per_tick,
        wall_offset,
        boot_ticks,
        boot_nanos_per_tick,
    }
}
