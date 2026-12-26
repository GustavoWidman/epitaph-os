//! Records for tests of what another kernel goes on with.

use handover::parts::{Clock, Machine, Steering};
use handover::{Bytes, Record};

/// One of a machine without files and programs.
pub fn empty_record() -> Record {
    let nothing = || Bytes(Vec::new());
    let machine = Machine {
        next_pid: 1,
        boot_id: [0; 16],
        host_name: nothing(),
        domain_name: nothing(),
        random_generation: 0,
        next_inode: 1,
        next_namespace: 1,
        translator: 0,
        next_eventfd: 0,
        next_serial: 1,
        last_session: 0,
    };
    let clock = Clock {
        base_ticks: 0,
        base_nanos: 0,
        nanos_per_tick: 1,
        wall_offset: 0,
        boot_ticks: 0,
        boot_nanos_per_tick: 1,
        steering: Steering {
            status: 0,
            state: 0,
            leap: 0,
            offset: 0,
            piece: 0,
            adjustment: 0,
            adjustment_piece: 0,
            frequency: 0,
            constant: 0,
            tick: 0,
            max_error: 0,
            estimated_error: 0,
            reference: 0,
            tai: 0,
            last: 0,
            second: 0,
        },
    };
    Record::of_machine(machine, clock)
}
