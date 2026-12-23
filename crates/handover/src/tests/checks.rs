use alloc::{string::ToString, vec};

use super::sample;
use crate::{parts::*, Record};

/// What the checks say of a record after `change`.
fn after(change: impl FnOnce(&mut Record)) -> alloc::string::String {
    let mut record = sample::x86();
    change(&mut record);
    match sample::check(&record) {
        Ok(()) => "fits".to_string(),
        Err(error) => error.to_string(),
    }
}

#[test]
fn the_samples_fit() {
    for record in sample::both() {
        assert_eq!(sample::check(&record), Ok(()));
    }
}

#[test]
fn numbers_name_one_object() {
    let twice = after(|record| record.spaces.push(record.spaces[0].clone()));
    assert_eq!(twice, "address space: numbers out of order");
    let none = after(|record| record.terminals[0].number = 0);
    assert_eq!(none, "terminal: numbers out of order");
}

type Damage = fn(&mut Record);

#[test]
fn what_is_named_is_there() {
    let cases: [(&str, Damage); 10] = [
        ("address space: no such object", |record| {
            record.spaces[0].mappings[0].object = 3
        }),
        ("pages: no such address space", |record| {
            record.runs.insert(
                2,
                Runs {
                    owner: Owner::Space(9),
                    runs: vec![],
                },
            )
        }),
        ("file: no such terminal", |record| {
            record.files[1].terminal = 2
        }),
        ("process: no such address space", |record| {
            record.processes[0].space = 2
        }),
        ("process: no such terminal", |record| {
            record.processes[0].terminal = 2
        }),
        ("process: no such process", |record| {
            record.processes[0].parent = 7
        }),
        ("process: no such process", |record| {
            record.processes[0].tracer = 7
        }),
        ("process: no such file", |record| {
            record.processes[0].descriptors[3].file = 3
        }),
        ("thread: no such credentials", |record| {
            record.threads[0].credentials = 2
        }),
        ("process: a process without a thread", |record| {
            record.threads[0].process = 2
        }),
    ];
    for (wanted, change) in cases {
        assert_eq!(after(change), wanted);
    }
}

#[test]
fn the_first_process_is_there() {
    let none = after(|record| record.processes.clear());
    assert_eq!(none, "record: no first process");
}

#[test]
fn mappings_do_not_meet() {
    const PLACE: &str = "address space: a mapping out of place";
    let mapping =
        |change: fn(&mut Mapping)| after(move |record| change(&mut record.spaces[0].mappings[1]));
    assert_eq!(mapping(|at| at.start -= 0x1000), PLACE);
    assert_eq!(mapping(|at| at.end = at.start), PLACE);
    assert_eq!(mapping(|at| at.end = 0x9000_0000), PLACE);
    let part = "address space: a mapping of a part of a page";
    assert_eq!(mapping(|at| at.end += 1), part);
    let far = "address space: a mapping past the end of all pages";
    assert_eq!(mapping(|at| at.first_page = u64::MAX), far);
}

#[test]
fn pages_have_a_place() {
    let run = |runs: usize, at: usize, change: fn(&mut Run)| {
        after(move |record| change(&mut record.runs[runs].runs[at]))
    };
    assert_eq!(
        run(0, 1, |run| run.page = 0x402),
        "pages: pages out of order"
    );
    assert_eq!(run(0, 1, |run| run.count = 0), "pages: pages out of order");
    // The first pages of the second part follow those of the first.
    assert_eq!(
        run(1, 0, |run| run.page = 0x501),
        "pages: pages out of order"
    );
    let outside = "pages: a page outside the mappings";
    assert_eq!(run(0, 0, |run| run.page = 0x3ff), outside);
    assert_eq!(run(0, 1, |run| run.count = 5), outside);
    let past = "pages: a page past the end of its object";
    assert_eq!(run(2, 0, |run| run.count = 4), past);
    let far = "pages: a run past the end of all pages";
    assert_eq!(run(1, 2, |run| run.page = u64::MAX), far);
    let owners = after(|record| record.runs.swap(0, 3));
    assert_eq!(owners, "pages: owners out of order");
}

#[test]
fn frames_have_one_owner() {
    let run = |runs: usize, at: usize, change: fn(&mut Run)| {
        after(move |record| change(&mut record.runs[runs].runs[at]))
    };
    let free = "pages: a frame that was not kept, or is there twice";
    assert_eq!(run(2, 0, |run| run.frame = 0x10e), free);
    assert_eq!(run(2, 0, |run| run.frame = 0x1fe), free);
    assert_eq!(run(2, 0, |run| run.frame = 0), free);
    let far = "pages: a run past the end of all pages";
    assert_eq!(run(2, 0, |run| run.frame = u64::MAX), far);
    let guard = "pages: a guard with a frame";
    assert_eq!(run(1, 1, |run| run.frame = 0x1f0), guard);
    let object = "pages: a guard in an object";
    assert_eq!(run(2, 0, |run| run.marks = RunMarks::GUARD), object);
}

#[test]
fn a_clock_goes_on() {
    let wanted = "clock: a clock that stands still";
    assert_eq!(after(|record| record.clock.nanos_per_tick = 0), wanted);
    let boot = after(|record| record.clock.boot_nanos_per_tick = 0);
    assert_eq!(boot, wanted);
}

/// The first process and two more, whose parents these are.
fn family(record: &mut Record, parents: [i32; 3]) {
    let (process, thread) = (record.processes[0].clone(), record.threads[0].clone());
    let registers = record.x86_registers[0].clone();
    record.processes.clear();
    record.threads.clear();
    record.x86_registers.clear();
    for (pid, parent) in (1..).zip(parents) {
        record.processes.push(Process {
            pid,
            parent,
            ..process.clone()
        });
        record.threads.push(Thread {
            tid: pid,
            process: pid,
            ..thread.clone()
        });
        record.x86_registers.push(X86Registers {
            thread: pid,
            ..registers.clone()
        });
    }
}

#[test]
fn parents_make_no_circle() {
    let family = |parents| after(move |record| family(record, parents));
    assert_eq!(family([0, 1, 1]), "fits");
    assert_eq!(family([0, 3, 1]), "fits");
    let circle = "process: a process above itself";
    assert_eq!(family([1, 1, 1]), circle);
    assert_eq!(family([0, 3, 2]), circle);
    assert_eq!(family([0, 1, 3]), circle);
}

#[test]
fn a_thread_has_no_number_of_another_process() {
    let second = after(|record| {
        let thread = record.threads[0].clone();
        record.threads.push(Thread { tid: 2, ..thread });
        let registers = record.x86_registers[0].clone();
        record.x86_registers.push(X86Registers {
            thread: 2,
            ..registers
        });
    });
    assert_eq!(second, "fits");
    let swapped = after(|record| {
        family(record, [0, 1, 1]);
        (record.threads[1].process, record.threads[2].process) = (3, 2);
    });
    assert_eq!(swapped, "thread: the number of another process");
}

#[test]
fn lists_of_a_process_are_in_order() {
    let handlers = "process: handlers out of order";
    let twice = |record: &mut Record| {
        let handlers = &mut record.processes[0].handlers;
        handlers.push(handlers[0].clone());
    };
    assert_eq!(after(twice), handlers);
    let none = after(|record| record.processes[0].handlers[0].signal = 65);
    assert_eq!(none, "process: a handler of no signal");
    let descriptors = after(|record| record.processes[0].descriptors.swap(0, 1));
    assert_eq!(descriptors, "process: descriptors out of order");
}

#[test]
fn a_thread_has_registers_of_one_kind() {
    let wanted = "record: not the registers of its threads";
    assert_eq!(after(|record| record.x86_registers.clear()), wanted);
    assert_eq!(after(|record| record.x86_registers[0].thread = 2), wanted);
    let both = |record: &mut Record| {
        record.aarch64_registers = sample::aarch64().aarch64_registers;
    };
    assert_eq!(after(both), wanted);
}
