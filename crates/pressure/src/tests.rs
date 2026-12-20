extern crate std;

use std::{sync::Arc, thread, vec::Vec};

use super::*;

const MS: u64 = 1_000_000;

fn held(cpu: &Cpu) -> States {
    cpu.read(0).states
}

#[test]
fn a_runnable_task_alone_is_full_cpu_pressure_until_it_runs() {
    let cpu = Cpu::new();
    let held = cpu.change(Flags::NONE, Flags::RUNNING, 0, true, false);
    assert!(held.contains(State::CpuSome));
    assert!(held.contains(State::CpuFull));
    assert!(held.contains(State::NonIdle));
    let held = cpu.change(Flags::NONE, Flags::ONCPU, 10, true, false);
    assert_eq!(held, States::of(State::NonIdle));
    assert!(cpu.runs());
}

#[test]
fn a_second_runnable_task_is_some_cpu_pressure() {
    let cpu = Cpu::new();
    cpu.change(Flags::NONE, Flags::RUNNING | Flags::ONCPU, 0, true, false);
    let held = cpu.change(Flags::NONE, Flags::RUNNING, 0, true, false);
    assert!(held.contains(State::CpuSome));
    assert!(!held.contains(State::CpuFull));
}

#[test]
fn io_is_full_only_without_a_runnable_task() {
    let cpu = Cpu::new();
    cpu.change(Flags::NONE, Flags::IOWAIT, 0, true, false);
    assert!(held(&cpu).contains(State::IoFull));
    cpu.change(Flags::NONE, Flags::RUNNING | Flags::ONCPU, 0, true, false);
    let held = held(&cpu);
    assert!(held.contains(State::IoSome));
    assert!(!held.contains(State::IoFull));
}

#[test]
fn memory_is_full_while_every_runnable_task_is_stalled() {
    let cpu = Cpu::new();
    let stalled = Flags::RUNNING | Flags::MEMSTALL | Flags::MEMSTALL_RUNNING;
    cpu.change(Flags::NONE, stalled | Flags::ONCPU, 0, true, true);
    assert!(held(&cpu).contains(State::MemFull));
    cpu.change(Flags::NONE, Flags::RUNNING, 0, true, true);
    // The one that runs reclaims: nothing gets done whatever waits.
    assert!(held(&cpu).contains(State::MemFull));
    cpu.change(Flags::NONE, Flags::NONE, 0, true, false);
    let held = held(&cpu);
    assert!(held.contains(State::MemSome));
    assert!(!held.contains(State::MemFull));
}

#[test]
fn time_goes_to_the_states_that_held() {
    let cpu = Cpu::new();
    cpu.change(Flags::NONE, Flags::RUNNING | Flags::ONCPU, 0, true, false);
    cpu.change(Flags::NONE, Flags::RUNNING, 10 * MS, true, false);
    cpu.change(Flags::RUNNING, Flags::NONE, 25 * MS, true, false);
    cpu.change(
        Flags::RUNNING | Flags::ONCPU,
        Flags::NONE,
        40 * MS,
        true,
        false,
    );
    let reading = cpu.read(100 * MS);
    assert_eq!(reading.time(State::CpuSome), 15 * MS);
    assert_eq!(reading.time(State::CpuFull), 0);
    assert_eq!(reading.time(State::NonIdle), 40 * MS);
    assert_eq!(reading.states, States::NONE);
}

#[test]
fn a_reading_counts_the_states_that_hold_up_to_it() {
    let cpu = Cpu::new();
    cpu.change(Flags::NONE, Flags::IOWAIT, 5 * MS, true, false);
    let reading = cpu.read(12 * MS);
    assert_eq!(reading.time(State::IoSome), 7 * MS);
    assert_eq!(reading.time(State::IoFull), 7 * MS);
    assert_eq!(reading.tasks, [1, 0, 0, 0]);
}

#[test]
fn a_group_that_keeps_no_time_still_counts_its_tasks() {
    let cpu = Cpu::new();
    cpu.change(Flags::NONE, Flags::RUNNING, 0, true, false);
    assert_eq!(
        cpu.change(Flags::NONE, Flags::RUNNING, 10 * MS, false, false),
        States::NONE
    );
    assert_eq!(cpu.read(50 * MS).time(State::CpuFull), 10 * MS);
    let held = cpu.change(Flags::NONE, Flags::ONCPU, 60 * MS, true, false);
    assert!(held.contains(State::CpuSome));
    assert_eq!(cpu.read(70 * MS).time(State::CpuSome), 20 * MS);
}

#[test]
fn a_watch_tells_once_until_rearmed() {
    let watch = Watch::new();
    let some = States::of(State::MemSome);
    assert!(!watch.tells(some));
    watch.set(some);
    assert!(!watch.tells(States::of(State::CpuSome)));
    assert!(watch.tells(some));
    assert!(!watch.tells(some));
    watch.rearm();
    assert!(watch.tells(some | States::of(State::NonIdle)));
}

#[test]
fn a_reader_never_sees_a_change_half_made() {
    let pair = Arc::new((Seq::new(), Cpu::new()));
    let writer = {
        let pair = pair.clone();
        thread::spawn(move || {
            let (seq, cpu) = &*pair;
            for step in 0..20_000u64 {
                let now = step * 2;
                seq.write(|| cpu.change(Flags::NONE, Flags::RUNNING, now, true, false));
                seq.write(|| cpu.change(Flags::RUNNING, Flags::NONE, now + 1, true, false));
            }
        })
    };
    let mut seen = Vec::new();
    while !writer.is_finished() {
        let (seq, cpu) = &*pair;
        let reading = seq.read(|| cpu.read(u64::MAX / 2));
        seen.push(reading);
    }
    writer.join().unwrap();
    for reading in seen {
        // One task at most is runnable, and it is in every state its count
        // says it is in.
        assert!(reading.tasks[2] <= 1);
        assert_eq!(
            reading.states.contains(State::CpuFull),
            reading.tasks[2] == 1
        );
    }
}
