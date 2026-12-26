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
    assert!(watch.told());
    watch.rearm();
    assert!(!watch.told());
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

fn stalled(busy: u64, stalled: u64) -> Reading {
    let mut reading = Reading::default();
    reading.times[State::NonIdle as usize] = busy;
    reading.times[State::CpuSome as usize] = stalled;
    reading
}

#[test]
fn each_busy_cpu_weighs_once() {
    let mut total = Totals::new(3);
    total.collect(|cpu| match cpu {
        0 => stalled(800 * MS, 300 * MS),
        1 => stalled(400 * MS, 120 * MS),
        _ => Reading::default(),
    });
    assert_eq!(total.time(State::CpuSome), 240 * MS);
    total.collect(|cpu| match cpu {
        0 => stalled(800 * MS, 300 * MS),
        1 => stalled(800 * MS, 400 * MS),
        _ => Reading::default(),
    });
    assert_eq!(total.time(State::CpuSome), 520 * MS);
}

#[test]
fn time_read_past_what_a_cpu_records_counts_once() {
    // The reader saw a stall go on until its own clock, and the CPU ended
    // it by an earlier one.
    let mut total = Totals::new(1);
    total.collect(|_| stalled(100 * MS, 50 * MS));
    total.collect(|_| stalled(200 * MS, 40 * MS));
    assert_eq!(total.time(State::CpuSome), 50 * MS);
    total.collect(|_| stalled(300 * MS, 90 * MS));
    assert_eq!(total.time(State::CpuSome), 90 * MS);
}

#[test]
fn averaging_clock_does_not_count_itself() {
    let cpu = Cpu::new();
    cpu.change(Flags::NONE, Flags::RUNNING | Flags::ONCPU, 0, true, false);
    assert!(!cpu.read(0).busy(true));
    assert!(cpu.read(0).busy(false));
    cpu.change(Flags::NONE, Flags::IOWAIT, 0, true, false);
    assert!(cpu.read(0).busy(true));
}

#[test]
fn linux_averages_and_reads_between_ticks() {
    let mut avg = Averages::new(1, 0);
    avg.update(100 * MS, |_| stalled(100 * MS, 100 * MS));
    assert_eq!(
        std::format!("{}", avg.line(State::CpuSome)),
        "avg10=0.00 avg60=0.00 avg300=0.00 total=100000"
    );
    for i in 1..=5 {
        avg.update(i * PERIOD, |_| stalled(i * PERIOD, i * PERIOD));
    }
    assert_eq!(
        std::format!("{}", avg.line(State::CpuSome)),
        std::format!(
            "avg10=63.18 avg60=15.32 avg300=3.37 total={}",
            5 * PERIOD / 1000
        )
    );
}

#[test]
fn delayed_clock_decays_zeroes_and_carries_excess() {
    let mut avg = Averages::new(1, 0);
    avg.update(PERIOD, |_| stalled(PERIOD, PERIOD));
    avg.update(4 * PERIOD, |_| stalled(PERIOD, PERIOD));
    assert_eq!(
        std::format!("{}", avg.line(State::CpuSome)),
        std::format!("avg10=9.94 avg60=2.95 avg300=0.66 total={}", PERIOD / 1000)
    );
    let mut avg = Averages::new(1, 0);
    avg.update(PERIOD, |_| stalled(2 * PERIOD, 2 * PERIOD));
    avg.update(2 * PERIOD, |_| stalled(2 * PERIOD, 2 * PERIOD));
    let mut regular = Averages::new(1, 0);
    for i in 1..=2 {
        regular.update(i * PERIOD, |_| stalled(i * PERIOD, i * PERIOD));
    }
    assert_eq!(
        std::format!("{}", avg.line(State::CpuSome)),
        std::format!("{}", regular.line(State::CpuSome))
    );
}

#[test]
fn pressure_trigger_limits_and_rate() {
    let parse = |data: &[u8], privileged| Threshold::parse(Resource::Memory, data, privileged);
    for data in [
        "some 0 500000",
        "full 500001 500000",
        "some 1 0",
        "full 1 10000001",
        "other 1 500000",
    ] {
        assert!(parse(data.as_bytes(), true).is_none());
    }
    assert!(parse(b"some 1 500000", false).is_none());
    assert!(parse(b"some 1 499999", true).is_some());
    assert_eq!(parse(b"some 1 1", true).unwrap().interval(), 100);
    assert!(parse(b"some 1 1", false).is_none());
    assert!(parse(b"some 1 10000000\0", false).is_some());
    let limit = parse(b"full 100000 500000\n", true).unwrap();
    assert_eq!(limit.state, State::MemFull);
    let mut t = Trigger::new(limit, 0, 0);
    assert!(!t.update(50 * MS, 50 * MS));
    assert!(t.update(100 * MS, 100 * MS));
    assert!(!t.update(300 * MS, 200 * MS));
    assert_eq!(t.pending(), Some(600 * MS));
    assert!(t.update(600 * MS, 200 * MS));
    assert!(!t.update(1200 * MS, 200 * MS));
}

#[test]
fn rolling_window_counts_the_remaining_fraction_of_previous_stalls() {
    let limit = Threshold::parse(Resource::Cpu, b"some 100000 500000", true).unwrap();
    let mut t = Trigger::new(limit, 0, 0);
    assert!(!t.update(510 * MS, 80 * MS));
    // The new 40 ms plus 80% of the previous 80 ms crosses 100 ms.
    assert!(t.update(610 * MS, 120 * MS));
}

#[test]
fn resuming_skips_stalls_in_the_disabled_interval() {
    let mut avg = Averages::new(1, 0);
    avg.update(PERIOD, |_| stalled(PERIOD, PERIOD));
    avg.resume(|_| stalled(2 * PERIOD, 2 * PERIOD));
    avg.update(3 * PERIOD, |_| stalled(3 * PERIOD, 3 * PERIOD));
    assert_eq!(avg.time(State::CpuSome), 2 * PERIOD);
}

#[test]
fn quiet_windows_expire_stalls_without_polling() {
    let limit = Threshold::parse(Resource::Io, b"some 100000 500000", true).unwrap();
    let mut t = Trigger::new(limit, 0, 0);
    assert!(!t.update(80 * MS, 80 * MS));
    assert!(!t.update(2000 * MS, 120 * MS));
    assert!(t.update(2060 * MS, 180 * MS));
}

#[test]
fn averages_and_triggers_go_on_under_another_kernel() {
    let limit = Threshold::parse(Resource::Cpu, b"some 400000 2000000", false).unwrap();
    // Each period loses a third of itself but for one, in which nobody runs.
    let lost = |period: u64| (period - u64::from(period > 4)) * PERIOD / 3;
    let mut old = Averages::new(1, 0);
    let mut trigger = Trigger::new(limit, 0, 0);
    let mut told = std::vec![];
    for period in 1..=4 {
        let at = period * PERIOD;
        old.update(at, |_| stalled(at, lost(period)));
        told.push(trigger.update(at, old.time(State::CpuSome)));
    }
    let kept = old.kept();
    // By then the CPUs of the next kernel lost some for themselves.
    let own = |period: u64| {
        let since = lost(period) - lost(5);
        stalled(PERIOD + since, PERIOD / 2 + since)
    };
    let mut new = Averages::new(2, 5 * PERIOD);
    new.update(5 * PERIOD, |_| own(5));
    new.go_on(kept, |_| own(5));
    assert_eq!(new.kept(), kept);
    let mut again = trigger;
    for period in 5..=9 {
        let at = period * PERIOD;
        old.update(at, |_| stalled(4 * PERIOD + lost(period), lost(period)));
        new.update(at, |cpu| match cpu {
            0 => own(period),
            _ => own(5),
        });
        assert_eq!(
            std::format!("{}", new.line(State::CpuSome)),
            std::format!("{}", old.line(State::CpuSome)),
            "{period}"
        );
        let value = old.time(State::CpuSome);
        told.push(trigger.update(at, value));
        let time = new.time(State::CpuSome);
        assert_eq!(again.update(at, time), *told.last().unwrap());
        assert_eq!(again, trigger);
    }
    assert!(told.contains(&true) && told.contains(&false), "{told:?}");
}
