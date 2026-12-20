//! The scheduler's counts in `/proc/schedstat` and `/proc/<pid>/schedstat`:
//! their format, and the waits of two tasks that share one CPU.
use std::fs;
use std::thread::sleep;
use std::time::Duration;

use cases::cputime::compute;
use cases::{cpu, sys};

/// How much CPU time each of the two tasks takes on the shared CPU.
const WORK: Duration = Duration::from_millis(400);

fn numbers(fields: &str) -> Vec<u64> {
    fields
        .split(' ')
        .map(|field| field.parse().unwrap_or_else(|_| panic!("{fields:?}")))
        .collect()
}

/// Time on a CPU, time waiting in run queues, and runs after a wait, all
/// of the calling process's only thread.
fn own() -> [u64; 3] {
    let text = fs::read_to_string("/proc/self/schedstat").unwrap();
    let line = text.strip_suffix('\n').expect("a line");
    numbers(line).try_into().expect("three counts")
}

/// The counts of each CPU that is up, in order: nine numbers each.
fn cpus() -> Vec<(usize, Vec<u64>)> {
    let text = fs::read_to_string("/proc/schedstat").unwrap();
    let mut lines = text.lines();
    assert_eq!(lines.next(), Some("version 17"));
    let stamp = lines
        .next()
        .and_then(|line| line.strip_prefix("timestamp "));
    numbers(stamp.expect("a timestamp"));
    lines
        .filter(|line| !line.starts_with("domain"))
        .map(|line| {
            let (name, counts) = line.split_once(' ').expect("counts");
            let id = name.strip_prefix("cpu").expect("a CPU").parse().unwrap();
            let counts = numbers(counts);
            assert_eq!(counts.len(), 9, "{line}");
            (id, counts)
        })
        .collect()
}

/// Ran, waited and runs of CPU `id`: the last three counts.
fn cpu(id: usize) -> [u64; 3] {
    let (_, counts) = cpus().into_iter().find(|&(at, _)| at == id).unwrap();
    counts[6..].try_into().unwrap()
}

fn main() {
    let online = fs::read_to_string("/proc/stat")
        .unwrap()
        .lines()
        .filter(|line| line.starts_with("cpu") && !line.starts_with("cpu "))
        .count();
    assert_eq!(cpus().len(), online);
    let stamp = || {
        let text = fs::read_to_string("/proc/schedstat").unwrap();
        let line = text.lines().nth(1).unwrap().to_owned();
        numbers(line.strip_prefix("timestamp ").unwrap())[0]
    };
    let before = stamp();
    sleep(Duration::from_millis(100));
    assert!(stamp() > before, "the timestamp stands still");
    let [ran, ..] = own();
    compute(Duration::from_millis(50));
    assert!(own()[0] >= ran + 40_000_000, "{:?} after {ran}", own());

    // Two tasks on CPU 0, each wanting WORK of it: each waits about as
    // long as the other runs, in more than one turn.
    let first = cpu(0);
    let workers = [(); 2].map(|()| {
        sys::spawn(|| {
            cpu::pin(0);
            let [ran, waited, runs] = own();
            compute(WORK);
            let [ran_after, waited_after, runs_after] = own();
            let (ran, waited) = (ran_after - ran, waited_after - waited);
            let checks = [
                ran >= WORK.as_nanos() as u64 * 9 / 10,
                waited >= WORK.as_nanos() as u64 / 2,
                runs_after >= runs + 2,
            ];
            if checks.contains(&false) {
                eprintln!("ran {ran} ns, waited {waited} ns, runs {runs} -> {runs_after}");
                return 1;
            }
            0
        })
    });
    for worker in workers {
        assert_eq!(sys::exit_code(sys::wait(worker)), Some(0));
    }
    let last = cpu(0);
    let work = WORK.as_nanos() as u64;
    assert!(
        last[0] >= first[0] + 2 * work * 9 / 10
            && last[1] >= first[1] + work / 2
            && last[2] >= first[2] + 4,
        "CPU 0 from {first:?} to {last:?}"
    );
}
