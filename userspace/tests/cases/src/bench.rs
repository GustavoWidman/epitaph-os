//! What the timing programs share: where a result goes and how one is worked
//! out.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::time::{Duration, Instant};

use crate::identity::{must, USER};
use crate::raw::{call, Sys};
use crate::sys;

/// Prints `bench <name> <value> <unit>` to /dev/console, or to stderr where
/// there is none.
pub fn report() -> impl FnMut(&str, f64, &str) {
    let mut out: Box<dyn Write> = match OpenOptions::new().write(true).open("/dev/console") {
        Ok(console) => Box::new(console),
        Err(_) => Box::new(io::stderr()),
    };
    move |name: &str, value: f64, unit: &str| {
        let _ = writeln!(out, "bench {name} {value:.1} {unit}");
    }
}

/// Microseconds per call of `round`, over `rounds` of them.
pub fn micros_per(rounds: u32, mut round: impl FnMut()) -> f64 {
    let start = Instant::now();
    for _ in 0..rounds {
        round();
    }
    start.elapsed().as_secs_f64() * 1e6 / f64::from(rounds)
}

/// [`micros_per`], the least of four, for the round nothing disturbed.
pub fn least_micros_per(rounds: u32, mut round: impl FnMut()) -> f64 {
    const TIMES: usize = 4;
    (0..TIMES)
        .map(|_| micros_per(rounds, &mut round))
        .fold(f64::INFINITY, f64::min)
}

pub fn mib_per_second(bytes: usize, elapsed: Duration) -> f64 {
    bytes as f64 / (1 << 20) as f64 / elapsed.as_secs_f64()
}

/// Times the way to a file eight directories below a new one in `dir`, for
/// the owner of them all and for somebody else: `stat` as `walk` and
/// `walk_of_others`, opening and closing it as `open` and `open_of_others`,
/// each after `prefix`. With more than one CPU [`together`] times them at once.
pub fn walks(dir: &str, prefix: &str, report: &mut impl FnMut(&str, f64, &str)) {
    const WALKS: u32 = 5000;
    let top = format!("{dir}/walks");
    let path = format!("{top}/1/2/3/4/5/6/7/8");
    must(fs::create_dir_all(&path), &path);
    let path = format!("{path}/file");
    must(fs::write(&path, "data"), &path);
    for (whose, uid) in [("", 0), ("_of_others", u64::from(USER))] {
        must(call(Sys::setfsuid, [uid]), "setfsuid");
        let walk = least_micros_per(WALKS, || {
            must(fs::metadata(&path), &path);
        });
        let open = least_micros_per(WALKS, || drop(must(File::open(&path), &path)));
        must(call(Sys::setfsuid, [0]), "setfsuid");
        report(&format!("{prefix}walk{whose}"), walk * 1e3, "ns");
        report(&format!("{prefix}open{whose}"), open * 1e3, "ns");
    }
    together(&path, prefix, report);
    must(fs::remove_dir_all(&top), &top);
}

/// Times [`walks`] on up to four CPUs at once, each to a file of its own
/// next to `path`: by the threads of a process, and by a process each.
fn together(path: &str, prefix: &str, report: &mut impl FnMut(&str, f64, &str)) {
    let cpus = std::thread::available_parallelism().map_or(1, |cpus| cpus.get().min(4));
    if cpus == 1 {
        return;
    }
    let own: Vec<String> = (0..cpus).map(|of| format!("{path}{of}")).collect();
    for path in &own {
        must(fs::write(path, "data"), path);
    }
    let stat = |of: usize| {
        let path = &own[of];
        move || {
            must(fs::metadata(path), path);
        }
    };
    let open = |of: usize| {
        let path = &own[of];
        move || drop(must(File::open(path), path))
    };
    let mut report = |name: &str, nanos: f64| report(&format!("{prefix}{name}"), nanos, "ns");
    report("walk_threads", by_threads(cpus, stat));
    report("open_threads", by_threads(cpus, open));
    report("walk_processes", by_processes(cpus, stat));
    report("open_processes", by_processes(cpus, open));
}

/// Nanoseconds that one of `count` threads takes for a round of its own,
/// which `make` gives it for its number, while the others do theirs.
pub fn by_threads<R: FnMut()>(count: usize, make: impl Fn(usize) -> R + Sync) -> f64 {
    let make = &make;
    std::thread::scope(|scope| {
        let threads: Vec<_> = (0..count)
            .map(|of| scope.spawn(move || nanos_for_a_while(make(of))))
            .collect();
        let each = threads
            .into_iter()
            .map(|thread| thread.join().expect("a thread that ends"));
        each.sum::<f64>() / count as f64
    })
}

/// [`by_threads`], with a process each.
pub fn by_processes<R: FnMut()>(count: usize, make: impl Fn(usize) -> R) -> f64 {
    let (mut from, to) = must(io::pipe(), "pipe");
    let children: Vec<_> = (0..count)
        .map(|of| {
            sys::spawn(|| {
                let nanos = nanos_for_a_while(make(of));
                i32::from((&to).write_all(&nanos.to_le_bytes()).is_err())
            })
        })
        .collect();
    let mut sum = 0.0;
    for child in children {
        let mut nanos = [0; 8];
        must(from.read_exact(&mut nanos), "read");
        sum += f64::from_le_bytes(nanos);
        sys::wait(child);
    }
    sum / count as f64
}

/// Nanoseconds per `round`, over and over for long enough that whoever
/// starts at about the same time does so next to it.
pub fn nanos_for_a_while(mut round: impl FnMut()) -> f64 {
    const WHILE: Duration = Duration::from_millis(60);
    let (start, mut rounds) = (Instant::now(), 0_u32);
    loop {
        for _ in 0..100 {
            round();
        }
        rounds += 100;
        let elapsed = start.elapsed();
        if elapsed > WHILE {
            return elapsed.as_secs_f64() * 1e9 / f64::from(rounds);
        }
    }
}
