//! What the timing programs share: where a result goes and how one is worked
//! out.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::time::{Duration, Instant};

use crate::identity::{must, USER};
use crate::raw::{call, Sys};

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
/// each after `prefix`.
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
    must(fs::remove_dir_all(&top), &top);
}
