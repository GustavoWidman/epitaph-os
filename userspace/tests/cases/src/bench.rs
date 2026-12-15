//! What the timing programs share: where a result goes and how one is worked
//! out.

use std::fs::OpenOptions;
use std::io::{self, Write};
use std::time::{Duration, Instant};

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

pub fn mib_per_second(bytes: usize, elapsed: Duration) -> f64 {
    bytes as f64 / (1 << 20) as f64 / elapsed.as_secs_f64()
}
