//! What random bytes cost: `getrandom` by the system call and through the
//! vDSO, in nanoseconds a request, and `/dev/urandom` in MiB/s. Each prints
//! one line `bench <name> <value> <unit>` to /dev/console, where it lands in
//! the boot's log on any kernel. The numbers are not judged: the test passes
//! whenever it runs to the end.

use std::fs::File;
use std::io::Read;
use std::time::Instant;

use cases::bench::{self, least_micros_per, mib_per_second};
use cases::fail;
use cases::raw::{call, Sys};
use cases::vgetrandom::Vgetrandom;

const CALLS: u32 = 5000;
/// The vDSO's take less time each, so it takes more to see it.
const VDSO_CALLS: u32 = 100_000;
/// The most bytes one timing makes, as an emulated machine makes few a second.
const BYTES: u32 = 4 << 20;
const CHUNK: usize = 1 << 20;
const CHUNKS: usize = 8;

fn main() {
    let mut report = bench::report();
    let vdso = Vgetrandom::find();
    for len in [16, 32, 256, 4096] {
        let most = BYTES / len as u32;
        let mut bytes = [0u8; 4096];
        let bytes = &mut bytes[..len];
        let nanos = least_micros_per(CALLS.min(most), || {
            let _ = call(Sys::getrandom, [bytes.as_mut_ptr() as u64, len as u64, 0]);
        }) * 1e3;
        report(&format!("getrandom_{len}"), nanos, "ns");
        let Some(vdso) = &vdso else {
            continue;
        };
        let mut state = vdso.state();
        let nanos = least_micros_per(VDSO_CALLS.min(most), || {
            vdso.fill(bytes, 0, &mut state);
        }) * 1e3;
        report(&format!("getrandom_vdso_{len}"), nanos, "ns");
    }
    report("urandom_read", urandom(), "MiB/s");
}

/// The best of a few reads of a mebibyte.
fn urandom() -> f64 {
    let mut file = File::open("/dev/urandom").unwrap_or_else(|err| fail(format!("{err}")));
    let mut chunk = vec![1; CHUNK];
    (0..CHUNKS)
        .map(|_| {
            let start = Instant::now();
            let read = file.read_exact(&mut chunk);
            read.unwrap_or_else(|err| fail(format!("/dev/urandom: {err}")));
            mib_per_second(CHUNK, start.elapsed())
        })
        .fold(0.0, f64::max)
}
