//! Threads on different CPUs run at once: N compute-bound threads, N the
//! usable CPUs up to 4, finish in clearly less wall time than the same
//! threads all kept on one CPU. Both runs start the same threads and differ
//! only in their affinity, so the comparison measures where the kernel puts
//! them and not the cost of starting threads. Skips with fewer than 2 CPUs.
//!
//! Each CPU past the first must add a sixth of a CPU's work: a speedup of
//! 1.5 for 4 threads, 1.17 for 2. A busy host can stall a vCPU, so the test
//! gets `ATTEMPTS` tries. Linux on 4 CPUs under QEMU TCG on a 12-core host,
//! each try 4 threads of 40 ms of work: speedups of 3.7-4.7 over 30 tries
//! on an idle host, 2.8-3.9 over 18 with every host core busy, and 2.1-8.8
//! over 12 with three busy loops per host core. Kept on one CPU the threads
//! take 185-240 ms, not 160, from switching between them.
//!
//! On a shared host, such as a CI runner with fewer cores than the boots it
//! runs at once have vCPUs, no host core is free to run a second vCPU, and
//! Linux shows no speedup either: there a miss skips with the numbers.

use std::time::Duration;

use cases::{cpu, fail, shared_host, skip};

const MAX_THREADS: usize = 4;
/// The work of one thread.
const WORK: Duration = Duration::from_millis(40);
const ATTEMPTS: usize = 3;

fn main() {
    let cpus = cpu::need(2);
    let threads = cpus.len().min(MAX_THREADS);
    let iterations = cpu::calibrate(WORK);
    let all = cpu::mask_of(&cpus);
    let one = cpu::mask_of(&cpus[..1]);
    let min_speedup = 1.0 + (threads - 1) as f64 / 6.0;
    let mut speedups = Vec::new();
    for _ in 0..ATTEMPTS {
        let serial = cpu::timed_spin(threads, one, iterations);
        let parallel = cpu::timed_spin(threads, all, iterations);
        let speedup = serial.as_secs_f64() / parallel.as_secs_f64();
        println!(
            "{threads} threads: one CPU {} ms, {} CPUs {} ms, speedup {speedup:.2}",
            serial.as_millis(),
            cpus.len(),
            parallel.as_millis()
        );
        speedups.push(format!("{speedup:.2}"));
        if speedup >= min_speedup {
            return;
        }
    }
    let message = format!(
        "{threads} threads spread over {} CPUs ran {} times as fast as on one, expected {min_speedup:.2}",
        cpus.len(),
        speedups.join(", ")
    );
    if shared_host() {
        skip(format!("shared host: {message}"));
    }
    fail(message);
}
