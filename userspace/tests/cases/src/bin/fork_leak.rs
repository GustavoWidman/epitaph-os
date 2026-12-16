//! Starting a program and reaping it gives back every page the kernel took
//! for it. The free memory `sysinfo` reports must not fall by more than the
//! threshold across 250 rounds of `/bin/true`, measured after a warm-up that
//! fills caches. Leaking one 4 KiB page per round loses 1000 KiB, and one
//! 32 KiB kernel stack per round 7.8 MiB. The same goes for 3000 threads
//! that only start and end, which at 512 bytes each lose 1500 KiB. Free
//! memory on Linux moves by a few hundred KiB either way over the same
//! rounds, and once in a while by more, so only a loss that comes back every
//! time is a leak. The rounds fit the runner's 10 s limit under emulation.
//!
//! The test and the programs it starts stay on CPU 0, so the pages they free
//! pass through the caches of one CPU, which the warm-up fills. Spread over
//! four CPUs, free memory on Linux falls by 2.5-3 MiB, held in the caches
//! of CPUs the warm-up did not reach. A kernel that cannot pin runs the
//! rounds where it likes. Some frees land after the child is reaped, later
//! on a busy host, so a loss over the threshold gets a second to come back.

use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use cases::fail;

const WARM_UP: usize = 100;
const ROUNDS: usize = 250;
const THREADS: usize = 3000;
const THRESHOLD_KIB: i64 = 768;
const SETTLE: Duration = Duration::from_secs(1);
const TRIES: usize = 3;

/// `struct sysinfo` on 64-bit Linux.
#[repr(C)]
struct SysInfo {
    uptime: i64,
    loads: [u64; 3],
    totalram: u64,
    freeram: u64,
    sharedram: u64,
    bufferram: u64,
    totalswap: u64,
    freeswap: u64,
    procs: u16,
    pad: u16,
    totalhigh: u64,
    freehigh: u64,
    mem_unit: u32,
    reserved: [u8; 4],
}

const _: () = assert!(size_of::<SysInfo>() == 112);

extern "C" {
    fn sysinfo(info: *mut SysInfo) -> i32;
    fn sched_setaffinity(pid: i32, size: usize, mask: *const u64) -> i32;
}

fn free_kib() -> i64 {
    // SAFETY: `SysInfo` is plain data, valid when zeroed.
    let mut info: SysInfo = unsafe { std::mem::zeroed() };
    // SAFETY: `info` is a valid out pointer of the kernel's layout.
    if unsafe { sysinfo(&mut info) } != 0 {
        fail(format!(
            "sysinfo failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    (info.freeram * u64::from(info.mem_unit.max(1)) / 1024) as i64
}

fn run_program() {
    match Command::new("/bin/true").status() {
        Ok(status) if status.success() => {}
        Ok(status) => fail(format!("/bin/true ended with {status}")),
        Err(err) => fail(format!("cannot run /bin/true: {err}")),
    }
}

fn run_thread() {
    if thread::spawn(|| {}).join().is_err() {
        fail("a thread panicked");
    }
}

/// Runs `round` `count` times, which must not use memory up. A leak does so
/// every time, and what else the kernel takes memory for does not.
fn keeps(name: &str, count: usize, round: fn()) {
    for _ in 0..WARM_UP {
        round();
    }
    let mut losses = Vec::new();
    while losses.len() < TRIES {
        let lost = loses(count, round);
        if lost <= THRESHOLD_KIB {
            return;
        }
        losses.push(lost);
    }
    fail(format!(
        "{count} {name} lost {losses:?} KiB, each more than {THRESHOLD_KIB}"
    ));
}

/// The free memory in KiB that is gone after `count` times `round`.
fn loses(count: usize, round: fn()) -> i64 {
    let before = free_kib();
    for _ in 0..count {
        round();
    }
    // Some frees finish after the end of who they are for was seen, later
    // on a busy host: give them `SETTLE`. Leaked pages never come back.
    let settle = Instant::now();
    let mut lost = before - free_kib();
    while lost > THRESHOLD_KIB && settle.elapsed() < SETTLE {
        thread::sleep(Duration::from_millis(20));
        lost = before - free_kib();
    }
    println!(
        "free memory before={before} KiB, lost={lost} KiB after {} ms",
        settle.elapsed().as_millis()
    );
    lost
}

fn main() {
    // SAFETY: the mask is one valid word. Children inherit it.
    unsafe { sched_setaffinity(0, size_of::<u64>(), &1) };
    keeps("rounds of /bin/true", ROUNDS, run_program);
    keeps("threads", THREADS, run_thread);
}
