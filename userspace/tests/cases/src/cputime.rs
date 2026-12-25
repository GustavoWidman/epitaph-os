//! CPU time: what the clocks and `getrusage` say of it, and work that takes
//! a given amount of it.

use std::fs;
use std::hint::black_box;
use std::time::Duration;

use super::fail;
use super::identity::must;
use super::raw::{call, Sys};
use super::sys::Pid;

pub const CLOCK_PROCESS: i32 = 2;
pub const CLOCK_THREAD: i32 = 3;

pub const RUSAGE_SELF: i32 = 0;
pub const RUSAGE_CHILDREN: i32 = -1;
pub const RUSAGE_THREAD: i32 = 1;

/// The clock of the CPU time of process `pid`, as `clock_getcpuclockid`
/// makes it.
pub fn clock_of(pid: Pid) -> i32 {
    (!pid << 3) | 2
}

/// The clock of a thread's CPU time for others, as `pthread_getcpuclockid`
/// makes it.
pub fn clock_of_thread(tid: i32) -> i32 {
    (!tid << 3) | 6
}

pub fn try_clock(id: i32) -> Result<Duration, i32> {
    let mut now = [0i64; 2];
    call(
        Sys::clock_gettime,
        [id as u64, &mut now as *mut [i64; 2] as u64],
    )?;
    Ok(Duration::new(now[0] as u64, now[1] as u32))
}

pub fn clock(id: i32) -> Duration {
    must(try_clock(id), "clock_gettime")
}

/// The user and system time of a `struct rusage`, whose other fields
/// follow.
#[derive(Clone, Copy, Debug, Default)]
pub struct Usage {
    pub user: Duration,
    pub system: Duration,
}

impl Usage {
    pub fn total(&self) -> Duration {
        self.user + self.system
    }

    /// What `fill` writes to the `struct rusage` whose address it gets.
    pub fn read(fill: impl FnOnce(u64)) -> Usage {
        let mut usage = [0i64; 18];
        fill(&mut usage as *mut [i64; 18] as u64);
        let time = |at: usize| Duration::new(usage[at] as u64, usage[at + 1] as u32 * 1000);
        Usage {
            user: time(0),
            system: time(2),
        }
    }

    pub fn of(who: i32) -> Usage {
        Usage::read(|address| {
            must(call(Sys::getrusage, [who as u64, address]), "getrusage");
        })
    }
}

/// The time that the host of the virtual machine took from CPU `id`, in whole
/// ticks of 10 ms.
pub fn stolen(id: usize) -> Duration {
    let text = fs::read_to_string("/proc/stat").unwrap_or_else(|err| fail(err));
    let name = format!("cpu{id} ");
    let line = text.lines().find_map(|line| line.strip_prefix(&name));
    let field = line.and_then(|line| line.split_whitespace().nth(7));
    let ticks = field.and_then(|field| field.parse().ok());
    let ticks: u64 = ticks.unwrap_or_else(|| fail(format!("no time stolen from CPU {id}")));
    Duration::from_millis(ticks * 10)
}

/// Keeps the calling thread in user mode until it has run for `time`, but
/// for a look at the clock about every millisecond.
pub fn compute(time: Duration) {
    let mut now = clock(CLOCK_THREAD);
    let end = now + time;
    let mut iterations = 20_000;
    while now < end {
        super::cpu::spin(black_box(iterations));
        let then = std::mem::replace(&mut now, clock(CLOCK_THREAD));
        if now - then < Duration::from_micros(500) {
            iterations *= 2;
        }
    }
}

/// Keeps the calling thread in the kernel until it has run for `time`.
pub fn toil(time: Duration) {
    let zero = std::fs::File::open("/dev/zero").expect("/dev/zero opens");
    let mut buffer = vec![0u8; 1 << 20];
    let end = clock(CLOCK_THREAD) + time;
    while clock(CLOCK_THREAD) < end {
        let _ = std::io::Read::read(&mut &zero, &mut buffer);
    }
}
