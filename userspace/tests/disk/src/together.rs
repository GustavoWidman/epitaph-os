//! What the programs share whose processes go on together under one kernel
//! after another: those that wait in a call, and those that never stop.

use std::any::Any;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::fd::{FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use cases::fail;
use cases::identity::{expect, must};
use cases::raw::{call, Sys};
use cases::supervise::{close, pidfd_open, poll, POLLIN};
use cases::sys::{self, Pid};

use crate::next::{say, with_proc, Look};

const FUTEX_WAIT: u64 = 0;
const FUTEX_WAKE: u64 = 1;
/// `CLOCK_MONOTONIC`
pub const MONOTONIC: u64 = 1;

/// The most that went by from the beginning of a [`Timed`] to the next kernel,
/// in nanoseconds.
static MOST: AtomicU64 = AtomicU64::new(0);

/// How long a call with a timeout waits that begins before the next kernel
/// starts: longer than any start took from there, so that it ends under that
/// kernel. Nobody knows how fast the machine is before the first one, so if that
/// takes longer than its calls wait, those of the next one wait for longer.
/// Whole milliseconds, which `epoll_wait` takes.
pub fn timeout() -> Duration {
    const FIRST: Duration = Duration::from_secs(3);
    const MORE: Duration = Duration::from_millis(300);
    match MOST.load(Ordering::Relaxed) {
        0 => FIRST,
        most => Duration::from_millis((most + most / 4) / 1_000_000) + MORE,
    }
}

/// What a call says.
pub type Answer = Result<u64, i32>;

/// Words that all processes share.
pub struct Words {
    all: &'static [AtomicU64],
    used: usize,
}

impl Words {
    pub fn shared() -> Self {
        const READ_WRITE: u64 = 3;
        const SHARED_ANONYMOUS: u64 = 0x21;
        const BYTES: usize = 4096;
        let args = [0, BYTES as u64, READ_WRITE, SHARED_ANONYMOUS, u64::MAX, 0];
        let address = must(call(Sys::mmap, args), "mmap");
        // SAFETY: the page is zero, stays mapped, and holds nothing else.
        let all = unsafe { std::slice::from_raw_parts(address as *const AtomicU64, BYTES / 8) };
        Self { all, used: 0 }
    }

    pub fn take(&mut self) -> &'static AtomicU64 {
        self.used += 1;
        &self.all[self.used - 1]
    }

    pub fn used(&self) -> usize {
        self.used
    }

    /// Those after the first `used` are free again, and 0.
    pub fn free(&mut self, used: usize) {
        let rest = &self.all[used..];
        rest.iter().for_each(|word| word.store(0, Ordering::SeqCst));
        self.used = used;
    }
}

pub fn at<T: ?Sized>(what: &T) -> u64 {
    (what as *const T).cast::<u8>() as u64
}

/// The place of what a call writes.
pub fn out<T: ?Sized>(what: &mut T) -> u64 {
    (what as *mut T).cast::<u8>() as u64
}

pub fn wait_for(word: &AtomicU64, timeout: u64) -> Answer {
    call(Sys::futex, [at(word), FUTEX_WAIT, 0, timeout])
}

pub fn wake(word: &AtomicU64) {
    word.store(1, Ordering::SeqCst);
    must(call(Sys::futex, [at(word), FUTEX_WAKE, 100]), "futex wake");
}

pub fn send(pid: Pid, signal: u64) {
    must(call(Sys::kill, [pid as u64, signal]), "kill");
}

pub fn timespec(time: Duration) -> [u64; 2] {
    [time.as_secs(), time.subsec_nanos().into()]
}

pub fn timeval(time: Duration) -> [u64; 2] {
    [time.as_secs(), time.subsec_micros().into()]
}

pub fn now() -> Duration {
    let mut now = [0u64; 2];
    let args = [MONOTONIC, out(&mut now)];
    must(call(Sys::clock_gettime, args), "the time");
    Duration::new(now[0], now[1] as u32)
}

/// What `stream` has next is `sent`.
pub fn comes_back(mut stream: &TcpStream, sent: &[u8], what: &str) {
    let mut came = vec![0; sent.len()];
    must(stream.read_exact(&mut came), what);
    if let Some(at) = came.iter().zip(sent).position(|(a, b)| a != b) {
        fail(format!("{what}: byte {at} of {} is another", sent.len()));
    }
}

/// Sends `bytes`, and gets them back.
pub fn around(mut stream: &TcpStream, bytes: &[u8], what: &str) {
    must(stream.write_all(bytes), what);
    comes_back(stream, bytes, what);
}

/// One whose call ends once the first process gives it what it waits for.
pub struct Waiter {
    name: &'static str,
    pub pid: Pid,
    give: Box<dyn FnOnce(Pid) -> Box<dyn Any>>,
    pub looks: [Look; 2],
}

impl Waiter {
    /// What `give` returns stays until the call has ended, such as the other end
    /// of a pipe.
    pub fn new<T: 'static>(
        name: &'static str,
        wanted: Answer,
        wait: impl FnOnce() -> Answer,
        give: impl FnOnce(Pid) -> T + 'static,
    ) -> Self {
        let pid = sys::spawn(|| {
            expect(wait(), wanted, name);
            0
        });
        Self::of(name, pid, give)
    }

    pub fn of<T: 'static>(
        name: &'static str,
        pid: Pid,
        give: impl FnOnce(Pid) -> T + 'static,
    ) -> Self {
        Self {
            name,
            pid,
            give: Box::new(|pid| Box::new(give(pid))),
            looks: [Look::at(pid), Look::at(pid)],
        }
    }

    pub fn end(self) {
        const LONGEST: Duration = Duration::from_secs(20);
        let _given = (self.give)(self.pid);
        let pidfd = must(pidfd_open(self.pid, 0), "pidfd_open");
        if poll(pidfd, POLLIN, LONGEST) == 0 {
            fail(format!("the one with {} waits on", self.name));
        }
        close(pidfd);
        let name = format!("how the one with {} ended", self.name);
        expect(sys::wait(self.pid), 0, &name);
    }
}

/// The descriptor `fd` of the process `pid`, for whoever looks at what that one
/// waits for.
pub fn descriptor_of(pid: Pid, fd: i32) -> OwnedFd {
    let pidfd = must(pidfd_open(pid, 0), "pidfd_open");
    let theirs = call(Sys::pidfd_getfd, [pidfd as u64, fd as u64, 0]);
    close(pidfd);
    // SAFETY: it is new, and nobody else has it.
    unsafe { OwnedFd::from_raw_fd(must(theirs, "pidfd_getfd") as i32) }
}

/// So long at most takes what goes on under the next kernel to do something.
/// The other end of a connection waits longer after each segment that no kernel
/// answered: on a slow machine for some seconds, and for as long again if the
/// next one is lost too.
pub const GOES_ON: Duration = Duration::from_secs(20);

/// One that does something over and over, and counts how often it did.
pub struct Worker {
    name: &'static str,
    pub pid: Pid,
    count: &'static AtomicU64,
    is_over: &'static AtomicU64,
    /// What the count was under the last kernel.
    last: u64,
}

impl Worker {
    pub fn new(name: &'static str, words: &mut Words, mut work: impl FnMut()) -> Self {
        let [count, is_over] = [words.take(), words.take()];
        let pid = sys::spawn(|| {
            while is_over.load(Ordering::Relaxed) == 0 {
                work();
                count.fetch_add(1, Ordering::Relaxed);
            }
            0
        });
        Self {
            name,
            pid,
            count,
            is_over,
            last: 0,
        }
    }

    /// It went on since it was last looked at.
    pub fn look(&mut self) {
        self.look_or(String::new);
    }

    /// As [`Worker::look`], and if it did not, tells what `state` says too.
    pub fn look_or(&mut self, state: impl FnOnce() -> String) {
        let start = Instant::now();
        let last = self.count.load(Ordering::Relaxed);
        while self.count.load(Ordering::Relaxed) < last + 2 {
            if start.elapsed() > GOES_ON {
                fail(format!("{} does not go on{}", self.name, state()));
            }
            thread::sleep(Duration::from_millis(1));
        }
        self.last = last;
    }

    pub fn end(self) {
        self.is_over.store(1, Ordering::Relaxed);
        let name = format!("how the one that {} ended", self.name);
        expect(sys::wait(self.pid), 0, &name);
        say(&format!("one {} times {}", self.last, self.name));
    }
}

/// One whose call ends at its time. It makes it once [`Timed::begin`] says so.
pub struct Timed {
    name: &'static str,
    pid: Pid,
    may_begin: &'static AtomicU64,
    /// When its call began, and when it ended.
    times: [&'static AtomicU64; 2],
    timeout: Duration,
}

/// The calls of all [`Timed`], and whether one of each began under one kernel
/// and had time left under the next.
static WENT_ON: Mutex<BTreeMap<&str, bool>> = Mutex::new(BTreeMap::new());

impl Timed {
    pub fn new(
        name: &'static str,
        wanted: Answer,
        words: &mut Words,
        wait: impl FnOnce() -> Answer,
    ) -> Self {
        let times = [words.take(), words.take()];
        let may_begin = words.take();
        let pid = sys::spawn(|| {
            while may_begin.load(Ordering::SeqCst) == 0 {
                let _ = wait_for(may_begin, 0);
            }
            let time = |at: usize| times[at].store(now().as_nanos() as u64, Ordering::SeqCst);
            time(0);
            let answer = wait();
            time(1);
            expect(answer, wanted, name);
            0
        });
        Self {
            name,
            pid,
            may_begin,
            times,
            timeout: timeout(),
        }
    }

    /// Has `all` make their calls, and returns once each sleeps in its own, so
    /// that the next kernel starts meanwhile.
    pub fn begin(all: &[Timed]) {
        /// If a call begins anew under the next kernel, it ends too late by this
        /// and the time of the start, which is more than a slow machine takes
        /// to wake a program.
        const APART: Duration = Duration::from_millis(300);
        all.iter().for_each(|one| wake(one.may_begin));
        with_proc(|| all.iter().for_each(Self::wait_until_asleep));
        thread::sleep(APART);
    }

    fn wait_until_asleep(&self) {
        let path = format!("/proc/{}/stat", self.pid);
        let is_running = || {
            let text = must(std::fs::read_to_string(&path), &path);
            text.rsplit(") ")
                .next()
                .is_some_and(|rest| rest.starts_with('R'))
        };
        let start = Instant::now();
        // What it sleeps in once it has begun is its call.
        while self.times[0].load(Ordering::SeqCst) == 0 || is_running() {
            if start.elapsed() > GOES_ON {
                fail(format!("{} does not begin", self.name));
            }
            thread::sleep(Duration::from_millis(1));
        }
    }

    /// Fails if its call did not go on under the kernel that started at `start`.
    pub fn end(self, start: Duration) {
        let (name, timeout) = (self.name, self.timeout);
        let took = start - self.end_after(start);
        MOST.fetch_max(took.as_nanos() as u64, Ordering::Relaxed);
        if took >= timeout {
            say(&format!(
                "{name} had {timeout:?}, and the start took {took:?}"
            ));
        }
        let mut went_on = WENT_ON.lock().expect("nobody panics with it");
        *went_on.entry(name).or_default() |= took < timeout;
    }

    /// Fails if its call began anew at `start`, when the last start was over,
    /// whether that was given up or not. Returns when it began.
    pub fn end_after(self, start: Duration) -> Duration {
        let status = sys::wait(self.pid);
        expect(status, 0, &format!("how the one with {} ended", self.name));
        let time = |at: usize| Duration::from_nanos(self.times[at].load(Ordering::SeqCst));
        let (began, ended) = (time(0), time(1));
        let timeout = self.timeout;
        if ended - began < timeout || ended >= start.max(began) + timeout {
            let took = ended - began;
            fail(format!("{} took {took:?} of {timeout:?}", self.name));
        }
        began
    }

    /// Fails if the time of a call was over before the next kernel ran each
    /// time. That takes a machine on which each start is slower by a quarter
    /// than all before it.
    pub fn all_went_on() {
        let went_on = WENT_ON.lock().expect("nobody panics with it");
        let missed = went_on.iter().filter(|(_, went_on)| !**went_on);
        let missed: Vec<&str> = missed.map(|(name, _)| *name).collect();
        expect(
            missed,
            vec![],
            "calls that never met a change of the kernel",
        );
    }
}
