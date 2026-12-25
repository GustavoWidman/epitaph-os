//! Processes and threads go on together under one kernel after another. Each of
//! them does one thing all the while: most wait in a call, some compute, and
//! some start others without a pause. They look themselves whether their call
//! ends with what they waited for, and not before. The first process looks
//! whether the kernel says the same of each as before, and in every second turn
//! has a thread of another process ask for the next kernel.

use std::hint::black_box;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use cases::fail;
use cases::identity::{expect, must};
use cases::memory::{Region, MAP_PRIVATE};
use cases::pty::{self, TIOCSCTTY};
use cases::raw::{call, Sys, EAGAIN, EINTR, ETIMEDOUT};
use cases::sys::{self, Pid};
use disk::next::{self, say, with_proc, Look, Next, INIT};

/// How many kernels they go on under.
const KERNELS: u32 = 6;

const FUTEX_WAIT: u64 = 0;
const FUTEX_WAKE: u64 = 1;
const MONOTONIC: u64 = 1;
const ABSOLUTE: u64 = 1;
const SIGALRM: i32 = 14;
const SIGCHLD: u64 = 17;
const SIGCONT: u64 = 18;
const SIGSTOP: u64 = 19;
const WUNTRACED: i32 = 2;
const CLONE_FS: u64 = 0x200;
const CLONE_FILES: u64 = 0x400;
const CLONE_VFORK: u64 = 0x4000;
const SET: u64 = 1 << (sys::SIGUSR1 - 1);
const TIOCSTI: u64 = 0x5412;

/// How long a call with a timeout waits. The next kernel starts meanwhile.
const TIMEOUT: Duration = Duration::from_secs(3);

type Answer = Result<u64, i32>;

fn main() {
    match std::env::args().next().as_deref() {
        Some(INIT) => go_on(),
        _ => next::start_again(),
    }
}

/// Words that all processes share.
struct Words {
    all: &'static [AtomicU64],
    used: usize,
}

impl Words {
    fn new() -> Self {
        const READ_WRITE: u64 = 3;
        const SHARED_ANONYMOUS: u64 = 0x21;
        const BYTES: usize = 4096;
        let args = [0, BYTES as u64, READ_WRITE, SHARED_ANONYMOUS, u64::MAX, 0];
        let address = must(call(Sys::mmap, args), "mmap");
        // SAFETY: the page is zero, stays mapped, and holds nothing else.
        let all = unsafe { std::slice::from_raw_parts(address as *const AtomicU64, BYTES / 8) };
        Self { all, used: 0 }
    }

    fn next(&mut self) -> &'static AtomicU64 {
        self.used += 1;
        &self.all[self.used - 1]
    }
}

fn at<T: ?Sized>(what: &T) -> u64 {
    (what as *const T).cast::<u8>() as u64
}

/// The place of what a call writes.
fn out<T: ?Sized>(what: &mut T) -> u64 {
    (what as *mut T).cast::<u8>() as u64
}

fn wait_for(word: &AtomicU64, timeout: u64) -> Answer {
    call(Sys::futex, [at(word), FUTEX_WAIT, 0, timeout])
}

fn wake(word: &AtomicU64) {
    word.store(1, Ordering::SeqCst);
    must(call(Sys::futex, [at(word), FUTEX_WAKE, 100]), "futex wake");
}

fn send(pid: Pid, signal: u64) {
    must(call(Sys::kill, [pid as u64, signal]), "kill");
}

fn timespec(time: Duration) -> [u64; 2] {
    [time.as_secs(), time.subsec_nanos().into()]
}

fn now() -> Duration {
    let mut now = [0u64; 2];
    let args = [MONOTONIC, out(&mut now)];
    must(call(Sys::clock_gettime, args), "the time");
    Duration::new(now[0], now[1] as u32)
}

extern "C" fn nothing(_: i32) {}

/// One whose call ends once the first process gives it what it waits for.
struct Waiter {
    name: &'static str,
    pid: Pid,
    give: Box<dyn FnOnce(Pid)>,
    looks: [Look; 2],
}

impl Waiter {
    fn new(
        name: &'static str,
        wanted: Answer,
        wait: impl FnOnce() -> Answer,
        give: impl FnOnce(Pid) + 'static,
    ) -> Self {
        let pid = sys::spawn(|| {
            expect(wait(), wanted, name);
            0
        });
        Self::of(name, pid, give)
    }

    fn of(name: &'static str, pid: Pid, give: impl FnOnce(Pid) + 'static) -> Self {
        Self {
            name,
            pid,
            give: Box::new(give),
            looks: [Look::at(pid), Look::at(pid)],
        }
    }

    fn end(self) {
        (self.give)(self.pid);
        let name = format!("how the one with {} ended", self.name);
        expect(sys::wait(self.pid), 0, &name);
    }
}

fn waiters(words: &mut Words) -> Vec<Waiter> {
    let [word, long, behind, orphans, shares] = [(); 5].map(|()| words.next());
    let orphan = words.next();
    let day = timespec(Duration::from_secs(86_400));
    let mut all = vec![
        Waiter::new("a futex", Ok(0), || wait_for(word, 0), move |_| wake(word)),
        Waiter::new(
            "a futex with a long timeout",
            Ok(0),
            || wait_for(long, at(&day)),
            move |_| wake(long),
        ),
        Waiter::new(
            "read of the terminal",
            Ok(4),
            || {
                let mut line = [0u8; 8];
                let read = call(Sys::read, [0, out(&mut line), 8]);
                expect(&line[..4], b"yes\n", "the line");
                read
            },
            |_| {
                for byte in b"yes\n" {
                    must(call(Sys::ioctl, [0, TIOCSTI, at(byte)]), "TIOCSTI");
                }
            },
        ),
        Waiter::new(
            "pause",
            Err(EINTR),
            || {
                let handler = nothing as extern "C" fn(i32) as usize;
                sys::set_handler(sys::SIGUSR1, handler, sys::SA_RESTART);
                // SAFETY: it takes no pointer.
                unsafe { sys::pause() };
                Err(sys::errno())
            },
            |pid| send(pid, sys::SIGUSR1 as u64),
        ),
        Waiter::new(
            "rt_sigtimedwait",
            Ok(sys::SIGUSR1 as u64),
            || {
                must(call(Sys::rt_sigprocmask, [0, at(&SET), 0, 8]), "the mask");
                call(Sys::rt_sigtimedwait, [at(&SET), 0, 0, 8])
            },
            |pid| send(pid, sys::SIGUSR1 as u64),
        ),
        Waiter::new(
            "the first process of its own session",
            Ok(0),
            || {
                must(call(Sys::setsid, [0; 0]), "setsid");
                let child = sys::spawn(|| {
                    must(call(Sys::setpgid, [0, 0]), "setpgid");
                    loop {
                        // SAFETY: it takes no pointer.
                        unsafe { sys::pause() };
                    }
                });
                must(call(Sys::rt_sigprocmask, [0, at(&SET), 0, 8]), "the mask");
                must(call(Sys::rt_sigtimedwait, [at(&SET), 0, 0, 8]), "a signal");
                let sessions = [0, child].map(|pid| call(Sys::getsid, [pid as u64]));
                let own = Ok(std::process::id().into());
                expect(sessions, [own, own], "the sessions");
                let group = call(Sys::getpgid, [child as u64]);
                expect(group, Ok(child as u64), "the group of its child");
                send(child, sys::SIGKILL as u64);
                // `wait4` waits for a child that ends only now.
                expect(sys::term_signal(sys::wait(child)), Some(9), "the child");
                Ok(0)
            },
            |pid| send(pid, sys::SIGUSR1 as u64),
        ),
        Waiter::new(
            "wait4",
            Ok(0),
            || {
                let child = sys::spawn(|| {
                    must(wait_for(behind, 0), "a futex");
                    5
                });
                expect(sys::exit_code(sys::wait(child)), Some(5), "its child");
                Ok(0)
            },
            move |_| wake(behind),
        ),
    ];
    all.push(in_vfork(words.next()));
    all.push(with_shared_files(shares, words.next()));
    all.push(with_an_orphan(orphans, orphan));
    all.push(all_stopped(words.next()));
    all
}

/// It waits in `clone` until its child ends, which has pages of its own.
fn in_vfork(word: &'static AtomicU64) -> Waiter {
    Waiter::new(
        "clone with CLONE_VFORK",
        Ok(0),
        || {
            let child = must(
                call(Sys::clone, [CLONE_VFORK | SIGCHLD, 0, 0, 0, 0]),
                "clone",
            );
            if child == 0 {
                expect(wait_for(word, 0), Ok(0), "a futex behind vfork");
                // SAFETY: it ends the process.
                unsafe { sys::_exit(6) };
            }
            expect(word.load(Ordering::SeqCst), 1, "what the child waits for");
            let status = sys::wait(child as Pid);
            expect(sys::exit_code(status), Some(6), "its child");
            Ok(0)
        },
        move |_| wake(word),
    )
}

/// Its child changes the umask and the descriptors of both.
fn with_shared_files(word: &'static AtomicU64, done: &'static AtomicU64) -> Waiter {
    const UMASK: u64 = 0o31;
    const NUMBER: u64 = 9;
    Waiter::new(
        "a table of files that two have",
        Ok(0),
        || {
            let flags = CLONE_FS | CLONE_FILES | SIGCHLD;
            let child = must(call(Sys::clone, [flags, 0, 0, 0, 0]), "clone");
            if child == 0 {
                expect(wait_for(word, 0), Ok(0), "a futex");
                must(call(Sys::umask, [UMASK]), "umask");
                must(call(Sys::dup3, [1, NUMBER, 0]), "dup3");
                wake(done);
                // SAFETY: it ends the process.
                unsafe { sys::_exit(0) };
            }
            expect(wait_for(done, 0), Ok(0), "a futex");
            expect(call(Sys::umask, [0]), Ok(UMASK), "the umask");
            const F_GETFD: u64 = 1;
            let there = call(Sys::fcntl, [NUMBER, F_GETFD]);
            expect(there, Ok(0), "the descriptor");
            expect(sys::wait(child as Pid), 0, "its child");
            Ok(0)
        },
        move |_| wake(word),
    )
}

/// One whose parent has ended is a child of the first process.
fn with_an_orphan(word: &'static AtomicU64, pid: &'static AtomicU64) -> Waiter {
    let parent = sys::spawn(|| {
        let orphan = sys::spawn(|| {
            expect(wait_for(word, 0), Ok(0), "a futex");
            // SAFETY: it takes nothing.
            expect(unsafe { sys::getppid() }, 1, "the parent of an orphan");
            0
        });
        pid.store(orphan as u64, Ordering::SeqCst);
        0
    });
    expect(sys::wait(parent), 0, "the parent of an orphan");
    let orphan = pid.load(Ordering::SeqCst) as Pid;
    Waiter::of("a parent that ended", orphan, move |_| wake(word))
}

/// Two threads that a signal stopped.
fn all_stopped(word: &'static AtomicU64) -> Waiter {
    let pid = sys::spawn(|| {
        let other = thread::spawn(|| wait_for(word, 0));
        send(std::process::id() as Pid, SIGSTOP);
        let answer = other.join().ok();
        // Its call may be made again only after the word has changed.
        if !matches!(answer, Some(Ok(0) | Err(EAGAIN))) {
            fail(format!("the futex of the other thread: {answer:?}"));
        }
        0
    });
    let mut status = 0;
    // SAFETY: the pointer is valid for the write.
    let stopped = unsafe { sys::waitpid(pid, &mut status, WUNTRACED) };
    expect((stopped, status), (pid, 0x137f), "a child that stops");
    Waiter::of("SIGSTOP", pid, move |pid| {
        send(pid, SIGCONT);
        wake(word);
    })
}

/// One that does something over and over, and counts how often it did.
struct Worker {
    name: &'static str,
    pid: Pid,
    count: &'static AtomicU64,
    is_over: &'static AtomicU64,
    /// What the count was under the last kernel.
    last: u64,
}

impl Worker {
    fn new(name: &'static str, words: &mut Words, mut work: impl FnMut()) -> Self {
        let [count, is_over] = [words.next(), words.next()];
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
    fn look(&mut self) {
        let start = Instant::now();
        let last = self.count.load(Ordering::Relaxed);
        while self.count.load(Ordering::Relaxed) < last + 2 {
            if start.elapsed() > Duration::from_secs(20) {
                fail(format!("{} does not go on", self.name));
            }
            thread::sleep(Duration::from_millis(1));
        }
        self.last = last;
    }

    fn end(self) {
        self.is_over.store(1, Ordering::Relaxed);
        let name = format!("how the one that {} ended", self.name);
        expect(sys::wait(self.pid), 0, &name);
        say(&format!("one {} times {}", self.last, self.name));
    }
}

fn compute() {
    let (mut one, mut other) = (1u64, 3u64);
    let (mut half, mut quarter) = (1f64, 0.5f64);
    for _ in 0..1_000_000 {
        one = black_box(one.wrapping_mul(0x5851_f42d_4c95_7f2d));
        other = black_box(other.wrapping_mul(0x5851_f42d_4c95_7f2d));
        half = black_box(half * 1.000_1) % 1e9;
        quarter = black_box(quarter * 1.000_1) % 5e8;
        if other != one.wrapping_mul(3) || half != quarter * 2.0 {
            fail("a register changed");
        }
    }
}

/// Threads that wait for each other in turn.
fn take_turns() {
    const THREADS: u32 = 4;
    const ROUNDS: u32 = 100;
    let (turn, comes) = (Mutex::new(0), Condvar::new());
    thread::scope(|scope| {
        for own in 0..THREADS {
            let (turn, comes) = (&turn, &comes);
            scope.spawn(move || {
                for _ in 0..ROUNDS {
                    let turn = turn.lock().unwrap();
                    let mut turn = comes
                        .wait_while(turn, |turn| *turn % THREADS != own)
                        .unwrap();
                    *turn += 1;
                    comes.notify_all();
                }
            });
        }
    });
    let turns = turn.into_inner().unwrap();
    expect(turns, THREADS * ROUNDS, "the turns of threads");
}

fn workers(words: &mut Words) -> Vec<Worker> {
    vec![
        Worker::new("computed", words, compute),
        Worker::new("took turns with its threads", words, take_turns),
        Worker::new("had a child", words, || {
            let child = sys::spawn(|| 7);
            expect(sys::exit_code(sys::wait(child)), Some(7), "a child");
        }),
        Worker::new("had a thread", words, || {
            let other = thread::spawn(|| 8).join();
            expect(other.ok(), Some(8), "a thread");
        }),
        Worker::new("had a child that had one", words, || {
            let child = sys::spawn(|| {
                let child = call(Sys::clone, [CLONE_VFORK | SIGCHLD, 0, 0, 0, 0]);
                match must(child, "clone") {
                    // SAFETY: it ends the process.
                    0 => unsafe { sys::_exit(3) },
                    child => sys::exit_code(sys::wait(child as Pid)).unwrap_or(1) + 1,
                }
            });
            expect(sys::exit_code(sys::wait(child)), Some(4), "a grandchild");
        }),
    ]
}

/// A parent and its child that had the same pages when it began, and stored to
/// some of them since.
struct Copies {
    pages: Region,
    child: Pid,
    /// Which kernel the child is to look under, and that it did.
    asked: &'static AtomicU64,
    done: &'static AtomicU64,
}

impl Copies {
    const PAGES: usize = 1024;
    const OVER: u64 = 100;

    fn new(words: &mut Words) -> Self {
        let pages = Region::anonymous(Self::PAGES, MAP_PRIVATE);
        (0..Self::PAGES).for_each(|page| pages.set(page, page as u8));
        let [asked, done] = [words.next(), words.next()];
        let child = sys::spawn(|| {
            for number in 1.. {
                while asked.load(Ordering::SeqCst) < number {
                    thread::sleep(Duration::from_millis(1));
                }
                if asked.load(Ordering::SeqCst) == Self::OVER {
                    break;
                }
                Self::look(&pages, number, 3);
                done.store(number, Ordering::SeqCst);
            }
            0
        });
        Self {
            pages,
            child,
            asked,
            done,
        }
    }

    /// Under each kernel, one stores to every page whose number is `own` more
    /// than a multiple of 7, plus the number of that.
    fn look(pages: &Region, number: u64, own: usize) {
        let is_changed =
            |page: usize, by: u64| page % 7 == own && (page / 7) as u64 % u64::from(KERNELS) < by;
        for page in 0..Self::PAGES {
            let wanted = match is_changed(page, number - 1) {
                true => own as u8 + 100,
                false => page as u8,
            };
            expect(pages.get(page), wanted, "a page that two had");
            if is_changed(page, number) {
                pages.set(page, own as u8 + 100);
            }
        }
    }

    fn look_at_both(&self, number: u64) {
        Self::look(&self.pages, number, 5);
        self.asked.store(number, Ordering::SeqCst);
        while self.done.load(Ordering::SeqCst) < number {
            thread::sleep(Duration::from_millis(1));
        }
    }

    fn end(self) {
        self.asked.store(Self::OVER, Ordering::SeqCst);
        expect(sys::wait(self.child), 0, "how the one with copies ended");
    }
}

/// One whose call ends at its time.
struct Timed {
    name: &'static str,
    pid: Pid,
    /// When its call began, and when it ended.
    times: [&'static AtomicU64; 2],
}

impl Timed {
    fn all(words: &mut Words) -> Vec<Self> {
        let length = timespec(TIMEOUT);
        let word = words.next();
        type Wait<'a> = Box<dyn FnOnce() -> Answer + 'a>;
        let cases: [(&str, Answer, Wait<'_>); 6] = [
            (
                "a futex with a timeout",
                Err(ETIMEDOUT),
                Box::new(|| wait_for(word, at(&length))),
            ),
            (
                "nanosleep",
                Ok(0),
                Box::new(|| call(Sys::nanosleep, [at(&length), 0])),
            ),
            (
                "nanosleep that a handler ends",
                Ok(0),
                Box::new(|| sleep_past_alarm(&length)),
            ),
            (
                "clock_nanosleep until a time",
                Ok(0),
                Box::new(|| {
                    let until = timespec(now() + TIMEOUT);
                    call(Sys::clock_nanosleep, [MONOTONIC, ABSOLUTE, at(&until), 0])
                }),
            ),
            (
                "ppoll",
                Ok(0),
                Box::new(|| {
                    let mut left = length;
                    call(Sys::ppoll, [0, 0, out(&mut left), 0, 0])
                }),
            ),
            (
                "rt_sigtimedwait with a timeout",
                Err(EAGAIN),
                Box::new(|| {
                    must(call(Sys::rt_sigprocmask, [0, at(&SET), 0, 8]), "the mask");
                    call(Sys::rt_sigtimedwait, [at(&SET), 0, at(&length), 8])
                }),
            ),
        ];
        let start = |(name, wanted, wait): (&'static str, Answer, Wait<'_>)| {
            let times = [words.next(), words.next()];
            let pid = sys::spawn(|| {
                let time = |at: usize| times[at].store(now().as_nanos() as u64, Ordering::SeqCst);
                time(0);
                let answer = wait();
                time(1);
                expect(answer, wanted, name);
                0
            });
            Self { name, pid, times }
        };
        let all = cases.into_iter().map(start).collect();
        // They wait by the time that the next kernel starts.
        thread::sleep(Duration::from_millis(300));
        all
    }

    /// Fails if its call began anew under the kernel that started at `start`.
    fn end(self, start: Duration) {
        let status = sys::wait(self.pid);
        expect(status, 0, &format!("how the one with {} ended", self.name));
        let time = |at: usize| Duration::from_nanos(self.times[at].load(Ordering::SeqCst));
        let (began, ended) = (time(0), time(1));
        if ended - began < TIMEOUT || ended >= start.max(began) + TIMEOUT {
            let took = ended - began;
            fail(format!("{} took {took:?} of {TIMEOUT:?}", self.name));
        }
    }
}

/// Sleeps for `length`, in two parts, as an alarm that is due while the machine
/// stands still ends the first.
fn sleep_past_alarm(length: &[u64; 2]) -> Answer {
    const ALARM: Duration = Duration::from_millis(600);
    const REAL: u64 = 0;
    const LATE: Duration = Duration::from_millis(400);
    let handler = nothing as extern "C" fn(i32) as usize;
    sys::set_handler(SIGALRM, handler, sys::SA_RESTART);
    let once = [0, 0, 0, ALARM.as_micros() as u64];
    must(call(Sys::setitimer, [REAL, at(&once), 0]), "setitimer");
    let (began, mut left) = (now(), [0u64; 2]);
    let answer = call(Sys::nanosleep, [at(length), out(&mut left)]);
    expect(answer, Err(EINTR), "a sleep that an alarm ends");
    let sum = now() - began + Duration::new(left[0], left[1] as u32);
    // Nothing is left if the machine stood still for longer than the sleep.
    let is_late = sum >= TIMEOUT + LATE && left != [0; 2];
    if sum < TIMEOUT || is_late {
        fail(format!("a sleep and what was left of it took {sum:?}"));
    }
    call(Sys::nanosleep, [at(&left), 0])
}

/// Has a thread of another process than the first ask for the next kernel.
fn ask_for_next() {
    let asks = sys::spawn(|| {
        let answer = thread::spawn(next::reboot).join();
        expect(answer.ok(), Some(Ok(0)), "starting the next kernel");
        0
    });
    expect(sys::wait(asks), 0, "how the one that asked ended");
}

fn go_on() -> ! {
    let next = Next::found();
    must(pty::set(0, TIOCSCTTY, 0), "TIOCSCTTY");
    let mut words = Words::new();
    let mut waiters = waiters(&mut words);
    // Nobody waits for it until the end.
    let ended = sys::spawn(|| 42);
    let copies = Copies::new(&mut words);
    let mut workers = workers(&mut words);
    let used = words.used;
    for number in 1..=KERNELS {
        next.load(number);
        words.used = used;
        let timed = Timed::all(&mut words);
        with_proc(|| waiters.iter_mut().for_each(|it| it.looks[0].take_asleep()));
        let before = now();
        match number % 2 {
            1 => expect(next::reboot(), Ok(0), "starting the next kernel"),
            _ => ask_for_next(),
        }
        let after = now();
        say(&format!(
            "the next kernel took {} ms",
            (after - before).as_millis()
        ));
        next::look_at_count(number);
        with_proc(|| waiters.iter_mut().for_each(|it| it.looks[1].take_asleep()));
        for waiter in &waiters {
            let [before, after] = &waiter.looks;
            before.compare(after);
        }
        workers.iter_mut().for_each(Worker::look);
        copies.look_at_both(number.into());
        for one in timed {
            one.end(after);
        }
        words.all[used..]
            .iter()
            .for_each(|word| word.store(0, Ordering::SeqCst));
        say(&format!("a family goes on under kernel {number}"));
    }
    waiters.into_iter().for_each(Waiter::end);
    expect(sys::exit_code(sys::wait(ended)), Some(42), "one that ended");
    copies.end();
    workers.into_iter().for_each(Worker::end);
    let none = call(Sys::wait4, [u64::MAX, 0, 0, 0]);
    expect(none, Err(sys::ECHILD), "another child");
    say(&format!("a family went on under {KERNELS} kernels"));
    loop {
        thread::park();
    }
}
