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
use std::time::Duration;

use cases::fail;
use cases::identity::{expect, must};
use cases::memory::{Region, MAP_PRIVATE};
use cases::pty::{self, TIOCSCTTY};
use cases::raw::{call, Sys, EAGAIN, EINTR, ETIMEDOUT};
use cases::sys::{self, Pid};
use disk::next::{self, say, with_proc, Next, INIT};
use disk::together::{
    at, now, out, send, timeout, timespec, wait_for, wake, Answer, Timed, Waiter, Words, Worker,
    MONOTONIC,
};

/// How many kernels they go on under.
const KERNELS: u32 = 6;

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

fn main() {
    match std::env::args().next().as_deref() {
        Some(INIT) => go_on(),
        _ => next::start_again(),
    }
}

extern "C" fn nothing(_: i32) {}

fn waiters(words: &mut Words) -> Vec<Waiter> {
    let [word, long, behind, orphans, shares] = [(); 5].map(|()| words.take());
    let orphan = words.take();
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
    all.push(in_vfork(words.take()));
    all.push(with_shared_files(shares, words.take()));
    all.push(with_an_orphan(orphans, orphan));
    all.push(all_stopped(words.take()));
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
        let [asked, done] = [words.take(), words.take()];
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

fn timed(words: &mut Words) -> Vec<Timed> {
    let length = timespec(timeout());
    let word = words.take();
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
                let until = timespec(now() + timeout());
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
    let start = |(name, wanted, wait)| Timed::new(name, wanted, words, wait);
    cases.into_iter().map(start).collect()
}

/// Sleeps for `length`, in two parts, as an alarm that is due while the machine
/// stands still ends the first.
fn sleep_past_alarm(length: &[u64; 2]) -> Answer {
    const ALARM: Duration = Duration::from_millis(600);
    const REAL: u64 = 0;
    /// How long it may take from the call for the alarm to that for the sleep.
    const APART: Duration = Duration::from_millis(400);
    let handler = nothing as extern "C" fn(i32) as usize;
    sys::set_handler(SIGALRM, handler, sys::SA_RESTART);
    let once = [0, 0, 0, ALARM.as_micros() as u64];
    must(call(Sys::setitimer, [REAL, at(&once), 0]), "setitimer");
    let (began, mut left) = (now(), [0u64; 2]);
    let answer = call(Sys::nanosleep, [at(length), out(&mut left)]);
    expect(answer, Err(EINTR), "a sleep that an alarm ends");
    let rest = Duration::new(left[0], left[1] as u32);
    // The machine may stand still between the end of the call and the look at
    // the clock, so the sum has no upper bound. But the call lasted until the
    // alarm.
    let sum = now() - began + rest;
    if sum < timeout() || rest > timeout() - ALARM + APART {
        fail(format!(
            "a sleep has {rest:?} left, and took {sum:?} with that"
        ));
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
    let mut words = Words::shared();
    let mut waiters = waiters(&mut words);
    // Nobody waits for it until the end.
    let ended = sys::spawn(|| 42);
    let copies = Copies::new(&mut words);
    let mut workers = workers(&mut words);
    let used = words.used();
    for number in 1..=KERNELS {
        next.load(number);
        let timed = timed(&mut words);
        // They wait by the time that the next kernel starts.
        thread::sleep(Duration::from_millis(300));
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
        words.free(used);
        say(&format!("a family goes on under kernel {number}"));
    }
    Timed::all_went_on();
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
