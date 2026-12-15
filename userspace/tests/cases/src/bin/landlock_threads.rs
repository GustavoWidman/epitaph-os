//! Landlock: `LANDLOCK_RESTRICT_SELF_TSYNC` gives every thread of a process
//! the limits of the one that asks, whatever the others are doing, or fails
//! and gives them to none.

use std::fs::File;
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Barrier};
use std::thread;

use cases::identity::{expect, must, PR_SET_NO_NEW_PRIVS};
use cases::landlock::{limited, path, read, restrict, tree, Rules, EVERY, READ_FILE};
use cases::raw::{at, call, text, Sys, CWD, E2BIG, EACCES, EBADF, EPERM};
use cases::sys;
use cases::uring::{register, Op, Ring, Sqe};

const PR_GET_NO_NEW_PRIVS: u64 = 39;
const SUBDOMAINS_OFF: u64 = 1 << 2;
const TSYNC: u64 = 1 << 3;
/// The most domains a thread may enter.
const LAYERS: usize = 16;
const ROUNDS: usize = 20;

type Answer = Result<u64, i32>;

/// A thread that does what it is told, one thing after the other.
struct Sibling {
    tell: Sender<Box<dyn FnOnce() -> Answer + Send>>,
    told: Receiver<Answer>,
}

impl Sibling {
    fn new() -> Sibling {
        let (tell, tasks) = channel::<Box<dyn FnOnce() -> Answer + Send>>();
        let (answer, told) = channel();
        thread::spawn(move || {
            for task in tasks {
                let _ = answer.send(task());
            }
        });
        Sibling { tell, told }
    }

    fn does(&self, task: impl FnOnce() -> Answer + Send + 'static) -> Answer {
        self.tell.send(Box::new(task)).expect("the thread lives");
        self.told.recv().expect("the thread answers")
    }

    fn reads(&self, file: &'static str) -> Answer {
        self.does(move || reads(file))
    }
}

fn reads(file: &str) -> Answer {
    read(file).map(|_| 1)
}

fn no_new_privs() -> Answer {
    call(Sys::prctl, [PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0])
}

fn promise() {
    let promised = call(Sys::prctl, [PR_SET_NO_NEW_PRIVS, 1]);
    expect(promised, Ok(0), "no new privileges");
}

/// Takes `rules` on every thread.
fn everywhere(rules: &Rules) -> Answer {
    restrict(rules.0.as_raw_fd(), TSYNC)
}

/// Rules that let `file` be read and no other.
fn only(file: &str) -> Rules {
    Rules::files(READ_FILE).beneath(file, READ_FILE)
}

/// A thread with limits of its own loses them for those it is given.
fn replaced() {
    let (free, confined) = (Sibling::new(), Sibling::new());
    let own = confined.does(|| {
        only("b").enforce();
        reads("a")
    });
    expect(own, Err(EACCES), "what its own limits forbid");
    expect(free.reads("a"), Ok(1), "a thread without limits");
    promise();
    expect(free.does(no_new_privs), Ok(0), "the promise of one thread");
    expect(everywhere(&only("a")), Ok(0), "limits for every thread");
    for sibling in [&free, &confined] {
        expect(sibling.reads("a"), Ok(1), "what the limits allow");
        expect(sibling.reads("b"), Err(EACCES), "what they forbid");
        expect(sibling.does(no_new_privs), Ok(1), "the promise of all");
    }
    let child = free.does(|| {
        let child = sys::spawn(|| i32::from(reads("b") != Err(EACCES)));
        Ok(sys::wait(child) as u64)
    });
    expect(child, Ok(0), "a child of another thread");
    expect(Sibling::new().reads("b"), Err(EACCES), "a new thread");
}

/// The limits of one thread go to the others without a ruleset too.
fn spread() {
    let sibling = Sibling::new();
    only("a").enforce();
    expect(reads("b"), Err(EACCES), "the limits of one thread");
    expect(sibling.reads("b"), Ok(1), "a thread without them");
    let nothing = restrict(-1, TSYNC);
    expect(nothing, Err(EBADF), "no ruleset");
    expect(restrict(-1, SUBDOMAINS_OFF), Ok(0), "a flag for the log");
    expect(sibling.reads("b"), Ok(1), "which is for one thread");
    let all = restrict(-1, SUBDOMAINS_OFF | TSYNC);
    expect(all, Ok(0), "the flag for every thread");
    expect(sibling.reads("b"), Err(EACCES), "with the limits");
}

fn failed() {
    let sibling = Sibling::new();
    expect(call(Sys::setresuid, [1000; 3]), Ok(0), "setresuid");
    let rules = Rules::files(EVERY);
    expect(everywhere(&rules), Err(EPERM), "without a promise");
    promise();
    let open = only("a").beneath("b", READ_FILE);
    for _ in 0..LAYERS {
        expect(restrict(open.0.as_raw_fd(), 0), Ok(0), "a layer");
    }
    expect(everywhere(&rules), Err(E2BIG), "the 17th");
    expect(sibling.reads("a"), Ok(1), "limits that nobody took");
    expect(sibling.does(no_new_privs), Ok(0), "nor the promise");
}

/// Threads that change who they are, start others and take limits for all
/// meanwhile miss none.
fn busy() {
    let over = Arc::new(AtomicBool::new(false));
    let changing = {
        let over = over.clone();
        thread::spawn(move || {
            for group in (0..1000).cycle() {
                if over.load(SeqCst) {
                    return reads("a").err().zip(reads("b").err());
                }
                must(call(Sys::setfsgid, [group]), "setfsgid");
            }
            None
        })
    };
    let starting = {
        let over = over.clone();
        thread::spawn(move || loop {
            let late = over.load(SeqCst);
            let new = thread::spawn(|| reads("a").err().zip(reads("b").err()));
            let got = new.join().expect("a new thread");
            if late {
                return got;
            }
        })
    };
    let start = Arc::new(Barrier::new(2));
    let taking = ["a", "b"].map(|file| {
        let start = start.clone();
        thread::spawn(move || {
            promise();
            let rules = only(file);
            start.wait();
            expect(everywhere(&rules), Ok(0), "limits while others take them");
        })
    });
    for thread in taking {
        thread.join().expect("a thread that takes limits");
    }
    over.store(true, SeqCst);
    let neither = Some((EACCES, EACCES));
    expect(
        changing.join().expect("it"),
        neither,
        "a thread that changes",
    );
    expect(starting.join().expect("it"), neither, "the last thread");
    expect(reads("a"), Err(EACCES), "the first file");
    expect(reads("b"), Err(EACCES), "the second");
}

/// A thread whose ring does requests as somebody else when the limits come
/// has them afterwards. Who the ring stands in for keeps what it had.
fn standing_in() {
    let (begun, begins) = channel();
    let over = Arc::new(AtomicBool::new(false));
    let busy = {
        let over = over.clone();
        thread::spawn(move || {
            let ring = Ring::new(4);
            let other = must(ring.register(register::PERSONALITY, 0, 0), "a personality");
            let as_other = |request: Sqe| Sqe {
                personality: other as u16,
                ..request
            };
            let zeroes = must(File::open("/dev/zero"), "open zeroes");
            let mut buffer = vec![0; 1 << 20];
            let read = Sqe::new(Op::READ, 1).on(&zeroes).into(&mut buffer);
            // What the limits come with may cut it short.
            let reads_on = || expect(ring.run(as_other(read)) > 0, true, "a long read");
            reads_on();
            must(begun.send(()), "say so");
            while !over.load(SeqCst) {
                reads_on();
            }
            let path = text(&path("b"));
            let open = Sqe::new(Op::OPENAT, 2).fd(CWD as i32).at(at(&path), 0);
            let own = ring.run(open);
            let others = ring.run(as_other(open));
            (reads("b"), own, others > 2)
        })
    };
    must(begins.recv(), "a thread that reads");
    promise();
    expect(everywhere(&only("a")), Ok(0), "limits for every thread");
    over.store(true, SeqCst);
    let got = busy.join().expect("the thread");
    expect(
        got,
        (Err(EACCES), -EACCES, true),
        "its calls, requests, and those as another",
    );
}

fn main() {
    tree(&["a", "b"]);
    limited("threads with and without limits", replaced);
    limited("the limits of one thread", spread);
    limited("a call that fails", failed);
    for _ in 0..ROUNDS {
        limited("busy threads", busy);
        limited("a thread that acts as another", standing_in);
    }
}
