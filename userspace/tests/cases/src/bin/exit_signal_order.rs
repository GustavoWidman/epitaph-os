//! Whoever collects a child or a tracee with a wait has the signal for its
//! end by then. One process asks without a pause while others end on another
//! CPU.

use std::ffi::c_int;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use cases::identity::must;
use cases::raw::{call, Sys};
use cases::signals::{self, take_within};
use cases::supervise::{close, end_with_parent, pidfd_open, ready, shared, PATIENCE};
use cases::trace::{own_tid, ptrace, wait_status, SEIZE, TRACEME, WALL};
use cases::{cpu, fail, sys};

const POLLIN: u32 = 1;
const P_PIDFD: u64 = 3;
const WEXITED: u64 = 4;
const PR_SET_CHILD_SUBREAPER: u64 = 36;
const SA_NOCLDWAIT: c_int = 2;

/// How long each kind of end is tried, and how often at most.
const SPAN: Duration = Duration::from_millis(250);
const ROUNDS: u32 = 2000;

static CAUGHT: AtomicU32 = AtomicU32::new(0);

extern "C" fn catch(_: c_int) {
    CAUGHT.fetch_add(1, Ordering::Relaxed);
}

/// Counts rounds until their time is up.
fn rounds() -> impl Iterator<Item = u32> {
    let start = Instant::now();
    (0..ROUNDS).take_while(move |_| start.elapsed() < SPAN)
}

/// Asks `news` without a pause until it has some.
fn spin<T>(what: &str, mut news: impl FnMut() -> Option<T>) -> T {
    let start = Instant::now();
    loop {
        if let Some(value) = news() {
            return value;
        }
        if start.elapsed() > PATIENCE {
            fail(format!("nothing came of {what}"));
        }
    }
}

/// The child or tracee that ended, one of those `pid` stands for.
fn collect(pid: sys::Pid, what: &str) -> sys::Pid {
    spin(what, || {
        let (got, _) = must(wait_status(pid, WALL | sys::WNOHANG), what);
        (got != 0).then_some(got)
    })
}

/// Fails the test unless the blocked `SIGCHLD` of `pid`, just collected, is
/// pending.
fn has_heard(pid: sys::Pid, what: &str) {
    let signal = take_within(sys::SIGCHLD, Duration::ZERO);
    match signal.map(|signal| signal.first) {
        Some(sender) if sender == pid => {}
        other => fail(format!(
            "{what}: collected {pid}, with a signal from {other:?}"
        )),
    }
}

/// A child that ends on `cpu` once it has run `body`.
fn child(cpu: usize, body: impl FnOnce()) -> sys::Pid {
    sys::spawn(|| {
        cpu::pin(cpu);
        body();
        0
    })
}

fn handled(cpu: usize) {
    sys::set_handler(sys::SIGCHLD, catch as *const () as usize, sys::SA_RESTART);
    for _ in rounds() {
        let before = CAUGHT.load(Ordering::Relaxed);
        collect(child(cpu, || {}), "a child");
        let ran = CAUGHT.load(Ordering::Relaxed) - before;
        if ran != 1 {
            fail(format!("the handler ran {ran} times for a collected child"));
        }
    }
}

fn plain(cpu: usize) {
    signals::block(&[sys::SIGCHLD]);
    for _ in rounds() {
        has_heard(collect(child(cpu, || {}), "a child"), "a child");
    }
}

/// A process that is its parent's tracee as well.
fn traced_by_parent(cpu: usize) {
    signals::block(&[sys::SIGCHLD]);
    for _ in rounds() {
        let pid = child(cpu, || {
            must(ptrace(TRACEME, 0, 0, 0), "PTRACE_TRACEME");
        });
        has_heard(collect(pid, "a traced child"), "a traced child");
    }
}

/// `waitid` has to find a child whose pidfd says that it has ended.
fn named_by_pidfd(cpu: usize) {
    signals::block(&[sys::SIGCHLD]);
    for _ in rounds() {
        let pid = child(cpu, || {});
        let pidfd = must(pidfd_open(pid, 0), "pidfd_open");
        spin("a pidfd", || (ready(pidfd, POLLIN) != 0).then_some(()));
        let mut info = [0i32; 32];
        let options = WEXITED | sys::WNOHANG as u64;
        let args = [P_PIDFD, pidfd as u64, info.as_mut_ptr() as u64, options, 0];
        must(call(Sys::waitid, args), "waitid");
        // The pid is at byte 16, and 0 where there was nothing to report.
        if info[4] != pid {
            fail(format!("waitid for an ended child says {}", info[4]));
        }
        has_heard(pid, "a child with a pidfd");
        close(pidfd);
    }
}

/// A parent that leaves no zombies hears of the end before it has no child.
fn unwaited(cpu: usize) {
    signals::block(&[sys::SIGCHLD]);
    sys::set_handler(sys::SIGCHLD, catch as *const () as usize, SA_NOCLDWAIT);
    for _ in rounds() {
        let pid = child(cpu, || {});
        spin("a child that nobody waits for", || {
            match wait_status(pid, WALL | sys::WNOHANG) {
                Ok((0, _)) => None,
                Err(sys::ECHILD) => Some(()),
                other => fail(format!("wait4 with SA_NOCLDWAIT: {other:?}")),
            }
        });
        has_heard(pid, "a child that nobody waits for");
    }
}

/// The caller inherits a zombie from a child that ends. The two signals may
/// become one, which is there with the first that a wait finds.
fn inherited(cpu: usize) {
    signals::block(&[sys::SIGCHLD]);
    must(
        call(Sys::prctl, [PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0]),
        "PR_SET_CHILD_SUBREAPER",
    );
    for _ in rounds() {
        child(cpu, || {
            let orphan = sys::spawn(|| 0);
            let args = [1, orphan as u64, 0, WEXITED | 0x0100_0000, 0];
            // Leaves it a zombie: P_PID and WNOWAIT.
            must(call(Sys::waitid, args), "waitid with WNOWAIT");
        });
        collect(-1, "an orphan or its parent");
        if take_within(sys::SIGCHLD, Duration::ZERO).is_none() {
            fail("collected an orphan or its parent without a signal");
        }
        collect(-1, "the other one");
        take_within(sys::SIGCHLD, Duration::ZERO);
    }
}

/// What a tracer and the process that makes its tracees tell each other.
struct Exchange(&'static [AtomicU64; 3]);

impl Exchange {
    fn new() -> Exchange {
        Exchange(shared())
    }

    /// Offers the caller, or a child of it, to the tracer.
    fn offer(&self, id: sys::Pid) {
        self.0[0].store(id as u64, Ordering::Release);
    }

    /// The tracee waits until it is traced.
    fn until_traced(&self) {
        let [_, traced, _] = self.0;
        spin("a tracer", || {
            traced
                .compare_exchange(1, 0, Ordering::AcqRel, Ordering::Relaxed)
                .ok()
        });
    }

    fn is_over(&self) -> bool {
        self.0[2].load(Ordering::Acquire) != 0
    }

    /// Seizes each tracee that `maker` offers and collects it. Before the
    /// last one goes on, `maker` can see that it makes no more.
    fn trace(&self, maker: sys::Pid, what: &str) {
        let [offered, traced, over] = self.0;
        let mut rounds = rounds();
        while !self.is_over() {
            let id = spin(what, || {
                Some(offered.swap(0, Ordering::AcqRel)).filter(|&id| id != 0)
            }) as sys::Pid;
            must(ptrace(SEIZE, id, 0, 0), "PTRACE_SEIZE");
            if rounds.next().is_none() {
                over.store(1, Ordering::Release);
            }
            traced.store(1, Ordering::Release);
            has_heard(collect(id, what), what);
        }
        if sys::wait(maker) != 0 {
            fail(format!("{what}: the process that makes them failed"));
        }
        take_within(sys::SIGCHLD, Duration::ZERO);
    }
}

/// A parent hears of the end once the tracer elsewhere has collected it.
fn traced_by_another(cpus: &[usize]) {
    signals::block(&[sys::SIGCHLD]);
    let exchange = Exchange::new();
    let parent = child(cpus[1], || {
        end_with_parent();
        while !exchange.is_over() {
            let pid = child(cpus[2 % cpus.len()], || exchange.until_traced());
            exchange.offer(pid);
            let what = "a child that another traces";
            has_heard(collect(pid, what), what);
        }
    });
    exchange.trace(parent, "a tracee of another parent");
}

fn traced_thread(cpu: usize) {
    signals::block(&[sys::SIGCHLD]);
    let exchange = Exchange::new();
    let process = child(cpu, || {
        end_with_parent();
        while !exchange.is_over() {
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    exchange.offer(own_tid());
                    exchange.until_traced();
                });
            });
        }
    });
    exchange.trace(process, "a traced thread");
}

/// A way to end and to be collected, tried between the CPUs given.
type Kind = (&'static str, fn(&[usize]));

const KINDS: [Kind; 8] = [
    ("handled", |cpus| handled(cpus[1])),
    ("plain", |cpus| plain(cpus[1])),
    ("named_by_pidfd", |cpus| named_by_pidfd(cpus[1])),
    ("unwaited", |cpus| unwaited(cpus[1])),
    ("traced_by_parent", |cpus| traced_by_parent(cpus[1])),
    ("traced_by_another", traced_by_another),
    ("traced_thread", |cpus| traced_thread(cpus[1])),
    ("inherited", |cpus| inherited(cpus[1])),
];

/// Each kind has a process of its own, so that the others are tried after one
/// that fails.
fn main() {
    let cpus = cpu::need(2);
    cpu::pin(cpus[0]);
    let mut late = Vec::new();
    for (name, kind) in KINDS {
        let tried = sys::spawn(|| {
            kind(&cpus);
            0
        });
        if sys::wait(tried) != 0 {
            late.push(name);
        }
    }
    if !late.is_empty() {
        fail(format!("collected without the signal: {}", late.join(", ")));
    }
}
