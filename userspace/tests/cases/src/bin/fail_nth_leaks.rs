//! A call that fails halfway for want of memory gives back what it took until
//! then. Each call runs with its first request for memory failing, then with
//! its second, and so on until none fails, over and over. After that there are
//! as many processes, descriptors and namespaces as before, and no less memory
//! than what a page lost in each round would make.

use std::fs;
use std::time::{Duration, Instant};

use cases::failing::Countdown;
use cases::groups::Group;
use cases::memory::{
    check, kib_of_machine, Region, MAP_ANONYMOUS, MAP_PRIVATE, PAGE, PROT_NONE, PROT_RW,
};
use cases::namespaces::{
    CLONE_NEWCGROUP, CLONE_NEWIPC, CLONE_NEWNET, CLONE_NEWNS, CLONE_NEWPID, CLONE_NEWUSER,
    CLONE_NEWUTS,
};
use cases::raw::{at, call, text, Sys, ENOMEM};
use cases::uring::{set_up, Params};
use cases::{cpu, fail, sys};

const ROUNDS: u32 = 200;
const WARM_UP: u32 = 30;
/// Less than a page lost in each round, and more than what free memory moves
/// by on its own.
const THRESHOLD_KIB: i64 = 600;
const PATIENCE: Duration = Duration::from_secs(3);

const SIGCHLD: u64 = 17;
const SIGKILL: i32 = 9;
const CLONE_PIDFD: u64 = 0x1000;
const MREMAP_MAYMOVE: u64 = 1;
const MREMAP_FIXED: u64 = 2;

/// What the program does that `execve` starts: says whether a request failed.
const FAILED: i32 = 3;
const REFUSED: i32 = 4;

fn main() {
    if std::env::args().nth(1).as_deref() == Some("started") {
        let failed = Countdown::open().left() == 0;
        std::process::exit(if failed { FAILED } else { 0 });
    }
    let countdown = Countdown::open();
    cpu::pin(0);
    let group = Group::new("fail_nth", "+pids");
    group.set("cgroup.procs", std::process::id());
    let test = Test { countdown, group };

    test.keeps("fork", || made(SIGCHLD));
    let kinds = [
        ("a user namespace", CLONE_NEWUSER),
        ("a pid namespace", CLONE_NEWPID),
        ("a mount namespace", CLONE_NEWNS),
        ("a network namespace", CLONE_NEWNET),
        (
            "the small namespaces",
            CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWCGROUP,
        ),
    ];
    for (name, flags) in kinds {
        test.keeps(name, || made(flags | SIGCHLD));
    }
    test.keeps("a child with a descriptor", || made(CLONE_PIDFD | SIGCHLD));
    test.keeps("mremap", moved);
    test.keeps("a pipe", piped);
    test.keeps("io_uring_setup", || {
        let mut params = Params::flags(0);
        set_up(8, &mut params).map(drop)
    });
    test.programs();
    Group::root().set("cgroup.procs", std::process::id());
    test.group.remove();
}

struct Test {
    countdown: Countdown,
    group: Group,
}

/// What a call must not use up.
#[derive(Debug, PartialEq)]
struct Held {
    processes: u64,
    descriptors: usize,
}

impl Test {
    fn held(&self) -> Held {
        Held {
            processes: self.group.number("pids.current", ""),
            descriptors: fs::read_dir("/proc/self/fd").unwrap().count(),
        }
    }

    /// `call` returns what the kernel says once everything that it made is
    /// gone again.
    fn keeps(&self, name: &str, mut call: impl FnMut() -> Result<(), i32>) {
        let mut most = 0;
        let mut round = || {
            let failed = self.countdown.each(&mut call, |result| match result {
                Ok(()) | Err(ENOMEM) => {}
                Err(errno) => fail(format!("{name}: errno {errno} without memory")),
            });
            most = most.max(failed);
        };
        (0..WARM_UP).for_each(|_| round());
        self.settles(name, || (0..ROUNDS).for_each(|_| round()));
        println!("{name}: up to {most} requests");
        check(name, most > 0, true);
    }

    /// Runs `rounds`, after which everything is as before.
    fn settles(&self, name: &str, rounds: impl FnOnce()) {
        let (held, free) = (self.held(), free());
        rounds();
        let start = Instant::now();
        loop {
            let (now, lost) = (self.held(), free - self::free());
            if now == held && lost < THRESHOLD_KIB {
                println!("{name}: {lost} KiB less");
                return;
            }
            if start.elapsed() > PATIENCE {
                fail(format!("{name}: {held:?} became {now:?}, {lost} KiB lost"));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// `execve`, which either fails and leaves the caller as it is, or starts
    /// the program, or ends the process once the old program is gone.
    fn programs(&self) {
        let path = text("/proc/self/exe");
        let args = [text("fail_nth_leaks"), text("started")];
        let argv = [at(&args[0]), at(&args[1]), 0];
        let run = |nth: u32| {
            let child = sys::spawn(|| {
                let countdown = Countdown::open();
                countdown.set(nth);
                let refused = call(Sys::execve, [at(&path), argv.as_ptr() as u64, 0]);
                check("execve", refused, Err(ENOMEM));
                REFUSED
            });
            sys::wait(child)
        };
        let round = || {
            let mut seen = [0; 3];
            for nth in 1.. {
                let status = run(nth);
                match (sys::exit_code(status), sys::term_signal(status)) {
                    (Some(0), _) => break,
                    (Some(FAILED), _) => seen[0] += 1,
                    (Some(REFUSED), _) => seen[1] += 1,
                    (_, Some(SIGKILL)) => seen[2] += 1,
                    _ => fail(format!("request {nth} of execve ended it with {status:#x}")),
                }
            }
            seen
        };
        let [ran, refused, killed] = round();
        println!("execve: {ran} ran, {refused} refused, {killed} killed");
        check("execve", refused > 0, true);
        let count = ROUNDS / 10;
        let rounds = |count| {
            for _ in 0..count {
                round();
            }
        };
        rounds(count / 4);
        self.settles("execve", || rounds(count));
    }
}

fn free() -> i64 {
    kib_of_machine("MemFree") as i64
}

/// Makes a child that ends at once.
fn made(flags: u64) -> Result<(), i32> {
    let mut pidfd = -1i32;
    match call(Sys::clone, [flags, 0, &raw mut pidfd as u64, 0, 0])? {
        // SAFETY: the child has nothing to clean up.
        0 => unsafe { sys::_exit(0) },
        child => {
            if flags & CLONE_PIDFD != 0 {
                call(Sys::close, [pidfd as u64])?;
            }
            let status = sys::wait(child as sys::Pid);
            check("a child", sys::exit_code(status), Some(0));
            Ok(())
        }
    }
}

/// Moves pages to where there is no page table.
fn moved() -> Result<(), i32> {
    const FAR: usize = (1 << 30) / PAGE;
    let far = Region::map(FAR, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1)?;
    let region = Region::map(3, PROT_RW, MAP_PRIVATE | MAP_ANONYMOUS, -1)?;
    (0..3).for_each(|page| region.set(page, 9));
    let target = far.page(FAR / 2) as u64;
    let len = (3 * PAGE) as u64;
    let flags = MREMAP_MAYMOVE | MREMAP_FIXED;
    let there = call(Sys::mremap, [region.at as u64, len, len, flags, target]);
    if there.is_ok() {
        check("a page that moved", far.get(FAR / 2 + 2), 9);
        // The place it left is free, and `region` unmaps it.
        return Ok(());
    }
    check("a page that stayed", region.get(2), 9);
    let left = region.resident();
    check("the pages that stayed", left, Ok(vec![true; 3]));
    there.map(drop)
}

fn piped() -> Result<(), i32> {
    let (read, write) = sys::pipe_pair();
    let bytes = [1u8; 5 * PAGE];
    let written = call(
        Sys::write,
        [write as u64, bytes.as_ptr() as u64, bytes.len() as u64],
    );
    if let Ok(written) = written {
        check("what a pipe took", written > 0, true);
    }
    for end in [read, write] {
        call(Sys::close, [end as u64])?;
    }
    written.map(drop)
}
