use alloc::{
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    hint::spin_loop,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    time::Duration,
};

use abi::{OpenFlags, Signal, Timespec, AT_FDCWD};
use cred::{Cred, UserNs};
use vfs::{tmpfs::Tmpfs, Caller, Dev, FdTable, FsContext, Host, Vfs};

use super::{check, sched::Join, Test, TestResult};
use crate::{
    arch::{Arch, Cpu, CurrentArch, User},
    dev,
    mm::{
        user::{Access, AddressSpace, Advice, Backing, Placement, Protection, Sharing, VmaName},
        VirtAddr, PAGE_SIZE,
    },
    namespace::{Namespaces, PidNs},
    percpu::{self, CpuSet},
    pipe::pause,
    process::{
        self, current, group,
        init::{end_apart, orphan, orphan_on},
        membership::Birthplace,
        pid::{self, FIRST_REUSED, PID_MAX},
        signal, Mm, Process,
    },
    sched::{
        self,
        pause::{at, forget, Point},
        State, Task,
    },
    terminal::job,
    time,
};

pub(super) const TESTS: &[Test] = &[
    ("pid_reuse", pid_reuse),
    ("shared_counts_go_with_mm", shared_counts_go_with_mm),
    ("walk_keeps_no_space_alive", walk_keeps_no_space_alive),
    ("namespaces_go_unlocked", namespaces_go_unlocked),
    ("directories_go_unlocked", directories_go_unlocked),
    ("fifo_meets_who_left", fifo_meets_who_left),
    ("signal_between_looks", signal_between_looks),
    ("setpgid_meets_setsid", setpgid_meets_setsid),
    ("setpgid_meets_last_member", setpgid_meets_last_member),
    ("setpgid_meets_fork", setpgid_meets_fork),
    ("members_of_groups", members_of_groups),
    ("registers_stay", registers_stay),
];

/// Ids start over past the highest and skip every one still in use, given
/// out in turn or asked for.
fn pid_reuse() -> TestResult {
    let start = pid::set_next(PID_MAX - 1);
    let allocate = || pid::allocate().map_err(|_| "no id is free");
    let last = allocate()?;
    let kept = pid::claim(FIRST_REUSED + 1).map_err(|_| "a free id cannot be claimed")?;
    let first = allocate()?;
    let second = allocate()?;
    check(last.get() == PID_MAX - 1, "the last id is not the highest")?;
    check(first.get() == FIRST_REUSED, "ids do not start over")?;
    check(
        second.get() == kept.get() + 1,
        "an id in use was given out, or a free one skipped",
    )?;
    check(
        pid::claim(second.get()).is_err(),
        "an id in use was claimed",
    )?;
    drop(second);
    let ahead = pid::claim(FIRST_REUSED + 5).map_err(|_| "a free id cannot be claimed")?;
    for expected in [3, 4, 6] {
        let next = allocate()?.get();
        check(
            next == FIRST_REUSED + expected,
            "an id claimed ahead was given out",
        )?;
    }
    drop(ahead);
    pid::set_next(start);
    Ok(())
}

/// Pages of the address space that `shared_counts_go_with_mm` maps.
const PAGES: u64 = 16;
/// How long each CPU takes the lock of the address space over and over once
/// all of them are there, which makes them wait for each other far more
/// often than it takes to split it.
const CROWDED: Duration = Duration::from_millis(20);

/// What CPUs count on the side while they share the lock of an address
/// space is counted by the time it goes, also if nobody took the lock alone
/// since: its drop checks the count against its tables. With one CPU the
/// lock is never shared.
fn shared_counts_go_with_mm() -> TestResult {
    let space = AddressSpace::new().map_err(|_| "no memory for an address space")?;
    let mm = Mm::new(space, UserNs::INITIAL);
    let len = PAGES * PAGE_SIZE as u64;
    let start = mm
        .with(|space| {
            space.map(
                Placement::Anywhere,
                len as usize,
                Protection::READ.union(Protection::WRITE),
                Sharing::Private,
                Backing::Anonymous,
                VmaName::Anonymous,
            )
        })
        .map_err(|_| "mmap failed")?
        .as_u64();
    for page in (start..start + len).step_by(PAGE_SIZE) {
        mm.with(|space| space.handle_fault(VirtAddr::new(page), Access::Write))
            .map_err(|_| "a write to new memory failed")?;
    }
    let online = percpu::online();
    let join = Join::new();
    let ready = Arc::new(AtomicUsize::new(0));
    for cpu in online.iter() {
        let (mm, ready) = (mm.clone(), ready.clone());
        join.spawn_on(CpuSet(1 << cpu), move || {
            ready.fetch_add(1, Ordering::AcqRel);
            while ready.load(Ordering::Acquire) < online.len() {
                spin_loop();
            }
            let end = time::now() + CROWDED;
            while time::now() < end {
                mm.with(|_| (0..200).for_each(|_| spin_loop()));
                // Long enough for another CPU to take it in between.
                (0..200).for_each(|_| spin_loop());
            }
            Ok(())
        })?;
    }
    join.wait(online.len())?;
    // With the lock shared, the pages that go are counted on the side.
    mm.advise(start..start + len, Advice::Discard { locked: false })
        .map_err(|_| "MADV_DONTNEED failed")?;
    drop(mm);
    Ok(())
}

/// A walk of every address space holds only the one it looks at: one that
/// its last user lets go of while the walk looks at another goes then, with
/// its pages and its slots in swap, not once the walk ends.
fn walk_keeps_no_space_alive() -> TestResult {
    let new = || {
        AddressSpace::new()
            .map(|space| Mm::new(space, UserNs::INITIAL))
            .map_err(|_| "no memory for an address space")
    };
    let (first, second) = (new()?, new()?);
    let weak: [Weak<Mm>; 2] = [Arc::downgrade(&first), Arc::downgrade(&second)];
    let mut held = [Some(first), Some(second)];
    let mut left = None;
    crate::process::for_each_mm(|mm| {
        let Some(at) = weak
            .iter()
            .position(|w| core::ptr::eq(w.as_ptr(), Arc::as_ptr(mm)))
        else {
            return;
        };
        if left.is_none() {
            // The other one's last user lets go of it.
            let other = 1 - at;
            held[other] = None;
            left = Some(weak[other].strong_count());
        }
    });
    check(
        left.is_some(),
        "the walk did not come to the address spaces",
    )?;
    check(
        left == Some(0),
        "an address space let go of during a walk stayed until the walk ended",
    )?;
    drop(held);
    check(
        weak.iter().all(|w| w.strong_count() == 0),
        "an address space outlived its users",
    )
}

/// How long a thread changes its places while another looks at them.
const CHANGING_PLACES: Duration = Duration::from_millis(300);

/// How many mounts went, and how many of them with interrupts masked.
#[derive(Default)]
pub(super) struct Gone {
    all: AtomicUsize,
    masked: AtomicUsize,
}

/// The host of a filesystem that goes with its last mount, which it counts.
struct Counting(Arc<Gone>);

impl Host for Counting {
    fn now(&self) -> Timespec {
        Timespec::default()
    }
}

impl Drop for Counting {
    fn drop(&mut self) {
        let enabled = CurrentArch::cpu().disable_interrupts();
        CurrentArch::cpu().restore_interrupts(enabled);
        self.0.all.fetch_add(1, Ordering::Relaxed);
        if !enabled {
            self.0.masked.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// A tree of one filesystem, which `gone` counts as it goes.
fn tree(gone: &Arc<Gone>) -> Vfs {
    let host = Arc::new(Counting(gone.clone()));
    let fs = Tmpfs::unlimited(Dev::new(0, 97), host, 0o755);
    Vfs::new(fs, Arc::new(dev::Devices))
}

/// Has a thread of a process of its own `change` its places over and over on
/// one CPU, each the only one to keep a mount, while another CPU has a
/// `look` at the process. Either may be the last to let go of a mount, which
/// must go with interrupts enabled.
fn places_go_unlocked(change: fn(&Arc<Gone>), look: fn(&Process)) -> TestResult {
    let mut cpus = percpu::online().iter();
    let (Some(first), Some(second)) = (cpus.next(), cpus.next()) else {
        return Ok(());
    };
    let gone = Arc::new(Gone::default());
    let over = Arc::new(AtomicBool::new(false));
    let ended = Arc::new(AtomicBool::new(false));

    // Nobody wakes the parent.
    let parent = Lone::new(&gone, || {})?;
    let child = {
        let (gone, over, ended) = (gone.clone(), over.clone(), ended.clone());
        Lone::new(&gone.clone(), move || {
            while !over.load(Ordering::Relaxed) {
                change(&gone);
                sched::reschedule_if_needed();
            }
            ended.store(true, Ordering::Release);
        })?
    };
    Birthplace::reserve(parent.thread(), None, false)
        .map_err(|_| "the fork was refused")?
        .add_process(parent.thread(), &child.process, &child.task);
    sched::set_affinity(&child.task, CpuSet(1 << second));
    sched::wake(&child.task);

    let join = Join::new();
    let (process, looks) = (child.process.clone(), gone.clone());
    join.spawn_on(CpuSet(1 << first), move || {
        let end = time::now() + CHANGING_PLACES;
        while time::now() < end && looks.masked.load(Ordering::Relaxed) == 0 {
            look(&process);
            sched::reschedule_if_needed();
        }
        Ok(())
    })?;
    join.wait(1)?;
    over.store(true, Ordering::Relaxed);
    while !ended.load(Ordering::Acquire) {
        sched::yield_now();
    }
    child.end();
    parent.end();
    check(gone.all.load(Ordering::Relaxed) > 0, "no mount went")?;
    let masked = gone.masked.load(Ordering::Relaxed);
    check(masked == 0, "a mount went with interrupts masked")
}

/// A process of one thread, which runs only in the kernel.
pub(super) struct Lone {
    pub(super) process: Arc<Process>,
    pub(super) task: Arc<Task>,
    /// Unless the table of processes has it.
    number: Option<pid::NewPid>,
}

impl Lone {
    /// One in a tree that `gone` counts, whose thread runs `body` once it is
    /// woken.
    pub(super) fn new(
        gone: &Arc<Gone>,
        body: impl FnOnce() + Send + 'static,
    ) -> Result<Lone, &'static str> {
        let number = pid::allocate().map_err(|_| "no id is free")?;
        Lone::with(number, &tree(gone), None, FdTable::new(0), body)
    }

    /// [`Lone::new`] with the memory of `mm`.
    pub(super) fn in_space(
        gone: &Arc<Gone>,
        mm: Arc<Mm>,
        body: impl FnOnce() + Send + 'static,
    ) -> Result<Lone, &'static str> {
        let number = pid::allocate().map_err(|_| "no id is free")?;
        Lone::with(number, &tree(gone), Some(mm), FdTable::new(0), body)
    }

    /// One with all of `tree` before it.
    pub(super) fn with(
        number: pid::NewPid,
        tree: &Vfs,
        mm: Option<Arc<Mm>>,
        files: FdTable,
        body: impl FnOnce() + Send + 'static,
    ) -> Result<Lone, &'static str> {
        let namespaces = Namespaces::initial(tree.mounts().clone());
        Self::among(namespaces, number, tree, mm, files, body)
    }

    /// The same in these `namespaces`.
    pub(super) fn among(
        namespaces: Arc<Namespaces>,
        number: pid::NewPid,
        tree: &Vfs,
        mm: Option<Arc<Mm>>,
        files: FdTable,
        body: impl FnOnce() + Send + 'static,
    ) -> Result<Lone, &'static str> {
        let fs = Arc::new(FsContext::new(tree.root()));
        let made = orphan(&number, mm, Arc::new(files), fs, namespaces, move || {
            body();
            sched::exit
        });
        let (process, task) = made.map_err(|_| "no kernel stack")?;
        Ok(Lone {
            process,
            task,
            number: Some(number),
        })
    }

    /// [`Lone::new`] as a member of the pid namespace `pids`.
    pub(super) fn in_pids(
        pids: &PidNs,
        body: impl FnOnce() + Send + 'static,
    ) -> Result<Lone, &'static str> {
        let number = pid::allocate().map_err(|_| "no id is free")?;
        let identity = pids.enter(number.get(), &[]);
        let identity = identity.map_err(|_| "no number is free")?;
        let stack = sched::user_stack().map_err(|_| "no kernel stack")?;
        let tree = tree(&Arc::default());
        let namespaces = Namespaces::initial(tree.mounts().clone());
        let (files, fs) = (FdTable::new(0), FsContext::new(tree.root()));
        let (files, fs) = (Arc::new(files), Arc::new(fs));
        let (process, task) = orphan_on(stack, identity, None, files, fs, namespaces, move || {
            body();
            sched::exit
        });
        Ok(Lone {
            process,
            task,
            number: Some(number),
        })
    }

    /// The process of `task`, its only thread, which nobody wakes.
    pub(super) fn of(task: Arc<Task>) -> Lone {
        let process = task.user().expect("a user task").process().clone();
        Lone {
            process,
            task,
            number: None,
        }
    }

    pub(super) fn thread(&self) -> &process::Thread {
        self.task.user().expect("a user task")
    }

    /// Exits, and is reaped.
    pub(super) fn end(self) {
        end_apart(self.process, self.task);
        drop(self.number);
    }
}

/// The namespaces of a thread that another looks up go without the lock of
/// the threads of its process.
fn namespaces_go_unlocked() -> TestResult {
    let change = |gone: &Arc<Gone>| {
        let task = current();
        let thread = task.thread();
        let namespaces = Namespaces::initial(tree(gone).mounts().clone());
        thread.set_places(thread.fs(), namespaces);
    };
    places_go_unlocked(change, |process| drop(process.net()))
}

/// The directories of a thread that `pivot_root` looks at go without the
/// lock of the process table.
fn directories_go_unlocked() -> TestResult {
    let change = |gone: &Arc<Gone>| {
        let task = current();
        let thread = task.thread();
        let fs = Arc::new(FsContext::new(tree(gone).root()));
        thread.set_places(fs, thread.namespaces());
    };
    places_go_unlocked(change, |_| {
        process::for_each_fs(|_| (0..100).for_each(|_| spin_loop()));
    })
}

/// How long an open of a FIFO may take that has met its other side.
const MEETING: Duration = Duration::from_secs(2);

/// Who opens a FIFO meets the one that waited there, even if that one is gone
/// before it looks.
fn fifo_meets_who_left() -> TestResult {
    let gone = Arc::new(Gone::default());
    let tree = Arc::new(tree(&gone));
    as_root(&tree, |caller| {
        tree.mknodat(caller, AT_FDCWD, b"/fifo", 0o010_600, Dev::new(0, 0))
    })
    .map_err(|_| "no fifo")?;
    let (reads, writes) = (OpenFlags::O_RDONLY, OpenFlags::O_WRONLY);
    for (waits, comes) in [(writes, reads), (reads, writes)] {
        let opener = |flags: OpenFlags| {
            let (tree, done) = (tree.clone(), Arc::new(AtomicBool::new(false)));
            let ended = done.clone();
            let lone = Lone::new(&gone, move || {
                // Closes it at once.
                let opened = open_fifo(&tree, flags);
                ended.store(opened.is_ok(), Ordering::Release);
            });
            lone.map(|lone| (lone, done))
        };
        let (waiter, waiter_done) = opener(waits)?;
        let (comer, comer_done) = opener(comes)?;
        sched::wake(&waiter.task);
        let end = time::now() + MEETING;
        let until = |holds: &dyn Fn() -> bool| {
            while !holds() && time::now() < end {
                sched::yield_now();
            }
            holds()
        };
        let waited = until(&|| waiter.task.state() == State::Blocked);
        pause::TASK.store(Arc::as_ptr(&comer.task).addr(), Ordering::SeqCst);
        sched::wake(&comer.task);
        let left = until(&|| waiter_done.load(Ordering::Acquire));
        pause::TASK.store(0, Ordering::SeqCst);
        let met = until(&|| comer_done.load(Ordering::Acquire));
        if !met {
            // Lets go of whoever still waits.
            let _ = open_fifo(&tree, OpenFlags::O_RDWR);
            while !(waiter_done.load(Ordering::Acquire) && comer_done.load(Ordering::Acquire)) {
                sched::yield_now();
            }
        }
        waiter.end();
        comer.end();
        check(waited, "an open did not wait for the other side")?;
        check(left, "an open did not end once the other side came")?;
        check(
            met,
            "an open missed the other side, which had waited for it",
        )?;
    }
    Ok(())
}

/// How long a thread gets to hear of a signal.
const HEARING: Duration = Duration::from_secs(2);

/// A thread that has looked for signals, found none and is about to sleep
/// hears of one that comes right then, whomever it is for: before the thread
/// is marked blocked, when nobody wakes it, and after. One that it blocks does
/// not keep it awake.
fn signal_between_looks() -> TestResult {
    type Send = fn(&Lone);
    let sends: [(Send, &str); 4] = [
        (
            |lone| {
                let _ = signal::send_thread(&lone.task, own(Signal::SIGUSR1));
            },
            "a signal to a thread that went to sleep was lost",
        ),
        (
            |lone| {
                let _ = signal::send_process(&lone.process, own(Signal::SIGUSR1));
            },
            "a signal to a process whose thread went to sleep was lost",
        ),
        (
            |lone| {
                let _ = signal::send_process(&lone.process, own(Signal::SIGKILL));
            },
            "a thread that went to sleep did not hear of the end",
        ),
        (
            |lone| {
                signal::change_mask(lone.thread(), |signals| {
                    signals.mask &= !signal::bit(Signal::SIGUSR2);
                });
            },
            "a thread that let a signal through went to sleep",
        ),
    ];
    for point in [Point::Looked, Point::Marked] {
        for (send, lost) in sends {
            check(hears(point, send)?, lost)?;
        }
    }
    Ok(())
}

fn own(signal: Signal) -> abi::Siginfo {
    signal::info(signal, signal::SI_USER)
}

/// Whether a thread wakes up for what `send` does at `point`. It blocks
/// `SIGUSR2`, of which it has one.
fn hears(point: Point, send: fn(&Lone)) -> Result<bool, &'static str> {
    let gone = Arc::new(Gone::default());
    let (over, sent, early) = (flag(), flag(), flag());
    // Nobody wakes the parent.
    let parent = Lone::new(&gone, || {})?;
    let ended = Arc::new(AtomicUsize::new(0));
    let child = {
        let (over, sent, early, ended) = (over.clone(), sent.clone(), early.clone(), ended.clone());
        Lone::new(&gone, move || {
            signal::change_mask(current().thread(), |signals| {
                signals.mask |= signal::bit(Signal::SIGUSR2);
            });
            let _ = signal::send_thread(current().task(), own(Signal::SIGUSR2));
            early.store(signal::pending(), Ordering::Relaxed);
            let mut heard = false;
            sched::sleep_until_woken(None, || {
                heard = signal::pending();
                heard || over.load(Ordering::Acquire)
            });
            let heard = heard && sent.load(Ordering::Relaxed);
            ended.store(1 + usize::from(heard), Ordering::Release);
        })?
    };
    Birthplace::reserve(parent.thread(), None, false)
        .map_err(|_| "the fork was refused")?
        .add_process(parent.thread(), &child.process, &child.task);
    let child = Arc::new(child);
    {
        let (receiver, sent) = (child.clone(), sent.clone());
        at(&child.task, point, move || {
            sent.store(true, Ordering::Relaxed);
            send(&receiver);
        });
    }
    sched::wake(&child.task);
    let end = time::now() + HEARING;
    while ended.load(Ordering::Acquire) == 0 {
        if time::now() >= end {
            // Lets go of the thread, which missed it.
            over.store(true, Ordering::Release);
            sched::wake(&child.task);
        }
        sched::yield_now();
    }
    let heard = ended.load(Ordering::Acquire) == 2;
    forget();
    let child = Arc::into_inner(child).ok_or("an event goes on")?;
    child.end();
    parent.end();
    check(
        !early.load(Ordering::Relaxed),
        "a signal that a thread blocks interrupts it",
    )?;
    check(sent.load(Ordering::Relaxed), "the thread did not sleep")?;
    Ok(heard)
}

fn flag() -> Arc<AtomicBool> {
    Arc::new(AtomicBool::new(false))
}

fn open_fifo(tree: &Vfs, flags: OpenFlags) -> vfs::Result<()> {
    let open = |caller: &Caller| tree.open(caller, AT_FDCWD, b"/fifo", flags, 0);
    as_root(tree, open).map(drop)
}

/// Does `what` as root, from the root of `tree`.
pub(super) fn as_root<R>(tree: &Vfs, what: impl FnOnce(&Caller) -> R) -> R {
    let (fs, files) = (FsContext::new(tree.root()), FdTable::new(0));
    let cred = Arc::new(Cred::root());
    what(&Caller {
        fs: &fs,
        files: &files,
        cred: &cred,
    })
}

/// Processes that never run, for tests of their groups.
struct Family {
    gone: Arc<Gone>,
    /// Leads a session, and the others are its children there.
    parent: Lone,
}

impl Family {
    fn new() -> Result<Family, &'static str> {
        let gone = Arc::new(Gone::default());
        let parent = Lone::new(&gone, || {})?;
        Ok(Family { gone, parent })
    }

    fn child(&self) -> Result<Lone, &'static str> {
        let child = Lone::new(&self.gone, || {})?;
        fork(&self.parent.task, &child.process, &child.task)?;
        Ok(child)
    }
}

/// Has the thread `parent` publish a child.
fn fork(parent: &Task, child: &Arc<Process>, task: &Arc<Task>) -> TestResult {
    let parent = parent.user().ok_or("not a user task")?;
    Birthplace::reserve(parent, None, false)
        .map_err(|_| "the fork was refused")?
        .add_process(parent, child, task);
    Ok(())
}

/// Runs `first` on another CPU, and `then` here once `first` has looked at
/// the groups that it goes by and before it acts on them, unless `then` has
/// to wait for it. With one CPU there is nothing to test.
fn in_between(
    first: impl FnOnce() -> TestResult + Send + 'static,
    then: impl FnOnce() -> TestResult,
) -> TestResult {
    use group::pause::{IS_HELD, TASK};
    let own = sched::current();
    let here = percpu::online().iter().next().ok_or("no CPU")?;
    let there = percpu::online().iter().nth(1).ok_or("no second CPU")?;
    sched::set_affinity(&own, CpuSet(1 << here));
    sched::yield_now();
    let join = Join::new();
    IS_HELD.store(false, Ordering::SeqCst);
    let started = join.spawn_on(CpuSet(1 << there), || {
        TASK.store(Arc::as_ptr(&sched::current()).addr(), Ordering::SeqCst);
        first()
    });
    let result = started.and_then(|_| {
        let end = time::now() + MEETING;
        while !IS_HELD.load(Ordering::SeqCst) && time::now() < end {
            spin_loop();
        }
        let was_held = IS_HELD.load(Ordering::SeqCst);
        let done = then();
        TASK.store(0, Ordering::SeqCst);
        join.wait(1)?;
        check(was_held, "nobody looked at the groups")?;
        done
    });
    sched::set_affinity(&own, CpuSet::ALL);
    result
}

/// A child that starts a session while its parent puts it in a group stays
/// in that session, or cannot start one as it leads the group by then.
fn setpgid_meets_setsid() -> TestResult {
    if percpu::online().len() < 2 {
        return Ok(());
    }
    let family = Family::new()?;
    let child = family.child()?;
    let pid = child.process.pid();
    let (caller, target) = (family.parent.process.clone(), child.process.clone());
    let mut leads = false;
    in_between(
        move || {
            // Refused if the child was first.
            let _ = group::enter(&caller, &target, Some(pid));
            Ok(())
        },
        || {
            leads = job::start_session(&child.process).is_ok();
            Ok(())
        },
    )?;
    let sid = child.process.group().sid;
    child.end();
    family.parent.end();
    check(leads == (sid == pid), "a session lost its leader")
}

/// Nobody enters a group once its last member was reaped.
fn setpgid_meets_last_member() -> TestResult {
    if percpu::online().len() < 2 {
        return Ok(());
    }
    let family = Family::new()?;
    let (child, last) = (family.child()?, family.child()?);
    let pgid = last.process.pid();
    group::enter(&family.parent.process, &last.process, Some(pgid))
        .map_err(|_| "a child leads no group")?;
    let (caller, target) = (family.parent.process.clone(), child.process.clone());
    let mut was_in = false;
    in_between(
        move || {
            // Refused if the last member was gone.
            let _ = group::enter(&caller, &target, Some(pgid));
            Ok(())
        },
        || {
            last.end();
            was_in = child.process.group().pgid == pgid;
            Ok(())
        },
    )?;
    let is_in = child.process.group().pgid == pgid;
    child.end();
    family.parent.end();
    check(was_in == is_in, "a process entered a group that was gone")
}

/// Once a process is in another group, it has no child on its way into the
/// one it left: such a child is there already, or comes to the new one.
fn setpgid_meets_fork() -> TestResult {
    if percpu::online().len() < 2 {
        return Ok(());
    }
    let family = Family::new()?;
    let maker = family.child()?;
    let child = Lone::new(&family.gone, || {})?;
    let pid = maker.process.pid();
    let (parent, process, task) = (
        maker.task.clone(),
        child.process.clone(),
        child.task.clone(),
    );
    let mut was_there = false;
    let result = in_between(
        move || fork(&parent, &process, &task),
        || {
            group::enter(&maker.process, &maker.process, Some(pid))
                .map_err(|_| "a process leads no group")?;
            was_there = process::find(child.process.pid()).is_some();
            Ok(())
        },
    );
    let came_along = child.process.group().pgid == pid;
    child.end();
    maker.end();
    family.parent.end();
    result?;
    check(
        was_there || came_along,
        "a child came to a group that its parent had left",
    )
}

/// The process table knows the members of each group whatever processes come,
/// move, lead and go.
fn members_of_groups() -> TestResult {
    const CHILDREN: usize = 6;
    const STEPS: usize = 600;
    let family = Family::new()?;
    let mut children = Vec::new();
    for _ in 0..CHILDREN {
        children.push(family.child()?);
    }
    let mut chance = 1u32;
    let mut below = |limit: usize| {
        chance = chance.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        (chance >> 16) as usize % limit
    };
    let mut result = Ok(());
    for _ in 0..STEPS {
        let (who, whom) = (below(CHILDREN), below(CHILDREN));
        // What is refused changes nothing.
        match below(8) {
            0 => {
                let next = family.child()?;
                core::mem::replace(&mut children[who], next).end();
            }
            1 => drop(job::start_session(&children[who].process)),
            _ => {
                let pgid = Some(children[whom].process.pid());
                let _ = group::enter(&family.parent.process, &children[who].process, pgid);
            }
        }
        if !group::members_agree() {
            result = Err("a group has other members than say so");
            break;
        }
    }
    let of_parent = family.parent.process.pid();
    for child in children {
        child.end();
    }
    let is_left = group::exists(of_parent);
    family.parent.end();
    result?;
    check(!is_left, "a group outlives its members")
}

/// Runs `body` as the thread of a process of its own on `cpu`.
pub(super) fn on_cpu(cpu: usize, body: impl FnOnce() -> TestResult + Send + 'static) -> TestResult {
    let gone = Arc::new(Gone::default());
    let join = Join::new();
    let ends = join.clone();
    let lone = Lone::new(&gone, move || ends.end(body()))?;
    sched::set_affinity(&lone.task, CpuSet(1 << cpu));
    sched::wake(&lone.task);
    let result = join.wait(1);
    lone.end();
    result
}

/// Has the thread of [`registers_stay`] sleep until `done`, up to a hundred
/// times. After a pause of the whole machine a nap may be over before it began,
/// and the thread never leaves its CPU.
fn nap_until(mut done: impl FnMut() -> bool) -> bool {
    (0..100).any(|_| {
        sched::sleep(Duration::from_millis(1));
        done()
    })
}

/// A thread finds the registers that it left. It loads them only if another
/// thread ran on its CPU meanwhile or it ran on another CPU itself, and one that
/// starts has none of those that ran before. The TLS base stands for all.
fn registers_stay() -> TestResult {
    const NAPS: u64 = 5;
    const TRIES: u64 = 100;
    let cpu = percpu::this().id;
    let start = move |own: u64| {
        let place = Arc::new(AtomicUsize::new(0));
        let own_place = place.clone();
        on_cpu(cpu, move || {
            let found = CurrentArch::tls();
            CurrentArch::set_tls(own);
            own_place.store(Arc::as_ptr(current().task()).addr(), Ordering::Release);
            check(found == 0, "a new thread with registers of an old one")
        })?;
        Ok(place.load(Ordering::Acquire))
    };
    // Until one gets the memory of the last.
    let mut last = start(1)?;
    let mut has_place = false;
    for own in 2..TRIES {
        // Where the registers of a thread take as much memory as the thread,
        // the two swap places each time. One that never runs is in between.
        Lone::new(&Arc::new(Gone::default()), || {})?.end();
        let place = start(own)?;
        has_place = place == last;
        if has_place {
            break;
        }
        last = place;
    }
    check(has_place, "no thread in the place of the last one")?;

    let kept = move || sched::KEPT[cpu].load(Ordering::Relaxed);
    on_cpu(cpu, move || {
        let has = |own: u64, what| check(CurrentArch::tls() == own, what);
        CurrentArch::set_tls(5);
        let before = kept();
        let is_kept = nap_until(|| kept() - before >= NAPS);
        has(5, "other registers after a sleep")?;
        check(is_kept, "registers loaded that were there")?;

        start(6).map(drop)?;
        has(5, "the registers of another thread")?;

        let Some(other) = percpu::online().iter().find(|&other| other != cpu) else {
            return Ok(());
        };
        for (own, to) in (7..).zip([other, cpu, other, cpu]) {
            CurrentArch::set_tls(own);
            sched::set_affinity(current().task(), CpuSet(1 << to));
            let has_moved = nap_until(|| percpu::this().id == to);
            check(has_moved, "a thread that did not move")?;
            has(own, "registers from before a move")?;
        }
        Ok(())
    })
}
