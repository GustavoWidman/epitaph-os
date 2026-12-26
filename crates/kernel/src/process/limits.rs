//! Resource limits, and the counts of what each user has that some of them
//! bound.

use alloc::{collections::BTreeMap, sync::Arc};
use core::{
    ops::RangeInclusive,
    sync::atomic::{AtomicU32, AtomicU64, Ordering},
};

use ::paged::Row;
use abi::{Errno, Rlimit, Signal};
use cred::{Capability, Cred};

use super::{current, signal, with_thread, Process, Thread};
use crate::{
    mm::{
        self,
        user::{layout, AddressSpace},
        PAGE_SIZE,
    },
    sched,
    sync::IrqSpinLock,
};

/// `RLIMIT_NLIMITS`.
pub const RLIMIT_COUNT: usize = 16;
pub const RLIMIT_CPU: usize = 0;
pub const RLIMIT_FSIZE: usize = 1;
const RLIMIT_DATA: usize = 2;
pub const RLIMIT_STACK: usize = 3;
pub const RLIMIT_CORE: usize = 4;
const RLIMIT_NPROC: usize = 6;
pub const RLIMIT_NOFILE: usize = 7;
pub const RLIMIT_MEMLOCK: usize = 8;
const RLIMIT_AS: usize = 9;
pub(super) const RLIMIT_SIGPENDING: usize = 11;
pub const RLIMIT_MSGQUEUE: usize = 12;
pub const RLIMIT_NICE: usize = 13;
pub const RLIMIT_RTPRIO: usize = 14;
pub const RLIM_INFINITY: u64 = u64::MAX;

/// The smallest `RLIMIT_CORE` a core file fits in.
pub(super) const MIN_CORE: u64 = 4096;
/// The memory the kernel sets aside per thread when it works out how many
/// may run.
const MEMORY_PER_THREAD: u64 = 128 << 10;

/// `/proc/sys/kernel/threads-max`: how many threads all users may have
/// together, zombies included.
pub static MOST_THREADS: AtomicU32 = AtomicU32::new(0);
/// What it can be set to.
pub const MOST_THREADS_RANGE: RangeInclusive<u32> = 1..=0x3fff_ffff;
/// The least that the kernel sets it to by itself.
const LEAST_THREADS: u32 = 20;

/// Sets [`MOST_THREADS`] to what the machine has memory for.
pub(super) fn count_most_threads() {
    let threads = mm::stats().total_bytes / MEMORY_PER_THREAD;
    let threads = u32::try_from(threads).unwrap_or(u32::MAX);
    let threads = threads.clamp(LEAST_THREADS, *MOST_THREADS_RANGE.end());
    MOST_THREADS.store(threads, Ordering::Relaxed);
}

/// The limits of a process.
pub(super) struct Limits {
    /// What it may have, which many calls look at, of every thread at once
    /// and without a lock.
    soft: [AtomicU64; RLIMIT_COUNT],
    /// How far it may raise that. Who changes either holds the lock.
    hard: IrqSpinLock<[u64; RLIMIT_COUNT]>,
}

impl Limits {
    pub fn new(limits: [Rlimit; RLIMIT_COUNT]) -> Limits {
        Limits {
            soft: limits.map(|limit| AtomicU64::new(limit.rlim_cur)),
            hard: IrqSpinLock::new(limits.map(|limit| limit.rlim_max)),
        }
    }

    #[inline]
    fn soft(&self, resource: usize) -> u64 {
        self.soft[resource].load(Ordering::Relaxed)
    }

    /// What `resource` has, with the `hard` ones locked.
    fn of(&self, hard: &[u64; RLIMIT_COUNT], resource: usize) -> Rlimit {
        Rlimit {
            rlim_cur: self.soft(resource),
            rlim_max: hard[resource],
        }
    }

    pub fn all(&self) -> [Rlimit; RLIMIT_COUNT] {
        let hard = self.hard.lock();
        core::array::from_fn(|resource| self.of(&hard, resource))
    }

    /// Runs `change` on the limit of `resource`, which keeps what that
    /// leaves there.
    pub fn change<R>(&self, resource: usize, change: impl FnOnce(&mut Rlimit) -> R) -> R {
        let mut hard = self.hard.lock();
        let mut limit = self.of(&hard, resource);
        let result = change(&mut limit);
        self.soft[resource].store(limit.rlim_cur, Ordering::Relaxed);
        hard[resource] = limit.rlim_max;
        result
    }
}

/// How many of something each real user has.
pub struct Census(IrqSpinLock<BTreeMap<u32, u64>>);

/// The threads, zombies included.
pub(super) static THREADS: Census = Census::new();
/// The real-time signals that wait, and the timers of `timer_create`, each of
/// which has a signal of its own.
pub(super) static SIGNALS: Census = Census::new();
/// The bytes POSIX message queues have room for.
pub static QUEUE_BYTES: Census = Census::new();
/// The pages pipes have room for.
pub static PIPE_PAGES: Census = Census::new();
/// The bytes of the kernel's own files that were read in part.
pub static TEXT_BYTES: Census = Census::new();

/// Part of the count of its real user.
pub struct Counted {
    uid: u32,
    amount: u64,
    census: &'static Census,
}

impl Census {
    const fn new() -> Census {
        Census(IrqSpinLock::new(BTreeMap::new()))
    }

    /// Counts one more of `uid`; `None` if that makes more than `limit`.
    pub(super) fn count(&'static self, uid: u32, limit: u64) -> Option<Counted> {
        self.add(uid, 1, limit)
    }

    /// Counts `amount` more of `uid`; `None` if that makes more than
    /// `limit`.
    pub fn add(&'static self, uid: u32, amount: u64, limit: u64) -> Option<Counted> {
        let mut users = self.0.lock();
        let held = users.get(&uid).copied().unwrap_or(0);
        let total = held.checked_add(amount).filter(|&total| total <= limit)?;
        users.insert(uid, total);
        Some(Counted {
            uid,
            amount,
            census: self,
        })
    }

    /// How many `uid` has.
    pub fn of(&self, uid: u32) -> u64 {
        self.0.lock().get(&uid).copied().unwrap_or(0)
    }

    /// What all users have.
    pub fn total(&self) -> u64 {
        self.0.lock().values().sum()
    }
}

impl Counted {
    pub fn uid(&self) -> u32 {
        self.uid
    }

    /// One more thread of `uid`, whatever the limit.
    pub(super) fn thread(uid: u32) -> Counted {
        let counted = THREADS.count(uid, u64::MAX);
        counted.expect("there are fewer threads than numbers")
    }

    /// Makes it `amount`. Returns `false`, and leaves it, if that gives its
    /// user more than `limit`.
    pub fn change(&mut self, amount: u64, limit: u64) -> bool {
        let mut users = self.census.0.lock();
        let held = users.get_mut(&self.uid).expect("the user has this part");
        let total = *held - self.amount + amount;
        let fits = total <= limit;
        if fits {
            *held = total;
            self.amount = amount;
        }
        fits
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        let mut users = self.census.0.lock();
        if let Some(count) = users.get_mut(&self.uid) {
            *count -= self.amount;
            if *count == 0 {
                users.remove(&self.uid);
            }
        }
    }
}

/// Counts the thread a caller with `cred` is about to make. `EAGAIN` past
/// its `RLIMIT_NPROC`, which does not hold root back, nor who may raise it,
/// and past [`MOST_THREADS`], which holds back everyone.
pub(super) fn count_new_thread(process: &Process, cred: &Cred) -> Result<Counted, Errno> {
    if THREADS.total() >= MOST_THREADS.load(Ordering::Relaxed).into() {
        return Err(Errno::EAGAIN);
    }
    let unlimited = cred.uid == 0
        || cred.capable(Capability::SysResource)
        || cred.capable(Capability::SysAdmin);
    if unlimited {
        return Ok(Counted::thread(cred.uid));
    }
    let limit = process.soft_limit(RLIMIT_NPROC);
    THREADS.count(cred.uid, limit).ok_or(Errno::EAGAIN)
}

impl Process {
    /// Counts one more signal that waits for the process, which belongs to
    /// its user. `None` past its `RLIMIT_SIGPENDING`.
    pub(super) fn count_signal(&self) -> Option<Counted> {
        SIGNALS.count(
            self.with_cred(|cred| cred.uid),
            self.soft_limit(RLIMIT_SIGPENDING),
        )
    }

    /// How many signals the user of the process has waiting, and how many the
    /// process lets it have.
    pub fn signal_queue(&self) -> (u64, u64) {
        let held = SIGNALS.of(self.cred().uid);
        (held, self.soft_limit(RLIMIT_SIGPENDING))
    }
}

/// The resource limits the first process starts with, as Linux sets them.
pub(super) fn default_limits() -> [Rlimit; RLIMIT_COUNT] {
    let limit = |rlim_cur, rlim_max| Rlimit { rlim_cur, rlim_max };
    let threads = u64::from(MOST_THREADS.load(Ordering::Relaxed) / 2);
    let mut limits = [limit(RLIM_INFINITY, RLIM_INFINITY); RLIMIT_COUNT];
    limits[RLIMIT_STACK].rlim_cur = layout::STACK_LIMIT;
    limits[RLIMIT_CORE].rlim_cur = 0;
    limits[RLIMIT_NPROC] = limit(threads, threads);
    limits[RLIMIT_NOFILE] = limit(vfs::DEFAULT_NOFILE.into(), 4096);
    limits[RLIMIT_MEMLOCK] = limit(8 << 20, 8 << 20);
    limits[RLIMIT_SIGPENDING] = limit(threads, threads);
    limits[RLIMIT_MSGQUEUE] = limit(819_200, 819_200);
    limits[RLIMIT_NICE] = limit(0, 0);
    limits[RLIMIT_RTPRIO] = limit(0, 0);
    limits
}

impl Process {
    pub fn rlimit(&self, resource: usize) -> Rlimit {
        self.rlimits.of(&self.rlimits.hard.lock(), resource)
    }

    /// How much of `resource` the process may have.
    #[inline]
    pub fn soft_limit(&self, resource: usize) -> u64 {
        self.rlimits.soft(resource)
    }

    /// Whether the process may map `more` pages besides those of `space`,
    /// its address space. `data` says whether they are private memory that
    /// it may change.
    pub fn may_map(&self, space: &AddressSpace, more: u64, data: bool) -> bool {
        let (all_limit, data_limit) = (self.soft_limit(RLIMIT_AS), self.soft_limit(RLIMIT_DATA));
        let fits = |pages: u64, limit: u64| pages + more <= limit / PAGE_SIZE as u64;
        // Only a limit is worth a look at every mapping.
        fits(space.mapped(), all_limit)
            && (!data || data_limit == RLIM_INFINITY || fits(space.data(), data_limit))
    }

    /// Whether `more` pages of `space`, the process's address space, may
    /// become private memory that it may change.
    pub fn may_change(&self, space: &AddressSpace, more: u64) -> bool {
        let limit = self.soft_limit(RLIMIT_DATA);
        limit == RLIM_INFINITY || space.data() + more <= limit / PAGE_SIZE as u64
    }

    /// Replaces the limit of `resource` and returns the old one. Raising
    /// the hard limit takes `CAP_SYS_RESOURCE`.
    pub fn set_rlimit(&self, resource: usize, limit: Rlimit) -> Result<Rlimit, Errno> {
        let may_raise = super::capable(Capability::SysResource);
        let old = self.rlimits.change(resource, |old| {
            if limit.rlim_max > old.rlim_max && !may_raise {
                return Err(Errno::EPERM);
            }
            Ok(core::mem::replace(old, limit))
        })?;
        if resource == RLIMIT_CPU {
            self.watch_cpu_limit();
        }
        if resource == RLIMIT_NOFILE {
            let threads: Row<_> = self.with_threads(|threads| threads.iter().cloned().collect());
            for task in &threads {
                if let Some(files) = task.user().and_then(|thread| thread.live_files()) {
                    files.set_limit(limit.rlim_cur.min(u32::MAX.into()) as u32);
                }
            }
        }
        Ok(old)
    }

    /// Takes back what of `RLIMIT_STACK` a program with privileges its caller
    /// does not have was not given.
    pub(super) fn cap_stack_limit(&self) {
        self.rlimits.change(RLIMIT_STACK, |limit| {
            limit.rlim_cur = limit.rlim_cur.min(layout::STACK_LIMIT);
        });
    }
}

impl Thread {
    /// Moves the thread to the count of its new real user. It may make
    /// that user go over `RLIMIT_NPROC`, which its next `execve` finds.
    pub(super) fn count_as(&self, uid: u32) {
        let limit = self.process().soft_limit(RLIMIT_NPROC);
        let over = uid != 0 && THREADS.of(uid) > limit;
        self.over_nproc.store(over, Ordering::Relaxed);
        let old = self.counted.lock().replace(Counted::thread(uid));
        drop(old);
    }

    /// `EAGAIN` for the `execve` of a thread that changed to a user with
    /// too many, and still has them.
    pub(super) fn check_exec_limit(&self) -> Result<(), Errno> {
        let over = self.over_nproc.swap(false, Ordering::Relaxed);
        let limit = self.process().soft_limit(RLIMIT_NPROC);
        if over && THREADS.of(self.cred().uid) > limit {
            return Err(Errno::EAGAIN);
        }
        Ok(())
    }
}

/// How large a stack the program that the calling process loads may have.
/// One with privileges its caller does not have gets no more than usual.
pub(crate) fn stack_limit(secure: bool) -> u64 {
    let limit = sched::with_current(|task| {
        let process = task.user().map(|thread| thread.process());
        process.map(|process| process.soft_limit(RLIMIT_STACK))
    });
    let limit = limit.unwrap_or(layout::STACK_LIMIT);
    match secure {
        true => limit.min(layout::STACK_LIMIT),
        false => limit,
    }
}

/// Whether the calling process may have a stack of `size` bytes in `space`,
/// `more` pages of them new, which count as memory it locked if `locked`.
pub(crate) fn may_grow_stack(space: &AddressSpace, size: u64, more: u64, locked: bool) -> bool {
    sched::with_current(|task| {
        let Some(thread) = task.user() else {
            return size <= layout::STACK_LIMIT;
        };
        let process = thread.process();
        size <= process.soft_limit(RLIMIT_STACK)
            && process.may_map(space, more, false)
            && (!locked || may_lock_more(space.locked(), more * PAGE_SIZE as u64))
    })
}

/// Whether the calling process, which has `locked` bytes in memory for good,
/// may have `more` there.
pub fn may_lock_more(locked: u64, more: u64) -> bool {
    let page = PAGE_SIZE as u64;
    let limit = current().process().soft_limit(RLIMIT_MEMLOCK);
    locked.saturating_add(more) / page <= limit / page || super::capable(Capability::IpcLock)
}

/// Whether the calling process has an `RLIMIT_FSIZE` at all.
#[inline]
pub fn limits_file_size() -> bool {
    with_thread(|thread| thread.process().soft_limit(RLIMIT_FSIZE)) != RLIM_INFINITY
}

/// How many of `count` bytes the calling process may write at `offset` of
/// a file under its `RLIMIT_FSIZE`. Past it, `EFBIG` and a `SIGXFSZ`.
pub fn file_size_room(offset: u64, count: u64) -> Result<u64, Errno> {
    let current = current();
    let process: &Arc<Process> = current.process();
    let limit = process.soft_limit(RLIMIT_FSIZE);
    if limit == RLIM_INFINITY || count == 0 {
        return Ok(count);
    }
    if offset >= limit {
        let info = signal::info_from(
            Signal::SIGXFSZ,
            signal::SI_USER,
            process.pid(),
            super::cred().uid,
        );
        let _ = signal::send_thread(current.task(), info);
        return Err(Errno::EFBIG);
    }
    Ok(count.min(limit - offset))
}
