//! `poll`, `ppoll`, `select` and `pselect6`.
//!
//! Each call checks its files once, and only when none is ready does the
//! calling task watch the files' heads, so it wakes only for a change to
//! one of its own files.

use alloc::{sync::Arc, vec, vec::Vec};
use core::{mem::offset_of, pin::Pin, time::Duration};

use abi::{Errno, Pod, Pollfd, Timespec, Timeval};
use vfs::{FdTable, OpenFile, PollEvents, PollHead, WatchPlace, Watcher};

use super::{
    between_steps, signal::check_set_size, time::deadline_after, time::read_duration, Result,
};
use crate::{
    cgroup::memory,
    mm::asked,
    poll::{self, ALWAYS},
    process::{
        current, persona,
        signal::{self, Restart, Resume},
        slack, with_files, work,
    },
    sched, time,
    time::{wall::Deadline, Instant},
    uaccess,
};

/// One descriptor a call waits on.
struct Target {
    /// `None` for a descriptor that is not open.
    file: Option<Arc<OpenFile>>,
    /// What counts as ready.
    events: PollEvents,
    revents: PollEvents,
}

impl Target {
    /// Fills in `revents` and reports whether there are any.
    fn check(&mut self) -> bool {
        self.revents = match &self.file {
            Some(file) => file.poll() & self.events,
            None => PollEvents::NVAL,
        };
        self.revents.0 != 0
    }
}

/// The head of a file that a call watches.
struct Watched {
    head: Arc<dyn PollHead>,
    /// Among its watchers. It does not move until it is free again.
    place: WatchPlace,
}

impl Watched {
    fn place(&self) -> Pin<&WatchPlace> {
        // SAFETY: `watch_all` puts it where it stays, in a list that has room
        // for all that come. `wait` frees each before that list goes.
        unsafe { Pin::new_unchecked(&self.place) }
    }
}

/// Up to how many descriptors a call takes memory for without a look at how
/// much there is.
const FEW: usize = 64;

/// How many descriptors a call watches before it settles what that took. It has
/// memory for as many at a time.
const STEP: usize = 1024;

/// Waits for the memory that a call takes for `count` descriptors, if they
/// are many.
fn wait_for_room(count: usize, restart: Restart) -> Result<()> {
    const EACH: usize = size_of::<Pollfd>() + size_of::<Target>() + size_of::<Watched>();
    memory::wait_for_room(count * EACH).map_err(|err| stopped(err, restart))
}

/// The error of a call that a shortage of memory stopped, which restarts as
/// `restart` says if a signal did.
fn stopped(err: Errno, restart: Restart) -> Errno {
    match err {
        Errno::EINTR => signal::interrupted(restart),
        err => err,
    }
}

/// Waits until one of `targets` is ready or `deadline` passes, and
/// returns how many are ready. A signal has the call restart as `restart`
/// says.
fn wait(targets: &mut [Target], deadline: Option<Instant>, restart: Restart) -> Result<u64> {
    let scan = |targets: &mut [Target]| {
        let ready = targets
            .iter_mut()
            .map(Target::check)
            .filter(|&ready| ready)
            .count() as u64;
        (ready > 0).then_some(ready)
    };
    if let Some(ready) = scan(targets) {
        return Ok(ready);
    }
    if deadline.is_some_and(|deadline| time::now() >= deadline) {
        return Ok(0);
    }
    let mut first = asked::room(targets.len().min(STEP))?;
    let mut others = asked::room(targets.len().saturating_sub(1) / STEP)?;
    let watched = watch_all(targets, &mut first, &mut others);
    let end = Deadline::from(deadline).within(slack::of_poll(deadline));
    let mut look = || match signal::interrupted_by_rest(restart, deadline) {
        Some(why) => Some(Err(why)),
        None => scan(targets).map(Ok),
    };
    let result = watched
        .map_err(|err| stopped(err, restart))
        .and_then(|()| work::through(|| poll::block_until(end, Some(restart), &mut look)))
        .and_then(Option::transpose);
    for watched in first.iter().chain(others.iter().flatten()) {
        watched.head.unwatch(watched.place());
    }
    Ok(result?.unwrap_or(0))
}

/// Has the calling task hear of each of `targets`: of as many as `first` has
/// room for, and of the rest [`STEP`] by [`STEP`] in `others`. What it watches
/// is in there, also if it fails.
fn watch_all(
    targets: &[Target],
    first: &mut Vec<Watched>,
    others: &mut Vec<Vec<Watched>>,
) -> Result<()> {
    let watcher: Arc<dyn Watcher> = sched::current();
    let mut steps = targets.chunks(STEP);
    watch(steps.next().unwrap_or_default(), first, &watcher);
    for step in steps {
        between_steps()?;
        others.push(memory::with_room(|| asked::room(step.len()).ok())?);
        let watched = others.last_mut().expect("it was just put there");
        watch(step, watched, &watcher);
    }
    Ok(())
}

/// Has `watcher` hear of each of `targets`, for which `watched` has room.
fn watch(targets: &[Target], watched: &mut Vec<Watched>, watcher: &Arc<dyn Watcher>) {
    assert!(targets.len() <= watched.capacity() - watched.len());
    for target in targets {
        let Some(head) = target.file.as_ref().and_then(|file| file.poll_head()) else {
            continue;
        };
        let place = WatchPlace::new();
        watched.push(Watched { head, place });
        let new = watched.last().expect("it was just put there");
        new.head.watch(new.place(), watcher.clone(), target.events);
    }
}

pub fn poll(fds: u64, count: u64, timeout_ms: i32) -> Result {
    let deadline =
        (timeout_ms >= 0).then(|| deadline_after(Duration::from_millis(timeout_ms as u64)));
    poll_until(fds, count, deadline)
}

/// `poll` until `deadline`, which it keeps if a stop interrupts it.
pub(super) fn poll_until(fds: u64, count: u64, deadline: Option<Instant>) -> Result {
    let restart = deadline.map_or(Restart::NoHandler, |until| {
        Restart::Resume(Resume::Poll { fds, count, until })
    });
    with_files(|files| poll_fds(files, fds, count, deadline, restart))
}

/// `ppoll`: `poll` with a `timespec` timeout, under the signal mask at
/// `sigmask` for the duration of the call.
pub fn ppoll(fds: u64, count: u64, timeout: u64, sigmask: u64, set_size: u64) -> Result {
    let deadline = match timeout {
        0 => None,
        address => Some(deadline_after(read_duration(address)?)),
    };
    let deadline = signal::deadline_of(Restart::Never, deadline);
    let result = with_sigmask(sigmask, set_size, || {
        with_files(|files| poll_fds(files, fds, count, deadline, Restart::NoHandler))
    });
    write_left(timeout, deadline, timespec, result)
}

/// Runs `call` under the signal mask at `sigmask`, if any. A signal that
/// interrupts it is delivered under that mask, and the old mask comes back
/// on the way out.
pub(crate) fn with_sigmask(sigmask: u64, set_size: u64, call: impl FnOnce() -> Result) -> Result {
    if sigmask == 0 {
        return call();
    }
    check_set_size(set_size)?;
    let mask: u64 = uaccess::read(sigmask)?;
    let current = current();
    let thread = current.thread();
    signal::replace_mask(thread, mask);
    let result = call();
    if result != Err(Errno::EINTR) {
        // The handler of the signal that interrupts the call runs under the
        // call's mask; delivery puts the saved mask back afterwards.
        signal::restore_mask(thread);
    }
    result
}

/// Where a `Pollfd` has its `revents`.
const REVENTS: usize = offset_of!(Pollfd, revents);

fn poll_fds(
    files: &FdTable,
    address: u64,
    count: u64,
    deadline: Option<Instant>,
    restart: Restart,
) -> Result {
    if count > u64::from(files.limit()) {
        return Err(Errno::EINVAL);
    }
    let count = count as usize;
    let size = count * size_of::<Pollfd>();
    let (mut bytes, mut targets) = if count <= FEW {
        let mut bytes = vec![0u8; size];
        uaccess::copy_from_user(address, &mut bytes)?;
        (bytes, Vec::with_capacity(count))
    } else {
        wait_for_room(count, restart)?;
        (uaccess::read_vec(address, size)?, asked::room(count)?)
    };
    // A negative descriptor is skipped: no events, never ready.
    let asked = Pollfd::all_from(&bytes).filter(|fd| fd.fd >= 0);
    targets.extend(asked.map(|fd| Target {
        file: files.get(fd.fd).ok(),
        events: PollEvents(u32::from(fd.events as u16)) | ALWAYS | PollEvents::NVAL,
        revents: PollEvents(0),
    }));
    let ready = wait(&mut targets, deadline, restart)?;
    let mut results = targets.iter();
    let (entries, _) = bytes.as_chunks_mut::<{ size_of::<Pollfd>() }>();
    for entry in &mut *entries {
        let fd = Pollfd::read_from(entry).expect("a whole entry").fd;
        let revents = match fd {
            0.. => results.next().expect("one target per descriptor").revents.0 as i16,
            _ => 0,
        };
        entry[REVENTS..][..2].copy_from_slice(&revents.to_ne_bytes());
    }
    // The rest of an entry is the program's to change meanwhile.
    uaccess::write_halves::<{ size_of::<Pollfd>() }, REVENTS>(address, entries)?;
    Ok(ready)
}

/// The readiness that makes a descriptor readable, writable, or
/// exceptional for `select`, as Linux's `POLLIN_SET`, `POLLOUT_SET` and
/// `POLLEX_SET`.
const SELECT_SETS: [PollEvents; 3] = [
    PollEvents(
        PollEvents::IN.0
            | PollEvents::RDNORM.0
            | PollEvents::RDBAND.0
            | PollEvents::HUP.0
            | PollEvents::ERR.0
            | PollEvents::NVAL.0,
    ),
    PollEvents(
        PollEvents::OUT.0
            | PollEvents::WRNORM.0
            | PollEvents::WRBAND.0
            | PollEvents::ERR.0
            | PollEvents::NVAL.0,
    ),
    PollEvents(PollEvents::PRI.0 | PollEvents::NVAL.0),
];

/// Writes what is left until `deadline` over the timeout at `address`, as
/// Linux does and a call that starts again after a signal needs. A program
/// may keep its timeout where it cannot write, or have it left alone: a call
/// that a signal interrupts then fails rather than wait all of it again.
/// Returns the `result` of the call.
fn write_left<T: Pod>(
    address: u64,
    deadline: Option<Instant>,
    timeout: fn(Duration) -> T,
    result: Result,
) -> Result {
    let Some(deadline) = deadline else {
        return result;
    };
    let is_written = !current().thread().has_persona(persona::STICKY_TIMEOUTS) && {
        let left = deadline.saturating_duration_since(time::now());
        uaccess::write(address, &timeout(left)).is_ok()
    };
    match result {
        Err(Errno::EINTR) if !is_written => {
            Err(signal::interrupted_until(Restart::Never, Some(deadline)))
        }
        result => result,
    }
}

fn timespec(left: Duration) -> Timespec {
    Timespec {
        tv_sec: left.as_secs() as i64,
        tv_nsec: i64::from(left.subsec_nanos()),
    }
}

/// `select`, with its `timeval` timeout, which it updates to the time left.
pub fn select(nfds: i32, sets: [u64; 3], timeout: u64) -> Result {
    let deadline = match timeout {
        0 => None,
        address => {
            let timeval: Timeval = uaccess::read(address)?;
            if timeval.tv_sec < 0 || !(0..1_000_000).contains(&timeval.tv_usec) {
                return Err(Errno::EINVAL);
            }
            let duration = Duration::new(timeval.tv_sec as u64, timeval.tv_usec as u32 * 1000);
            Some(deadline_after(duration))
        }
    };
    let deadline = signal::deadline_of(Restart::Never, deadline);
    let result = with_files(|files| select_fds(files, nfds, sets, deadline));
    let timeval = |left: Duration| Timeval {
        tv_sec: left.as_secs() as i64,
        tv_usec: i64::from(left.subsec_micros()),
    };
    write_left(timeout, deadline, timeval, result)
}

/// `pselect6`: `select` with a `timespec` timeout, which it updates to the
/// time left, and a signal mask given as `{ sigset_t *, size_t }` at
/// `sigmask`.
pub fn pselect6(nfds: i32, sets: [u64; 3], timeout: u64, sigmask: u64) -> Result {
    let deadline = match timeout {
        0 => None,
        address => Some(deadline_after(read_duration(address)?)),
    };
    let deadline = signal::deadline_of(Restart::Never, deadline);
    let (mask, set_size) = match sigmask {
        0 => (0, 0),
        address => uaccess::read::<[u64; 2]>(address).map(|[mask, size]| (mask, size))?,
    };
    let result = with_sigmask(mask, set_size, || {
        with_files(|files| select_fds(files, nfds, sets, deadline))
    });
    write_left(timeout, deadline, timespec, result)
}

fn select_fds(files: &FdTable, nfds: i32, sets: [u64; 3], deadline: Option<Instant>) -> Result {
    if nfds < 0 {
        return Err(Errno::EINVAL);
    }
    let nfds = nfds.min(files.limit() as i32);
    let words = (nfds as usize).div_ceil(64);
    let read = |address| match address {
        0 => asked::filled(0u64, words),
        address => asked::list(
            words,
            u64::all_from(&uaccess::read_vec(address, words * 8)?),
        ),
    };
    let bits = [read(sets[0])?, read(sets[1])?, read(sets[2])?];
    let member = |set: &[u64], fd: i32| set[fd as usize / 64] & (1 << (fd % 64)) != 0;
    let asked = |word: usize| bits.iter().fold(0, |all, set| all | set[word]).count_ones();
    let count = (0..words).map(asked).sum::<u32>() as usize;
    wait_for_room(count, Restart::NoHandler)?;
    let mut fds = asked::room(count)?;
    let mut targets = asked::room(count)?;
    for fd in 0..nfds {
        let events = (0..3)
            .filter(|&set| member(&bits[set], fd))
            .fold(PollEvents(0), |events, set| events | SELECT_SETS[set]);
        if events.0 != 0 {
            fds.push(fd);
            targets.push(Target {
                file: Some(files.get(fd)?),
                events,
                revents: PollEvents(0),
            });
        }
    }
    let mut out = asked::filled(0u8, words * 8)?;
    wait(&mut targets, deadline, Restart::NoHandler)?;
    let mut count = 0;
    for set in 0..3 {
        if sets[set] == 0 {
            continue;
        }
        out.fill(0);
        for (fd, target) in fds.iter().zip(&targets) {
            if member(&bits[set], *fd) && target.revents.intersects(SELECT_SETS[set]) {
                out[*fd as usize / 8] |= 1 << (fd % 8);
                count += 1;
            }
        }
        uaccess::copy_to_user(sets[set], &out)?;
    }
    Ok(count)
}
