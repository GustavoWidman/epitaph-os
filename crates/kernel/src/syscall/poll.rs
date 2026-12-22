//! `poll`, `ppoll`, `select` and `pselect6`.
//!
//! Each call checks its files once, and only when none is ready does the
//! calling task watch the files' heads, so it wakes only for a change to
//! one of its own files.

use alloc::{sync::Arc, vec, vec::Vec};
use core::time::Duration;

use abi::{Errno, Pod, Pollfd, Timespec, Timeval};
use vfs::{FdTable, OpenFile, PollEvents, PollHead, Watcher};

use super::{signal::check_set_size, time::deadline_after, time::read_duration, Result};
use crate::{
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
    let watcher: Arc<dyn Watcher> = sched::current();
    let heads: Vec<Arc<dyn PollHead>> = targets
        .iter()
        .filter_map(|target| {
            let head = target.file.as_ref()?.poll_head()?;
            head.watch(watcher.clone(), target.events);
            Some(head)
        })
        .collect();
    let end = Deadline::from(deadline).within(slack::of_poll(deadline));
    let result = work::through(|| poll::block_until(end, Some(restart), || scan(targets)));
    for head in &heads {
        head.unwatch(&watcher);
    }
    Ok(result?.unwrap_or(0))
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
    let mut bytes = vec![0u8; count as usize * size_of::<Pollfd>()];
    uaccess::copy_from_user(address, &mut bytes)?;
    // A negative descriptor is skipped: no events, never ready.
    let mut targets: Vec<Target> = Vec::with_capacity(count as usize);
    let asked = Pollfd::all_from(&bytes).filter(|fd| fd.fd >= 0);
    targets.extend(asked.map(|fd| Target {
        file: files.get(fd.fd).ok(),
        events: PollEvents(u32::from(fd.events as u16)) | ALWAYS | PollEvents::NVAL,
        revents: PollEvents(0),
    }));
    let ready = wait(&mut targets, deadline, restart)?;
    let mut results = targets.iter();
    for entry in bytes.as_chunks_mut::<{ size_of::<Pollfd>() }>().0 {
        let fd = Pollfd::read_from(entry).expect("a whole entry");
        let revents = match fd.fd {
            0.. => results.next().expect("one target per descriptor").revents.0 as i16,
            _ => 0,
        };
        entry.copy_from_slice(Pollfd { revents, ..fd }.as_bytes());
    }
    uaccess::copy_to_user(address, &bytes)?;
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
        Err(Errno::EINTR) if !is_written => Err(signal::interrupted(Restart::Never)),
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
    let mut bits = [vec![0u64; words], vec![0u64; words], vec![0u64; words]];
    for (set, address) in bits.iter_mut().zip(sets) {
        if address != 0 {
            let mut bytes = vec![0u8; words * 8];
            uaccess::copy_from_user(address, &mut bytes)?;
            for (word, read) in set.iter_mut().zip(u64::all_from(&bytes)) {
                *word = read;
            }
        }
    }
    let member = |set: &[u64], fd: i32| set[fd as usize / 64] & (1 << (fd % 64)) != 0;
    let mut fds = Vec::new();
    let mut targets = Vec::new();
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
    wait(&mut targets, deadline, Restart::NoHandler)?;
    let mut count = 0;
    for set in 0..3 {
        if sets[set] == 0 {
            continue;
        }
        let mut out = vec![0u64; words];
        for (fd, target) in fds.iter().zip(&targets) {
            if member(&bits[set], *fd) && target.revents.intersects(SELECT_SETS[set]) {
                out[*fd as usize / 64] |= 1 << (fd % 64);
                count += 1;
            }
        }
        let bytes: Vec<u8> = out.iter().flat_map(|word| word.to_ne_bytes()).collect();
        uaccess::copy_to_user(sets[set], &bytes)?;
    }
    Ok(count)
}
