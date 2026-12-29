//! Time namespaces: how far the clocks that count from the boot are from
//! the kernel's. Their members read them with a system call, see
//! [`crate::vdso`], so that nobody else pays for the difference.

use alloc::{format, string::String, sync::Arc};
use core::{
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use abi::Errno;
use cred::{Capability, Cred, NsKind, UserNs};
use handover::parts::{self, Offsets};

use super::Origin;
use crate::{
    sched,
    sync::IrqSpinLock,
    time::{
        self, nanos,
        wall::{self, Deadline},
        Instant,
    },
};

/// The number Linux keeps for the initial one.
const INITIAL: u64 = 0xeffffffa;

/// `KTIME_SEC_MAX`: the seconds that 63 bits of nanoseconds hold.
const SECONDS_MAX: i64 = i64::MAX / NANOS;
const NANOS: i64 = 1_000_000_000;

/// Whether there ever was one besides the initial one.
static ANY: AtomicBool = AtomicBool::new(false);

/// The clocks of time that a program can read: the wall clock, and time
/// since boot, twice, as nothing suspends and only a time namespace tells
/// them apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Clock {
    Realtime,
    /// International atomic time.
    Atomic,
    Monotonic,
    /// That by the counter, without what steers the others.
    Raw,
    Boottime,
    /// The realtime and the monotonic one, in steps.
    CoarseRealtime,
    CoarseMonotonic,
}

pub struct TimeNs {
    pub origin: Origin,
    state: IrqSpinLock<State>,
}

#[derive(Clone, Copy, Default)]
struct State {
    /// What it adds to the clocks, in nanoseconds.
    monotonic: i64,
    boottime: i64,
    /// Somebody is in it, whose clocks must not jump.
    entered: bool,
}

impl TimeNs {
    pub fn initial() -> Arc<TimeNs> {
        Arc::new(TimeNs {
            origin: Origin::initial(INITIAL),
            state: IrqSpinLock::new(State {
                entered: true,
                ..State::default()
            }),
        })
    }

    /// A new one for a thread with `cred`, with the clocks of this one.
    pub fn copy(&self, cred: &Cred) -> Result<Arc<TimeNs>, Errno> {
        let origin = Origin::new(NsKind::Time, cred)?;
        ANY.store(true, Ordering::Relaxed);
        let state = State {
            entered: false,
            ..*self.state.lock()
        };
        Ok(Arc::new(TimeNs {
            origin,
            state: IrqSpinLock::new(state),
        }))
    }

    /// The one that the last kernel `left`, which belongs to `owner`.
    pub fn arrived(left: &parts::Namespace, offsets: &Offsets, owner: UserNs) -> Arc<TimeNs> {
        let Offsets {
            monotonic,
            boottime,
            is_entered: entered,
        } = *offsets;
        ANY.store(true, Ordering::Relaxed);
        Arc::new(TimeNs {
            origin: Origin::arrived(NsKind::Time, left, owner),
            state: IrqSpinLock::new(State {
                monotonic,
                boottime,
                entered,
            }),
        })
    }

    /// For the next kernel, whose clocks go on from those of this one.
    pub fn recorded(&self) -> Offsets {
        let State {
            monotonic,
            boottime,
            entered: is_entered,
        } = *self.state.lock();
        Offsets {
            monotonic,
            boottime,
            is_entered,
        }
    }

    pub fn is_initial(&self) -> bool {
        self.origin.inode == INITIAL
    }

    /// Keeps the clocks as they are, for who is in it from now on.
    pub fn enter(&self) {
        if !self.is_initial() {
            self.state.lock().entered = true;
        }
    }

    /// What `/proc/<pid>/timens_offsets` says.
    pub fn offsets(&self) -> String {
        let state = *self.state.lock();
        let line = |name, offset: i64| {
            let (seconds, nanos) = (offset.div_euclid(NANOS), offset.rem_euclid(NANOS));
            format!("{name:<10} {seconds:>10} {nanos:>9}\n")
        };
        line("monotonic", state.monotonic) + &line("boottime", state.boottime)
    }

    /// Takes what `opener` wrote to that file: lines of a clock, by name or
    /// number, with the seconds and nanoseconds to add to it. `EACCES` once
    /// somebody is in the namespace.
    pub fn set_offsets(&self, text: &[u8], opener: &Cred) -> Result<(), Errno> {
        let text = text.strip_suffix(b"\n").unwrap_or(text);
        let mut new = [None; 2];
        for (line, new) in text.split(|&byte| byte == b'\n').zip(&mut new) {
            *new = Some(parse(line)?);
        }
        opener.require_in(&self.origin.owner, Capability::SysTime)?;
        let now = time::now().as_nanos() as i64;
        let mut shifted = *self.state.lock();
        for (clock, seconds, nanos) in new.into_iter().flatten() {
            if !(-SECONDS_MAX..=SECONDS_MAX).contains(&seconds) {
                return Err(Errno::ERANGE);
            }
            let offset = seconds.checked_mul(NANOS);
            let offset = offset.and_then(|offset| offset.checked_add(nanos));
            let offset = offset.ok_or(Errno::ERANGE)?;
            let shown = now.checked_add(offset).ok_or(Errno::ERANGE)?;
            if !(0..=SECONDS_MAX / 2).contains(&shown.div_euclid(NANOS)) {
                return Err(Errno::ERANGE);
            }
            match clock {
                Clock::Boottime => shifted.boottime = offset,
                _ => shifted.monotonic = offset,
            }
        }
        let mut state = self.state.lock();
        if state.entered {
            return Err(Errno::EACCES);
        }
        *state = shifted;
        Ok(())
    }
}

/// A clock and how far to set it, as a line of `timens_offsets` says.
fn parse(line: &[u8]) -> Result<(Clock, i64, i64), Errno> {
    let mut words = line
        .split(u8::is_ascii_whitespace)
        .filter(|word| !word.is_empty());
    let mut next = || {
        let word = words.next().ok_or(Errno::EINVAL)?;
        core::str::from_utf8(word).map_err(|_| Errno::EINVAL)
    };
    let clock = match next()? {
        "monotonic" | "1" => Clock::Monotonic,
        "boottime" | "7" => Clock::Boottime,
        _ => return Err(Errno::EINVAL),
    };
    let mut number = || next()?.parse::<i64>().map_err(|_| Errno::EINVAL);
    let (seconds, nanos) = (number()?, number()?);
    if !(0..NANOS).contains(&nanos) {
        return Err(Errno::EINVAL);
    }
    Ok((clock, seconds, nanos))
}

impl Clock {
    /// What it says to the calling thread.
    pub fn now(self) -> Duration {
        let boot = match self {
            Clock::Realtime => return time::realtime(),
            Clock::CoarseRealtime => return time::coarse_realtime(),
            Clock::Atomic => return wall::atomic_time(),
            Clock::Raw => time::raw(),
            Clock::Monotonic | Clock::Boottime => Duration::from_nanos(time::now().as_nanos()),
            Clock::CoarseMonotonic => Duration::from_nanos(time::coarse().as_nanos()),
        };
        Duration::from_nanos(self.shown(nanos(boot)))
    }

    /// Nanoseconds on this clock in the reader's time namespace.
    pub fn shown(self, nanos: u64) -> u64 {
        nanos.saturating_add_signed(self.offset())
    }

    /// When it says `time` to the calling thread.
    pub fn deadline(self, time: Duration) -> Deadline {
        match self {
            Clock::Realtime | Clock::CoarseRealtime => Deadline::Wall(time),
            Clock::Atomic => Deadline::Wall(time.saturating_sub(wall::atomic_offset())),
            _ => Deadline::At(self.instant(time)),
        }
    }

    /// [`Clock::deadline`] of a clock that counts from the boot.
    pub fn instant(self, time: Duration) -> Instant {
        Instant::from_nanos(nanos(time).saturating_add_signed(-self.offset()))
    }

    /// What the namespace of the calling thread adds to it.
    fn offset(self) -> i64 {
        if !ANY.load(Ordering::Relaxed) {
            return 0;
        }
        let current = sched::current();
        let namespaces = current.user().and_then(|thread| thread.live_namespaces());
        let state = namespaces.map(|namespaces| *namespaces.time.state.lock());
        let state = state.unwrap_or_default();
        match self {
            Clock::Realtime | Clock::CoarseRealtime | Clock::Atomic => 0,
            Clock::Monotonic | Clock::CoarseMonotonic | Clock::Raw => state.monotonic,
            Clock::Boottime => state.boottime,
        }
    }
}
