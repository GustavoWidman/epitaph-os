//! The locks of what packets change: the connections, the sets that rules
//! add to, and the states of rules.
//!
//! A packet may arrive in an interrupt while the CPU it lands on holds one,
//! so whoever takes one masks interrupts first. How that is done, and what
//! a CPU does while it waits, the kernel says once with [`set_host`]; before
//! that, and in the host's tests, a lock only spins.

use alloc::boxed::Box;
use core::ops::{Deref, DerefMut};

use net::Instant;
use spin::{
    mutex::{SpinMutex, SpinMutexGuard},
    Once, RelaxStrategy,
};

/// What the kernel does around a lock.
#[derive(Clone, Copy)]
pub struct Host {
    /// Masks interrupts on this CPU, and says whether they were on.
    pub mask: fn() -> bool,
    /// Puts them back as `mask` found them.
    pub restore: fn(bool),
    /// What a CPU does between two tries.
    pub relax: fn(),
    /// The CPU that this is, below `cpus`.
    pub cpu: fn() -> usize,
    pub cpus: usize,
    /// The time since the machine started, in nanoseconds.
    pub now: fn() -> u64,
}

static HOST: Once<Host> = Once::new();

/// Sets what the kernel does around every lock here.
pub fn set_host(host: Host) {
    HOST.call_once(|| host);
}

/// The time, for what writes how long ago something was.
pub fn now() -> Instant {
    Instant(HOST.get().map_or(0, |host| (host.now)()))
}

/// A value for each CPU, on cache lines of their own.
pub struct PerCpu<T>(Box<[Line<T>]>);

#[repr(align(64))]
#[derive(Default)]
struct Line<T>(T);

impl<T: Default> Default for PerCpu<T> {
    fn default() -> PerCpu<T> {
        let cpus = HOST.get().map_or(1, |host| host.cpus.max(1));
        PerCpu((0..cpus).map(|_| Line::default()).collect())
    }
}

impl<T> PerCpu<T> {
    /// The one of this CPU, or nearly: a thread may move on meanwhile, so
    /// that the values have to be fit for sharing.
    #[inline]
    pub fn own(&self) -> &T {
        let cpu = HOST.get().map_or(0, |host| (host.cpu)());
        &self.0[cpu % self.0.len()].0
    }

    pub fn iter(&self) -> impl Iterator<Item = &T> {
        self.0.iter().map(|line| &line.0)
    }
}

struct Relax;

impl RelaxStrategy for Relax {
    fn relax() {
        match HOST.get() {
            Some(host) => (host.relax)(),
            None => core::hint::spin_loop(),
        }
    }
}

pub struct Lock<T>(SpinMutex<T, Relax>);

impl<T> Lock<T> {
    pub const fn new(value: T) -> Lock<T> {
        Lock(SpinMutex::new(value))
    }

    #[inline]
    pub fn lock(&self) -> Guard<'_, T> {
        let masked = Masked::new();
        Guard {
            value: self.0.lock(),
            _masked: masked,
        }
    }

    /// The value, when nobody else can have it.
    pub fn get_mut(&mut self) -> &mut T {
        self.0.get_mut()
    }
}

impl<T: Default> Default for Lock<T> {
    fn default() -> Lock<T> {
        Lock::new(T::default())
    }
}

/// Interrupts stay masked while one is there.
struct Masked(Option<(fn(bool), bool)>);

impl Masked {
    #[inline]
    fn new() -> Masked {
        Masked(HOST.get().map(|host| (host.restore, (host.mask)())))
    }
}

impl Drop for Masked {
    #[inline]
    fn drop(&mut self) {
        if let Some((restore, enabled)) = self.0 {
            restore(enabled);
        }
    }
}

/// The value of a [`Lock`] while it is held. The lock is free again before
/// interrupts are on, which the order of the fields sees to.
pub struct Guard<'a, T> {
    value: SpinMutexGuard<'a, T>,
    _masked: Masked,
}

impl<T> Deref for Guard<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.value
    }
}

impl<T> DerefMut for Guard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.value
    }
}
