//! What the host of a virtual machine says about the time it took from the
//! machine's CPUs. Without one that says so, a look at a CPU costs a load and
//! a branch.

use core::{
    hint::spin_loop,
    ptr::{null_mut, NonNull},
    sync::atomic::{AtomicPtr, AtomicU32, AtomicU64, AtomicU8, Ordering},
};

use crate::{
    mm::PAGE_SIZE,
    percpu::MAX_CPUS,
    time::{self, Instant},
};

/// What KVM keeps up to date for a CPU (`struct kvm_steal_time`).
#[repr(C, align(64))]
pub struct Area {
    /// Nanoseconds that the CPU had work and was not on one of the host's.
    /// They grow when it is back on one.
    stolen: AtomicU64,
    /// Odd while the host writes `stolen`.
    version: AtomicU32,
    flags: AtomicU32,
    /// Not zero from when the CPU left the host's until it is back, also for a
    /// CPU that halted.
    is_off: AtomicU8,
}

const _: () = assert!(size_of::<[Area; MAX_CPUS]>() <= PAGE_SIZE);

static AREAS: AtomicPtr<Area> = AtomicPtr::new(null_mut());

/// The host keeps the areas at `areas`, one for each CPU, up to date from here
/// on.
///
/// # Safety
///
/// They stay there, and are for nothing else.
#[cfg(target_arch = "x86_64")]
pub unsafe fn tell(areas: NonNull<[Area; MAX_CPUS]>) {
    AREAS.store(areas.as_ptr().cast(), Ordering::Release);
}

#[inline(always)]
fn area(cpu: usize) -> Option<&'static Area> {
    let areas = NonNull::new(AREAS.load(Ordering::Acquire))?;
    // SAFETY: `tell` got one for each CPU, for good.
    Some(unsafe { areas.add(cpu).as_ref() })
}

impl Area {
    fn read(&self) -> u64 {
        loop {
            let version = self.version.load(Ordering::Acquire);
            // Ordered before the second look at the version.
            let stolen = self.stolen.load(Ordering::Acquire);
            if version & 1 == 0 && self.version.load(Ordering::Relaxed) == version {
                return stolen;
            }
            spin_loop();
        }
    }
}

/// A moment on a CPU: the time, and the nanoseconds stolen from it until then.
#[derive(Clone, Copy)]
pub(super) struct Moment {
    pub now: Instant,
    pub stolen: u64,
}

/// Now, on `cpu`. Nothing was stolen between the looks at the counter and at
/// the clock, unless `cpu` is another one, whose counter may be late.
#[inline(always)]
pub(super) fn moment(cpu: usize) -> Moment {
    match area(cpu) {
        None => Moment {
            now: time::now(),
            stolen: 0,
        },
        Some(area) => loop {
            let stolen = area.read();
            let now = time::now();
            if area.read() == stolen {
                break Moment { now, stolen };
            }
        },
    }
}

/// Whether the host tells of the time it steals.
#[inline(always)]
pub(super) fn is_told() -> bool {
    !AREAS.load(Ordering::Relaxed).is_null()
}

/// Whether `cpu` halted, or its host took it off the CPU it ran on: its
/// counter does not have that yet.
pub(super) fn is_off(cpu: usize) -> bool {
    area(cpu).is_some_and(|area| area.is_off.load(Ordering::Relaxed) != 0)
}

/// The nanoseconds stolen from `cpu` since it came up.
pub(super) fn total(cpu: usize) -> u64 {
    area(cpu).map_or(0, Area::read)
}

/// Time that a test says was stolen.
#[cfg(feature = "ktest")]
pub(crate) mod plant {
    use super::*;
    use crate::percpu;

    /// Has every CPU have an area, and reports whether the host keeps none.
    pub fn areas() -> bool {
        static PLANTED: [Area; MAX_CPUS] = [const {
            Area {
                stolen: AtomicU64::new(0),
                version: AtomicU32::new(0),
                flags: AtomicU32::new(0),
                is_off: AtomicU8::new(0),
            }
        }; MAX_CPUS];
        let planted = PLANTED.as_ptr().cast_mut();
        let set = AREAS.compare_exchange(null_mut(), planted, Ordering::AcqRel, Ordering::Acquire);
        set.is_ok() || set == Err(planted)
    }

    /// The host took `nanos` from this CPU. It adds to what it finds in the
    /// counter, so this stays.
    pub fn stolen(nanos: u64) {
        let area = area(percpu::this().id).expect("there are areas");
        area.stolen.fetch_add(nanos, Ordering::AcqRel);
    }

    /// Whether the host has this CPU off its own, until it says otherwise.
    pub fn off(is_off: bool) {
        let area = area(percpu::this().id).expect("there are areas");
        area.is_off.store(is_off.into(), Ordering::Release);
    }

    pub fn is_off(cpu: usize) -> bool {
        super::is_off(cpu)
    }
}
