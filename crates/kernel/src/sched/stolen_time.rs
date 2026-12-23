//! What the host of a virtual machine says about the time it took from the
//! machine's CPUs.

use core::{
    hint::spin_loop,
    ptr::{null_mut, NonNull},
    sync::atomic::{AtomicPtr, AtomicU32, AtomicU64, AtomicU8, Ordering},
};

use crate::{mm::PAGE_SIZE, percpu::MAX_CPUS};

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

/// The nanoseconds stolen from `cpu` since it came up.
pub(super) fn total(cpu: usize) -> u64 {
    area(cpu).map_or(0, Area::read)
}
