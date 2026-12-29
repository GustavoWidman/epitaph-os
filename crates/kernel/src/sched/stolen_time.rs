//! What the host of a virtual machine says about the time it took from the
//! machine's CPUs. Without one that says so, a look at a CPU costs a load and
//! a branch.

#[cfg(target_arch = "x86_64")]
use core::hint::spin_loop;
#[cfg(any(target_arch = "x86_64", feature = "ktest"))]
use core::sync::atomic::AtomicU8;
use core::{
    ptr::{null_mut, NonNull},
    sync::atomic::{AtomicPtr, AtomicU32, AtomicU64, Ordering},
};

use crate::{
    percpu::MAX_CPUS,
    time::{self, Instant},
};

/// What KVM keeps up to date for a CPU (`struct kvm_steal_time`).
#[cfg(target_arch = "x86_64")]
#[repr(C, align(64))]
pub struct Area {
    /// Nanoseconds that the CPU had work and was not on one of the host's.
    /// They grow when it is back on one.
    stolen: AtomicU64,
    /// Odd while the host writes `stolen`.
    version: AtomicU32,
    flags: AtomicU32,
    /// Not zero from when the CPU left the host's until it is back, also for a
    /// CPU that halted: [`OFF`], and what others ask of the host meanwhile.
    is_off: AtomicU8,
}

/// The CPU left the host's (`KVM_VCPU_PREEMPTED`).
#[cfg(target_arch = "x86_64")]
const OFF: u8 = 1 << 0;
/// The host is to drop all that the CPU's TLB holds before it is back
/// (`KVM_VCPU_FLUSH_TLB`).
#[cfg(target_arch = "x86_64")]
const FLUSH: u8 = 1 << 1;

/// What the host keeps up to date for a CPU, by Arm DEN0057. The machine only
/// reads it.
#[cfg(target_arch = "aarch64")]
#[repr(C, align(64))]
pub struct Area {
    pub revision: AtomicU32,
    pub attributes: AtomicU32,
    /// Nanoseconds that the CPU had work and was not on one of the host's.
    /// They grow when it is back on one.
    stolen: AtomicU64,
    /// Nothing says so here but a test.
    #[cfg(feature = "ktest")]
    is_off: AtomicU8,
}

/// That of each CPU, from when it came up. The boot CPU is the first.
static AREAS: [AtomicPtr<Area>; MAX_CPUS] = [const { AtomicPtr::new(null_mut()) }; MAX_CPUS];

/// The CPUs whose TLB the host flushes if their area asks for it.
static FLUSHED: AtomicU64 = AtomicU64::new(0);

/// The host keeps `area` up to date for `cpu`.
///
/// # Safety
///
/// It stays there, and is for nothing else.
pub unsafe fn tell(cpu: usize, area: NonNull<Area>) {
    AREAS[cpu].store(area.as_ptr(), Ordering::Release);
}

/// Whether the host looks from here on at what the area of `cpu` asks of it.
/// Nobody may ask it before that, nor once it has stopped.
#[cfg(any(target_arch = "x86_64", feature = "ktest"))]
pub fn tell_flushes(cpu: usize, does: bool) {
    match does {
        true => FLUSHED.fetch_or(1 << cpu, Ordering::Release),
        false => FLUSHED.fetch_and(!(1 << cpu), Ordering::Release),
    };
}

#[inline(always)]
fn area(cpu: usize) -> Option<&'static Area> {
    let area = NonNull::new(AREAS.get(cpu)?.load(Ordering::Acquire))?;
    // SAFETY: `tell` got it for good.
    Some(unsafe { area.as_ref() })
}

#[cfg(target_arch = "aarch64")]
impl Area {
    pub(crate) fn read(&self) -> u64 {
        self.stolen.load(Ordering::Acquire)
    }

    fn is_off(&self) -> bool {
        #[cfg(feature = "ktest")]
        return self.is_off.load(Ordering::Relaxed) != 0;
        #[cfg(not(feature = "ktest"))]
        false
    }

    /// No host does so.
    fn flush_on_return(&self) -> bool {
        false
    }
}

#[cfg(target_arch = "x86_64")]
impl Area {
    fn is_off(&self) -> bool {
        self.is_off.load(Ordering::Relaxed) != 0
    }

    /// The host takes the byte in one step with leaving a zero, and flushes
    /// between that and the CPU's next instruction. So it has to be written
    /// even if it asks for a flush already: only then is it sure that the host
    /// has yet to take it, and that the flush comes after what this CPU wrote.
    fn flush_on_return(&self) -> bool {
        let state = self.is_off.load(Ordering::Relaxed);
        state & OFF != 0
            && self
                .is_off
                .compare_exchange(state, state | FLUSH, Ordering::SeqCst, Ordering::Relaxed)
                .is_ok()
    }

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
    !AREAS[0].load(Ordering::Relaxed).is_null()
}

/// Whether `cpu` halted, or its host took it off the CPU it ran on: its
/// counter does not have that yet. Not every host says so.
pub(super) fn is_off(cpu: usize) -> bool {
    area(cpu).is_some_and(Area::is_off)
}

/// Has the host drop all that the TLB of `cpu` holds before the CPU runs on,
/// and reports whether it will: only while it has the CPU off its own, and not
/// every host does.
pub(crate) fn flush_on_return(cpu: usize) -> bool {
    FLUSHED.load(Ordering::Acquire) & 1 << cpu != 0 && area(cpu).is_some_and(Area::flush_on_return)
}

/// The nanoseconds stolen from `cpu` since it came up.
pub(super) fn total(cpu: usize) -> u64 {
    area(cpu).map_or(0, Area::read)
}

/// Time that a test says was stolen.
#[cfg(feature = "ktest")]
pub(crate) mod plant {
    use super::*;
    #[cfg(target_arch = "x86_64")]
    use crate::arch::{CurrentArch, Entries, Paging, Reach};
    use crate::percpu;

    // SAFETY: zeros are fit for all that it has.
    static PLANTED: [Area; MAX_CPUS] = [const { unsafe { core::mem::zeroed() } }; MAX_CPUS];

    /// Has every CPU have an area, and reports whether the host keeps none.
    pub fn areas() -> bool {
        // That of the boot CPU comes last, as it says that there are any.
        let set = |cpu: usize| {
            let planted = (&raw const PLANTED[cpu]).cast_mut();
            let set = AREAS[cpu].compare_exchange(
                null_mut(),
                planted,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
            let is_planted = set.is_ok() || set == Err(planted);
            if is_planted {
                tell_flushes(cpu, true);
            }
            is_planted
        };
        let mut all = true;
        for cpu in (0..MAX_CPUS).rev() {
            all &= set(cpu);
        }
        all
    }

    /// The host took `nanos` from this CPU. It adds to what it finds in the
    /// counter, so this stays.
    pub fn stolen(nanos: u64) {
        let area = area(percpu::this().id).expect("there are areas");
        area.stolen.fetch_add(nanos, Ordering::AcqRel);
    }

    /// Whether the host has this CPU off its own, until it says otherwise. A
    /// CPU that is back flushes its TLB if another asked the host for it, and
    /// reports whether one did.
    pub fn off(is_off: bool) -> bool {
        let area = area(percpu::this().id).expect("there are areas");
        let _state = area.is_off.swap(is_off.into(), Ordering::SeqCst);
        #[cfg(target_arch = "x86_64")]
        if _state & FLUSH != 0 {
            CurrentArch::flush_all(Entries::Kernel, Reach::ThisCpu);
            return true;
        }
        false
    }

    /// Whether a flush of the TLB of `cpu` can be left to the host.
    #[cfg(target_arch = "x86_64")]
    pub fn flushes(cpu: usize) -> bool {
        FLUSHED.load(Ordering::Acquire) & 1 << cpu != 0
    }

    #[cfg(target_arch = "x86_64")]
    pub fn total(cpu: usize) -> u64 {
        super::total(cpu)
    }

    /// The clock, in nanoseconds, less what was stolen from this CPU until
    /// then. A difference is what the CPU had meanwhile.
    pub fn unstolen() -> u64 {
        let moment = moment(percpu::this().id);
        moment.now.as_nanos().saturating_sub(moment.stolen)
    }

    pub fn is_off(cpu: usize) -> bool {
        super::is_off(cpu)
    }
}
