//! Interrupts that nothing masks. The board raises one for an error that it
//! found, and whoever runs the machine may, to see whether it still answers.
//! As on Linux the kernel says so and goes on.
//!
//! One may come anywhere, in the middle of a line of the log too. So its
//! handler takes no lock that anything else takes, and leaves the message to
//! the interrupt that it sends to its own CPU.

#[cfg(feature = "ktest")]
use core::{arch::asm, ptr};
use core::{
    hint::spin_loop,
    sync::atomic::{AtomicBool, AtomicU32, Ordering},
};

use klog::RateLimit;

use super::{
    apic,
    context::IA32_GS_BASE,
    cpu::{inb, outb, read_msr},
};
#[cfg(feature = "ktest")]
use super::{control, cpu::Cpu};
#[cfg(feature = "ktest")]
use crate::arch::Cpu as _;
use crate::{
    fatal, irq, log,
    percpu::{self, MAX_CPUS},
    sync::IrqSpinLock,
    time,
};

/// Says why the board raised one, and takes what quiets it.
const REASON_PORT: u16 = 0x61;
/// A device on the PCI bus found an error.
const SYSTEM_ERROR: u8 = 1 << 7;
/// A device on the old bus did.
const CHANNEL_CHECK: u8 = 1 << 6;
/// The bits that a write has to keep.
const KEPT: u8 = 0xf;
const QUIET_SYSTEM_ERROR: u8 = 1 << 2;
const QUIET_CHANNEL_CHECK: u8 = 1 << 3;

/// Of the last one each CPU got and has yet to report: the reason and this.
static UNTOLD: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];
const IS_UNTOLD: u32 = 1 << 8;

/// How often they are reported: this many times in so many nanoseconds.
const REPORTS: u32 = 10;
const PERIOD: u64 = 5_000_000_000;

/// Runs on a stack of its own, on which the next one starts as well. That
/// comes no earlier than the `iretq` after this, as nothing here faults.
#[unsafe(no_mangle)]
extern "C" fn x86_64_nmi() {
    // A CPU that is coming up has no number yet.
    if read_msr(IA32_GS_BASE) == 0 {
        return;
    }
    fatal::stop_if_asked();
    irq::count::nmi();
    UNTOLD[percpu::this().id].store(IS_UNTOLD | u32::from(take_reason()), Ordering::Relaxed);
    apic::kick_self();
}

/// Reads why the board raised one, and has it raise the next.
fn take_reason() -> u8 {
    // The board may tell every CPU at once.
    static IS_TAKEN: AtomicBool = AtomicBool::new(false);
    while IS_TAKEN.swap(true, Ordering::Acquire) {
        spin_loop();
    }
    let reason = inb(REASON_PORT);
    if reason & SYSTEM_ERROR != 0 {
        outb(REASON_PORT, reason & KEPT | QUIET_SYSTEM_ERROR);
    } else if reason & CHANNEL_CHECK != 0 {
        outb(REASON_PORT, reason & KEPT | QUIET_CHANNEL_CHECK);
        outb(REASON_PORT, reason & KEPT & !QUIET_CHANNEL_CHECK);
    }
    IS_TAKEN.store(false, Ordering::Release);
    reason
}

/// Reports what this CPU got since the last call.
#[inline]
pub(super) fn report() {
    let cpu = percpu::this().id;
    if UNTOLD[cpu].load(Ordering::Relaxed) != 0 {
        report_on(cpu);
    }
}

#[cold]
fn report_on(cpu: usize) {
    static LIMIT: IrqSpinLock<RateLimit> = IrqSpinLock::new(RateLimit::new());
    let reason = UNTOLD[cpu].swap(0, Ordering::Relaxed) as u8;
    let admits = {
        let mut limit = LIMIT.lock();
        limit.admits(time::now().as_nanos(), PERIOD, REPORTS)
    };
    if !admits {
        return;
    }
    if reason & SYSTEM_ERROR != 0 {
        log!(
            Emergency,
            "NMI: PCI system error (SERR) for reason {reason:02x} on CPU {cpu}."
        );
    } else if reason & CHANNEL_CHECK != 0 {
        log!(
            Emergency,
            "NMI: IOCK error (debug interrupt?) for reason {reason:02x} on CPU {cpu}."
        );
    } else {
        log!(
            Emergency,
            "Uhhuh. NMI received for unknown reason {reason:02x} on CPU {cpu}."
        );
    }
    log!(Emergency, "Dazed and confused, but trying to continue");
}

/// Has this CPU take an NMI with `base` in GS, as if a program had written it
/// and the NMI came before the `swapgs` of an entry. The NMI has to count for
/// this CPU and leave `base` there.
#[cfg(feature = "ktest")]
pub(crate) fn strikes_with(base: u64) -> Result<(), &'static str> {
    const PATIENCE: u32 = 10_000_000;
    let interrupts = Cpu.disable_interrupts();
    let me = percpu::this();
    let before = irq::count::nmis(me.id);
    let outcome = control::with_fsgsbase(|| {
        // SAFETY: nothing up to the second write looks for the data of this CPU.
        unsafe { asm!("wrgsbase {}", in(reg) base, options(nostack, preserves_flags)) };
        apic::send_nmi_to_self();
        let mut patience = PATIENCE;
        while irq::count::nmis(me.id) == before && patience != 0 {
            patience -= 1;
            spin_loop();
        }
        let after: u64;
        // SAFETY: the first reads the base, the second gives the kernel its own.
        unsafe {
            asm!("rdgsbase {}", "wrgsbase {}", out(reg) after, in(reg) ptr::from_ref(me), options(nostack, preserves_flags))
        };
        match (patience, after == base) {
            (0, _) => Err("an NMI did not count for its CPU"),
            (_, false) => Err("an NMI changed the base of GS"),
            _ => Ok(()),
        }
    });
    Cpu.restore_interrupts(interrupts);
    outcome.unwrap_or(Ok(()))
}
