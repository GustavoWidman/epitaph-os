//! Turning the machine off or resetting it, by the methods the ACPI FADT
//! names.

use core::sync::atomic::{AtomicU64, Ordering};

use crate::{
    acpi::Fadt,
    arch::{Arch, CurrentArch, Platform},
    console, log,
    sync::IrqSpinLock,
    trial,
};

static FADT: IrqSpinLock<Fadt> = IrqSpinLock::new(Fadt {
    soft_off: None,
    sleep_control: None,
    psci: None,
    reset: None,
    timer: None,
});

/// Where the firmware's tables start.
static RSDP: AtomicU64 = AtomicU64::new(0);

/// Where the firmware's tables start, or 0 without any.
pub fn rsdp() -> u64 {
    RSDP.load(Ordering::Relaxed)
}

/// Reads the power-off method out of the FADT. Without one, `power_off`
/// halts.
pub fn init(rsdp: u64) {
    RSDP.store(rsdp, Ordering::Relaxed);
    match Fadt::read(rsdp) {
        Ok(fadt) => *FADT.lock() = fadt,
        Err(err) => log!(
            Warning,
            "Epitaph cannot power off: cannot read the ACPI FADT: {err:?}"
        ),
    }
}

/// What the FADT says about power and, on aarch64, PSCI.
pub fn fadt() -> Fadt {
    FADT.lock().clone()
}

/// Turns the machine off once all output is sent, or halts this CPU when the
/// firmware gave no way to or the machine stayed on. No deadline starts it
/// again then.
pub fn power_off() -> ! {
    trial::call_off();
    console::port::finish();
    CurrentArch::power_off(&fadt());
    CurrentArch::cpu().halt()
}

/// Resets the machine once all output is sent, or halts this CPU when the
/// firmware gave no way to or the machine kept running.
pub fn reset() -> ! {
    console::port::finish();
    CurrentArch::reset(&fadt());
    CurrentArch::cpu().halt()
}
