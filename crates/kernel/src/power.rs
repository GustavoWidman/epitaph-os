//! Turning the machine off or resetting it, by the methods the ACPI FADT
//! names, and else through the firmware's runtime services.

use core::sync::atomic::{AtomicU64, Ordering};

use spin::Once;

use crate::{
    acpi::Fadt,
    arch::{Arch, CurrentArch, Platform},
    cmdline, console, firmware, log, trial,
};

/// Read without a lock, as a CPU that stops for good may not wait for one: who
/// has it may have stopped before.
static FADT: Once<Fadt> = Once::new();

/// What a machine without a FADT says.
static NO_FADT: Fadt = Fadt {
    soft_off: None,
    sleep_control: None,
    psci: None,
    reset: None,
    timer: None,
};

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
        Ok(fadt) => {
            FADT.call_once(|| fadt);
        }
        Err(err) => log!(
            Warning,
            "Epitaph cannot power off: cannot read the ACPI FADT: {err:?}"
        ),
    }
}

/// What the FADT says about power and, on aarch64, PSCI.
pub fn fadt() -> &'static Fadt {
    FADT.get().unwrap_or(&NO_FADT)
}

/// Turns the machine off once all output is sent, or halts this CPU when the
/// firmware gave no way to or the machine stayed on. No deadline starts it
/// again then.
pub fn power_off() -> ! {
    trial::call_off();
    #[cfg(any(feature = "ktest", feature = "check-heap"))]
    crate::sync::held::tell();
    console::finish();
    let fadt = fadt();
    CurrentArch::power_off(fadt);
    // A machine that ACPI turns off may still take a moment to go.
    if fadt.soft_off.is_none() && fadt.sleep_control.is_none() {
        firmware::reset(firmware::Reset::Shutdown);
    }
    CurrentArch::cpu().halt()
}

/// Resets the machine once all output is sent, or halts this CPU when the
/// firmware gave no way to or the machine kept running.
pub fn reset() -> ! {
    console::finish();
    if cmdline::value("reboot").is_some_and(asks_firmware) {
        firmware::reset(firmware::Reset::Cold);
    }
    CurrentArch::reset(fadt());
    firmware::reset(firmware::Reset::Cold);
    CurrentArch::cpu().halt()
}

/// Whether the value of `reboot=` has the firmware reset the machine before
/// anything else is tried. A word of it counts by its first letter, as on
/// Linux.
fn asks_firmware(value: &str) -> bool {
    value.split(',').any(|word| word.starts_with('e'))
}
