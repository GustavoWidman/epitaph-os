//! Turning the machine off, by the method the ACPI FADT names.

use crate::{
    acpi::Fadt,
    arch::{Arch, CurrentArch, Platform},
    kprintln,
    sync::IrqSpinLock,
};

static FADT: IrqSpinLock<Fadt> = IrqSpinLock::new(Fadt {
    soft_off: None,
    psci: None,
});

/// Reads the power-off method out of the FADT. Without one, `power_off`
/// halts.
pub fn init(rsdp: u64) {
    match Fadt::read(rsdp) {
        Ok(fadt) => *FADT.lock() = fadt,
        Err(err) => kprintln!("Epitaph cannot power off: cannot read the ACPI FADT: {err:?}"),
    }
}

/// Turns the machine off, or halts this CPU when the firmware gave no way
/// to or the machine stayed on.
pub fn power_off() -> ! {
    let fadt = *FADT.lock();
    CurrentArch::power_off(&fadt);
    CurrentArch::cpu().halt()
}
