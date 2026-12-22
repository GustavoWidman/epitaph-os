//! Machine checks: errors that the CPU found in itself, in the caches or in the
//! memory, and that nothing corrected. What a program or the kernel read is
//! wrong then, so the report of what the banks of registers say ends the
//! machine. Without a handler a second one would, by a reset without a word.

use core::{arch::x86_64::__cpuid, fmt, hint::spin_loop, time::Duration};

use super::{
    control::{read_cr4, write_cr4, CR4_MCE},
    cpu::{read_msr, write_msr},
    idt::InterruptFrame,
};
use crate::{
    exception::{self, ExceptionContext, ExceptionKind},
    fatal, log, percpu, time,
};

const CPUID_MCE: u32 = 1 << 7;
const CPUID_MCA: u32 = 1 << 14;

const MCG_CAP: u32 = 0x179;
const MCG_CAP_BANKS: u64 = 0xff;
const MCG_CAP_HAS_CTL: u64 = 1 << 8;
const MCG_STATUS: u32 = 0x17a;
const MCG_CTL: u32 = 0x17b;
/// The registers of the first bank. Those of the next follow.
const BANKS: u32 = 0x400;
const CTL: u32 = 0;
const STATUS: u32 = 1;
const ADDRESS: u32 = 2;
const MISC: u32 = 3;
const BANK_SIZE: u32 = 4;

const VALID: u64 = 1 << 63;
const UNCORRECTED: u64 = 1 << 61;
const HAS_MISC: u64 = 1 << 59;
const HAS_ADDRESS: u64 = 1 << 58;

/// How long a CPU that has nothing to say waits for one that has.
const PATIENCE: Duration = Duration::from_millis(100);

fn register(bank: u32, which: u32) -> u32 {
    BANKS + bank * BANK_SIZE + which
}

/// The banks of this CPU: none if it has no such registers.
fn banks() -> core::ops::Range<u32> {
    match __cpuid(1).edx & CPUID_MCA {
        0 => 0..0,
        _ => 0..(read_msr(MCG_CAP) & MCG_CAP_BANKS) as u32,
    }
}

/// The banks that hold an error, with it.
fn errors() -> impl Iterator<Item = (u32, u64)> {
    banks()
        .map(|bank| (bank, read_msr(register(bank, STATUS))))
        .filter(|(_, status)| status & VALID != 0)
}

/// Turns machine checks on, on each CPU, once its log works. An error from
/// before the reset goes to the log.
pub(super) fn init_cpu() {
    let id = __cpuid(1);
    if id.edx & CPUID_MCE == 0 {
        return;
    }
    let family = match id.eax >> 8 & 0xf {
        0xf => 0xf + (id.eax >> 20 & 0xff),
        family => family,
    };
    // As Linux has it: the firmware of AMD's families before 0x11 leaves
    // anything there, and family 0xf calls a walk of the GART's table one.
    let is_amd = __cpuid(0).ecx == u32::from_le_bytes(*b"cAMD");
    if !is_amd || family >= 0x11 {
        let cpu = percpu::this().id;
        for (bank, status) in errors() {
            log!(
                Error,
                "mce: [Hardware Error]: CPU {cpu}: Machine Check: 0 Bank {bank}: {status:016x}"
            );
        }
    }
    let banks = banks();
    if !banks.is_empty() && read_msr(MCG_CAP) & MCG_CAP_HAS_CTL != 0 {
        write_msr(MCG_CTL, u64::MAX);
    }
    for bank in banks {
        let enabled = match (is_amd, family, bank) {
            (true, 0xf, 4) => !(1 << 10),
            _ => u64::MAX,
        };
        write_msr(register(bank, CTL), enabled);
        write_msr(register(bank, STATUS), 0);
    }
    // SAFETY: the kernel has a handler for what this turns on.
    unsafe { write_cr4(read_cr4() | CR4_MCE) };
}

/// What the CPU says of its machine check.
struct Errors;

impl fmt::Display for Errors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "x86_vector=0x12")?;
        if !banks().is_empty() {
            write!(f, " mcg_status={:#x}", read_msr(MCG_STATUS))?;
        }
        for (bank, status) in errors() {
            write!(f, " bank{bank}={status:#018x}")?;
            if status & HAS_ADDRESS != 0 {
                write!(f, " addr={:#x}", read_msr(register(bank, ADDRESS)))?;
            }
            if status & HAS_MISC != 0 {
                write!(f, " misc={:#x}", read_msr(register(bank, MISC)))?;
            }
        }
        Ok(())
    }
}

/// Runs on a stack of its own, with the GS base of the kernel.
#[unsafe(no_mangle)]
extern "C" fn x86_64_machine_check(frame: &InterruptFrame) -> ! {
    // Many CPUs tell all others of theirs, which have nothing to report.
    if percpu::ready() && time::runs() && !errors().any(|(_, status)| status & UNCORRECTED != 0) {
        let deadline = time::now() + PATIENCE;
        while time::now() < deadline {
            fatal::stop_if_asked();
            spin_loop();
        }
    }
    let mut context = ExceptionContext::new(ExceptionKind::MachineCheck);
    context.instruction_pointer = Some(frame.rip as usize);
    context.stack_pointer = Some(frame.rsp as usize);
    exception::report(&context, &Errors)
}
