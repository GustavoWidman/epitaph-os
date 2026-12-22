pub(crate) mod contract;

#[cfg(target_arch = "aarch64")]
pub mod aarch64;
#[cfg(target_arch = "x86_64")]
pub mod x86_64;

pub use contract::{
    context::Context,
    cpu::Cpu,
    debug::{Debug, Request as TraceRequest, Shape},
    paging::{Entries, Paging, Reach},
    platform::{CpuStart, Platform},
    serial::{Input, Names as SerialNames, Serial},
    user::{SignalDelivery, SignalReturn, TrapFrame as UserFrame, User},
    Arch,
};

#[cfg(target_arch = "aarch64")]
pub type CurrentArch = aarch64::Aarch64;
#[cfg(target_arch = "x86_64")]
pub type CurrentArch = x86_64::X86_64;

pub type TrapFrame = <CurrentArch as User>::TrapFrame;
pub type UserContext = <CurrentArch as User>::UserContext;
pub type Registers = contract::debug::Registers<CurrentArch>;
pub type Breakpoints = <CurrentArch as Debug>::Breakpoints;

/// Whether every CPU that is up has instructions for CRC-32C: the CRC32
/// extension on AArch64, SSE 4.2 on x86-64.
#[cfg(target_arch = "aarch64")]
pub(crate) fn has_crc32c() -> bool {
    aarch64::features::has_crc32()
}
#[cfg(target_arch = "x86_64")]
pub(crate) fn has_crc32c() -> bool {
    const SSE4_2: u32 = 1 << 20;
    core::arch::x86_64::__cpuid(1).ecx & SSE4_2 != 0
}

#[cfg(all(target_arch = "aarch64", feature = "ktest"))]
pub(crate) fn run_probe() -> ! {
    aarch64::run_probe()
}
#[cfg(all(target_arch = "x86_64", feature = "ktest"))]
pub(crate) fn run_probe() -> ! {
    x86_64::run_probe()
}
