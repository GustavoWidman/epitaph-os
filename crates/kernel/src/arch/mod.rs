pub(crate) mod contract;

#[cfg(target_arch = "aarch64")]
pub mod aarch64;
#[cfg(target_arch = "x86_64")]
pub mod x86_64;

#[cfg(target_arch = "aarch64")]
pub use aarch64::arch_entry;
#[cfg(target_arch = "x86_64")]
pub use x86_64::arch_entry;

#[cfg(target_arch = "aarch64")]
pub type Arch = aarch64::Arch;
#[cfg(target_arch = "x86_64")]
pub type Arch = x86_64::Arch;

#[cfg(all(target_arch = "aarch64", feature = "gdbstub-breakpoint-test"))]
pub(crate) fn run_gdbstub_breakpoint_test() -> ! {
    aarch64::run_gdbstub_breakpoint_test()
}
#[cfg(all(target_arch = "x86_64", feature = "gdbstub-breakpoint-test"))]
pub(crate) fn run_gdbstub_breakpoint_test() -> ! {
    x86_64::run_gdbstub_breakpoint_test()
}
