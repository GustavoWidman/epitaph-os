pub(crate) mod contract;

#[cfg(target_arch = "aarch64")]
pub mod aarch64;
#[cfg(target_arch = "x86_64")]
pub mod x86_64;

#[cfg(target_arch = "aarch64")]
pub use aarch64::arch_entry;
pub use contract::Arch;
#[cfg(target_arch = "x86_64")]
pub use x86_64::arch_entry;

#[cfg(target_arch = "aarch64")]
pub type CurrentArch = aarch64::Aarch64;
#[cfg(target_arch = "x86_64")]
pub type CurrentArch = x86_64::X86_64;

#[cfg(all(target_arch = "aarch64", feature = "probe"))]
pub(crate) fn run_probe() -> ! {
    aarch64::run_probe()
}
#[cfg(all(target_arch = "x86_64", feature = "probe"))]
pub(crate) fn run_probe() -> ! {
    x86_64::run_probe()
}
