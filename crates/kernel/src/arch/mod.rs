pub mod contract;

#[cfg(target_arch = "aarch64")]
pub mod aarch64;
#[cfg(target_arch = "x86_64")]
pub mod x86_64;

#[cfg(target_arch = "aarch64")]
pub use aarch64::{arch_entry, exception_self_test, halt};
#[cfg(target_arch = "x86_64")]
pub use x86_64::{arch_entry, exception_self_test, halt};
