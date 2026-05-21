pub mod contract;

#[cfg(target_arch = "aarch64")]
pub mod aarch64;
#[cfg(target_arch = "x86_64")]
pub mod x86_64;

#[cfg(target_arch = "aarch64")]
pub use aarch64::{arch_entry, exception_self_test, halt};
#[cfg(target_arch = "x86_64")]
pub use x86_64::{arch_entry, exception_self_test, halt};

#[cfg(target_arch = "aarch64")]
pub(crate) use aarch64::serial;
#[cfg(target_arch = "x86_64")]
pub(crate) use x86_64::serial;

#[cfg(all(target_arch = "aarch64", feature = "zombie-test"))]
pub(crate) use aarch64::zombie;
#[cfg(all(target_arch = "x86_64", feature = "zombie-test"))]
pub(crate) use x86_64::zombie;
