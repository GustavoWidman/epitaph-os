#[cfg(target_arch = "aarch64")]
mod aarch64;
#[cfg(target_arch = "x86_64")]
mod x86_64;

#[cfg(all(target_arch = "aarch64", feature = "zombie-test"))]
pub(crate) use self::aarch64::read_byte;
#[cfg(target_arch = "aarch64")]
pub(crate) use self::aarch64::{write_byte, write_str};
#[cfg(all(target_arch = "x86_64", feature = "zombie-test"))]
pub(crate) use self::x86_64::read_byte;
#[cfg(target_arch = "x86_64")]
pub(crate) use self::x86_64::{write_byte, write_str};
