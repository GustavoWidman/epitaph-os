pub(crate) use crate::arch::serial::{write_byte, write_str};

#[cfg(feature = "zombie-test")]
pub(crate) use crate::arch::serial::read_byte;
