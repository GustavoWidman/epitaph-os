//! What a kernel has to know of UEFI's runtime services, without calling
//! them: the tables that lead to them, what their results mean, their times,
//! how `efivarfs` names variables and which of them it protects, and how the
//! last lines of a kernel that failed lie in variables.

#![no_std]

#[cfg(any(feature = "alloc", test))]
extern crate alloc;

pub mod crash;
mod guid;
#[cfg(feature = "alloc")]
mod inflate;
pub mod memory;
pub mod smbios;
mod status;
pub mod table;
mod time;
#[cfg(feature = "alloc")]
pub mod variable;

pub use self::{guid::Guid, status::Status, time::Time};
