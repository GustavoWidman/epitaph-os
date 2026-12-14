//! Copies between the kernel and the calling thread's user memory. Each
//! goes through the address space's tables, so a bad pointer is `EFAULT`
//! and never a kernel fault.

use alloc::{vec, vec::Vec};

use abi::{Errno, Pod};

use crate::{mm::VirtAddr, process};

pub fn copy_from_user(src: u64, dst: &mut [u8]) -> Result<(), Errno> {
    let mm = process::current().thread().mm();
    mm.with_faults(|space| space.copy_from_user(VirtAddr::new(src), dst))
}

pub fn copy_to_user(dst: u64, src: &[u8]) -> Result<(), Errno> {
    let mm = process::current().thread().mm();
    mm.with_faults(|space| space.copy_to_user(VirtAddr::new(dst), src))
}

pub fn read<T: Pod>(src: u64) -> Result<T, Errno> {
    let mut bytes = vec![0u8; size_of::<T>()];
    copy_from_user(src, &mut bytes)?;
    Ok(T::read_from(&bytes).expect("buffer holds a whole value"))
}

pub fn write<T: Pod>(dst: u64, value: &T) -> Result<(), Errno> {
    copy_to_user(dst, value.as_bytes())
}

/// The NUL-terminated string at `src`, `ENAMETOOLONG` past `max` bytes.
pub fn read_c_string(src: u64, max: usize) -> Result<Vec<u8>, Errno> {
    let mm = process::current().thread().mm();
    mm.with_faults(|space| space.read_c_string(VirtAddr::new(src), max))
}
