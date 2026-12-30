//! Copies between the kernel and the calling thread's user memory. Each
//! goes straight through the user address, with the thread's address
//! space loaded, in an architecture routine whose faults resume at a fixup
//! instead of stopping the kernel. The fault then resolves the way one
//! from user mode would, through the address space, and the copy goes on
//! from where it stopped; a fault that does not resolve ends the copy at
//! the first byte it could not reach.

use alloc::vec::Vec;
use core::{ffi::CStr, slice};

use abi::{Errno, Pod};
use buffer::Buffer;
use random::Secret;

#[cfg(target_arch = "aarch64")]
use crate::arch::aarch64::uaccess::{limited, store_halves};
#[cfg(target_arch = "x86_64")]
use crate::arch::x86_64::uaccess::{limited, store_halves};
#[cfg(feature = "ktest")]
use crate::mm::user::AddressSpace;
use crate::{
    cgroup::memory,
    mm::{
        asked,
        user::{Access, Fault},
        VirtAddr, PAGE_SIZE, USER_END,
    },
    process::{self, FaultFrom},
};

/// What an architecture routine returns: the bytes it did not copy and,
/// when that is not zero, the address it faulted on.
#[repr(C)]
pub struct Copied {
    pub left: usize,
    pub fault: u64,
}

/// How a copy resolves a fault on a user page.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Resolve {
    /// As a fault from user mode would, reading a file page in if it must.
    Sleeping,
    /// Without sleeping, for a caller that holds a spin lock: a page that
    /// must be read in ends the copy.
    Atomic,
}

/// The bytes `copy` moved before the first it could not reach, out of
/// `len`. `copy(done, bytewise)` copies from byte `done` on, a byte at a
/// time when `bytewise`, which finds the exact end of what is reachable
/// once a fault does not resolve. One that did resolve may come back: a
/// `fork` of another thread can make the page copy-on-write again first.
fn run(
    len: usize,
    resolve: &mut dyn FnMut(VirtAddr) -> bool,
    mut copy: impl FnMut(usize, bool) -> Copied,
) -> usize {
    let mut done = 0;
    let mut bytewise = false;
    loop {
        let copied = copy(done, bytewise);
        done = len - copied.left;
        if copied.left == 0 {
            return len;
        }
        assert!(
            copied.fault < USER_END,
            "a user copy faulted on kernel address {:#x}",
            copied.fault
        );
        if resolve(VirtAddr::new(copied.fault)) {
            continue;
        }
        if bytewise {
            return done;
        }
        bytewise = true;
    }
}

/// Resolves a fault in the calling thread's address space as a fault from
/// user mode would. It looks the address space up only once a copy faults.
fn resolve_current(access: Access, resolve: Resolve) -> impl FnMut(VirtAddr) -> bool {
    let mut mm = None;
    move |address| {
        let mm = mm.get_or_insert_with(|| process::current().thread().mm());
        match resolve {
            // Before the page is there, as the copy would go on with it.
            Resolve::Sleeping => {
                let mut until = None;
                loop {
                    if !memory::settle_later() {
                        break Err(Fault::OutOfMemory);
                    }
                    match mm.fault(
                        process::current().thread(),
                        address,
                        access,
                        FaultFrom::Kernel,
                    ) {
                        Err(Fault::OutOfMemory) if memory::wait_a_little(&mut until) => {}
                        resolved => break resolved,
                    }
                }
            }
            Resolve::Atomic => mm.with(|space| {
                let resolved = space.handle_fault(address, access);
                space.take_missing();
                resolved
            }),
        }
        .is_ok()
    }
}

/// Whether the `len` bytes at `address` are where a program's memory can be.
pub fn user_range(address: u64, len: usize) -> bool {
    address
        .checked_add(len as u64)
        .is_some_and(|end| end <= USER_END)
}

/// Copies `dst.len()` bytes from user memory at `src`, and returns how many
/// it copied before the first it could not read.
pub(crate) fn copy_from_user_with(
    src: u64,
    dst: &mut [u8],
    resolve: &mut dyn FnMut(VirtAddr) -> bool,
) -> usize {
    // SAFETY: a slice can be written to.
    unsafe { copy_from_user_to(src, dst.as_mut_ptr(), dst.len(), resolve) }
}

/// [`copy_from_user_with`] for the `len` bytes at `dst`, which need not hold
/// anything yet.
///
/// # Safety
///
/// They are the caller's to write to.
unsafe fn copy_from_user_to(
    src: u64,
    dst: *mut u8,
    len: usize,
    resolve: &mut dyn FnMut(VirtAddr) -> bool,
) -> usize {
    if len == 0 || !user_range(src, len) {
        return 0;
    }
    let src = limited(src);
    run(len, resolve, |done, bytewise| {
        let (to, from, left) = unsafe { (dst.add(done), (src as *const u8).add(done), len - done) };
        unsafe { raw_copy_from(to, from, left, bytewise) }
    })
}

/// Copies `src` to user memory at `dst`, and returns how many bytes it
/// copied before the first it could not write.
pub fn copy_to_user_partial(dst: u64, src: &[u8]) -> usize {
    if src.is_empty() || !user_range(dst, src.len()) {
        return 0;
    }
    copy_to_user_with(
        dst,
        src,
        &mut resolve_current(Access::Write, Resolve::Sleeping),
    )
}

pub(crate) fn copy_to_user_with(
    dst: u64,
    src: &[u8],
    resolve: &mut dyn FnMut(VirtAddr) -> bool,
) -> usize {
    let len = src.len();
    if len == 0 || !user_range(dst, len) {
        return 0;
    }
    let (dst, src) = (limited(dst), src.as_ptr());
    run(len, resolve, |done, bytewise| {
        let (to, from, left) = unsafe { ((dst as *mut u8).add(done), src.add(done), len - done) };
        unsafe { raw_copy_to(to, from, left, bytewise) }
    })
}

/// Copies up to `dst.len()` bytes from user memory at `src`, and returns
/// how many it copied before the first it could not read.
pub fn copy_from_user_partial(src: u64, dst: &mut [u8]) -> usize {
    copy_from_user_with(
        src,
        dst,
        &mut resolve_current(Access::Read, Resolve::Sleeping),
    )
}

/// Appends up to `len` bytes of user memory at `src` to `buffer`, which has
/// room for them, and returns how many it copied before the first it could
/// not read.
pub fn append_from_user(buffer: &mut Buffer, src: u64, len: usize) -> usize {
    assert!(len <= buffer.room(), "a buffer without room");
    let mut resolve = resolve_current(Access::Read, Resolve::Sleeping);
    // SAFETY: the room behind the buffer's bytes is there to be written, and
    // `copied` bytes of it are.
    unsafe {
        let copied = copy_from_user_to(src, buffer.end(), len, &mut resolve);
        buffer.wrote(copied);
        copied
    }
}

pub fn copy_from_user(src: u64, dst: &mut [u8]) -> Result<(), Errno> {
    copy_from_current(src, dst, Resolve::Sleeping)
}

fn copy_from_current(src: u64, dst: &mut [u8], resolve: Resolve) -> Result<(), Errno> {
    if dst.is_empty() {
        return Ok(());
    }
    if !user_range(src, dst.len()) {
        return Err(Errno::EFAULT);
    }
    let mut resolve = resolve_current(Access::Read, resolve);
    whole(copy_from_user_with(src, dst, &mut resolve), dst.len())
}

pub fn copy_to_user(dst: u64, src: &[u8]) -> Result<(), Errno> {
    whole(copy_to_user_partial(dst, src), src.len())
}

fn whole(copied: usize, len: usize) -> Result<(), Errno> {
    if copied == len {
        Ok(())
    } else {
        Err(Errno::EFAULT)
    }
}

/// `len` bytes from user memory at `src`, in a buffer of [`asked`] memory that
/// the copy fills without zeroing it first.
pub fn read_vec(src: u64, len: usize) -> Result<Vec<u8>, Errno> {
    let mut bytes = asked::room::<u8>(len)?;
    let spare = unsafe { slice::from_raw_parts_mut(bytes.as_mut_ptr(), len) };
    copy_from_user(src, spare)?;
    unsafe { bytes.set_len(len) };
    Ok(bytes)
}

/// [`read_vec`] for a secret. What a copy took is wiped too if it ends before
/// its time.
pub fn read_secret(src: u64, len: usize) -> Result<Secret, Errno> {
    let mut bytes = Secret::new(asked::filled(0, len)?);
    copy_from_user(src, &mut bytes)?;
    Ok(bytes)
}

pub fn read<T: Pod>(src: u64) -> Result<T, Errno> {
    read_with(src, Resolve::Sleeping)
}

/// Fills `values` from user memory at `src`.
pub fn read_all<T: Pod>(src: u64, values: &mut [T]) -> Result<(), Errno> {
    let size = size_of_val(values);
    // SAFETY: a `Pod` value may hold any bytes.
    let bytes = unsafe { slice::from_raw_parts_mut(values.as_mut_ptr().cast::<u8>(), size) };
    copy_from_user(src, bytes)
}

/// Reads a structure that may grow: the caller passes the `size` it knows,
/// and the fields it does not are zero. `E2BIG` for bytes past those known
/// here that are not.
pub fn read_sized<T: Pod>(src: u64, size: usize) -> Result<T, Errno> {
    let mut value = T::zeroed();
    let known = size.min(size_of::<T>());
    // SAFETY: a `Pod` value may hold any bytes.
    let bytes = unsafe { slice::from_raw_parts_mut((&raw mut value).cast::<u8>(), known) };
    copy_from_user(src, bytes)?;
    if size > known {
        let rest = read_vec(src + known as u64, size - known)?;
        if rest.iter().any(|&byte| byte != 0) {
            return Err(Errno::E2BIG);
        }
    }
    Ok(value)
}

/// Reads a value like [`read`], from a caller that holds a spin lock: a
/// page that is not in memory fails with `EFAULT` rather than sleep.
pub fn read_atomic<T: Pod>(src: u64) -> Result<T, Errno> {
    read_with(src, Resolve::Atomic)
}

fn read_with<T: Pod>(src: u64, resolve: Resolve) -> Result<T, Errno> {
    let mut value = T::zeroed();
    let bytes = unsafe { slice::from_raw_parts_mut((&raw mut value).cast::<u8>(), size_of::<T>()) };
    copy_from_current(src, bytes, resolve)?;
    Ok(value)
}

/// Copies to user memory like [`copy_to_user_partial`], with `space`
/// loaded on this CPU but not the calling thread's.
#[cfg(feature = "ktest")]
pub fn copy_to_user_in(space: &mut AddressSpace, dst: u64, src: &[u8]) -> usize {
    copy_to_user_with(dst, src, &mut |address| {
        space.handle_fault(address, Access::Write).is_ok()
    })
}

/// Copies from user memory like [`copy_from_user`], with `space` loaded on
/// this CPU but not the calling thread's, and returns the bytes copied.
#[cfg(feature = "ktest")]
pub fn copy_from_user_in(space: &mut AddressSpace, src: u64, dst: &mut [u8]) -> usize {
    copy_from_user_with(src, dst, &mut |address| {
        space.handle_fault(address, Access::Read).is_ok()
    })
}

/// Copies `values` to user memory at `dst`.
pub fn write_all<T: Pod>(dst: u64, values: &[T]) -> Result<(), Errno> {
    // SAFETY: a `Pod` value has no padding.
    let bytes = unsafe { slice::from_raw_parts(values.as_ptr().cast::<u8>(), size_of_val(values)) };
    copy_to_user(dst, bytes)
}

pub fn write<T: Pod>(dst: u64, value: &T) -> Result<(), Errno> {
    copy_to_user(dst, value.as_bytes())
}

/// Writes to an array in user memory at `dst` only a field of two bytes of each
/// of its entries: that at `OFFSET` in the same one of `entries`.
pub fn write_halves<const SIZE: usize, const OFFSET: usize>(
    dst: u64,
    entries: &[[u8; SIZE]],
) -> Result<(), Errno> {
    let mut resolve = resolve_current(Access::Write, Resolve::Sleeping);
    let written = write_halves_with::<SIZE, OFFSET>(dst, entries, &mut resolve);
    whole(written, entries.len())
}

/// [`write_halves`], but returns how many entries got their field before the
/// first that it could not write.
fn write_halves_with<const SIZE: usize, const OFFSET: usize>(
    dst: u64,
    entries: &[[u8; SIZE]],
    resolve: &mut dyn FnMut(VirtAddr) -> bool,
) -> usize {
    const { assert!(OFFSET + 2 <= SIZE, "a field that is not in its entry") };
    if entries.is_empty() || !user_range(dst, size_of_val(entries)) {
        return 0;
    }
    let (dst, src) = (limited(dst), entries.as_ptr().cast::<u8>());
    run(entries.len(), resolve, |done, _| {
        let at = done * SIZE + OFFSET;
        // SAFETY: the field is in its entry, and so are those of the entries
        // behind it, which `src` has and which end below `USER_END`.
        unsafe {
            store_halves(
                (dst as *mut u8).add(at),
                src.add(at),
                entries.len() - done,
                SIZE,
            )
        }
    })
}

/// [`write_halves`] with `space` loaded on this CPU but not the calling
/// thread's, which returns how many entries got their field.
#[cfg(feature = "ktest")]
pub fn write_halves_in<const SIZE: usize, const OFFSET: usize>(
    space: &mut AddressSpace,
    dst: u64,
    entries: &[[u8; SIZE]],
) -> usize {
    write_halves_with::<SIZE, OFFSET>(dst, entries, &mut |address| {
        space.handle_fault(address, Access::Write).is_ok()
    })
}

/// The length of the string at the start of `bytes`, if it ends there.
fn string_end(bytes: &[u8]) -> Option<usize> {
    let string = CStr::from_bytes_until_nul(bytes).ok()?;
    Some(string.count_bytes())
}

/// Reads the NUL-terminated string at `src` into `dst` and returns its
/// length. `None` if it does not fit, or goes on in another page.
pub fn read_short_string(src: u64, dst: &mut [u8]) -> Result<Option<usize>, Errno> {
    let page = PAGE_SIZE - src as usize % PAGE_SIZE;
    let len = dst.len().min(page);
    copy_from_user(src, &mut dst[..len])?;
    Ok(string_end(&dst[..len]))
}

/// The NUL-terminated string at `src`, `ENAMETOOLONG` past `max` bytes.
/// It reads a piece at a time, never across a page boundary, so it never
/// reads past the page that holds the NUL.
pub fn read_c_string(src: u64, max: usize) -> Result<Vec<u8>, Errno> {
    let len = max.min(USER_END.saturating_sub(src) as usize);
    let mut string = Vec::new();
    let mut page = [0u8; 256];
    while string.len() < len {
        let at = src + string.len() as u64;
        let chunk = (PAGE_SIZE - (at as usize % PAGE_SIZE))
            .min(page.len())
            .min(len - string.len());
        copy_from_user(at, &mut page[..chunk])?;
        asked::grow(&mut string, chunk)?;
        if let Some(end) = string_end(&page[..chunk]) {
            string.extend_from_slice(&page[..end]);
            return Ok(string);
        }
        string.extend_from_slice(&page[..chunk]);
    }
    if len < max {
        Err(Errno::EFAULT)
    } else {
        Err(Errno::ENAMETOOLONG)
    }
}

#[cfg(target_arch = "x86_64")]
unsafe fn raw_copy_from(dst: *mut u8, src: *const u8, len: usize, bytewise: bool) -> Copied {
    use crate::arch::x86_64::uaccess;
    if bytewise {
        unsafe { uaccess::copy_bytes(dst, src, len) }
    } else {
        unsafe { uaccess::copy(dst, src, len) }
    }
}

#[cfg(target_arch = "x86_64")]
unsafe fn raw_copy_to(dst: *mut u8, src: *const u8, len: usize, bytewise: bool) -> Copied {
    use crate::arch::x86_64::uaccess::{copy_bytes, copy_out};
    if bytewise {
        unsafe { copy_bytes(dst, src, len) }
    } else {
        unsafe { copy_out(dst, src, len) }
    }
}

#[cfg(target_arch = "aarch64")]
unsafe fn raw_copy_from(dst: *mut u8, src: *const u8, len: usize, bytewise: bool) -> Copied {
    use crate::arch::aarch64::uaccess;
    if bytewise {
        unsafe { uaccess::copy_from_bytes(dst, src, len) }
    } else {
        unsafe { uaccess::copy_from(dst, src, len) }
    }
}

#[cfg(target_arch = "aarch64")]
unsafe fn raw_copy_to(dst: *mut u8, src: *const u8, len: usize, bytewise: bool) -> Copied {
    use crate::arch::aarch64::uaccess;
    if bytewise {
        unsafe { uaccess::copy_to_bytes(dst, src, len) }
    } else {
        unsafe { uaccess::copy_to(dst, src, len) }
    }
}
