//! Byte operations emitted by the compiler in freestanding code.
//! Volatile accesses keep LLVM from turning a definition into a call to itself.

use core::ffi::c_void;

#[no_mangle]
unsafe extern "C" fn memset(dst: *mut c_void, value: i32, len: usize) -> *mut c_void {
    for i in 0..len {
        // SAFETY: the caller supplies len writable bytes.
        unsafe { dst.cast::<u8>().add(i).write_volatile(value as u8) }
    }
    dst
}

#[no_mangle]
unsafe extern "C" fn memcpy(dst: *mut c_void, src: *const c_void, len: usize) -> *mut c_void {
    // SAFETY: the C contract for memcpy is stronger than that for memmove.
    unsafe { memmove(dst, src, len) }
}

#[no_mangle]
unsafe extern "C" fn memmove(dst: *mut c_void, src: *const c_void, len: usize) -> *mut c_void {
    let back = dst.addr().wrapping_sub(src.addr()) < len;
    for n in 0..len {
        let i = if back { len - 1 - n } else { n };
        // SAFETY: both ranges contain len bytes. Copy away from overlap.
        unsafe {
            dst.cast::<u8>()
                .add(i)
                .write_volatile(src.cast::<u8>().add(i).read_volatile())
        }
    }
    dst
}

#[no_mangle]
unsafe extern "C" fn memcmp(left: *const c_void, right: *const c_void, len: usize) -> i32 {
    for i in 0..len {
        // SAFETY: both arguments point to len readable bytes.
        let (a, b) = unsafe {
            (
                left.cast::<u8>().add(i).read_volatile(),
                right.cast::<u8>().add(i).read_volatile(),
            )
        };
        if a != b {
            return i32::from(a) - i32::from(b);
        }
    }
    0
}

#[no_mangle]
unsafe extern "C" fn bcmp(left: *const c_void, right: *const c_void, len: usize) -> i32 {
    // SAFETY: bcmp has the same input contract as memcmp.
    unsafe { memcmp(left, right, len) }
}

// The compiler's out-of-line Arm atomics reference this from an unused
// initializer. The default of no optional extensions is always valid.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
extern "C" fn getauxval(_kind: u64) -> u64 {
    0
}
