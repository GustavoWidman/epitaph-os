//! Byte operations emitted by the compiler in freestanding code.
//! Volatile accesses keep LLVM from turning a definition into a call to itself.

use core::{ffi::c_void, mem::MaybeUninit};

// Both targets support unaligned scalar accesses to normal memory.
// A copy can include uninitialized padding, even at a word boundary.
#[repr(C, packed)]
struct Word(MaybeUninit<u64>);

#[no_mangle]
unsafe extern "C" fn memset(dst: *mut c_void, value: i32, len: usize) -> *mut c_void {
    let end = len & !7;
    let fill = u64::from_ne_bytes([value as u8; 8]);
    for i in (0..end).step_by(8) {
        // SAFETY: Word has alignment one and fits before end.
        unsafe {
            dst.byte_add(i)
                .cast::<Word>()
                .write_volatile(Word(MaybeUninit::new(fill)))
        }
    }
    for i in end..len {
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
    let end = len & !7;
    for n in (0..end).step_by(8) {
        let i = if back { len - n - 8 } else { n };
        // SAFETY: the entire word is in both ranges. Read before writing
        // even when the separation is smaller than a word.
        unsafe {
            let word = src.byte_add(i).cast::<Word>().read_volatile();
            dst.byte_add(i).cast::<Word>().write_volatile(word);
        }
    }
    for n in end..len {
        let i = if back { len - 1 - n } else { n };
        // SAFETY: the tail continues in the same overlap-safe direction.
        unsafe {
            let byte = src.byte_add(i).cast::<MaybeUninit<u8>>().read_volatile();
            dst.byte_add(i)
                .cast::<MaybeUninit<u8>>()
                .write_volatile(byte);
        }
    }
    dst
}

#[no_mangle]
unsafe extern "C" fn memcmp(left: *const c_void, right: *const c_void, len: usize) -> i32 {
    let end = len & !7;
    for i in (0..end).step_by(8) {
        // SAFETY: both words fit, and memcmp takes initialized bytes.
        let (a, b) = unsafe {
            (
                left.byte_add(i)
                    .cast::<Word>()
                    .read_volatile()
                    .0
                    .assume_init(),
                right
                    .byte_add(i)
                    .cast::<Word>()
                    .read_volatile()
                    .0
                    .assume_init(),
            )
        };
        if a != b {
            return i32::from(a.to_be() > b.to_be()) * 2 - 1;
        }
    }
    for i in end..len {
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
