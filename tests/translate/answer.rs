//! A Rust main linked to the target's musl startup files.
#![no_std]
#![no_main]

unsafe extern "C" {
    fn write(fd: i32, bytes: *const u8, len: usize) -> isize;
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop()
    }
}

#[no_mangle]
extern "C" fn main(argc: i32) -> i32 {
    let mut x = argc as u64;
    for n in 1..257 {
        x = x.wrapping_add(n) ^ (x >> 3);
    }
    let result = x.to_le_bytes();
    // SAFETY: The array stays alive until write has read its eight bytes.
    i32::from(unsafe { write(1, result.as_ptr(), result.len()) } != result.len() as isize)
}
