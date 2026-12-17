//! Run the standard allocator and stdout under musl's C startup. The
//! Rust entry point would install guest signal handlers before main.
#![no_main]

#[no_mangle]
extern "C" fn main(argc: i32) -> i32 {
    let mut input: Vec<_> = (0..argc * 50).collect();
    input.reverse();
    println!("{} numbers, first {}", input.len(), input[0]);
    0
}
