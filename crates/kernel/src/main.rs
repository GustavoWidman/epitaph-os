// Built for a hosted target, as `cargo check --workspace` does, the binary is
// an empty program: host-only features such as `cpio/std` link `std` into the
// dependency graph, and its panic handler would collide with the kernel's.
#![cfg_attr(target_os = "none", no_std, no_main)]

#[cfg(target_os = "none")]
use kernel as _;

#[cfg(target_os = "none")]
#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    kernel::panic(info)
}

#[cfg(not(any(target_os = "none", test)))]
fn main() {}
