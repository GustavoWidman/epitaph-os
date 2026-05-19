#![cfg_attr(target_os = "uefi", no_main)]
#![cfg_attr(target_os = "uefi", no_std)]

#[cfg(all(target_os = "uefi", target_arch = "x86_64"))]
mod boot;
#[cfg(all(target_os = "uefi", target_arch = "x86_64"))]
mod elf;
#[cfg(target_os = "uefi")]
mod serial;

#[cfg(target_os = "uefi")]
use uefi::{entry, println, Status};

#[cfg(target_os = "uefi")]
#[entry]
fn main() -> Status {
    println!("Epitaph loader hello from UEFI");
    serial::write_str(serial::HELLO_MESSAGE);

    #[cfg(target_arch = "x86_64")]
    {
        match boot::boot_x86_64() {
            Ok(never) => match never {},
            Err(status) => status,
        }
    }

    #[cfg(target_arch = "aarch64")]
    loop {
        core::hint::spin_loop();
    }
}

#[cfg(not(target_os = "uefi"))]
fn main() {
    panic!("loader must be built for a UEFI target");
}
