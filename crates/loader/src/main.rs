#![cfg_attr(target_os = "uefi", no_main)]
#![cfg_attr(target_os = "uefi", no_std)]

#[cfg(target_os = "uefi")]
mod arch;
#[cfg(target_os = "uefi")]
mod boot;
#[cfg(target_os = "uefi")]
mod elf;
#[cfg(target_os = "uefi")]
mod paging;
#[cfg(target_os = "uefi")]
mod serial;

#[cfg(target_os = "uefi")]
use uefi::{entry, println, Status};

#[cfg(target_os = "uefi")]
#[entry]
fn main() -> Status {
    println!("Epitaph loader hello from UEFI");
    serial::write_str(serial::HELLO_MESSAGE);

    match boot::boot() {
        Ok(never) => match never {},
        Err(status) => {
            println!("Epitaph loader failed: {status:?}");
            status
        }
    }
}

#[cfg(not(target_os = "uefi"))]
fn main() {
    panic!("loader must be built for a UEFI target");
}
