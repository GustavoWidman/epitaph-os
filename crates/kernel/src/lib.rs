#![no_std]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod arch;
pub mod exception;
pub mod exec;
pub mod initrd;
pub mod mm;
pub mod random;
pub mod sync;
#[cfg(feature = "ktest")]
mod test;

use core::panic::PanicInfo;

use epitaph_boot::{BootInfo, BOOT_INFO_VERSION};

use crate::arch::{Arch, CurrentArch, Paging, Serial};

/// The kernel's high entry. The loader jumps to `_start` with the
/// direct-map address of the boot info; `_start` switches to the boot stack
/// and calls this.
///
/// # Safety
///
/// Called once, by `_start`, with the pointer the loader passed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kernel_main(boot_info: *const BootInfo) -> ! {
    CurrentArch::exceptions().install();

    let boot_info = match unsafe { boot_info.as_ref() } {
        Some(boot_info) if boot_info.version == BOOT_INFO_VERSION => boot_info,
        _ => fail("boot info missing or from another loader version"),
    };
    if let Err(err) = mm::init(boot_info) {
        fail(match err {
            mm::InitError::BadBootInfo => "boot info does not describe this kernel's layout",
            mm::InitError::NoMemoryForPageInfo => "no memory for the page info array",
        });
    }
    initrd::init(boot_info);
    CurrentArch::serial().init();
    CurrentArch::init_kernel_address_space();

    let stats = mm::stats();
    let serial = CurrentArch::serial();
    serial.write_str("Epitaph kernel entered entry=");
    exception::write_usize_hex(kernel_main as *const () as usize);
    serial.write_str(" memory_total_kib=");
    write_decimal(stats.total_bytes / 1024);
    serial.write_str(" memory_free_kib=");
    write_decimal(stats.free_bytes / 1024);
    serial.write_str(" initrd_bytes=");
    write_decimal(initrd::archive().len() as u64);
    serial.write_str("\r\n");

    finish_boot()
}

#[cfg(feature = "ktest")]
fn finish_boot() -> ! {
    test::run()
}

#[cfg(all(not(feature = "ktest"), feature = "probe"))]
fn finish_boot() -> ! {
    arch::run_probe()
}

#[cfg(all(not(feature = "ktest"), not(feature = "probe")))]
fn finish_boot() -> ! {
    CurrentArch::cpu().halt()
}

pub fn panic(info: &PanicInfo<'_>) -> ! {
    let serial = CurrentArch::serial();
    serial.write_str("Epitaph panic: ");
    if let Some(message) = info.message().as_str() {
        serial.write_str(message);
    }
    if let Some(location) = info.location() {
        serial.write_str(" at ");
        serial.write_str(location.file());
        serial.write_str(":");
        write_decimal(u64::from(location.line()));
    }
    serial.write_str("\r\n");
    CurrentArch::cpu().halt()
}

fn fail(reason: &str) -> ! {
    let serial = CurrentArch::serial();
    serial.write_str("Epitaph boot failed: ");
    serial.write_str(reason);
    serial.write_str("\r\n");
    CurrentArch::cpu().halt()
}

pub(crate) fn write_decimal(mut value: u64) {
    let mut digits = [0u8; 20];
    let mut len = 0;
    loop {
        digits[len] = b'0' + (value % 10) as u8;
        value /= 10;
        len += 1;
        if value == 0 {
            break;
        }
    }
    for &digit in digits[..len].iter().rev() {
        CurrentArch::serial().write_byte(digit);
    }
}
