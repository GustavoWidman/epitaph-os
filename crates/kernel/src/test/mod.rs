//! In-kernel behaviour tests, built with the `ktest` feature and checked by
//! `cargo xtask test` through the serial console.

mod mm;

use crate::arch::{Arch, CurrentArch};

pub(crate) fn run() -> ! {
    let serial = CurrentArch::serial();
    match mm::run() {
        Ok(()) => serial.write_str("Epitaph ktest mm passed\r\n"),
        Err(reason) => {
            serial.write_str("Epitaph ktest mm failed: ");
            serial.write_str(reason);
            serial.write_str("\r\n");
        }
    }
    CurrentArch::cpu().halt()
}
