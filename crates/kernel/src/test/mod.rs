//! In-kernel behaviour tests, built with the `ktest` feature and checked by
//! `cargo xtask test` through the serial console. Every suite runs in one
//! boot and reports `Epitaph ktest <suite> passed` or `failed: <reason>`.

mod exec;
mod mm;
mod user_mm;

use crate::arch::{Arch, CurrentArch};

type Suite = fn() -> Result<(), &'static str>;

const SUITES: &[(&str, Suite)] = &[
    ("mm", mm::run),
    ("user_mm", user_mm::run),
    ("exec", exec::run),
];

pub(crate) fn run() -> ! {
    let serial = CurrentArch::serial();
    for &(name, suite) in SUITES {
        serial.write_str("Epitaph ktest ");
        serial.write_str(name);
        match suite() {
            Ok(()) => serial.write_str(" passed\r\n"),
            Err(reason) => {
                serial.write_str(" failed: ");
                serial.write_str(reason);
                serial.write_str("\r\n");
            }
        }
    }
    CurrentArch::cpu().halt()
}
