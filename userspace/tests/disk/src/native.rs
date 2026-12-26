//! A program that makes the calls of Epitaph's own under one kernel after
//! another, and the translator for programs of another architecture.

use std::fs::{self, File, Permissions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

use cases::foreign;
use cases::identity::{expect, must};
use epitaph::{translation::install, Queue};

/// What a program is named that runs as a translator.
const TRANSLATOR: &str = "[translator]";
const TRANSLATED: i32 = 42;

/// Ends the program if it runs as the translator of another one.
pub fn translate() {
    if std::env::args().next().as_deref() == Some(TRANSLATOR) {
        std::process::exit(TRANSLATED);
    }
}

/// Has a queue for as long as it looks.
pub fn calls() -> impl FnMut() {
    || drop(must(Queue::new(1 << 20), "a queue"))
}

/// Has this program translate one of the other architecture, which nothing but
/// the kernel keeps open for that.
pub fn translator() -> impl FnMut() {
    const PROGRAM: &str = "/run/foreign";
    must(fs::write(PROGRAM, foreign::elf(false, None)), PROGRAM);
    must(
        fs::set_permissions(PROGRAM, Permissions::from_mode(0o755)),
        PROGRAM,
    );
    let own = must(File::open("/proc/self/exe"), "this program");
    must(install(Some(own.as_raw_fd())), "installing a translator");
    || {
        let status = must(Command::new(PROGRAM).status(), PROGRAM);
        expect(status.code(), Some(TRANSLATED), "who runs the program");
    }
}
