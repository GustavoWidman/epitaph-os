//! The serial port's terminal, `ttyAMA0` or `ttyS0`: the console under the
//! name of its own, which a session leader that opens it gets as its
//! controlling terminal.

use std::ffi::c_int;
use std::fs;
use std::os::unix::fs::{FileTypeExt, MetadataExt};

use cases::identity::{expect, isolated, must};
use cases::pty::{self, O_NOCTTY, O_RDWR};
use cases::raw::{call, Sys, EIO, ENXIO};

#[cfg(target_arch = "aarch64")]
const SERIAL: (&str, u64) = ("/dev/ttyAMA0", makedev(204, 64));
#[cfg(target_arch = "x86_64")]
const SERIAL: (&str, u64) = ("/dev/ttyS0", makedev(4, 64));

const TIOCGDEV: u64 = 0x8004_5432;

const fn makedev(major: u64, minor: u64) -> u64 {
    major << 8 | minor
}

/// The terminal's number, as `TIOCGDEV` tells it.
fn number(terminal: c_int) -> u64 {
    let mut number = 0u32;
    let args = [terminal as u64, TIOCGDEV, &raw mut number as u64];
    must(call(Sys::ioctl, args), "TIOCGDEV");
    number.into()
}

/// `tty_nr` of the calling process.
fn controlling() -> u64 {
    let stat = must(fs::read_to_string("/proc/self/stat"), "/proc/self/stat");
    let fields = stat.rsplit(") ").next().unwrap_or_default();
    let number = fields.split(' ').nth(4).map(str::parse);
    must(number.unwrap_or(Ok(u64::MAX)), "tty_nr")
}

fn main() {
    let (path, serial) = SERIAL;
    let node = must(fs::metadata(path), path);
    expect(node.file_type().is_char_device(), true, "the kind of node");
    expect(node.rdev(), serial, "the number of the node");
    expect(node.mode() & 0o002, 0, "others may write to it");

    let before = must(pty::open(path, O_RDWR | O_NOCTTY), path);
    let console = must(pty::open("/dev/console", O_RDWR), "/dev/console");
    isolated(|| {
        must(call(Sys::setsid, [0; 1]), "setsid");
        must(pty::open("/dev/console", O_RDWR), "/dev/console");
        expect(controlling(), 0, "after opening /dev/console");
        expect(
            pty::open("/dev/tty", O_RDWR),
            Err(ENXIO),
            "/dev/tty without one",
        );
        expect(number(console), serial, "the terminal behind /dev/console");

        let quiet = must(pty::open(path, O_RDWR | O_NOCTTY), path);
        expect(number(quiet), serial, "its own number");
        expect(controlling(), 0, "with O_NOCTTY");

        must(pty::open(path, O_RDWR), path);
        expect(controlling(), serial, "after opening it");
        let own = must(pty::open("/dev/tty", O_RDWR), "/dev/tty");
        expect(number(own), serial, "the terminal behind /dev/tty");

        // Others leave the session its terminal.
        isolated(|| {
            must(call(Sys::setsid, [0; 1]), "setsid");
            must(pty::open(path, O_RDWR), "in another session");
            expect(controlling(), 0, "in another session");
        });
    });

    // The end of the session hung up every file that was open under this
    // name, and none of the console.
    expect(pty::write(before, b"\n"), Err(EIO), "a file from before");
    expect(pty::write(console, b"\n"), Ok(1), "the console from before");
    let after = must(pty::open(path, O_RDWR | O_NOCTTY), path);
    expect(pty::write(after, b"\n"), Ok(1), "a file from after");
}
