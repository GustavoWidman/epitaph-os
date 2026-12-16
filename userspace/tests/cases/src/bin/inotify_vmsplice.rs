//! A watch on a FIFO sees both directions of vmsplice.

use std::fs::{self, OpenOptions};
use std::os::fd::AsRawFd;

use cases::identity::{expect, must};
use cases::raw::{at, call, text, Sys, CWD};
use cases::watches::{shown, Inotify, IN_ACCESS, IN_MODIFY};

const S_IFIFO: u64 = 0o010000;
const SPLICE_F_NONBLOCK: u64 = 2;

fn main() {
    let path = "/tmp/vmsplice-fifo";
    let name = text(path);
    must(
        call(Sys::mknodat, [CWD, at(&name), S_IFIFO | 0o600, 0]),
        "FIFO",
    );
    let writer = must(
        OpenOptions::new().read(true).write(true).open(path),
        "open for both",
    );
    let reader = must(fs::File::open(path), "open for read");
    let notify = Inotify::open();
    let watches = [(notify.add(path, IN_ACCESS | IN_MODIFY), "fifo")];
    let transfer = |file: &fs::File, addr| {
        let vector = [addr, 1u64];
        call(
            Sys::vmsplice,
            [
                file.as_raw_fd() as u64,
                vector.as_ptr() as u64,
                1,
                SPLICE_F_NONBLOCK,
            ],
        )
    };
    expect(transfer(&writer, b"x".as_ptr() as u64), Ok(1), "into pipe");
    let mut byte = 0u8;
    expect(
        transfer(&reader, &raw mut byte as u64),
        Ok(1),
        "out of pipe",
    );
    expect(byte, b'x', "round trip");
    expect(
        shown(&notify.events(), &watches),
        "fifo: MODIFY\nfifo: ACCESS".into(),
        "vmsplice events",
    );
    must(fs::remove_file(path), "unlink");
}
