//! A watch on both ends distinguishes a splice from a tee between FIFOs.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;

use cases::identity::{expect, must};
use cases::raw::{at, call, text, Sys, CWD};
use cases::watches::{shown, Inotify, IN_ACCESS, IN_MODIFY};

const S_IFIFO: u64 = 0o010000;

fn main() {
    let paths = ["/tmp/splice-in", "/tmp/splice-out"];
    let [mut source, destination] = paths.map(|path| {
        let name = text(path);
        must(
            call(Sys::mknodat, [CWD, at(&name), S_IFIFO | 0o600, 0]),
            "FIFO",
        );
        must(
            OpenOptions::new().read(true).write(true).open(path),
            "open FIFO",
        )
    });
    must(source.write_all(b"abc"), "fill FIFO");
    let notify = Inotify::open();
    let watches = [
        (notify.add(paths[0], IN_ACCESS), "in"),
        (notify.add(paths[1], IN_MODIFY), "out"),
    ];
    let input = source.as_raw_fd() as u64;
    let output = destination.as_raw_fd() as u64;
    expect(
        call(Sys::splice, [input, 0, output, 0, 1, 0]),
        Ok(1),
        "splice",
    );
    expect(
        shown(&notify.events(), &watches),
        "out: MODIFY\nin: ACCESS".into(),
        "splice events",
    );
    expect(call(Sys::tee, [input, output, 1, 0]), Ok(1), "tee");
    expect(
        shown(&notify.events(), &watches),
        "in: ACCESS\nout: MODIFY".into(),
        "tee events",
    );
    for path in paths {
        must(fs::remove_file(path), "unlink");
    }
}
