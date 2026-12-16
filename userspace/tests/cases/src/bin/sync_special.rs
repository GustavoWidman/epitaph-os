//! A socket, a pipe and the null device have no data to synchronize.

use std::fs::File;
use std::io::pipe;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;

use cases::identity::{expect, must};
use cases::raw::EINVAL;

fn main() {
    let (reader, _writer) = must(pipe(), "pipe");
    let (socket, _peer) = must(UnixStream::pair(), "socket pair");
    for file in [
        must(File::open("/dev/null"), "open"),
        File::from(OwnedFd::from(reader)),
        File::from(OwnedFd::from(socket)),
    ] {
        for result in [file.sync_all(), file.sync_data()] {
            expect(
                result.err().and_then(|e| e.raw_os_error()),
                Some(EINVAL),
                "sync a special file",
            );
        }
    }
}
