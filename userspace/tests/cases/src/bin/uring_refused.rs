//! Files that a ring opens and has no slot for: they close, with all that
//! is in flight to them, while others use the ring.

use std::fs::{self, File};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::mpsc;
use std::{mem, thread};

use cases::cpu;
use cases::identity::{expect, must};
use cases::raw::EINVAL;
use cases::sched;
use cases::sys;
use cases::unix::send_files;
use cases::uring::{register, register_on, Op, Ring, Sqe, ALLOC};
use cases::watches::{Inotify, IN_MODIFY};

const ENFILE: i32 = 23;
const FOLDER: &str = "/tmp/uring-refused";
/// More than an inotify instance lets go of at once.
const WATCHED: usize = 200;

/// `struct io_uring_rsrc_update`
#[repr(C)]
struct Update {
    offset: u32,
    resv: u32,
    data: u64,
}

fn main() {
    must(fs::create_dir_all(FOLDER), "a folder");
    for file in 0..WATCHED {
        must(File::create(format!("{FOLDER}/{file}")), "a file");
    }
    cpu::pin(0);
    let ring = Ring::new(8);
    let kept = must(File::open("/proc/self/stat"), "open");
    must(
        ring.register_all(register::FILES, &[kept.as_raw_fd()]),
        "a slot",
    );
    let listener = must(UnixListener::bind(format!("{FOLDER}/socket")), "listen");
    // The one that waits gets the CPU as soon as it may run.
    must(sched::set(0, sched::IDLE, 0), "SCHED_IDLE");
    refuse(&ring, &listener, ALLOC, -ENFILE, "with no free slot");
    refuse(&ring, &listener, 9, -EINVAL, "with no such slot");
}

/// Has the ring accept a connection into `slot`, which it has not. The last
/// end of a pipe is in flight to the connection, and who waits for that uses
/// the files of the ring, amid the end of what is in flight after it.
fn refuse(ring: &Ring, listener: &UnixListener, slot: u32, error: i32, what: &str) {
    let (read, write) = sys::pipe_pair();
    let fd = ring.as_raw_fd();
    let (ready, is_ready) = mpsc::channel();
    let waiting = thread::spawn(move || {
        must(sched::set(0, sched::OTHER, 0), "SCHED_OTHER");
        must(ready.send(()), "tell");
        expect(sys::read_to_end(read).ok(), Some(Vec::new()), "the end");
        // `IORING_REGISTER_FILES_SKIP`
        let same = -2i32;
        let update = Update {
            offset: 0,
            resv: 0,
            data: &raw const same as u64,
        };
        register_on(fd, register::FILES_UPDATE, &raw const update as u64, 1)
    });
    must(is_ready.recv(), "wait for the one that waits");
    let watches = Inotify::open();
    for file in 0..WATCHED {
        watches.add(&format!("{FOLDER}/{file}"), IN_MODIFY);
    }
    // SAFETY: both descriptors are open, and nothing else closes them.
    let files = [write, watches.fd].map(|fd| unsafe { OwnedFd::from_raw_fd(fd) });
    mem::forget(watches);
    let client = must(UnixStream::connect(format!("{FOLDER}/socket")), "connect");
    let client = OwnedFd::from(client);
    send_files(&client, b"x", &[&files[0], &files[1]]);
    drop((files, client));
    let accept = Sqe::new(Op::ACCEPT, 1).on(listener).file_index(slot);
    expect(ring.run(accept), error, what);
    let used = must(waiting.join().map_err(|_| "it failed"), "who waited");
    expect(used, Ok(1), "use the files of the ring");
    // SAFETY: the reader is done with it.
    drop(unsafe { OwnedFd::from_raw_fd(read) });
}
