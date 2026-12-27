//! What a program closes is closed at once, also while the kernel looks at what
//! all programs have open and then gives up a start: whoever looks holds none
//! of it.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};

use cases::identity::{expect, must};
use cases::raw::{call, Sys};
use disk::together::{out, Words, Worker};

use crate::{CLOEXEC, NONBLOCK};

const NAME: &str = "epitaph-closes";

pub struct Endless([Worker; 2]);

impl Endless {
    pub fn new(words: &mut Words) -> Self {
        Self([
            Worker::new("gave its name back", words, take_the_name),
            Worker::new("closed the last writer of a pipe", words, end_a_pipe),
        ])
    }

    pub fn look(&mut self) {
        self.0.iter_mut().for_each(Worker::look);
    }

    pub fn end(self) {
        self.0.into_iter().for_each(Worker::end);
    }
}

/// The last socket that had the name is closed, so it is free.
fn take_the_name() {
    let name = must(SocketAddr::from_abstract_name(NAME), "a name");
    let bound = UnixDatagram::bind_addr(&name);
    drop(must(bound, "bind to a name that is free"));
}

/// A reader finds the end once nobody has the other one open.
fn end_a_pipe() {
    let mut ends = [0i32; 2];
    let made = call(Sys::pipe2, [out(&mut ends), CLOEXEC | NONBLOCK]);
    must(made, "pipe2");
    // SAFETY: the call just made them, and nobody else has them.
    let [reader, writer] = ends.map(|end| unsafe { OwnedFd::from_raw_fd(end) });
    drop(writer);
    let mut byte = 0u8;
    let got = call(Sys::read, [reader.as_raw_fd() as u64, out(&mut byte), 1]);
    expect(got, Ok(0), "read from a pipe without a writer");
}
