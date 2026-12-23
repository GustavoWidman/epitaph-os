//! An autofs whose daemon the test is, and the processes that go there.
//!
//! The daemon's process group is the test's own. Everybody else is a
//! [`Visitor`], a child in a group of its own.

use std::ffi::c_int;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::time::{Duration, Instant};

use super::identity::must;
use super::namespaces::{mount, umount, MNT_DETACH};
use super::raw::{at, call, text, Sys, CWD};
use super::supervise::{close, poll, PATIENCE, POLLIN};
use super::{fail, sys};

/// `struct autofs_v5_packet` with the end that alignment gives it.
const PACKET: usize = 304;
/// A name in the root of an indirect one that is missing, or that is idle.
pub const MISSING_NAME: u32 = 3;
pub const EXPIRE_NAME: u32 = 4;
pub const MISSING: u32 = 5;
pub const EXPIRE: u32 = 6;

pub const MAGIC: u64 = 0x187;

/// The numbers of the calls on `/dev/autofs`.
#[derive(Clone, Copy, Debug)]
pub enum Control {
    Version = 0x71,
    Protocol,
    Subprotocol,
    OpenMount,
    CloseMount,
    Ready,
    Fail,
    SetPipe,
    Catatonic,
    Timeout,
    Requester,
    Expire,
    AskUnmount,
    IsMountPoint,
}

/// `AUTOFS_EXP_IMMEDIATE`: however little time has passed.
pub const IMMEDIATE: u64 = 1;
/// `AUTOFS_EXP_LEAVES`: the mounts below a name one by one.
pub const LEAVES: u64 = 2;
/// `AUTOFS_EXP_FORCED`: also what somebody uses.
pub const FORCED: u64 = 4;

const O_CLOEXEC: u64 = 0o2000000;

/// Makes a call on `/dev/autofs` about the autofs open as `fd`, with the 8
/// bytes of its argument, and returns the result, the descriptor and the
/// argument that it leaves.
pub fn control(
    what: Control,
    fd: i32,
    argument: u64,
    path: Option<&str>,
) -> Result<(u64, i32, u64), i32> {
    let device = text("/dev/autofs");
    let device = must(
        call(Sys::openat, [CWD, at(&device), O_CLOEXEC]),
        "/dev/autofs",
    );
    let mut bytes = Vec::new();
    for word in [1u32, 1, 0, fd as u32] {
        bytes.extend(word.to_ne_bytes());
    }
    bytes.extend(argument.to_ne_bytes());
    if let Some(path) = path {
        bytes.extend(path.as_bytes());
        bytes.push(0);
    }
    let size = bytes.len() as u32;
    bytes[8..12].copy_from_slice(&size.to_ne_bytes());
    // _IOWR(0x93, what, struct autofs_dev_ioctl)
    let command = 3 << 30 | 24 << 16 | 0x93 << 8 | what as u64;
    let result = call(Sys::ioctl, [device, command, bytes.as_mut_ptr() as u64]);
    close(device as i32);
    let fd = i32::from_ne_bytes(bytes[12..16].try_into().unwrap());
    let argument = u64::from_ne_bytes(bytes[16..24].try_into().unwrap());
    result.map(|result| (result, fd, argument))
}

/// Two numbers as the argument of a call.
pub fn pair(first: u32, second: u32) -> u64 {
    let [a, b, c, d] = first.to_ne_bytes();
    let [e, f, g, h] = second.to_ne_bytes();
    u64::from_ne_bytes([a, b, c, d, e, f, g, h])
}

/// The two numbers in one.
pub fn halves(argument: u64) -> (u32, u32) {
    let bytes = argument.to_ne_bytes();
    let half = |at: usize| u32::from_ne_bytes(bytes[at..at + 4].try_into().unwrap());
    (half(0), half(4))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub kind: u32,
    pub token: u32,
    pub dev: u32,
    pub ino: u64,
    pub uid: u32,
    pub gid: u32,
    pub pid: i32,
    pub tgid: i32,
    pub name: String,
}

/// An autofs with nothing mounted on it.
pub struct Autofs {
    pub path: String,
    /// The end of the pipe to read requests from.
    pub pipe: i32,
    /// What the other end was when the autofs was mounted.
    pub writer: i32,
    /// The directory itself, which stays open.
    pub root: i32,
    pub dev: u32,
}

impl Autofs {
    /// Mounts one on `path`, for the process group of the caller.
    pub fn new(path: &str) -> Autofs {
        Autofs::of_type(path, "direct")
    }

    /// One in whose root each name has something mounted on it.
    pub fn indirect(path: &str) -> Autofs {
        Autofs::of_type(path, "indirect")
    }

    fn of_type(path: &str, kind: &str) -> Autofs {
        let (pipe, writer) = sys::pipe_pair();
        let pgrp = must(call(Sys::getpgid, [0]), "getpgid");
        let options = format!("fd={writer},pgrp={pgrp},minproto=5,maxproto=5,{kind}");
        must(mount_autofs(path, &options), "a mount of autofs");
        close(writer);
        let dev = must(fs::symlink_metadata(path), "the autofs").dev() as u32;
        let opened = control(Control::OpenMount, -1, dev.into(), Some(path));
        let (_, root, _) = must(opened, "OPENMOUNT");
        Autofs {
            path: path.into(),
            pipe,
            writer,
            root,
            dev,
        }
    }

    pub fn control(&self, what: Control, argument: u64) -> Result<u64, i32> {
        control(what, self.root, argument, None).map(|(_, _, argument)| argument)
    }

    /// The next request, if there is one within `patience`.
    pub fn request(&self, patience: Duration) -> Option<Request> {
        if poll(self.pipe, POLLIN, patience) & POLLIN == 0 {
            return None;
        }
        let mut bytes = [0u8; PACKET];
        let args = [self.pipe as u64, bytes.as_mut_ptr() as u64, PACKET as u64];
        let read = must(call(Sys::read, args), "a request");
        if read != PACKET as u64 {
            fail(format!("a request of {read} bytes"));
        }
        let word = |at: usize| u32::from_ne_bytes(bytes[4 * at..][..4].try_into().unwrap());
        if word(0) != 5 {
            fail(format!("a request of protocol {}", word(0)));
        }
        Some(Request {
            kind: word(1),
            token: word(2),
            dev: word(3),
            ino: u64::from_ne_bytes(bytes[16..24].try_into().unwrap()),
            uid: word(6),
            gid: word(7),
            pid: word(8) as i32,
            tgid: word(9) as i32,
            name: String::from_utf8_lossy(&bytes[44..][..word(10) as usize]).into(),
        })
    }

    /// The next request, which has to be of `kind`.
    pub fn expect(&self, kind: u32, why: &str) -> Request {
        match self.request(PATIENCE) {
            Some(request) if request.kind == kind => request,
            other => fail(format!("{why}: the daemon got {other:?}")),
        }
    }

    pub fn expect_none(&self, why: &str) {
        if let Some(request) = self.request(Duration::from_millis(50)) {
            fail(format!("{why}: the daemon got {request:?}"));
        }
    }

    pub fn ready(&self, request: &Request) {
        must(self.control(Control::Ready, request.token.into()), "READY");
    }

    pub fn fail(&self, request: &Request, errno: i32) {
        let argument = pair(request.token, -errno as u32);
        must(self.control(Control::Fail, argument), "FAIL");
    }

    /// Mounts a tmpfs with a `file` and a `dir`.
    pub fn fill(&self) {
        fill(&self.path);
    }

    pub fn is_filled(&self) -> bool {
        let there = must(fs::symlink_metadata(&self.path), "the directory");
        there.dev() as u32 != self.dev
    }

    pub fn empty(&self) {
        must(umount(&self.path, MNT_DETACH), "umount");
    }

    /// Mounts something for each request until `visitor` is done. Returns
    /// how many there were, and what the visitor got.
    pub fn serve(&self, visitor: Visitor) -> (usize, Result<(), i32>) {
        let deadline = Instant::now() + PATIENCE;
        let mut requests = 0;
        loop {
            if let Some(result) = visitor.result() {
                return (requests, result);
            }
            if let Some(request) = self.request(Duration::from_millis(1)) {
                requests += 1;
                if !self.is_filled() {
                    self.fill();
                }
                self.ready(&request);
            }
            if Instant::now() > deadline {
                fail("a visitor neither asks nor gets on");
            }
        }
    }

    /// Runs `call` in a visitor. Returns whether it had something mounted,
    /// which is gone again afterwards, and what it got.
    pub fn visit(&self, call: impl FnOnce() -> Result<u64, i32>) -> (bool, Result<(), i32>) {
        let (requests, result) = self.serve(self.visitor(call));
        if self.is_filled() {
            self.empty();
        }
        (requests > 0, result)
    }

    /// Someone who makes `call`.
    pub fn visitor(&self, call: impl FnOnce() -> Result<u64, i32>) -> Visitor {
        self.child(call, true)
    }

    /// The same as one of the daemon's processes.
    pub fn helper(&self, call: impl FnOnce() -> Result<u64, i32>) -> Visitor {
        self.child(call, false)
    }

    fn child(&self, body: impl FnOnce() -> Result<u64, i32>, apart: bool) -> Visitor {
        Visitor(sys::spawn(|| {
            if apart {
                must(call(Sys::setpgid, [0, 0]), "setpgid");
            }
            // The daemon's end is the daemon's alone.
            close(self.pipe);
            body().err().unwrap_or(0)
        }))
    }

    /// Has the daemon asked to unmount what is idle, by a process of its own.
    pub fn expire(&self, how: u64) -> Visitor {
        self.helper(|| self.control(Control::Expire, how))
    }
}

impl Drop for Autofs {
    fn drop(&mut self) {
        close(self.root);
        close(self.pipe);
        while umount(&self.path, MNT_DETACH).is_ok() {}
    }
}

/// Mounts a tmpfs with a `file` and a `dir` on `path`.
pub fn fill(path: &str) {
    must(mount("tmpfs", path, "tmpfs", 0), "a tmpfs");
    must(fs::write(format!("{path}/file"), "inside"), "a file");
    must(fs::create_dir(format!("{path}/dir")), "a directory");
}

/// `mount` of an autofs on `path`.
pub fn mount_autofs(path: &str, options: &str) -> Result<u64, i32> {
    let [source, target, kind, options] = ["systemd-1", path, "autofs", options].map(text);
    let args = [at(&source), at(&target), at(&kind), 0, at(&options)];
    call(Sys::mount, args)
}

/// A child whose exit status is the error of its call, or 0.
pub struct Visitor(pub sys::Pid);

impl Visitor {
    /// What it got, if it is done.
    pub fn result(&self) -> Option<Result<(), i32>> {
        let mut status: c_int = 0;
        // SAFETY: `status` is a valid out pointer.
        if unsafe { sys::waitpid(self.0, &mut status, sys::WNOHANG) } != self.0 {
            return None;
        }
        match sys::exit_code(status) {
            Some(0) => Some(Ok(())),
            Some(errno) => Some(Err(errno)),
            None => fail(format!("a visitor ended with status {status:#x}")),
        }
    }

    /// Waits for what it gets.
    pub fn finish(&self, why: &str) -> Result<(), i32> {
        let deadline = Instant::now() + PATIENCE;
        loop {
            if let Some(result) = self.result() {
                return result;
            }
            if Instant::now() > deadline {
                fail(format!("{why}: a visitor waits for good"));
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    pub fn expect_waiting(&self, why: &str) {
        std::thread::sleep(Duration::from_millis(20));
        if let Some(result) = self.result() {
            fail(format!("{why}: a visitor got {result:?} without waiting"));
        }
    }
}
