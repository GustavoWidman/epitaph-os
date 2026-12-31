//! Pseudo-terminals for the tests: the two ends, and the calls on them.

use std::ffi::c_int;
use std::fmt::Debug;
use std::time::{Duration, Instant};

use crate::identity::{expect, must};
use crate::raw::{at, call, text, Sys, CWD, EAGAIN};
use crate::sys;

pub const TCGETS: u64 = 0x5401;
pub const TCSETS: u64 = 0x5402;
pub const TCSETSF: u64 = 0x5404;
pub const TCSBRK: u64 = 0x5409;
pub const TCXONC: u64 = 0x540a;
pub const TCFLSH: u64 = 0x540b;
pub const TIOCEXCL: u64 = 0x540c;
pub const TIOCNXCL: u64 = 0x540d;
pub const TIOCSCTTY: u64 = 0x540e;
pub const TIOCGPGRP: u64 = 0x540f;
pub const TIOCSPGRP: u64 = 0x5410;
pub const TIOCGWINSZ: u64 = 0x5413;
pub const TIOCSWINSZ: u64 = 0x5414;
pub const FIONREAD: u64 = 0x541b;
pub const TIOCPKT: u64 = 0x5420;
pub const TIOCNOTTY: u64 = 0x5422;
pub const TIOCGSID: u64 = 0x5429;
pub const TIOCGPTN: u64 = 0x8004_5430;
pub const TIOCSPTLCK: u64 = 0x4004_5431;
pub const TIOCSIG: u64 = 0x4004_5436;
pub const TIOCVHANGUP: u64 = 0x5437;
pub const TIOCGPTPEER: u64 = 0x5441;

pub const O_WRONLY: u64 = 1;
pub const O_RDWR: u64 = 2;
pub const O_NOCTTY: u64 = 0o400;
pub const O_NONBLOCK: u64 = 0o4000;

pub const POLLIN: i16 = 1;
pub const POLLPRI: i16 = 2;
pub const POLLOUT: i16 = 4;
pub const POLLERR: i16 = 8;
pub const POLLHUP: i16 = 16;

/// `struct termios` as the kernel has it.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Termios {
    pub iflag: u32,
    pub oflag: u32,
    pub cflag: u32,
    pub lflag: u32,
    pub line: u8,
    pub cc: [u8; 19],
}

pub const ISIG: u32 = 1;
pub const ICANON: u32 = 2;
pub const ECHO: u32 = 8;
pub const TOSTOP: u32 = 0o400;
pub const OPOST: u32 = 1;
pub const ICRNL: u32 = 0o400;

/// `ioctl` with a number or an address as its argument.
pub fn control(fd: c_int, request: u64, arg: u64) -> Result<u64, i32> {
    call(Sys::ioctl, [fd as u64, request, arg])
}

/// `ioctl` with an `int` to read.
pub fn set(fd: c_int, request: u64, value: c_int) -> Result<u64, i32> {
    control(fd, request, &value as *const c_int as u64)
}

/// `ioctl` that writes an `int`.
pub fn get(fd: c_int, request: u64) -> Result<c_int, i32> {
    let mut value: c_int = -1;
    control(fd, request, &mut value as *mut c_int as u64)?;
    Ok(value)
}

pub fn open(path: &str, flags: u64) -> Result<c_int, i32> {
    let path = text(path);
    call(Sys::openat, [CWD, at(&path), flags, 0]).map(|fd| fd as c_int)
}

pub fn close(fd: c_int) {
    // SAFETY: plain call.
    unsafe { sys::close(fd) };
}

pub fn termios(fd: c_int) -> Termios {
    let mut termios = Termios::default();
    let address = &mut termios as *mut Termios as u64;
    must(control(fd, TCGETS, address), "TCGETS");
    termios
}

pub fn set_termios(fd: c_int, termios: Termios) -> Result<u64, i32> {
    control(fd, TCSETS, &termios as *const Termios as u64)
}

/// `tcdrain`: waits until all output has gone.
pub fn drain(fd: c_int) -> Result<u64, i32> {
    control(fd, TCSBRK, 1)
}

/// Passes bytes through both ways as they are.
pub fn make_raw(fd: c_int) {
    let mut raw = termios(fd);
    raw.iflag = 0;
    raw.oflag = 0;
    raw.lflag = 0;
    must(set_termios(fd, raw), "TCSETS");
}

/// Rows and columns.
pub fn size(fd: c_int) -> (u16, u16) {
    let mut size = [0u16; 4];
    must(
        control(fd, TIOCGWINSZ, size.as_mut_ptr() as u64),
        "TIOCGWINSZ",
    );
    (size[0], size[1])
}

pub fn set_size(fd: c_int, rows: u16, columns: u16) {
    let size = [rows, columns, 0, 0];
    must(control(fd, TIOCSWINSZ, size.as_ptr() as u64), "TIOCSWINSZ");
}

pub fn read(fd: c_int) -> Result<Vec<u8>, i32> {
    let mut buf = [0u8; 4096];
    // SAFETY: `buf` is as large as the length says.
    match unsafe { sys::read(fd, buf.as_mut_ptr().cast(), buf.len()) } {
        -1 => Err(sys::errno()),
        count => Ok(buf[..count as usize].to_vec()),
    }
}

pub fn write(fd: c_int, data: &[u8]) -> Result<usize, i32> {
    // SAFETY: `data` is as large as the length says.
    match unsafe { sys::write(fd, data.as_ptr().cast(), data.len()) } {
        -1 => Err(sys::errno()),
        count => Ok(count as usize),
    }
}

/// Reads until `count` bytes have come.
pub fn read_exactly(fd: c_int, count: usize) -> Vec<u8> {
    let mut all = Vec::new();
    while all.len() < count {
        match must(read(fd), "read") {
            part if part.is_empty() => break,
            part => all.extend(part),
        }
    }
    all
}

/// Expects `want` to come from `fd`, in however many pieces.
pub fn expect_data(fd: c_int, want: &[u8], what: &str) {
    let got = read_exactly(fd, want.len());
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    expect(text(&got), text(want), what);
}

/// Waits for `state` to give `want`: what one end does reaches the other a
/// moment later. That it gave it once is enough, as it may change right after:
/// a process that is about to wait can sleep for a lock on its way there.
pub fn expect_soon<T: PartialEq + Debug>(state: impl Fn() -> T, want: T, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let is_last = Instant::now() >= deadline;
        let found = state();
        if found == want || is_last {
            return expect(found, want, what);
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// What `poll` finds `fd` ready for within `timeout` ms.
pub fn poll(fd: c_int, timeout: c_int) -> i16 {
    extern "C" {
        fn poll(fds: *mut PollFd, count: std::ffi::c_ulong, timeout: c_int) -> c_int;
    }
    #[repr(C)]
    struct PollFd {
        fd: c_int,
        events: i16,
        revents: i16,
    }
    let mut one = PollFd {
        fd,
        events: POLLIN | POLLPRI | POLLOUT,
        revents: 0,
    };
    // SAFETY: `one` is one `struct pollfd`.
    unsafe { poll(&mut one, 1, timeout) };
    one.revents
}

/// Opens a master and unlocks its terminal. Returns the master and the
/// terminal's path.
pub fn master() -> (c_int, String) {
    let master = must(open("/dev/ptmx", O_RDWR | O_NOCTTY), "open /dev/ptmx");
    must(set(master, TIOCSPTLCK, 0), "TIOCSPTLCK");
    let number = must(get(master, TIOCGPTN), "TIOCGPTN");
    (master, format!("/dev/pts/{number}"))
}

/// Both ends of a new pseudo-terminal.
pub fn pair() -> (c_int, c_int) {
    let (master, path) = master();
    let terminal = must(open(&path, O_RDWR | O_NOCTTY), "open the terminal");
    (master, terminal)
}

/// Expects `fd` to have nothing to read.
pub fn expect_nothing(fd: c_int, what: &str) {
    let flags = must(call(Sys::fcntl, [fd as u64, 3, 0]), "F_GETFL");
    must(
        call(Sys::fcntl, [fd as u64, 4, flags | O_NONBLOCK]),
        "F_SETFL",
    );
    expect(read(fd), Err(EAGAIN), what);
    must(call(Sys::fcntl, [fd as u64, 4, flags]), "F_SETFL");
}
