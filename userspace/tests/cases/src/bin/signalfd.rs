//! signalfd: a blocked SIGUSR1 read as a record, from this process and
//! from another one while the read blocks, and its readiness.

use cases::ev::*;
use cases::{fail, sys};

const SIG_BLOCK: i32 = 0;
const SFD_NONBLOCK: i32 = 0o4000;

#[repr(C)]
#[derive(Clone, Copy)]
struct SignalfdSiginfo {
    signo: u32,
    errno: i32,
    code: i32,
    pid: u32,
    uid: u32,
    rest: [u8; 108],
}

const _: () = assert!(size_of::<SignalfdSiginfo>() == 128);

extern "C" {
    fn signalfd(fd: i32, mask: *const [u64; 16], flags: i32) -> i32;
    fn sigprocmask(how: i32, set: *const [u64; 16], old: *mut [u64; 16]) -> i32;
    fn getuid() -> u32;
}

fn record(fd: i32) -> std::io::Result<SignalfdSiginfo> {
    let mut buf = [0u8; 128];
    check(read_bytes(fd, &mut buf))?;
    // SAFETY: the buffer holds one whole record, and any bytes are valid.
    Ok(unsafe { std::ptr::read_unaligned(buf.as_ptr().cast()) })
}

fn main() {
    let mut set = [0u64; 16];
    set[0] = 1 << (sys::SIGUSR1 - 1);
    // SAFETY: `set` is a valid signal set.
    must(
        unsafe { sigprocmask(SIG_BLOCK, &set, std::ptr::null_mut()) } as isize,
        "sigprocmask",
    );
    // SAFETY: as above.
    let fd = must(
        unsafe { signalfd(-1, &set, SFD_NONBLOCK) } as isize,
        "signalfd",
    ) as i32;
    match record(fd) {
        Err(err) if err.raw_os_error() == Some(EAGAIN) => {}
        other => fail(format!(
            "reading with nothing pending gave {:?}",
            other.map(|r| r.signo)
        )),
    }

    // SAFETY: plain call.
    let ep = must(unsafe { epoll_create1(0) } as isize, "epoll_create1") as i32;
    epoll_add(ep, fd, EPOLLIN, 1);
    if !epoll_events(ep, 0).is_empty() {
        fail("an idle signalfd polls readable");
    }
    // SAFETY: plain calls.
    let (pid, uid) = unsafe { (sys::getpid(), getuid()) };
    // SAFETY: plain call.
    unsafe { sys::kill(pid, sys::SIGUSR1) };
    if epoll_events(ep, 0) != [(EPOLLIN, 1)] {
        fail("a pending SIGUSR1 does not poll readable");
    }
    let info = record(fd).unwrap_or_else(|err| fail(format!("read failed: {err}")));
    if info.signo != sys::SIGUSR1 as u32 || info.pid != pid as u32 || info.uid != uid {
        fail(format!(
            "the record says signal {} from pid {} uid {}, expected {} from {pid} uid {uid}",
            info.signo,
            info.pid,
            info.uid,
            sys::SIGUSR1
        ));
    }

    // A blocking read that another process's kill ends.
    // SAFETY: as above.
    let blocking = must(unsafe { signalfd(-1, &set, 0) } as isize, "signalfd") as i32;
    let child = sys::spawn(|| {
        // SAFETY: plain calls.
        unsafe {
            usleep(50_000);
            sys::kill(sys::getppid(), sys::SIGUSR1)
        }
    });
    let info = record(blocking).unwrap_or_else(|err| fail(format!("read failed: {err}")));
    if info.signo != sys::SIGUSR1 as u32 || info.pid != child as u32 {
        fail(format!(
            "the blocking read got signal {} from pid {}, expected {} from {child}",
            info.signo,
            info.pid,
            sys::SIGUSR1
        ));
    }
    sys::wait(child);
}
