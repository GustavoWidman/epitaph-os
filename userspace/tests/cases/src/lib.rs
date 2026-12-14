//! Helpers shared by the test programs in `src/bin`.

use std::fmt::Display;

/// Ends the test as failed, with `message` as the last line of its output so
/// that it becomes the reason the runner reports.
pub fn fail(message: impl Display) -> ! {
    eprintln!("{message}");
    std::process::exit(1);
}

/// Ends the test as skipped, with `message` as the reason.
pub fn skip(message: impl Display) -> ! {
    eprintln!("{message}");
    std::process::exit(77);
}

/// Whether the image runs on a host that other work shares, where `xtask`
/// wrote `/etc/test-shared-host`: wall-clock comparisons there measure the
/// host as much as the kernel.
pub fn shared_host() -> bool {
    std::path::Path::new("/etc/test-shared-host").exists()
}

/// The libc calls and constants the process, pipe and signal tests share. The
/// constants have the same values on x86_64 and aarch64.
pub mod sys {
    use std::ffi::{c_int, c_void};
    use std::io;

    use super::fail;

    pub type Pid = c_int;

    pub const SIGKILL: c_int = 9;
    pub const SIGUSR1: c_int = 10;
    pub const SIGSEGV: c_int = 11;
    pub const SIGPIPE: c_int = 13;
    pub const SIGTERM: c_int = 15;
    pub const SIGCHLD: c_int = 17;

    pub const SIG_DFL: usize = 0;
    pub const SIG_IGN: usize = 1;
    pub const SA_SIGINFO: c_int = 4;
    pub const SA_RESTART: c_int = 0x1000_0000;

    pub const SI_USER: c_int = 0;
    pub const CLD_EXITED: c_int = 1;

    pub const WNOHANG: c_int = 1;

    pub const EINTR: i32 = 4;
    pub const ECHILD: i32 = 10;
    pub const EPIPE: i32 = 32;

    /// musl's `struct sigaction`.
    #[repr(C)]
    pub struct SigAction {
        pub handler: usize,
        pub mask: [u64; 16],
        pub flags: c_int,
        pub restorer: usize,
    }

    /// The head of musl's 128-byte `siginfo_t`: `pid` and `uid` are the
    /// sender for a kill, `status` the exit code for a `SIGCHLD`.
    #[repr(C)]
    pub struct SigInfo {
        pub signo: c_int,
        pub errno: c_int,
        pub code: c_int,
        _align: c_int,
        pub pid: c_int,
        pub uid: u32,
        pub status: c_int,
    }

    const _: () = assert!(std::mem::offset_of!(SigInfo, pid) == 16);
    const _: () = assert!(std::mem::offset_of!(SigInfo, status) == 24);

    extern "C" {
        pub fn fork() -> Pid;
        pub fn _exit(status: c_int) -> !;
        pub fn waitpid(pid: Pid, status: *mut c_int, options: c_int) -> Pid;
        pub fn getpid() -> Pid;
        pub fn getppid() -> Pid;
        pub fn kill(pid: Pid, signal: c_int) -> c_int;
        pub fn pause() -> c_int;
        pub fn pipe(fds: *mut c_int) -> c_int;
        pub fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
        pub fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
        pub fn close(fd: c_int) -> c_int;
        pub fn sigaction(signal: c_int, action: *const SigAction, old: *mut SigAction) -> c_int;
    }

    pub fn errno() -> i32 {
        io::Error::last_os_error().raw_os_error().unwrap_or(0)
    }

    /// Forks and runs `child` in the child, which exits with its result.
    pub fn spawn(child: impl FnOnce() -> c_int) -> Pid {
        // SAFETY: the caller is single-threaded, so the child may run any code.
        match unsafe { fork() } {
            -1 => fail(format!("fork failed: {}", io::Error::last_os_error())),
            // SAFETY: `_exit` ends the child without running the parent's
            // atexit handlers or flushing its buffers twice.
            0 => unsafe { _exit(child()) },
            pid => pid,
        }
    }

    /// Waits for `pid` and returns its raw wait status.
    pub fn wait(pid: Pid) -> c_int {
        let mut status = 0;
        loop {
            // SAFETY: `status` is a valid out pointer.
            let got = unsafe { waitpid(pid, &mut status, 0) };
            if got == pid {
                return status;
            }
            if got == -1 && errno() == EINTR {
                continue;
            }
            fail(format!(
                "waitpid({pid}) returned {got}: {}",
                io::Error::last_os_error()
            ));
        }
    }

    /// The exit code of a wait status, if the process exited.
    pub fn exit_code(status: c_int) -> Option<c_int> {
        (status & 0x7f == 0).then_some((status >> 8) & 0xff)
    }

    /// The signal that killed the process, if one did.
    pub fn term_signal(status: c_int) -> Option<c_int> {
        let signal = status & 0x7f;
        (signal != 0 && signal != 0x7f).then_some(signal)
    }

    /// A pipe as `(read end, write end)`.
    pub fn pipe_pair() -> (c_int, c_int) {
        let mut fds = [0; 2];
        // SAFETY: `fds` has room for the two descriptors.
        if unsafe { pipe(fds.as_mut_ptr()) } != 0 {
            fail(format!("pipe failed: {}", io::Error::last_os_error()));
        }
        (fds[0], fds[1])
    }

    /// Installs `handler` for `signal` with `flags` and an empty mask.
    pub fn set_handler(signal: c_int, handler: usize, flags: c_int) {
        let action = SigAction {
            handler,
            mask: [0; 16],
            flags,
            restorer: 0,
        };
        // SAFETY: `action` is a valid musl `struct sigaction`.
        if unsafe { sigaction(signal, &action, std::ptr::null_mut()) } != 0 {
            fail(format!(
                "sigaction({signal}) failed: {}",
                io::Error::last_os_error()
            ));
        }
    }

    /// Writes all of `data` to `fd`, retrying short writes.
    pub fn write_all(fd: c_int, mut data: &[u8]) -> io::Result<()> {
        while !data.is_empty() {
            // SAFETY: `data` is valid for `data.len()` bytes.
            let n = unsafe { write(fd, data.as_ptr().cast(), data.len()) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(EINTR) {
                    continue;
                }
                return Err(err);
            }
            data = &data[n as usize..];
        }
        Ok(())
    }

    /// Reads from `fd` until end of file.
    pub fn read_to_end(fd: c_int) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            // SAFETY: `buf` is valid for `buf.len()` bytes.
            let n = unsafe { read(fd, buf.as_mut_ptr().cast(), buf.len()) };
            match n {
                0 => return Ok(out),
                n if n > 0 => out.extend_from_slice(&buf[..n as usize]),
                _ => {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() != Some(EINTR) {
                        return Err(err);
                    }
                }
            }
        }
    }
}

/// The event, socket and memfd calls their tests share. musl lays out
/// `struct epoll_event` packed on x86_64, as the kernel does.
pub mod ev {
    use std::ffi::{c_int, c_uint, c_void};
    use std::io;

    use super::fail;

    #[cfg_attr(target_arch = "x86_64", repr(C, packed))]
    #[cfg_attr(not(target_arch = "x86_64"), repr(C))]
    #[derive(Clone, Copy, Default)]
    pub struct EpollEvent {
        pub events: u32,
        pub data: u64,
    }

    pub const EPOLLIN: u32 = 0x1;
    pub const EPOLLOUT: u32 = 0x4;
    pub const EPOLLERR: u32 = 0x8;
    pub const EPOLLHUP: u32 = 0x10;
    pub const EPOLLRDHUP: u32 = 0x2000;
    pub const EPOLLONESHOT: u32 = 1 << 30;
    pub const EPOLLET: u32 = 1 << 31;
    pub const EPOLL_CTL_ADD: c_int = 1;
    pub const EPOLL_CTL_DEL: c_int = 2;
    pub const EPOLL_CTL_MOD: c_int = 3;

    pub const O_NONBLOCK: c_int = 0o4000;
    pub const O_CLOEXEC: c_int = 0o2000000;

    pub const EAGAIN: i32 = 11;
    pub const EBADF: i32 = 9;
    pub const EEXIST: i32 = 17;
    pub const EINVAL: i32 = 22;
    pub const ENOENT: i32 = 2;
    pub const EPERM: i32 = 1;
    pub const ELOOP: i32 = 40;

    extern "C" {
        pub fn epoll_create1(flags: c_int) -> c_int;
        pub fn epoll_ctl(epfd: c_int, op: c_int, fd: c_int, event: *mut EpollEvent) -> c_int;
        pub fn epoll_wait(
            epfd: c_int,
            events: *mut EpollEvent,
            max: c_int,
            timeout: c_int,
        ) -> c_int;
        pub fn eventfd(value: c_uint, flags: c_int) -> c_int;
        pub fn open(path: *const u8, flags: c_int, ...) -> c_int;
        pub fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
        pub fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
        pub fn close(fd: c_int) -> c_int;
        pub fn dup(fd: c_int) -> c_int;
        pub fn usleep(micros: c_uint) -> c_int;
    }

    /// The call's result, or the error it set.
    pub fn check(ret: isize) -> io::Result<isize> {
        if ret < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(ret)
        }
    }

    /// The call's result; fails the test, naming `what`, on an error.
    pub fn must(ret: isize, what: &str) -> isize {
        check(ret).unwrap_or_else(|err| fail(format!("{what} failed: {err}")))
    }

    /// Asserts that the call failed with `errno`.
    pub fn must_fail(ret: isize, errno: i32, what: &str) {
        match check(ret) {
            Err(err) if err.raw_os_error() == Some(errno) => {}
            other => fail(format!("{what} returned {other:?}, expected errno {errno}")),
        }
    }

    pub fn epoll_add(epfd: c_int, fd: c_int, events: u32, data: u64) {
        let mut event = EpollEvent { events, data };
        // SAFETY: `event` is a valid epoll_event.
        must(
            unsafe { epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &mut event) } as isize,
            "EPOLL_CTL_ADD",
        );
    }

    /// Waits up to `timeout` ms and returns the events as `(events, data)`.
    pub fn epoll_events(epfd: c_int, timeout: c_int) -> Vec<(u32, u64)> {
        let mut events = [EpollEvent::default(); 64];
        // SAFETY: `events` has room for 64 entries.
        let n = must(
            unsafe { epoll_wait(epfd, events.as_mut_ptr(), 64, timeout) } as isize,
            "epoll_wait",
        );
        events[..n as usize]
            .iter()
            .map(|event| (event.events, event.data))
            .collect()
    }

    pub fn write_bytes(fd: c_int, data: &[u8]) -> isize {
        // SAFETY: `data` is valid for its length.
        unsafe { write(fd, data.as_ptr().cast(), data.len()) }
    }

    pub fn read_bytes(fd: c_int, buf: &mut [u8]) -> isize {
        // SAFETY: `buf` is valid for its length.
        unsafe { read(fd, buf.as_mut_ptr().cast(), buf.len()) }
    }
}

/// CPU affinity, the CPU a thread runs on, and the compute work the
/// multiprocessor tests and benchmarks time.
pub mod cpu {
    use std::ffi::c_int;
    use std::hint::black_box;
    use std::io;
    use std::sync::{Arc, Barrier};
    use std::thread;
    use std::time::{Duration, Instant};

    use super::fail;

    /// musl's `cpu_set_t`: 1024 CPUs.
    pub type Mask = [u64; 16];

    extern "C" {
        fn sched_getaffinity(pid: c_int, size: usize, mask: *mut Mask) -> c_int;
        fn sched_setaffinity(pid: c_int, size: usize, mask: *const Mask) -> c_int;
        fn sched_getcpu() -> c_int;
    }

    /// The exit status that makes the runner report a skip.
    const SKIP: i32 = 77;

    /// The calling thread's affinity mask.
    pub fn affinity() -> io::Result<Mask> {
        let mut mask = [0; 16];
        // SAFETY: `mask` is a valid out pointer of the size passed.
        if unsafe { sched_getaffinity(0, size_of::<Mask>(), &mut mask) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(mask)
    }

    /// Sets the calling thread's affinity mask.
    pub fn set_affinity(mask: &Mask) -> io::Result<()> {
        // SAFETY: `mask` is valid for the size passed.
        if unsafe { sched_setaffinity(0, size_of::<Mask>(), mask) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// The mask that holds `cpus`.
    pub fn mask_of(cpus: &[usize]) -> Mask {
        let mut mask = [0; 16];
        for &cpu in cpus {
            mask[cpu / 64] |= 1 << (cpu % 64);
        }
        mask
    }

    /// The CPUs in `mask`, in order.
    pub fn cpus_in(mask: &Mask) -> Vec<usize> {
        (0..mask.len() * 64)
            .filter(|cpu| mask[cpu / 64] & (1 << (cpu % 64)) != 0)
            .collect()
    }

    /// The CPUs this thread may run on; fails the test if the kernel cannot
    /// say.
    pub fn usable() -> Vec<usize> {
        let mask =
            affinity().unwrap_or_else(|err| fail(format!("sched_getaffinity failed: {err}")));
        cpus_in(&mask)
    }

    /// Keeps the calling thread on `cpu`; fails the test if it cannot.
    pub fn pin(cpu: usize) {
        if let Err(err) = set_affinity(&mask_of(&[cpu])) {
            fail(format!("sched_setaffinity to CPU {cpu} failed: {err}"));
        }
    }

    /// The CPU the calling thread runs on; fails the test if the kernel
    /// cannot say.
    pub fn current() -> usize {
        // SAFETY: plain libc call.
        let cpu = unsafe { sched_getcpu() };
        if cpu < 0 {
            fail(format!(
                "sched_getcpu failed: {}",
                io::Error::last_os_error()
            ));
        }
        cpu as usize
    }

    /// Ends the test as skipped unless `usable()` holds at least `needed`
    /// CPUs, and returns them.
    pub fn need(needed: usize) -> Vec<usize> {
        let cpus = usable();
        if cpus.len() < needed {
            eprintln!("needs {needed} CPUs, has {}", cpus.len());
            std::process::exit(SKIP);
        }
        cpus
    }

    /// `iterations` rounds of xorshift: work that touches no memory and
    /// makes no system call.
    pub fn spin(iterations: u64) -> u64 {
        let mut x = black_box(0x9e37_79b9_7f4a_7c15u64);
        for _ in 0..iterations {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
        }
        black_box(x)
    }

    /// Iterations of `spin` that take at least `target` on one thread.
    pub fn calibrate(target: Duration) -> u64 {
        let mut iterations = 1 << 16;
        loop {
            let start = Instant::now();
            spin(iterations);
            if start.elapsed() >= target {
                return iterations;
            }
            iterations *= 2;
        }
    }

    /// The wall time of `threads` threads that each run `spin(iterations)`,
    /// each kept on the CPUs of `mask`, from the moment all of them are
    /// ready until the last one ends.
    pub fn timed_spin(threads: usize, mask: Mask, iterations: u64) -> Duration {
        let ready = Arc::new(Barrier::new(threads + 1));
        let handles: Vec<_> = (0..threads)
            .map(|_| {
                let ready = Arc::clone(&ready);
                thread::spawn(move || {
                    if let Err(err) = set_affinity(&mask) {
                        fail(format!("sched_setaffinity failed: {err}"));
                    }
                    ready.wait();
                    spin(iterations)
                })
            })
            .collect();
        ready.wait();
        let start = Instant::now();
        for handle in handles {
            handle
                .join()
                .unwrap_or_else(|_| fail("a spinning thread panicked"));
        }
        start.elapsed()
    }
}
