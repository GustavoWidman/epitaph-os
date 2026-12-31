//! Helpers shared by the test programs in `src/bin`.

use std::fmt::Display;

pub mod access_lists;
pub mod aio;
pub mod append_only;
pub mod autofs;
pub mod bench;
pub mod corefile;
pub mod cputime;
pub mod fanotify;
pub mod faults;
pub mod filter;
pub mod foreign;
pub mod fresh_code;
pub mod gap;
pub mod groups;
pub mod handles;
pub mod holes_and_whiteouts;
pub mod identity;
pub mod idmapped_mounts;
pub mod ip_bpf;
pub mod ipc;
pub mod kept_locks;
pub mod kernel_log;
pub mod keys;
pub mod landlock;
pub mod locks;
pub mod memory;
pub mod mount_fds;
pub mod mqueue;
pub mod name_storm;
pub mod namespaces;
pub mod netlink;
pub mod networks;
pub mod nfs_ask;
pub mod nfs_beside;
pub mod nfs_between;
pub mod nfs_mount;
pub mod nfs_use;
pub mod nfsd;
pub mod nftables;
pub mod overlays;
pub mod packet;
pub mod packet_queues;
pub mod perf;
pub mod perf_ring;
pub mod pseudo;
pub mod pty;
pub mod raw;
pub mod running;
pub mod sched;
#[cfg(target_arch = "x86_64")]
pub mod segment;
pub mod sent_to_itself;
pub mod served;
pub mod signals;
pub mod socket_xattrs;
pub mod stopped_server;
pub mod supervise;
pub mod tcp_memory;
pub mod tcp_peer;
pub mod timers;
pub mod timex;
pub mod trace;
pub mod translator;
pub mod tunnel;
pub mod turns;
pub mod ucred;
pub mod unix;
pub mod unnamed_files;
pub mod uring;
pub mod vgetrandom;
pub mod watch_table;
pub mod watches;
pub mod wireguard;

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

/// Whether QEMU emulates the machine's CPUs, which then are many times
/// slower. `xtask` says so on the kernel's command line.
pub fn emulated() -> bool {
    let line = std::fs::read_to_string("/proc/cmdline").unwrap_or_default();
    line.split_whitespace().any(|option| option == "emulated")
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
    pub const SIGUSR2: c_int = 12;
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
    use std::ffi::{c_char, c_int, c_uint, c_void};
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
        pub fn open(path: *const c_char, flags: c_int, ...) -> c_int;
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
        affinity_of(0)
    }

    /// The affinity mask of the thread `tid`.
    pub fn affinity_of(tid: c_int) -> io::Result<Mask> {
        let mut mask = [0; 16];
        // SAFETY: `mask` is a valid out pointer of the size passed.
        if unsafe { sched_getaffinity(tid, size_of::<Mask>(), &mut mask) } != 0 {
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

    /// Iterations of `spin` that take one thread `target`, as near as the
    /// fastest of a few tries says.
    pub fn spins_in(target: Duration) -> u64 {
        const TRIES: usize = 5;
        let iterations = calibrate(Duration::from_millis(1));
        let time = || {
            let start = Instant::now();
            spin(iterations);
            start.elapsed()
        };
        let least = (0..TRIES).map(|_| time()).min().unwrap_or(target);
        let share = target.as_secs_f64() / least.as_secs_f64();
        (iterations as f64 * share) as u64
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

/// Sockets of the internet families: the constants, kernel structures and
/// calls of the TCP and UDP tests, and helpers that fail the test with what
/// went wrong. Every value is the one in the Linux uapi headers, the same on
/// x86_64 and aarch64.
pub mod net {
    use std::ffi::{c_int, c_uint, c_void};
    use std::io;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::time::Duration;

    use super::fail;

    pub const AF_UNSPEC: c_int = 0;
    pub const AF_INET: c_int = 2;
    pub const AF_INET6: c_int = 10;
    pub const AF_NETLINK: c_int = 16;
    pub const AF_PACKET: c_int = 17;
    pub const SOCK_STREAM: c_int = 1;
    pub const SOCK_DGRAM: c_int = 2;
    pub const SOCK_RAW: c_int = 3;
    pub const SOCK_NONBLOCK: c_int = 0o4000;
    pub const SOCK_CLOEXEC: c_int = 0o2000000;

    pub const SOL_SOCKET: c_int = 1;
    pub const IPPROTO_IP: c_int = 0;
    pub const IPPROTO_TCP: c_int = 6;
    pub const IPPROTO_IPV6: c_int = 41;

    pub const SO_REUSEADDR: c_int = 2;
    pub const SO_TYPE: c_int = 3;
    pub const SO_ERROR: c_int = 4;
    pub const SO_SNDBUF: c_int = 7;
    pub const SO_RCVBUF: c_int = 8;
    pub const SO_KEEPALIVE: c_int = 9;
    pub const SO_LINGER: c_int = 13;
    pub const SO_REUSEPORT: c_int = 15;
    /// `SO_RCVTIMEO_OLD`, which is `SO_RCVTIMEO` where `time_t` is 64 bits.
    pub const SO_RCVTIMEO: c_int = 20;
    pub const SO_SNDTIMEO: c_int = 21;
    pub const SO_ACCEPTCONN: c_int = 30;
    pub const SO_PROTOCOL: c_int = 38;
    pub const SO_DOMAIN: c_int = 39;

    pub const TCP_NODELAY: c_int = 1;
    pub const TCP_CORK: c_int = 3;
    pub const TCP_KEEPIDLE: c_int = 4;
    pub const TCP_KEEPINTVL: c_int = 5;
    pub const TCP_KEEPCNT: c_int = 6;
    pub const TCP_DEFER_ACCEPT: c_int = 9;
    pub const TCP_INFO: c_int = 11;

    pub const IP_TOS: c_int = 1;
    pub const IP_TTL: c_int = 2;
    pub const IPV6_V6ONLY: c_int = 26;

    /// `tcpi_state` values, from `include/net/tcp_states.h`.
    pub const TCP_ESTABLISHED: u8 = 1;
    pub const TCP_CLOSE: u8 = 7;
    pub const TCP_LISTEN: u8 = 10;

    pub const MSG_PEEK: c_int = 0x2;
    pub const MSG_TRUNC: c_int = 0x20;
    pub const MSG_DONTWAIT: c_int = 0x40;
    pub const MSG_NOSIGNAL: c_int = 0x4000;

    pub const SHUT_RD: c_int = 0;
    pub const SHUT_WR: c_int = 1;
    pub const SHUT_RDWR: c_int = 2;

    pub const POLLIN: i16 = 0x1;
    pub const POLLPRI: i16 = 0x2;
    pub const POLLOUT: i16 = 0x4;
    pub const POLLERR: i16 = 0x8;
    pub const POLLHUP: i16 = 0x10;

    pub const F_GETFD: c_int = 1;
    pub const F_GETFL: c_int = 3;
    pub const FD_CLOEXEC: c_int = 1;
    pub const O_NONBLOCK: c_int = 0o4000;

    pub const EAGAIN: i32 = 11;
    pub const EPIPE: i32 = 32;
    pub const EADDRINUSE: i32 = 98;
    pub const EISCONN: i32 = 106;
    pub const ENOTCONN: i32 = 107;
    pub const ECONNREFUSED: i32 = 111;
    pub const EINPROGRESS: i32 = 115;

    /// Interface ioctls, from `linux/sockios.h`.
    pub const SIOCADDRT: c_int = 0x890b;
    pub const SIOCDELRT: c_int = 0x890c;
    pub const SIOCGIFNAME: c_int = 0x8910;
    pub const SIOCGIFCONF: c_int = 0x8912;
    pub const SIOCGIFFLAGS: c_int = 0x8913;
    pub const SIOCGIFADDR: c_int = 0x8915;
    pub const SIOCGIFNETMASK: c_int = 0x891b;
    pub const SIOCGIFMTU: c_int = 0x8921;
    pub const SIOCSIFMTU: c_int = 0x8922;
    pub const SIOCGIFHWADDR: c_int = 0x8927;
    pub const SIOCGIFINDEX: c_int = 0x8933;

    /// Interface flags, from `linux/if.h`.
    pub const IFF_UP: u32 = 0x1;
    pub const IFF_LOOPBACK: u32 = 0x8;
    pub const IFF_RUNNING: u32 = 0x40;

    /// The hardware type of the loopback interface, from `linux/if_arp.h`.
    pub const ARPHRD_LOOPBACK: u16 = 772;
    /// The MTU Linux gives `lo`.
    pub const LOOPBACK_MTU: i32 = 65536;

    /// `struct sockaddr_in`; the port and address are in network order.
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct SockaddrIn {
        pub family: u16,
        pub port: u16,
        pub addr: [u8; 4],
        pub zero: [u8; 8],
    }

    /// `struct sockaddr_in6`.
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct SockaddrIn6 {
        pub family: u16,
        pub port: u16,
        pub flowinfo: u32,
        pub addr: [u8; 16],
        pub scope_id: u32,
    }

    const _: () = assert!(size_of::<SockaddrIn>() == 16);
    const _: () = assert!(size_of::<SockaddrIn6>() == 28);

    /// A socket address in the kernel's layout, with room for any family
    /// (`struct sockaddr_storage`), and its length.
    #[derive(Clone, Copy)]
    pub struct Addr {
        storage: [u64; 16],
        pub len: u32,
    }

    impl Addr {
        /// Room for an address the kernel writes.
        pub fn empty() -> Self {
            Self {
                storage: [0; 16],
                len: size_of::<[u64; 16]>() as u32,
            }
        }

        pub fn new(addr: SocketAddr) -> Self {
            let mut out = Self::empty();
            match addr {
                SocketAddr::V4(v4) => {
                    let raw = SockaddrIn {
                        family: AF_INET as u16,
                        port: v4.port().to_be(),
                        addr: v4.ip().octets(),
                        zero: [0; 8],
                    };
                    // SAFETY: the storage is larger than and aligned for a
                    // sockaddr_in.
                    unsafe { out.as_mut_ptr().cast::<SockaddrIn>().write(raw) };
                    out.len = size_of::<SockaddrIn>() as u32;
                }
                SocketAddr::V6(v6) => {
                    let raw = SockaddrIn6 {
                        family: AF_INET6 as u16,
                        port: v6.port().to_be(),
                        flowinfo: v6.flowinfo().to_be(),
                        addr: v6.ip().octets(),
                        scope_id: v6.scope_id(),
                    };
                    // SAFETY: as above, for a sockaddr_in6.
                    unsafe { out.as_mut_ptr().cast::<SockaddrIn6>().write(raw) };
                    out.len = size_of::<SockaddrIn6>() as u32;
                }
            }
            out
        }

        pub fn as_ptr(&self) -> *const c_void {
            self.storage.as_ptr().cast()
        }

        pub fn as_mut_ptr(&mut self) -> *mut c_void {
            self.storage.as_mut_ptr().cast()
        }

        /// The address, or `None` if it is of another family or too short.
        pub fn get(&self) -> Option<SocketAddr> {
            let family = self.storage[0] as u16;
            if family == AF_INET as u16 && self.len as usize >= size_of::<SockaddrIn>() {
                // SAFETY: the storage holds a sockaddr_in.
                let raw = unsafe { self.as_ptr().cast::<SockaddrIn>().read() };
                let ip = Ipv4Addr::from(raw.addr);
                Some(SocketAddrV4::new(ip, u16::from_be(raw.port)).into())
            } else if family == AF_INET6 as u16 && self.len as usize >= size_of::<SockaddrIn6>() {
                // SAFETY: the storage holds a sockaddr_in6.
                let raw = unsafe { self.as_ptr().cast::<SockaddrIn6>().read() };
                let ip = Ipv6Addr::from(raw.addr);
                let port = u16::from_be(raw.port);
                let flowinfo = u32::from_be(raw.flowinfo);
                Some(SocketAddrV6::new(ip, port, flowinfo, raw.scope_id).into())
            } else {
                None
            }
        }
    }

    /// `struct linger`.
    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default, PartialEq)]
    pub struct Linger {
        pub onoff: c_int,
        pub seconds: c_int,
    }

    /// `struct timeval` with a 64-bit `time_t`.
    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default, PartialEq)]
    pub struct Timeval {
        pub sec: i64,
        pub usec: i64,
    }

    impl Timeval {
        pub fn of(duration: Duration) -> Self {
            Self {
                sec: duration.as_secs() as i64,
                usec: i64::from(duration.subsec_micros()),
            }
        }
    }

    /// `struct pollfd`.
    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default)]
    pub struct PollFd {
        pub fd: c_int,
        pub events: i16,
        pub revents: i16,
    }

    /// `struct iovec`.
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct Iovec {
        pub base: *mut c_void,
        pub len: usize,
    }

    /// `struct msghdr` as musl and the kernel lay it out on a 64-bit
    /// little-endian machine: `msg_iovlen` and `msg_controllen` are 32 bits
    /// followed by padding.
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct MsgHdr {
        pub name: *mut c_void,
        pub namelen: u32,
        pub iov: *mut Iovec,
        pub iovlen: c_int,
        _pad1: c_int,
        pub control: *mut c_void,
        pub controllen: u32,
        _pad2: c_int,
        pub flags: c_int,
    }

    impl MsgHdr {
        /// A header of one buffer, and of `name` for the peer's address if
        /// given.
        pub fn new(iov: *mut Iovec, name: Option<&mut Addr>) -> Self {
            let (name, namelen) = match name {
                Some(addr) => (addr.as_mut_ptr(), addr.len),
                None => (std::ptr::null_mut(), 0),
            };
            Self {
                name,
                namelen,
                iov,
                iovlen: 1,
                _pad1: 0,
                control: std::ptr::null_mut(),
                controllen: 0,
                _pad2: 0,
                flags: 0,
            }
        }
    }

    /// `struct mmsghdr`.
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct MMsgHdr {
        pub hdr: MsgHdr,
        pub len: c_uint,
    }

    const _: () = assert!(size_of::<MsgHdr>() == 56);
    const _: () = assert!(size_of::<MMsgHdr>() == 64);

    /// The head of `struct tcp_info` from `linux/tcp.h`, through
    /// `tcpi_total_retrans`. The kernel copies no more than the length asked
    /// for. Byte 6 holds `tcpi_snd_wscale` in its low nibble and
    /// `tcpi_rcv_wscale` in its high one; byte 7 holds two flags.
    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default)]
    pub struct TcpInfo {
        pub state: u8,
        pub ca_state: u8,
        pub retransmits: u8,
        pub probes: u8,
        pub backoff: u8,
        pub options: u8,
        pub wscale: u8,
        pub flags: u8,
        pub rto: u32,
        pub ato: u32,
        pub snd_mss: u32,
        pub rcv_mss: u32,
        pub unacked: u32,
        pub sacked: u32,
        pub lost: u32,
        pub retrans: u32,
        pub fackets: u32,
        pub last_data_sent: u32,
        pub last_ack_sent: u32,
        pub last_data_recv: u32,
        pub last_ack_recv: u32,
        pub pmtu: u32,
        pub rcv_ssthresh: u32,
        pub rtt: u32,
        pub rttvar: u32,
        pub snd_ssthresh: u32,
        pub snd_cwnd: u32,
        pub advmss: u32,
        pub reordering: u32,
        pub rcv_rtt: u32,
        pub rcv_space: u32,
        pub total_retrans: u32,
    }

    const _: () = assert!(std::mem::offset_of!(TcpInfo, rtt) == 68);
    const _: () = assert!(std::mem::offset_of!(TcpInfo, snd_cwnd) == 80);
    const _: () = assert!(size_of::<TcpInfo>() == 104);

    /// `struct ifreq`: an interface name and a union of 24 bytes, which
    /// holds an address, flags, an index or an MTU.
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct IfReq {
        pub name: [u8; 16],
        pub data: [u8; 24],
    }

    const _: () = assert!(size_of::<IfReq>() == 40);

    impl IfReq {
        pub fn named(name: &str) -> Self {
            let mut request = Self {
                name: [0; 16],
                data: [0; 24],
            };
            request.name[..name.len()].copy_from_slice(name.as_bytes());
            request
        }

        pub fn name(&self) -> String {
            let end = self.name.iter().position(|&b| b == 0).unwrap_or(16);
            String::from_utf8_lossy(&self.name[..end]).into_owned()
        }

        /// `ifr_ifindex`, `ifr_mtu` and the like.
        pub fn int(&self) -> i32 {
            i32::from_ne_bytes(self.data[..4].try_into().unwrap())
        }

        pub fn set_int(&mut self, value: i32) {
            self.data[..4].copy_from_slice(&value.to_ne_bytes());
        }

        /// `ifr_flags`, a `short`.
        pub fn flags(&self) -> u32 {
            u32::from(u16::from_ne_bytes(self.data[..2].try_into().unwrap()))
        }

        /// The `struct sockaddr` of `ifr_addr` and the like: its family and
        /// its 14 bytes of data.
        pub fn addr(&self) -> (u16, [u8; 14]) {
            let family = u16::from_ne_bytes(self.data[..2].try_into().unwrap());
            (family, self.data[2..16].try_into().unwrap())
        }

        /// The IPv4 address of a `struct sockaddr_in` in `ifr_addr`, if it
        /// is one.
        pub fn ipv4(&self) -> Option<Ipv4Addr> {
            let (family, data) = self.addr();
            (family == AF_INET as u16).then(|| Ipv4Addr::new(data[2], data[3], data[4], data[5]))
        }
    }

    /// An ioctl that takes a `struct ifreq` on a socket.
    pub fn ioctl_ifreq(fd: &impl AsRawFd, request: c_int, ifreq: &mut IfReq) -> io::Result<()> {
        // SAFETY: `ifreq` is a `struct ifreq` the kernel reads and writes.
        check(unsafe { raw::ioctl(fd.as_raw_fd(), request, ifreq as *mut IfReq) }).map(drop)
    }

    /// The index of the interface `name`, as `SIOCGIFINDEX` gives it.
    pub fn if_index(name: &str) -> c_int {
        let fd = must(socket(AF_INET, SOCK_DGRAM), "socket");
        let mut ifreq = IfReq::named(name);
        must(ioctl_ifreq(&fd, SIOCGIFINDEX, &mut ifreq), "SIOCGIFINDEX");
        ifreq.int()
    }

    pub mod raw {
        use std::ffi::{c_int, c_uint, c_void};

        use super::{MMsgHdr, MsgHdr, PollFd};

        extern "C" {
            pub fn socket(domain: c_int, kind: c_int, protocol: c_int) -> c_int;
            pub fn bind(fd: c_int, addr: *const c_void, len: u32) -> c_int;
            pub fn listen(fd: c_int, backlog: c_int) -> c_int;
            pub fn connect(fd: c_int, addr: *const c_void, len: u32) -> c_int;
            pub fn accept4(fd: c_int, addr: *mut c_void, len: *mut u32, flags: c_int) -> c_int;
            pub fn getsockname(fd: c_int, addr: *mut c_void, len: *mut u32) -> c_int;
            pub fn getpeername(fd: c_int, addr: *mut c_void, len: *mut u32) -> c_int;
            pub fn setsockopt(
                fd: c_int,
                level: c_int,
                name: c_int,
                value: *const c_void,
                len: u32,
            ) -> c_int;
            pub fn getsockopt(
                fd: c_int,
                level: c_int,
                name: c_int,
                value: *mut c_void,
                len: *mut u32,
            ) -> c_int;
            pub fn shutdown(fd: c_int, how: c_int) -> c_int;
            pub fn send(fd: c_int, buf: *const c_void, len: usize, flags: c_int) -> isize;
            pub fn recv(fd: c_int, buf: *mut c_void, len: usize, flags: c_int) -> isize;
            pub fn sendto(
                fd: c_int,
                buf: *const c_void,
                len: usize,
                flags: c_int,
                addr: *const c_void,
                addr_len: u32,
            ) -> isize;
            pub fn recvfrom(
                fd: c_int,
                buf: *mut c_void,
                len: usize,
                flags: c_int,
                addr: *mut c_void,
                addr_len: *mut u32,
            ) -> isize;
            pub fn recvmsg(fd: c_int, msg: *mut MsgHdr, flags: c_int) -> isize;
            pub fn sendmmsg(fd: c_int, msgs: *mut MMsgHdr, count: c_uint, flags: c_int) -> c_int;
            pub fn recvmmsg(
                fd: c_int,
                msgs: *mut MMsgHdr,
                count: c_uint,
                flags: c_int,
                timeout: *mut c_void,
            ) -> c_int;
            pub fn poll(fds: *mut PollFd, count: u64, timeout: c_int) -> c_int;
            pub fn ioctl(fd: c_int, request: c_int, ...) -> c_int;
            pub fn sendmsg(fd: c_int, msg: *const MsgHdr, flags: c_int) -> isize;
            pub fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
        }
    }

    /// The call's result, or the error it set.
    fn check(ret: c_int) -> io::Result<c_int> {
        if ret < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(ret)
        }
    }

    /// The value of `result`; fails the test with `what` and the error
    /// otherwise.
    pub fn must<T>(result: io::Result<T>, what: &str) -> T {
        result.unwrap_or_else(|err| fail(format!("{what} failed: {err}")))
    }

    /// Fails the test unless `result` is the error `errno`.
    pub fn must_fail<T: std::fmt::Debug>(result: io::Result<T>, errno: i32, what: &str) {
        match result {
            Err(err) if err.raw_os_error() == Some(errno) => {}
            Err(err) => fail(format!(
                "{what} failed with {err}, expected {}",
                io::Error::from_raw_os_error(errno)
            )),
            Ok(value) => fail(format!(
                "{what} returned {value:?}, expected {}",
                io::Error::from_raw_os_error(errno)
            )),
        }
    }

    /// A new close-on-exec socket of `domain` and `kind`, which may carry
    /// `SOCK_NONBLOCK`.
    pub fn socket(domain: c_int, kind: c_int) -> io::Result<OwnedFd> {
        socket_of(domain, kind, 0)
    }

    /// A new close-on-exec socket of `domain`, `kind` and `protocol`.
    pub fn socket_of(domain: c_int, kind: c_int, protocol: c_int) -> io::Result<OwnedFd> {
        // SAFETY: plain call.
        let fd = check(unsafe { raw::socket(domain, kind | SOCK_CLOEXEC, protocol) })?;
        // SAFETY: the descriptor is new and nothing else owns it.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    /// `bind` to the raw address `addr`, a `struct sockaddr_*` of any
    /// family.
    pub fn bind_raw<T>(fd: &impl AsRawFd, addr: &T) -> io::Result<()> {
        // SAFETY: `addr` is valid for `size_of::<T>()` bytes.
        check(unsafe {
            raw::bind(
                fd.as_raw_fd(),
                (addr as *const T).cast(),
                size_of::<T>() as u32,
            )
        })
        .map(drop)
    }

    /// `getsockname` into a raw address of type `T`.
    pub fn local_raw<T: Default>(fd: &impl AsRawFd) -> io::Result<T> {
        let mut addr = T::default();
        let mut len = size_of::<T>() as u32;
        // SAFETY: `addr` has room for `len` bytes.
        check(unsafe { raw::getsockname(fd.as_raw_fd(), (&mut addr as *mut T).cast(), &mut len) })?;
        Ok(addr)
    }

    /// `sendto` of `data` to the raw address `addr`.
    pub fn send_to_raw<T>(fd: &impl AsRawFd, data: &[u8], addr: &T) -> io::Result<usize> {
        // SAFETY: `data` and `addr` are valid for their lengths.
        let n = unsafe {
            raw::sendto(
                fd.as_raw_fd(),
                data.as_ptr().cast(),
                data.len(),
                0,
                (addr as *const T).cast(),
                size_of::<T>() as u32,
            )
        };
        check_len(n)
    }

    /// `recvfrom` into `buf` with a raw address of type `T`: the count and
    /// the address.
    pub fn recv_from_raw<T: Default>(
        fd: &impl AsRawFd,
        buf: &mut [u8],
        flags: c_int,
    ) -> io::Result<(usize, T)> {
        let mut addr = T::default();
        let mut len = size_of::<T>() as u32;
        // SAFETY: `buf` and `addr` are valid for their lengths.
        let n = unsafe {
            raw::recvfrom(
                fd.as_raw_fd(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                flags,
                (&mut addr as *mut T).cast(),
                &mut len,
            )
        };
        Ok((check_len(n)?, addr))
    }

    pub fn bind(fd: &impl AsRawFd, addr: SocketAddr) -> io::Result<()> {
        let raw = Addr::new(addr);
        // SAFETY: `raw` holds an address of `raw.len` bytes.
        check(unsafe { raw::bind(fd.as_raw_fd(), raw.as_ptr(), raw.len) }).map(drop)
    }

    pub fn listen(fd: &impl AsRawFd, backlog: c_int) -> io::Result<()> {
        // SAFETY: plain call.
        check(unsafe { raw::listen(fd.as_raw_fd(), backlog) }).map(drop)
    }

    pub fn connect(fd: &impl AsRawFd, addr: SocketAddr) -> io::Result<()> {
        let raw = Addr::new(addr);
        // SAFETY: `raw` holds an address of `raw.len` bytes.
        check(unsafe { raw::connect(fd.as_raw_fd(), raw.as_ptr(), raw.len) }).map(drop)
    }

    /// `accept4` with `flags`, and the peer's address.
    pub fn accept(fd: &impl AsRawFd, flags: c_int) -> io::Result<(OwnedFd, SocketAddr)> {
        let mut addr = Addr::empty();
        // SAFETY: `addr` has room for `addr.len` bytes.
        let new = check(unsafe {
            raw::accept4(fd.as_raw_fd(), addr.as_mut_ptr(), &mut addr.len, flags)
        })?;
        // SAFETY: the descriptor is new and nothing else owns it.
        let new = unsafe { OwnedFd::from_raw_fd(new) };
        let peer = addr
            .get()
            .unwrap_or_else(|| fail("accept4 returned an address of another family"));
        Ok((new, peer))
    }

    fn name_of(
        fd: RawFd,
        call: unsafe extern "C" fn(c_int, *mut c_void, *mut u32) -> c_int,
    ) -> io::Result<SocketAddr> {
        let mut addr = Addr::empty();
        // SAFETY: `addr` has room for `addr.len` bytes.
        check(unsafe { call(fd, addr.as_mut_ptr(), &mut addr.len) })?;
        Ok(addr
            .get()
            .unwrap_or_else(|| fail("the socket's address is of another family")))
    }

    /// `getsockname`.
    pub fn local_addr(fd: &impl AsRawFd) -> io::Result<SocketAddr> {
        name_of(fd.as_raw_fd(), raw::getsockname)
    }

    /// `getpeername`.
    pub fn peer_addr(fd: &impl AsRawFd) -> io::Result<SocketAddr> {
        name_of(fd.as_raw_fd(), raw::getpeername)
    }

    /// Sets the option `name` of `level` to `value`.
    pub fn set_opt<T: ?Sized>(
        fd: &impl AsRawFd,
        level: c_int,
        name: c_int,
        value: &T,
    ) -> io::Result<()> {
        // SAFETY: `value` is valid for `size_of_val(value)` bytes.
        check(unsafe {
            raw::setsockopt(
                fd.as_raw_fd(),
                level,
                name,
                (value as *const T).cast(),
                size_of_val(value) as u32,
            )
        })
        .map(drop)
    }

    /// Reads the option `name` of `level` as a `T`, which the kernel may
    /// fill only in part.
    pub fn get_opt<T: Default>(fd: &impl AsRawFd, level: c_int, name: c_int) -> io::Result<T> {
        let mut value = T::default();
        let mut len = size_of::<T>() as u32;
        // SAFETY: `value` has room for `len` bytes.
        check(unsafe {
            raw::getsockopt(
                fd.as_raw_fd(),
                level,
                name,
                (&mut value as *mut T).cast(),
                &mut len,
            )
        })?;
        Ok(value)
    }

    /// Sets an `int` option.
    pub fn set_int(fd: &impl AsRawFd, level: c_int, name: c_int, value: c_int) -> io::Result<()> {
        set_opt(fd, level, name, &value)
    }

    /// Reads an `int` option.
    pub fn get_int(fd: &impl AsRawFd, level: c_int, name: c_int) -> io::Result<c_int> {
        get_opt(fd, level, name)
    }

    pub fn shutdown(fd: &impl AsRawFd, how: c_int) -> io::Result<()> {
        // SAFETY: plain call.
        check(unsafe { raw::shutdown(fd.as_raw_fd(), how) }).map(drop)
    }

    /// `send` of `data` with `flags`; the count sent.
    pub fn send(fd: &impl AsRawFd, data: &[u8], flags: c_int) -> io::Result<usize> {
        // SAFETY: `data` is valid for its length.
        let n = unsafe { raw::send(fd.as_raw_fd(), data.as_ptr().cast(), data.len(), flags) };
        check_len(n)
    }

    /// `recv` into `buf` with `flags`; the count the kernel returned, which
    /// is the datagram's full length under `MSG_TRUNC`.
    pub fn recv(fd: &impl AsRawFd, buf: &mut [u8], flags: c_int) -> io::Result<usize> {
        // SAFETY: `buf` is valid for its length.
        let n = unsafe { raw::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), flags) };
        check_len(n)
    }

    fn check_len(n: isize) -> io::Result<usize> {
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }

    /// `poll` on one descriptor; the events that came back, 0 on timeout.
    pub fn poll_one(fd: &impl AsRawFd, events: i16, timeout_ms: c_int) -> io::Result<i16> {
        let mut pfd = PollFd {
            fd: fd.as_raw_fd(),
            events,
            revents: 0,
        };
        // SAFETY: `pfd` is one valid pollfd.
        check(unsafe { raw::poll(&mut pfd, 1, timeout_ms) })?;
        Ok(pfd.revents)
    }

    /// `fcntl` with a command that takes no argument.
    pub fn fcntl_get(fd: &impl AsRawFd, cmd: c_int) -> io::Result<c_int> {
        // SAFETY: plain call.
        check(unsafe { raw::fcntl(fd.as_raw_fd(), cmd) })
    }

    /// The bytes of message `n` of `len` bytes: no two messages of the same
    /// length agree, so a byte from another message or another place shows.
    pub fn pattern(n: u64, len: usize) -> Vec<u8> {
        let mut x = n.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect()
    }

    /// Fletcher's sum over little-endian `u64` words, which sees a changed,
    /// lost or reordered word. Data must come in multiples of 8 bytes.
    #[derive(Clone, Copy, Debug, Default, PartialEq)]
    pub struct Fletcher {
        sum: u64,
        weighted: u64,
    }

    impl Fletcher {
        pub fn update(&mut self, data: &[u8]) {
            let (words, rest) = data.as_chunks();
            assert!(rest.is_empty(), "Fletcher takes whole words");
            for &word in words {
                self.sum = self.sum.wrapping_add(u64::from_le_bytes(word));
                self.weighted = self.weighted.wrapping_add(self.sum);
            }
        }
    }
}
