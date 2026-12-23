//! The kernel decodes the program's Linux call numbers and arguments.
use crate::{dispatch::Outputs, ABI, GUEST, SP};
use abi::Sysno;
use epitaph::{translation::program_call, Error};
use translate::{Arch, State};

pub fn handle(s: &mut State) {
    let (number, mut args) = match GUEST {
        Arch::X86 => (s.r[0], [7, 6, 2, 10, 8, 9].map(|r| s.r[r])),
        Arch::Arm => (s.r[8], [0, 1, 2, 3, 4, 5].map(|r| s.r[r])),
    };
    let number = number as u32;
    let op = ABI.sysno(number);
    if op == Some(Sysno::sigaltstack) {
        args[2] = s.r[SP];
    }
    // A private file mapping need not observe the file changing. Shared
    // mappings and kernel-owned rings introduce another memory observer.
    let shares = match op {
        Some(Sysno::mmap) => args[3] & u64::from(abi::MapFlags::MAP_SHARED.0) != 0,
        Some(Sysno::shmat | Sysno::io_setup) => true,
        Some(Sysno::io_uring_setup) => crate::access::value::<abi::uring::Params>(args[1])
            .is_some_and(|p| p.flags & abi::uring::IORING_SETUP_NO_MMAP != 0),
        _ => false,
    };
    if shares {
        crate::dispatch::share();
    }
    match op {
        Some(Sysno::exit_group) => crate::dispatch::flush(true),
        Some(Sysno::execve | Sysno::execveat) => crate::dispatch::flush(false),
        Some(Sysno::exit) => crate::dispatch::exit_thread(),
        _ => {}
    }
    let result = match op {
        Some(Sysno::rt_sigreturn) => return crate::signal::restore(s),
        Some(Sysno::arch_prctl) => match args[0] {
            0x1001 | 0x1002 if args[1] >= epitaph::translation::START => Err(Error(1)),
            0x1001 => {
                s.r[translate::X86_GS as usize] = args[1];
                clear_selector(s, translate::X86_GS_SELECTOR);
                Ok(0)
            }
            0x1002 => {
                s.tls = args[1];
                clear_selector(s, translate::X86_FS_SELECTOR);
                Ok(0)
            }
            0x1003 if crate::access::write(args[1], &s.tls) => Ok(0),
            0x1004 if crate::access::write(args[1], &s.r[translate::X86_GS as usize]) => Ok(0),
            0x1003 | 0x1004 => Err(Error(14)),
            _ => Err(Error(22)),
        },
        Some(op @ (Sysno::fork | Sysno::clone | Sysno::clone3 | Sysno::vfork)) => {
            crate::process::create(s, op, args)
        }
        Some(
            op @ (Sysno::mmap
            | Sysno::mprotect
            | Sysno::pkey_mprotect
            | Sysno::munmap
            | Sysno::mremap),
        ) => crate::dispatch::change(op, number.into(), args),
        None => Err(Error(38)),
        Some(op) => {
            let mut outputs = prepare_outputs(op, args);
            // Only side-effect-free queries may retry a protected copy.
            // A call that has consumed input must never run twice.
            use Sysno::*;
            let query = matches!(
                op,
                clock_gettime
                    | clock_getres
                    | gettimeofday
                    | time
                    | uname
                    | sysinfo
                    | getrusage
                    | getrlimit
                    | getitimer
                    | times
                    | fstat
                    | newfstatat
                    | statx
                    | statfs
                    | fstatfs
                    | getcwd
                    | readlinkat
                    | getgroups
                    | getresuid
                    | getresgid
                    | sched_getaffinity
                    | getcpu
                    | mincore
                    | rt_sigpending
                    | get_robust_list
                    | timer_gettime
                    | timerfd_gettime
                    | getxattr
                    | lgetxattr
                    | fgetxattr
                    | listxattr
                    | llistxattr
                    | flistxattr
            );
            // SAFETY: the kernel consumes the program's register arguments.
            // Calls that replace the translator's stack are handled separately.
            let call = || unsafe { program_call(number.into(), args) };
            let result = if departs(op, args) {
                crate::dispatch::depart(call)
            } else {
                call()
            };
            if query
                && result == Err(Error(14))
                && crate::dispatch::unprotect(0, epitaph::translation::START)
            {
                outputs.lend();
                call()
            } else {
                result
            }
        }
    };
    if op == Some(Sysno::exit) {
        crate::dispatch::cancel_exit();
    }
    if result == Err(Error(epitaph::translation::INTERRUPTED)) {
        return crate::signal::deliver(s, None);
    }
    s.r[0] = result.unwrap_or_else(|e| (-i64::from(e.0)) as u64);
}

/// Whether the call changes who the process is, what it may do, who may look
/// into it or where its paths lead.
fn departs(op: Sysno, args: [u64; 6]) -> bool {
    use Sysno::*;
    const PR_SET_DUMPABLE: u32 = 4;
    const PR_SET_SECCOMP: u32 = 22;
    match op {
        prctl => matches!(args[0] as u32, PR_SET_DUMPABLE | PR_SET_SECCOMP),
        _ => matches!(
            op,
            seccomp
                | capset
                | landlock_restrict_self
                | chroot
                | pivot_root
                | unshare
                | setns
                | setuid
                | setgid
                | setreuid
                | setregid
                | setresuid
                | setresgid
                | setfsuid
                | setfsgid
        ),
    }
}

/// A base that a call sets belongs to no descriptor.
fn clear_selector(s: &mut State, shift: u32) {
    s.r[translate::X86_EXTRA_FLAGS as usize] &= !(0xff << shift);
}

fn vectors(out: &mut Outputs, base: u64, count: u64) {
    for i in 0..count.min(1024) {
        let Some(v) = crate::access::value::<abi::Iovec>(base.saturating_add(i * 16)) else {
            break;
        };
        out.hold(v.iov_base, v.iov_len);
    }
}

fn socket_output(out: &mut Outputs, address: u64, length: u64) {
    if address != 0 {
        out.hold(length, 4);
        if let Some(len) = crate::access::value::<u32>(length) {
            out.hold(address, len.into());
        }
    }
}

fn prepare_outputs(op: Sysno, [a, b, c, d, e, f]: [u64; 6]) -> Outputs {
    use crate::access::value;
    use Sysno::*;
    let mut out = Outputs::default();
    match op {
        // Includes eventfd, signalfd, timerfd and inotify reads.
        read | pread64 | recvfrom | getdents64 => {
            out.hold(b, c);
            if op == recvfrom {
                socket_output(&mut out, e, f);
            }
        }
        accept | accept4 | getsockname | getpeername => socket_output(&mut out, b, c),
        getsockopt => socket_output(&mut out, d, e),
        readv | preadv | preadv2 | vmsplice | process_vm_readv => vectors(&mut out, b, c),
        recvmsg | recvmmsg => {
            let multiple = op == recvmmsg;
            let count = if multiple { c.min(1024) } else { 1 };
            if multiple {
                out.hold(e, 16);
            }
            for i in 0..count {
                let header = b.saturating_add(i * 64);
                out.hold(header, if multiple { 64 } else { 56 });
                let Some(m) = value::<abi::Msghdr>(header) else {
                    break;
                };
                out.hold(m.msg_name, m.msg_namelen.into());
                out.hold(m.msg_control, m.msg_controllen);
                vectors(&mut out, m.msg_iov, m.msg_iovlen);
            }
        }
        sendmmsg => out.hold(b, c.min(1024) * 64),
        splice | copy_file_range => {
            out.hold(b, 8);
            out.hold(d, 8);
        }
        sendfile => out.hold(c, 8),
        wait4 => {
            out.hold(b, 4);
            out.hold(d, size_of::<abi::Rusage>() as u64);
        }
        waitid => {
            out.hold(c, size_of::<abi::Siginfo>() as u64);
            out.hold(e, size_of::<abi::Rusage>() as u64);
        }
        rt_sigtimedwait => out.hold(b, size_of::<abi::Siginfo>() as u64),
        msgrcv => out.hold(b, c.saturating_add(8)),
        mq_timedreceive => {
            out.hold(b, c);
            out.hold(d, 4);
        }
        mq_getsetattr => out.hold(c, 64),
        syslog => out.hold(b, c),
        poll | ppoll => {
            out.hold(a, b.saturating_mul(8));
            if op == ppoll {
                out.hold(c, 16);
            }
        }
        select | pselect6 => {
            for set in [b, c, d] {
                out.hold(set, (a as u32 as u64).div_ceil(64) * 8);
            }
            out.hold(e, 16);
        }
        nanosleep => out.hold(b, 16),
        clock_nanosleep => out.hold(d, 16),
        fcntl => out.hold(c, 32),
        adjtimex => out.hold(a, 208),
        clock_adjtime => out.hold(b, 208),
        epoll_wait | epoll_pwait | epoll_pwait2 => {
            let size = if GUEST == Arch::X86 { 12 } else { 16 };
            out.hold(b, c.saturating_mul(size));
        }
        io_getevents | io_pgetevents => {
            out.hold(d, c.saturating_mul(size_of::<abi::aio::IoEvent>() as u64))
        }
        io_setup => out.hold(b, 8),
        getrandom => out.hold(a, b),
        pipe2 => out.hold(a, 8),
        socketpair => out.hold(d, 8),
        timer_create => out.hold(c, 4),
        timerfd_settime | timer_settime => out.hold(d, 32),
        setitimer => out.hold(c, 32),
        prlimit64 => out.hold(d, 16),
        rt_sigaction => out.hold(c, 32),
        rt_sigprocmask => out.hold(c, 8),
        sigaltstack => out.hold(b, 24),
        // The kernel resolves indirect destinations in request-specific
        // structures and registered buffer tables.
        io_submit | io_uring_enter | io_uring_register | io_uring_setup | ioctl | bpf | ptrace
        | keyctl | seccomp => out.lend(),
        _ => {}
    }
    out
}
