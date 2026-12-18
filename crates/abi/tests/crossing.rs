use abi::{
    AtFlags, CloneFlags, FcntlCmd, OpenFlags, Personality, Signal, Syscall, Sysno, AT_FDCWD,
    NO_ADDRESS,
};

const X86_64: Personality = Personality::LinuxX86_64;
const AARCH64: Personality = Personality::LinuxAarch64;
const FDCWD: u64 = AT_FDCWD as i64 as u64;
const ARGS: [u64; 6] = [11, 22, 33, 44, 55, 66];

/// The calls of `x86_64` that `aarch64` has nothing like: about the
/// registers and descriptor tables of x86, kept only for old programs, or
/// never implemented.
const X86_64_ALONE: [Sysno; 23] = [
    Sysno::_sysctl,
    Sysno::afs_syscall,
    Sysno::arch_prctl,
    Sysno::create_module,
    Sysno::epoll_ctl_old,
    Sysno::epoll_wait_old,
    Sysno::get_kernel_syms,
    Sysno::get_thread_area,
    Sysno::getpmsg,
    Sysno::ioperm,
    Sysno::iopl,
    Sysno::modify_ldt,
    Sysno::putpmsg,
    Sysno::query_module,
    Sysno::security,
    Sysno::set_thread_area,
    Sysno::sysfs,
    Sysno::tuxcall,
    Sysno::uprobe,
    Sysno::uretprobe,
    Sysno::uselib,
    Sysno::ustat,
    Sysno::vserver,
];

/// The calls of `from` that have no counterpart in `to`.
fn alone(from: Personality) -> &'static [Sysno] {
    match from {
        X86_64 => &X86_64_ALONE,
        AARCH64 => &[],
    }
}

fn other(personality: Personality) -> Personality {
    match personality {
        X86_64 => AARCH64,
        AARCH64 => X86_64,
    }
}

fn number(personality: Personality, sysno: Sysno) -> u64 {
    personality.syscall_number(sysno).unwrap().into()
}

fn convert(from: Personality, sysno: Sysno, args: [u64; 6]) -> Option<(Sysno, [u64; 6])> {
    let to = other(from);
    let (nr, args) = from.convert_syscall(to, number(from, sysno), args)?;
    Some((to.sysno(nr).expect("a number of the other side"), args))
}

/// The call as the kernel runs it, with flags in one encoding.
fn canonical(personality: Personality, nr: u64, args: [u64; 6]) -> Syscall {
    let mut call = personality.decode_syscall(nr, args).unwrap();
    if call.sysno == Sysno::clone {
        // It takes five.
        call.args[5] = 0;
    }
    let slot = match call.sysno {
        Sysno::openat | Sysno::open_by_handle_at | Sysno::dup3 => Some(2),
        Sysno::pipe2 => Some(1),
        Sysno::fcntl if call.args[1] == FcntlCmd::F_SETFL.0.into() => Some(2),
        _ => None,
    };
    if let Some(slot) = slot {
        call.args[slot] = OpenFlags::decode(personality, call.args[slot] as u32)
            .0
            .into();
    }
    call
}

/// The calls that the other side has under another name, and what it makes
/// of them.
fn lowered(sysno: Sysno, args: [u64; 6]) -> Option<(Sysno, [u64; 6])> {
    let [a0, a1, a2, a3, a4, _] = args;
    Some(match sysno {
        Sysno::poll => (Sysno::ppoll, [a0, a1, NO_ADDRESS, 0, 8, 0]),
        Sysno::select => (Sysno::pselect6, [a0, a1, a2, a3, a4, 0]),
        Sysno::epoll_wait => (Sysno::epoll_pwait, [a0, a1, a2, a3, 0, 8]),
        Sysno::pause => (Sysno::ppoll, [0; 6]),
        Sysno::dup2 => (Sysno::dup3, [a0, a1, 0, 0, 0, 0]),
        Sysno::getdents => (Sysno::getdents64, [a0, a1, a2, 0, 0, 0]),
        Sysno::time => (Sysno::clock_gettime, [0, a0, 0, 0, 0, 0]),
        Sysno::alarm => (Sysno::setitimer, [0, NO_ADDRESS, NO_ADDRESS, 0, 0, 0]),
        Sysno::utime | Sysno::utimes => (Sysno::utimensat, [FDCWD, a0, a1, 0, 0, 0]),
        Sysno::futimesat => (Sysno::utimensat, [a0, a1, a2, 0, 0, 0]),
        _ => return None,
    })
}

#[test]
fn every_call_converts_or_is_listed_alone() {
    for from in Personality::ALL {
        let to = other(from);
        let mut without = Vec::new();
        for nr in 0..1024 {
            let Some(sysno) = from.sysno(nr) else {
                assert_eq!(from.convert_syscall(to, nr.into(), ARGS), None, "{nr}");
                continue;
            };
            let Some((converted, args)) = from.convert_syscall(to, nr.into(), ARGS) else {
                without.push(sysno);
                continue;
            };
            if let Some(expected) = lowered(sysno, ARGS) {
                let sysno = to.sysno(converted).unwrap();
                assert_eq!((sysno, args), expected, "{from:?} {sysno:?}");
                continue;
            }
            let call = canonical(to, converted.into(), args);
            assert_eq!(call, canonical(from, nr.into(), ARGS), "{from:?} {sysno:?}");
        }
        without.sort();
        assert_eq!(without, alone(from), "{from:?} calls without a counterpart");
    }
}

#[test]
fn lowered_calls_take_their_other_form() {
    for sysno in [
        Sysno::poll,
        Sysno::select,
        Sysno::epoll_wait,
        Sysno::pause,
        Sysno::dup2,
        Sysno::getdents,
        Sysno::time,
        Sysno::alarm,
        Sysno::utime,
        Sysno::utimes,
        Sysno::futimesat,
    ] {
        assert_eq!(AARCH64.syscall_number(sysno), None, "{sysno:?}");
        assert_eq!(
            convert(X86_64, sysno, ARGS),
            lowered(sysno, ARGS),
            "{sysno:?}"
        );
    }
    let forever = [11, 1, -1i64 as u64, 0, 0, 0];
    let poll = convert(X86_64, Sysno::poll, forever);
    assert_eq!(poll, Some((Sysno::ppoll, [11, 1, 0, 0, 8, 0])));
    let same = [3, 3 | 1 << 32, 0, 0, 0, 0];
    let getfl = u64::from(FcntlCmd::F_GETFL.0);
    let dup2 = convert(X86_64, Sysno::dup2, same);
    assert_eq!(dup2, Some((Sysno::fcntl, [3, getfl, 0, 0, 0, 0])));
}

#[test]
fn legacy_calls_take_their_modern_form() {
    let nofollow = u64::from(AtFlags::AT_SYMLINK_NOFOLLOW.0);
    let sigchld = u64::from(Signal::SIGCHLD.0);
    let vfork = (CloneFlags::CLONE_VM | CloneFlags::CLONE_VFORK).0 | sigchld;
    let cases = [
        (Sysno::chmod, Sysno::fchmodat, [FDCWD, 11, 22, 0, 0, 0]),
        (
            Sysno::lchown,
            Sysno::fchownat,
            [FDCWD, 11, 22, 33, nofollow, 0],
        ),
        (Sysno::rename, Sysno::renameat, [FDCWD, 11, FDCWD, 22, 0, 0]),
        (Sysno::pipe, Sysno::pipe2, [11, 0, 0, 0, 0, 0]),
        (Sysno::fork, Sysno::clone, [sigchld, 0, 0, 0, 0, 0]),
        (Sysno::vfork, Sysno::clone, [vfork, 0, 0, 0, 0, 0]),
        (Sysno::getpgrp, Sysno::getpgid, [0; 6]),
    ];
    for (legacy, modern, args) in cases {
        assert_eq!(
            convert(X86_64, legacy, ARGS),
            Some((modern, args)),
            "{legacy:?}"
        );
    }
    // The C library of the other side fails before it makes a call.
    let refused = convert(X86_64, Sysno::epoll_create, [0; 6]);
    assert_eq!(refused, Some((Sysno::epoll_create1, [0; 6])));
}

#[test]
fn open_flags_take_the_other_encoding() {
    let x86 = |flags: OpenFlags| u64::from(flags.encode(X86_64));
    let arm = |flags: OpenFlags| u64::from(flags.encode(AARCH64));
    let flags = OpenFlags::O_DIRECTORY | OpenFlags::O_NOFOLLOW | OpenFlags::O_CLOEXEC;
    assert_ne!(x86(flags), arm(flags));
    let high = 0xdead_0000_0000_u64;

    let open = convert(X86_64, Sysno::open, [11, x86(flags) | high, 0o644, 0, 0, 0]);
    let at = [FDCWD, 11, arm(flags) | high, 0o644, 0, 0];
    assert_eq!(open, Some((Sysno::openat, at)));
    let openat = convert(AARCH64, Sysno::openat, at);
    let back = [FDCWD, 11, x86(flags) | high, 0o644, 0, 0];
    assert_eq!(openat, Some((Sysno::openat, back)));

    let creat = convert(X86_64, Sysno::creat, [11, 0o644, 0, 0, 0, 0]);
    let truncates = OpenFlags::O_CREAT | OpenFlags::O_WRONLY | OpenFlags::O_TRUNC;
    let creat_at = [FDCWD, 11, arm(truncates), 0o644, 0, 0];
    assert_eq!(creat, Some((Sysno::openat, creat_at)));

    let direct = OpenFlags::O_DIRECT | OpenFlags::O_CLOEXEC;
    let pipe2 = convert(X86_64, Sysno::pipe2, [11, x86(direct), 0, 0, 0, 0]);
    assert_eq!(pipe2, Some((Sysno::pipe2, [11, arm(direct), 0, 0, 0, 0])));
    let dup3 = convert(AARCH64, Sysno::dup3, [1, 2, arm(direct), 0, 0, 0]);
    assert_eq!(dup3, Some((Sysno::dup3, [1, 2, x86(direct), 0, 0, 0])));
    let setfl = u64::from(FcntlCmd::F_SETFL.0);
    let fcntl = convert(AARCH64, Sysno::fcntl, [1, setfl, arm(direct), 0, 0, 0]);
    assert_eq!(
        fcntl,
        Some((Sysno::fcntl, [1, setfl, x86(direct), 0, 0, 0]))
    );
    // Another command's argument is no set of flags.
    let setfd = u64::from(FcntlCmd::F_SETFD.0);
    let other = [1, setfd, arm(direct), 0, 0, 0];
    assert_eq!(
        convert(AARCH64, Sysno::fcntl, other),
        Some((Sysno::fcntl, other))
    );
    let by_handle = convert(
        X86_64,
        Sysno::open_by_handle_at,
        [1, 2, x86(flags), 0, 0, 0],
    );
    let by_handle_arm = [1, 2, arm(flags), 0, 0, 0];
    assert_eq!(by_handle, Some((Sysno::open_by_handle_at, by_handle_arm)));
}

#[test]
fn clone_takes_the_order_of_each_side() {
    let (flags, stack, parent_tid, child_tid, tls) = (0x11, 0x22, 0x33, 0x44, 0x55);
    let x86_64 = [flags, stack, parent_tid, child_tid, tls, 0];
    let aarch64 = [flags, stack, parent_tid, tls, child_tid, 0];
    assert_eq!(
        convert(X86_64, Sysno::clone, x86_64),
        Some((Sysno::clone, aarch64))
    );
    assert_eq!(
        convert(AARCH64, Sysno::clone, aarch64),
        Some((Sysno::clone, x86_64))
    );
}

#[test]
fn a_call_of_the_same_side_stays() {
    for personality in Personality::ALL {
        let nr = number(personality, Sysno::openat);
        let converted = personality.convert_syscall(personality, nr, ARGS);
        assert_eq!(converted, Some((nr as u32, ARGS)));
        assert_eq!(personality.convert_syscall(personality, 5000, ARGS), None);
    }
}

#[test]
fn each_side_has_its_audit_arch() {
    assert_eq!(X86_64.audit_arch(), 0xc000_003e);
    assert_eq!(AARCH64.audit_arch(), 0xc000_00b7);
}
