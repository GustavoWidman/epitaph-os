use crate::common;

use std::collections::BTreeSet;

use abi::{
    aarch64,
    ptrace::{
        NoteType, SyscallInfoOp, TraceEvent, TraceOptions, TraceRequest, PTRACE_PEEKSIGINFO_SHARED,
    },
    seccomp::{
        FilterFlags, NotifyIoctl, SeccompOperation, SECCOMP_ADDFD_FLAG_SEND,
        SECCOMP_ADDFD_FLAG_SETFD, SECCOMP_USER_NOTIF_FD_SYNC_WAKE_UP,
        SECCOMP_USER_NOTIF_FLAG_CONTINUE,
    },
    x86_64, AtFlags, AuxType, CloneFlags, ControlChar, ControlFlags, EpollCtl, EpollFlags, Errno,
    EventFlags, FanFlags, FanInfo, FanMarkFlags, FanMask, FcntlCmd, FlockOp, FlushQueue,
    InputFlags, Ioctl, LandlockCreate, LandlockFs, LandlockNet, LandlockRestrict, LandlockRule,
    LandlockScope, LocalFlags, LockType, Madvise, MapFlags, MemfdFlags, OpenFlags, OutputFlags,
    Personality, ProtFlags, Seals, SigactionFlags, Signal, SocketOption, WatchFlags, WatchMask,
    AT_FDCWD,
};
use common::{defines, read_header, CheckFile};

const X86_64_ONLY: [&str; 2] = ["MAP_32BIT", "MAP_ABOVE4G"];
const AARCH64_ONLY: [&str; 2] = ["PROT_BTI", "PROT_MTE"];
/// Defined in terms of `_NSIG`, which the `x86_64` uapi headers keep kernel-only.
/// The `aarch64` headers define `_NSIG` and so check the shared value.
const X86_64_UNEVALUABLE: [&str; 1] = ["SIGRTMAX"];

fn check_group<T: Copy>(
    file: &mut CheckFile,
    personality: Personality,
    all: &[(&str, T)],
    value: impl Fn(T) -> i64,
) {
    let other_only = match personality {
        Personality::LinuxX86_64 => AARCH64_ONLY,
        Personality::LinuxAarch64 => X86_64_ONLY,
    };
    for (name, constant) in all {
        if other_only.contains(name) {
            file.undefined(name);
        } else if personality == Personality::LinuxX86_64 && X86_64_UNEVALUABLE.contains(name) {
            continue;
        } else {
            file.value(name, value(*constant));
        }
    }
}

#[test]
fn open_flags_match_the_headers() {
    for personality in Personality::ALL {
        let mut names = BTreeSet::new();
        for header in ["asm/fcntl.h", "asm-generic/fcntl.h"] {
            let text = read_header(personality, header);
            let is_open_flag = |name: &str| name.trim_start_matches('_').starts_with("O_");
            names.extend(
                defines(&text, is_open_flag)
                    .into_iter()
                    .map(|(name, _)| name.to_owned()),
            );
        }
        names.insert("FASYNC".to_owned());
        let ours: BTreeSet<String> = OpenFlags::ALL
            .iter()
            .map(|(name, _)| (*name).to_owned())
            .collect();
        assert_eq!(ours, names, "{personality:?}");

        let mut file = CheckFile::new(personality, &["asm/fcntl.h"]);
        check_group(&mut file, personality, OpenFlags::ALL, |flags| {
            flags.encode(personality).into()
        });
        file.check();
    }
}

#[test]
fn open_flags_round_trip() {
    let permuted = [0o40000, 0o100000, 0o200000, 0o400000];
    for personality in Personality::ALL {
        for bit in 0..32 {
            let flags = OpenFlags(1 << bit);
            assert_eq!(
                OpenFlags::decode(personality, flags.encode(personality)),
                flags
            );
            assert_eq!(
                OpenFlags::decode(personality, 1 << bit).encode(personality),
                1 << bit
            );
        }
        for subset in 0..16u32 {
            let raw = (0..4)
                .filter(|i| subset & (1 << i) != 0)
                .fold(0o2003, |raw, i| raw | permuted[i]);
            let flags = OpenFlags::decode(personality, raw);
            assert_eq!(flags.encode(personality), raw);
            assert_eq!(flags.0 & 0o2003, 0o2003);
        }
    }
    let directory = OpenFlags::decode(Personality::LinuxAarch64, 0o40000);
    assert_eq!(directory, OpenFlags::O_DIRECTORY);
    assert_eq!(
        OpenFlags::O_DIRECTORY.encode(Personality::LinuxX86_64),
        0o200000
    );
}

#[test]
fn errno_matches_both_headers() {
    for personality in Personality::ALL {
        let mut names = BTreeSet::new();
        for header in [
            "asm/errno.h",
            "asm-generic/errno.h",
            "asm-generic/errno-base.h",
        ] {
            let text = read_header(personality, header);
            let is_errno = |name: &str| name.starts_with('E') && name.len() > 1;
            names.extend(
                defines(&text, is_errno)
                    .into_iter()
                    .map(|(name, _)| name.to_owned()),
            );
        }
        let mut ours: BTreeSet<String> = Errno::ALL
            .iter()
            .map(|errno| errno.name().to_owned())
            .collect();
        const ALIASES: [(&str, Errno); 4] = [
            ("EWOULDBLOCK", Errno::EWOULDBLOCK),
            ("EDEADLOCK", Errno::EDEADLOCK),
            ("EFSBADCRC", Errno::EFSBADCRC),
            ("EFSCORRUPTED", Errno::EFSCORRUPTED),
        ];
        ours.extend(ALIASES.map(|(name, _)| name.to_owned()));
        assert_eq!(ours, names, "{personality:?}");

        let mut file = CheckFile::new(personality, &["asm/errno.h"]);
        for errno in Errno::ALL {
            file.value(errno.name(), errno as i64);
            assert_eq!(Errno::from_raw(errno as u16), Some(errno));
        }
        for (name, errno) in ALIASES {
            file.value(name, errno as i64);
        }
        file.check();
    }
}

#[test]
fn shared_constants_match_both_headers() {
    for personality in Personality::ALL {
        let mut file = CheckFile::new(
            personality,
            &[
                "linux/types.h",
                "linux/auxvec.h",
                "asm/fcntl.h",
                "linux/fcntl.h",
                "linux/mman.h",
                "linux/sched.h",
                "asm/signal.h",
                "asm/termbits.h",
                "asm/ioctls.h",
                "asm/sigcontext.h",
                "linux/eventpoll.h",
                "linux/eventfd.h",
                "linux/timerfd.h",
                "linux/signalfd.h",
                "linux/inotify.h",
                "linux/fanotify.h",
                "linux/memfd.h",
                "linux/random.h",
                "asm/socket.h",
                "linux/sockios.h",
                "linux/landlock.h",
                "linux/fs.h",
                "linux/fiemap.h",
                "linux/ext4.h",
            ],
        );
        file.value("AT_FDCWD", AT_FDCWD.into());
        check_group(&mut file, personality, AtFlags::ALL, |v| v.0.into());
        check_group(&mut file, personality, ProtFlags::ALL, |v| v.0.into());
        check_group(&mut file, personality, MapFlags::ALL, |v| v.0.into());
        check_group(&mut file, personality, Madvise::ALL, |v| v.0.into());
        check_group(&mut file, personality, CloneFlags::ALL, |v| v.0 as i64);
        check_group(&mut file, personality, Signal::ALL, |v| v.0.into());
        check_group(&mut file, personality, SigactionFlags::ALL, |v| v.0 as i64);
        check_group(&mut file, personality, FcntlCmd::ALL, |v| v.0.into());
        check_group(&mut file, personality, LockType::ALL, |v| v.0.into());
        check_group(&mut file, personality, FlockOp::ALL, |v| v.0.into());
        check_group(&mut file, personality, Ioctl::ALL, |v| v.0.into());
        check_group(&mut file, personality, AuxType::ALL, |v| v.0 as i64);
        check_group(&mut file, personality, InputFlags::ALL, |v| v.0.into());
        check_group(&mut file, personality, OutputFlags::ALL, |v| v.0.into());
        check_group(&mut file, personality, ControlFlags::ALL, |v| v.0.into());
        check_group(&mut file, personality, LocalFlags::ALL, |v| v.0.into());
        check_group(&mut file, personality, ControlChar::ALL, |v| v.0 as i64);
        check_group(&mut file, personality, FlushQueue::ALL, |v| v.0.into());
        check_group(&mut file, personality, EpollFlags::ALL, |v| v.0.into());
        check_group(&mut file, personality, EpollCtl::ALL, |v| v.0.into());
        check_group(&mut file, personality, EventFlags::ALL, |v| v.0.into());
        check_group(&mut file, personality, WatchMask::ALL, |v| v.0.into());
        check_group(&mut file, personality, WatchFlags::ALL, |v| v.0.into());
        check_group(&mut file, personality, FanMask::ALL, |v| v.0 as i64);
        check_group(&mut file, personality, FanFlags::ALL, |v| v.0.into());
        check_group(&mut file, personality, FanMarkFlags::ALL, |v| v.0.into());
        check_group(&mut file, personality, FanInfo::ALL, |v| v.0.into());
        check_group(&mut file, personality, MemfdFlags::ALL, |v| v.0.into());
        check_group(&mut file, personality, Seals::ALL, |v| v.0.into());
        check_group(&mut file, personality, SocketOption::ALL, |v| v.0.into());
        check_group(&mut file, personality, LandlockFs::ALL, |v| v.0 as i64);
        check_group(&mut file, personality, LandlockNet::ALL, |v| v.0 as i64);
        check_group(&mut file, personality, LandlockScope::ALL, |v| v.0 as i64);
        check_group(&mut file, personality, LandlockCreate::ALL, |v| v.0.into());
        check_group(&mut file, personality, LandlockRestrict::ALL, |v| {
            v.0.into()
        });
        check_group(&mut file, personality, LandlockRule::ALL, |v| v.0.into());
        file.value("MINSIGSTKSZ", personality.min_sigstksz() as i64);
        file.value("SIGSTKSZ", personality.sigstksz() as i64);
        match personality {
            Personality::LinuxX86_64 => {
                file.value("FP_XSTATE_MAGIC1", x86_64::FP_XSTATE_MAGIC1.into());
                file.value("FP_XSTATE_MAGIC2", x86_64::FP_XSTATE_MAGIC2.into());
            }
            Personality::LinuxAarch64 => {
                file.value("FPSIMD_MAGIC", aarch64::FPSIMD_MAGIC.into());
                file.value("ESR_MAGIC", aarch64::ESR_MAGIC.into());
            }
        }
        file.check();
    }
}

#[test]
fn tracing_constants_match_both_headers() {
    for personality in Personality::ALL {
        let includes = [
            "linux/types.h",
            "linux/ioctl.h",
            "linux/ptrace.h",
            "linux/elf.h",
            "linux/seccomp.h",
        ];
        let mut file = CheckFile::new(personality, &includes);
        check_group(&mut file, personality, TraceRequest::ALL, |v| v.0 as i64);
        check_group(&mut file, personality, TraceOptions::ALL, |v| v.0.into());
        check_group(&mut file, personality, TraceEvent::ALL, |v| v.0.into());
        check_group(&mut file, personality, SyscallInfoOp::ALL, |v| v.0.into());
        check_group(&mut file, personality, NoteType::ALL, |v| v.0.into());
        check_group(&mut file, personality, SeccompOperation::ALL, |v| {
            v.0.into()
        });
        check_group(&mut file, personality, FilterFlags::ALL, |v| v.0 as i64);
        check_group(&mut file, personality, NotifyIoctl::ALL, |v| v.0.into());
        for (name, value) in [
            ("PTRACE_PEEKSIGINFO_SHARED", PTRACE_PEEKSIGINFO_SHARED),
            (
                "SECCOMP_USER_NOTIF_FLAG_CONTINUE",
                SECCOMP_USER_NOTIF_FLAG_CONTINUE,
            ),
            (
                "SECCOMP_USER_NOTIF_FD_SYNC_WAKE_UP",
                SECCOMP_USER_NOTIF_FD_SYNC_WAKE_UP as u32,
            ),
            ("SECCOMP_ADDFD_FLAG_SETFD", SECCOMP_ADDFD_FLAG_SETFD),
            ("SECCOMP_ADDFD_FLAG_SEND", SECCOMP_ADDFD_FLAG_SEND),
        ] {
            file.value(name, value.into());
        }
        if personality == Personality::LinuxX86_64 {
            file.value("PTRACE_GETREGS", x86_64::PTRACE_GETREGS as i64);
            file.value("PTRACE_SETREGS", x86_64::PTRACE_SETREGS as i64);
            file.value("PTRACE_GETFPREGS", x86_64::PTRACE_GETFPREGS as i64);
            file.value("PTRACE_SETFPREGS", x86_64::PTRACE_SETFPREGS as i64);
            file.value("PTRACE_OLDSETOPTIONS", x86_64::PTRACE_OLDSETOPTIONS as i64);
            file.value("PTRACE_ARCH_PRCTL", x86_64::PTRACE_ARCH_PRCTL as i64);
        }
        file.check();
    }
}

#[test]
fn landlock_masks_filesystem_rights_by_abi() {
    use LandlockFs as Fs;
    let v1 = Fs::v3_mask(1);
    let refer = Fs::LANDLOCK_ACCESS_FS_REFER;
    let truncate = Fs::LANDLOCK_ACCESS_FS_TRUNCATE;
    assert_eq!(Fs::v3_mask(0), Fs::empty());
    assert!(v1.contains(Fs::LANDLOCK_ACCESS_FS_READ_FILE | Fs::LANDLOCK_ACCESS_FS_MAKE_SYM));
    assert!(!v1.intersects(refer | truncate));
    assert_eq!(Fs::v3_mask(2), v1 | refer);
    assert_eq!(Fs::v3_mask(3), v1 | refer | truncate);
    assert_eq!(Fs::v3_mask(8), Fs::v3_mask(3));
    assert!(!Fs::v3_mask(8).intersects(Fs::LANDLOCK_ACCESS_FS_IOCTL_DEV));
}
