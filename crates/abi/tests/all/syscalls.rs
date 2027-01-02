use crate::common;

use abi::{
    i386_number, syscall_return, AtFlags, CloneFlags, Errno, OpenFlags, Personality, Signal,
    Syscall, Sysno, AT_FDCWD, EM_AARCH64, EM_X86_64,
};
use common::{defines, read_header, CheckFile};

const X86_64: Personality = Personality::LinuxX86_64;
const AARCH64: Personality = Personality::LinuxAarch64;
const FDCWD: u64 = AT_FDCWD as i64 as u64;

fn header_table(personality: Personality) -> Vec<(String, u32)> {
    let text = read_header(personality, "asm/unistd_64.h");
    let table: Vec<(String, u32)> = defines(&text, |name| name.starts_with("__NR_"))
        .into_iter()
        .map(|(name, value)| (name["__NR_".len()..].to_owned(), value.parse().unwrap()))
        .collect();
    assert!(table.len() > 300, "{personality:?} table looks truncated");
    table
}

#[test]
fn every_header_number_decodes_and_encodes_back() {
    for personality in Personality::ALL {
        let table = header_table(personality);
        for (name, nr) in &table {
            let sysno = personality
                .sysno(*nr)
                .unwrap_or_else(|| panic!("{personality:?} does not decode {name} ({nr})"));
            assert_eq!(sysno.name(), name, "{personality:?} {nr}");
            assert_eq!(personality.syscall_number(sysno), Some(*nr), "{name}");
        }
        for nr in 0..1024 {
            let defined = table.iter().any(|(_, number)| *number == nr);
            assert_eq!(
                personality.sysno(nr).is_some(),
                defined,
                "{personality:?} {nr}"
            );
        }
    }
}

#[test]
fn every_sysno_belongs_to_a_personality() {
    for sysno in Sysno::ALL {
        assert!(
            Personality::ALL
                .iter()
                .any(|personality| personality.syscall_number(sysno).is_some()),
            "{sysno:?}"
        );
    }
}

fn decode(personality: Personality, sysno: Sysno, args: [u64; 6]) -> Result<Syscall, Errno> {
    let nr = personality
        .syscall_number(sysno)
        .expect("personality lacks the call");
    personality.decode_syscall(nr.into(), args)
}

#[test]
fn legacy_x86_64_calls_fold_into_their_modern_form() {
    let nofollow = u64::from(AtFlags::AT_SYMLINK_NOFOLLOW.0);
    let removedir = u64::from(AtFlags::AT_REMOVEDIR.0);
    let creat_flags = u64::from((OpenFlags::O_CREAT | OpenFlags::O_WRONLY | OpenFlags::O_TRUNC).0);
    let sigchld = u64::from(Signal::SIGCHLD.0);
    let vfork_flags = (CloneFlags::CLONE_VM | CloneFlags::CLONE_VFORK).0 | sigchld;
    let raw = [11, 22, 33, 44, 55, 66];

    let cases: [(Sysno, Sysno, [u64; 6]); 25] = [
        (Sysno::open, Sysno::openat, [FDCWD, 11, 22, 33, 0, 0]),
        (
            Sysno::creat,
            Sysno::openat,
            [FDCWD, 11, creat_flags, 22, 0, 0],
        ),
        (Sysno::stat, Sysno::newfstatat, [FDCWD, 11, 22, 0, 0, 0]),
        (
            Sysno::lstat,
            Sysno::newfstatat,
            [FDCWD, 11, 22, nofollow, 0, 0],
        ),
        (Sysno::access, Sysno::faccessat, [FDCWD, 11, 22, 0, 0, 0]),
        (Sysno::mkdir, Sysno::mkdirat, [FDCWD, 11, 22, 0, 0, 0]),
        (Sysno::mknod, Sysno::mknodat, [FDCWD, 11, 22, 33, 0, 0]),
        (
            Sysno::rmdir,
            Sysno::unlinkat,
            [FDCWD, 11, removedir, 0, 0, 0],
        ),
        (Sysno::unlink, Sysno::unlinkat, [FDCWD, 11, 0, 0, 0, 0]),
        (Sysno::link, Sysno::linkat, [FDCWD, 11, FDCWD, 22, 0, 0]),
        (Sysno::symlink, Sysno::symlinkat, [11, FDCWD, 22, 0, 0, 0]),
        (
            Sysno::readlink,
            Sysno::readlinkat,
            [FDCWD, 11, 22, 33, 0, 0],
        ),
        (Sysno::chmod, Sysno::fchmodat, [FDCWD, 11, 22, 0, 0, 0]),
        (Sysno::chown, Sysno::fchownat, [FDCWD, 11, 22, 33, 0, 0]),
        (
            Sysno::lchown,
            Sysno::fchownat,
            [FDCWD, 11, 22, 33, nofollow, 0],
        ),
        (Sysno::rename, Sysno::renameat, [FDCWD, 11, FDCWD, 22, 0, 0]),
        (Sysno::pipe, Sysno::pipe2, [11, 0, 0, 0, 0, 0]),
        (Sysno::fork, Sysno::clone, [sigchld, 0, 0, 0, 0, 0]),
        (Sysno::vfork, Sysno::clone, [vfork_flags, 0, 0, 0, 0, 0]),
        (Sysno::getpgrp, Sysno::getpgid, [0; 6]),
        (Sysno::epoll_create, Sysno::epoll_create1, [0; 6]),
        (Sysno::inotify_init, Sysno::inotify_init1, [0; 6]),
        (Sysno::eventfd, Sysno::eventfd2, [11, 0, 0, 0, 0, 0]),
        (Sysno::signalfd, Sysno::signalfd4, [11, 22, 33, 0, 0, 0]),
        (Sysno::dup2, Sysno::dup2, raw),
    ];
    for (legacy, sysno, args) in cases {
        assert_eq!(
            decode(X86_64, legacy, raw),
            Ok(Syscall { sysno, args }),
            "{legacy:?}"
        );
        if legacy != sysno {
            assert_eq!(AARCH64.syscall_number(legacy), None, "{legacy:?}");
        }
    }
}

#[test]
fn calls_with_different_semantics_stay_distinct() {
    let distinct = [
        Sysno::dup2,
        Sysno::poll,
        Sysno::select,
        Sysno::getdents,
        Sysno::time,
        Sysno::alarm,
        Sysno::pause,
        Sysno::utime,
        Sysno::utimes,
    ];
    let raw = [1, 2, 3, 4, 5, 6];
    for sysno in distinct {
        assert_eq!(decode(X86_64, sysno, raw), Ok(Syscall { sysno, args: raw }));
    }
}

#[test]
fn epoll_create_rejects_a_nonpositive_size() {
    for size in [0, (-1i64) as u64, 0x8000_0000] {
        let args = [size, 0, 0, 0, 0, 0];
        assert_eq!(
            decode(X86_64, Sysno::epoll_create, args),
            Err(Errno::EINVAL)
        );
    }
}

#[test]
fn clone_arguments_take_one_order() {
    let (flags, stack, parent_tid, child_tid, tls) = (0x11, 0x22, 0x33, 0x44, 0x55);
    let canonical = Syscall {
        sysno: Sysno::clone,
        args: [flags, stack, parent_tid, child_tid, tls, 0],
    };
    let x86_64 = [flags, stack, parent_tid, child_tid, tls, 0];
    let aarch64 = [flags, stack, parent_tid, tls, child_tid, 0];
    assert_eq!(decode(X86_64, Sysno::clone, x86_64), Ok(canonical));
    assert_eq!(decode(AARCH64, Sysno::clone, aarch64), Ok(canonical));
}

#[test]
fn modern_calls_pass_through() {
    let raw = [1, 2, 3, 4, 5, 6];
    for personality in Personality::ALL {
        for sysno in [Sysno::openat, Sysno::read, Sysno::mmap, Sysno::clone3] {
            assert_eq!(
                decode(personality, sysno, raw),
                Ok(Syscall { sysno, args: raw })
            );
        }
    }
}

#[test]
fn unknown_numbers_are_enosys() {
    for personality in Personality::ALL {
        assert_eq!(
            personality.decode_syscall(100_000, [0; 6]),
            Err(Errno::ENOSYS)
        );
        assert_eq!(
            personality.decode_syscall(u64::MAX, [0; 6]),
            Err(Errno::ENOSYS)
        );
    }
    assert_eq!(X86_64.decode_syscall(10_000, [0; 6]), Err(Errno::ENOSYS));
}

#[test]
fn only_the_low_32_bits_of_the_number_count() {
    let read = X86_64.syscall_number(Sysno::read).unwrap();
    let nr = (1 << 32) | u64::from(read);
    assert_eq!(
        X86_64.decode_syscall(nr, [0; 6]).unwrap().sysno,
        Sysno::read
    );
}

#[test]
fn errors_return_as_negated_errno() {
    assert_eq!(syscall_return(Ok(7)), 7);
    assert_eq!(syscall_return(Err(Errno::ENOENT)), (-2i64) as u64);
    assert_eq!(syscall_return(Err(Errno::EHWPOISON)), (-133i64) as u64);
}

#[test]
fn elf_machines_map_to_personalities() {
    for personality in Personality::ALL {
        assert_eq!(
            Personality::from_elf_machine(personality.elf_machine()),
            Some(personality)
        );
        let mut file = CheckFile::new(personality, &["linux/elf-em.h"]);
        file.value("EM_X86_64", EM_X86_64.into());
        file.value("EM_AARCH64", EM_AARCH64.into());
        file.check();
    }
    assert_eq!(Personality::from_elf_machine(3), None);
}

#[test]
fn i386_numbers_are_the_headers() {
    let text = read_header(X86_64, "asm/unistd_32.h");
    let table = defines(&text, |name| name.starts_with("__NR_"));
    assert!(table.len() > 400, "the table looks truncated");
    for (name, value) in table {
        let name = &name["__NR_".len()..];
        assert_eq!(i386_number(name), value.parse().ok(), "{name}");
    }
    assert_eq!(i386_number("nonsense"), None);
}
