//! The capability sets: what `capset`, `prctl` and `execve` may do to them.

use abi::Errno;
use cred::{Ambient, CapSet, Capability, Cred, ExecFile, FileCaps, Securebits};

const NET_RAW: CapSet = CapSet::of(&[Capability::NetRaw]);
const NET_BIND: CapSet = CapSet::of(&[Capability::NetBindService]);
const CHOWN: CapSet = CapSet::of(&[Capability::Chown]);

fn alice() -> Cred {
    Cred::user(1000, 1000)
}

fn file_caps(permitted: CapSet, inheritable: CapSet, effective: bool) -> ExecFile {
    ExecFile {
        caps: Some(FileCaps {
            permitted,
            inheritable,
            effective,
            root: 0,
        }),
        ..ExecFile::default()
    }
}

#[test]
fn capset_only_gives_away() {
    let mut cred = alice();
    cred.permitted = NET_RAW | CHOWN;
    cred.capset(NET_RAW, CapSet::EMPTY, NET_RAW | CHOWN)
        .unwrap();
    assert_eq!(cred.effective, NET_RAW);
    // Effective past permitted, and permitted past what it was.
    assert_eq!(
        cred.capset(NET_BIND, CapSet::EMPTY, NET_RAW),
        Err(Errno::EPERM)
    );
    assert_eq!(
        cred.capset(CapSet::EMPTY, CapSet::EMPTY, CapSet::FULL),
        Err(Errno::EPERM)
    );
    // What is permitted may become inheritable, nothing else.
    cred.capset(CapSet::EMPTY, CHOWN, NET_RAW | CHOWN).unwrap();
    assert_eq!(
        cred.capset(CapSet::EMPTY, NET_BIND, CHOWN),
        Err(Errno::EPERM)
    );
    // Dropped is gone.
    cred.capset(CapSet::EMPTY, CapSet::EMPTY, CapSet::EMPTY)
        .unwrap();
    assert_eq!(
        cred.capset(CapSet::EMPTY, CapSet::EMPTY, CHOWN),
        Err(Errno::EPERM)
    );
}

#[test]
fn setpcap_adds_bounding_capabilities_to_the_inheritable_set() {
    let mut cred = alice();
    cred.permitted = CapSet::of(&[Capability::Setpcap]);
    cred.effective = cred.permitted;
    let sets = cred.permitted;
    cred.capset(sets, NET_RAW, sets).unwrap();
    cred.drop_bounding(Capability::NetBindService as u64)
        .unwrap();
    assert_eq!(
        cred.capset(sets, NET_RAW | NET_BIND, sets),
        Err(Errno::EPERM)
    );
}

#[test]
fn bounding_set_only_shrinks_with_setpcap() {
    let mut root = Cred::root();
    root.drop_bounding(Capability::NetRaw as u64).unwrap();
    assert!(!root.bounding.has(Capability::NetRaw));
    assert_eq!(root.drop_bounding(41), Err(Errno::EINVAL));
    assert_eq!(alice().drop_bounding(0), Err(Errno::EPERM));
    // Root's programs do not get back what the set lost.
    let run = root.exec(&ExecFile::default()).unwrap();
    assert!(!run.cred.permitted.has(Capability::NetRaw));
    assert!(run.cred.permitted.has(Capability::Chown));
}

#[test]
fn ambient_needs_permitted_and_inheritable() {
    let mut cred = alice();
    cred.permitted = NET_RAW;
    assert_eq!(
        cred.change_ambient(Ambient::Raise(NET_RAW)),
        Err(Errno::EPERM)
    );
    cred.inheritable = NET_RAW;
    cred.change_ambient(Ambient::Raise(NET_RAW)).unwrap();
    // It leaves with either.
    let mut dropped = cred.clone();
    dropped
        .capset(CapSet::EMPTY, CapSet::EMPTY, NET_RAW)
        .unwrap();
    assert_eq!(dropped.ambient, CapSet::EMPTY);

    // A plain program keeps it, permitted and effective.
    let run = cred.exec(&ExecFile::default()).unwrap();
    assert_eq!(run.cred.permitted, NET_RAW);
    assert_eq!(run.cred.effective, NET_RAW);
    assert_eq!(run.cred.ambient, NET_RAW);
    assert!(!run.secure);

    // One with privileges of its own does not.
    let run = cred.exec(&file_caps(CHOWN, CapSet::EMPTY, true)).unwrap();
    assert_eq!(run.cred.permitted, CHOWN);
    assert_eq!(run.cred.ambient, CapSet::EMPTY);
    assert!(run.secure);

    cred.change_ambient(Ambient::Lower(NET_RAW)).unwrap();
    assert_eq!(cred.ambient, CapSet::EMPTY);
}

#[test]
fn locked_securebits_stay() {
    let mut root = Cred::root();
    let (noroot, locked) = (u64::from(Securebits::NOROOT.bits()), 0b11);
    root.set_securebits(noroot).unwrap();
    root.set_securebits(0).unwrap();
    root.set_securebits(locked).unwrap();
    for bits in [0, 0b01, 0b10, locked | 1 << 12, u64::MAX] {
        assert_eq!(root.set_securebits(bits), Err(Errno::EPERM), "{bits:#x}");
    }
    assert_eq!(root.securebits.bits(), 0b11);
    // With KEEP_CAPS locked, `PR_SET_KEEPCAPS` fails too.
    root.set_securebits(locked | 0b10_0000).unwrap();
    assert_eq!(root.set_keepcaps(true), Err(Errno::EPERM));

    // Without CAP_SETPCAP only the flags interpreters read may change.
    let mut user = alice();
    assert_eq!(user.set_securebits(0), Err(Errno::EPERM));
    assert_eq!(user.set_securebits(noroot), Err(Errno::EPERM));
    user.set_securebits(1 << 8).unwrap();
}

#[test]
fn exec_of_a_plain_file() {
    let mut keeps = Cred::root();
    keeps.set_keepcaps(true).unwrap();
    keeps.setuid(1000).unwrap();
    let run = keeps.exec(&ExecFile::default()).unwrap();
    assert_eq!(run.cred.permitted, CapSet::EMPTY, "execve ends KEEPCAPS");
    assert!(!run.cred.securebits.has(Securebits::KEEP_CAPS));
    assert!(!run.secure);

    let run = Cred::root().exec(&ExecFile::default()).unwrap();
    assert_eq!(run.cred, Cred::root());
    assert!(!run.secure);

    // Root in its real id only is permitted everything, with nothing in
    // effect.
    let mut real_root = Cred::root();
    real_root.setresuid([None, Some(1000), Some(1000)]).unwrap();
    let run = real_root.exec(&ExecFile::default()).unwrap();
    assert_eq!(run.cred.permitted, CapSet::FULL);
    assert_eq!(run.cred.effective, CapSet::EMPTY);
    assert!(run.secure);
}

#[test]
fn exec_saves_the_effective_ids() {
    let mut cred = alice();
    cred.suid = 5;
    cred.sgid = 6;
    cred.fsuid = 5;
    let run = cred.exec(&ExecFile::default()).unwrap().cred;
    assert_eq!((run.suid, run.sgid, run.fsuid), (1000, 1000, 1000));
}

#[test]
fn set_id_files() {
    let setuid_root = ExecFile {
        setuid: Some(0),
        ..ExecFile::default()
    };
    let run = alice().exec(&setuid_root).unwrap();
    assert_eq!(
        [run.cred.uid, run.cred.euid, run.cred.suid, run.cred.fsuid],
        [1000, 0, 0, 0]
    );
    assert_eq!(run.cred.effective, CapSet::FULL);
    assert!(run.secure);

    let setgid = ExecFile {
        setgid: Some(50),
        ..ExecFile::default()
    };
    let run = alice().exec(&setgid).unwrap();
    assert_eq!(
        [run.cred.gid, run.cred.egid, run.cred.sgid, run.cred.fsgid],
        [1000, 50, 50, 50]
    );
    assert_eq!(run.cred.effective, CapSet::EMPTY);
    assert!(run.secure);

    // Root running another user's set-user-ID program loses its powers.
    let setuid_user = ExecFile {
        setuid: Some(1000),
        ..ExecFile::default()
    };
    let run = Cred::root().exec(&setuid_user).unwrap();
    assert_eq!(run.cred.euid, 1000);
    assert_eq!(run.cred.effective, CapSet::EMPTY);
    assert!(run.secure);
}

#[test]
fn no_new_privs_a_shared_filesystem_context_and_a_tracer_grant_nothing() {
    for file in [
        ExecFile {
            setuid: Some(0),
            setgid: Some(0),
            no_new_privs: true,
            ..ExecFile::default()
        },
        ExecFile {
            setuid: Some(0),
            setgid: Some(0),
            shared_fs: true,
            ..ExecFile::default()
        },
        ExecFile {
            setuid: Some(0),
            setgid: Some(0),
            traced: true,
            ..ExecFile::default()
        },
        ExecFile {
            no_new_privs: true,
            ..file_caps(NET_RAW, CapSet::EMPTY, false)
        },
    ] {
        let run = alice().exec(&file).unwrap();
        assert_eq!((run.cred.euid, run.cred.egid), (1000, 1000), "{file:?}");
        assert_eq!(run.cred.permitted, CapSet::EMPTY, "{file:?}");
        assert_eq!(run.gains, !file.no_new_privs || file.caps.is_some());
    }
    // Nor does root get back what it gave up.
    let mut root = Cred::root();
    root.capset(NET_RAW, CapSet::EMPTY, NET_RAW).unwrap();
    let run = root.exec(&ExecFile::default()).unwrap();
    assert_eq!((run.cred.permitted, run.gains), (CapSet::FULL, true));
    for (shared_fs, traced) in [(true, false), (false, true)] {
        let file = ExecFile {
            shared_fs,
            traced,
            ..ExecFile::default()
        };
        let run = root.exec(&file).unwrap();
        assert_eq!((run.cred.permitted, run.cred.euid), (NET_RAW, 0));
        assert!(!Cred::root().exec(&file).unwrap().gains);
    }
    // Ids a process already has are not new.
    let mut away = alice();
    away.euid = 1001;
    let run = away
        .exec(&ExecFile {
            no_new_privs: true,
            ..ExecFile::default()
        })
        .unwrap();
    assert_eq!(run.cred.euid, 1001);
}

#[test]
fn file_capabilities() {
    let run = alice()
        .exec(&file_caps(NET_RAW, CapSet::EMPTY, true))
        .unwrap();
    assert_eq!((run.cred.permitted, run.cred.effective), (NET_RAW, NET_RAW));
    assert!(run.secure);

    // Without the effective flag, they are the program's to raise.
    let run = alice()
        .exec(&file_caps(NET_RAW, CapSet::EMPTY, false))
        .unwrap();
    assert_eq!(
        (run.cred.permitted, run.cred.effective),
        (NET_RAW, CapSet::EMPTY)
    );

    // Inheritable ones take both sides.
    let run = alice()
        .exec(&file_caps(CapSet::EMPTY, NET_RAW, true))
        .unwrap();
    assert_eq!(run.cred.permitted, CapSet::EMPTY);
    let mut inherits = alice();
    inherits.inheritable = NET_RAW;
    let run = inherits
        .exec(&file_caps(CapSet::EMPTY, NET_RAW, true))
        .unwrap();
    assert_eq!(run.cred.effective, NET_RAW);

    // A program that needs what the bounding set denies does not start,
    // unless it looks at what it got.
    let mut bounded = alice();
    bounded.bounding = CapSet::FULL & !NET_RAW;
    assert_eq!(
        bounded.exec(&file_caps(NET_RAW, CapSet::EMPTY, true)),
        Err(Errno::EPERM)
    );
    let run = bounded
        .exec(&file_caps(NET_RAW, CapSet::EMPTY, false))
        .unwrap();
    assert_eq!(run.cred.permitted, CapSet::EMPTY);

    // A set-user-ID root file with capabilities gets those alone.
    let mixed = ExecFile {
        setuid: Some(0),
        ..file_caps(NET_RAW, CapSet::EMPTY, true)
    };
    let run = alice().exec(&mixed).unwrap();
    assert_eq!((run.cred.euid, run.cred.permitted), (0, NET_RAW));
    assert_eq!(
        Cred::root().exec(&mixed).unwrap().cred.permitted,
        CapSet::FULL
    );
}

#[test]
fn noroot_makes_root_plain() {
    let mut root = Cred::root();
    root.set_securebits(Securebits::NOROOT.bits().into())
        .unwrap();
    let run = root.exec(&ExecFile::default()).unwrap();
    assert_eq!(run.cred.permitted, CapSet::EMPTY);
}

#[test]
fn file_capability_attributes() {
    let words = |words: &[u32]| -> Vec<u8> { words.iter().flat_map(|w| w.to_le_bytes()).collect() };
    let v2 = words(&[0x0200_0001, 1 << 13, 1 << 10, 1 << 8, 0]);
    assert_eq!(
        FileCaps::parse(&v2),
        Some(FileCaps {
            permitted: NET_RAW | CapSet::of(&[Capability::CheckpointRestore]),
            inheritable: NET_BIND,
            effective: true,
            root: 0,
        })
    );
    assert!(FileCaps::is_settable(&v2));
    let v1 = words(&[0x0100_0000, 1 << 13, 0]);
    assert_eq!(FileCaps::parse(&v1).unwrap().permitted, NET_RAW);
    assert!(!FileCaps::is_settable(&v1));
    let v3 = words(&[0x0300_0000, 1 << 13, 0, 0, 0, 0]);
    assert_eq!(FileCaps::parse(&v3).unwrap().permitted, NET_RAW);
    let other_root = words(&[0x0300_0000, 1 << 13, 0, 0, 0, 1000]);
    assert_eq!(FileCaps::parse(&other_root).unwrap().root, 1000);
    for bad in [
        words(&[0x0200_0000, 1 << 13, 0, 0]),
        words(&[0x0400_0000, 1 << 13, 0, 0, 0]),
        words(&[0x0200_0000, 1 << 13, 0, 0, 0, 0]),
        words(&[0x0300_0000, 1 << 13, 0, 0, 0, 0, 0]),
        vec![1, 2],
        vec![],
    ] {
        assert_eq!(FileCaps::parse(&bad), None, "{bad:?}");
        let error = match bad.len() {
            ..=24 => Errno::EINVAL,
            _ => Errno::ERANGE,
        };
        assert_eq!(FileCaps::of_program(&bad), Err(error), "{bad:?}");
    }
    for good in [&v1, &v2, &v3, &other_root] {
        assert_eq!(FileCaps::of_program(good).ok(), FileCaps::parse(good));
    }
}
