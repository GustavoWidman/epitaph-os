//! The calls that change ids, as tables of who may go where.

use abi::Errno;
use cred::{CapSet, Capability, Cred, Securebits, UserNs};

/// Real, effective, saved and filesystem user ids.
type Ids = [u32; 4];

fn with_uids([uid, euid, suid, fsuid]: Ids) -> Cred {
    Cred {
        uid,
        euid,
        suid,
        fsuid,
        ..Cred::user(0, 100)
    }
}

fn uids(cred: &Cred) -> Ids {
    [cred.uid, cred.euid, cred.suid, cred.fsuid]
}

fn gids(cred: &Cred) -> Ids {
    [cred.gid, cred.egid, cred.sgid, cred.fsgid]
}

/// A process with the same ids in its groups and `CAP_SETGID` where it
/// would have `CAP_SETUID`.
fn with_gids([gid, egid, sgid, fsgid]: Ids, privileged: bool) -> Cred {
    Cred {
        gid,
        egid,
        sgid,
        fsgid,
        effective: if privileged {
            CapSet::of(&[Capability::Setgid])
        } else {
            CapSet::EMPTY
        },
        ..Cred::user(1000, 0)
    }
}

const EPERM: cred::Result<Ids> = Err(Errno::EPERM);

#[test]
fn setuid_and_setgid() {
    let setuid = CapSet::of(&[Capability::Setuid]);
    for (privileged, from, to, expected) in [
        (true, [1, 2, 3, 2], 9, Ok([9, 9, 9, 9])),
        (false, [1, 2, 3, 2], 1, Ok([1, 1, 3, 1])),
        (false, [1, 2, 3, 2], 3, Ok([1, 3, 3, 3])),
        // The effective id itself is not enough.
        (false, [1, 2, 3, 2], 2, EPERM),
        (false, [1, 2, 3, 2], 9, EPERM),
        (true, [1, 2, 3, 2], u32::MAX, Err(Errno::EINVAL)),
    ] {
        let mut cred = with_uids(from);
        if privileged {
            cred.effective = setuid;
        }
        assert_eq!(
            cred.setuid(to).map(|()| uids(&cred)),
            expected,
            "{from:?} to {to}"
        );
        let mut cred = with_gids(from, privileged);
        assert_eq!(
            cred.setgid(to).map(|()| gids(&cred)),
            expected,
            "{from:?} to {to}"
        );
    }
}

#[test]
fn setreuid_and_setregid() {
    let setuid = CapSet::of(&[Capability::Setuid]);
    for (privileged, from, real, effective, expected) in [
        (false, [1, 2, 3, 2], None, None, Ok([1, 2, 3, 2])),
        // Swapping the two, which saves the new effective id.
        (false, [1, 2, 3, 2], Some(2), Some(1), Ok([2, 1, 1, 1])),
        (false, [1, 2, 3, 2], None, Some(3), Ok([1, 3, 3, 3])),
        // Back to the real id leaves the saved one.
        (false, [1, 2, 3, 2], None, Some(1), Ok([1, 1, 3, 1])),
        // The real id may not take the saved one.
        (false, [1, 2, 3, 2], Some(3), None, EPERM),
        (false, [1, 2, 3, 2], Some(9), None, EPERM),
        (false, [1, 2, 3, 2], None, Some(9), EPERM),
        (true, [1, 2, 3, 2], Some(8), Some(9), Ok([8, 9, 9, 9])),
        (true, [1, 2, 3, 2], Some(8), None, Ok([8, 2, 2, 2])),
    ] {
        let mut cred = with_uids(from);
        if privileged {
            cred.effective = setuid;
        }
        let case = format!("{from:?} to {real:?} {effective:?}");
        let result = cred.setreuid(real, effective).map(|()| uids(&cred));
        assert_eq!(result, expected, "{case}");
        let mut cred = with_gids(from, privileged);
        let result = cred.setregid(real, effective).map(|()| gids(&cred));
        assert_eq!(result, expected, "{case}");
    }
}

#[test]
fn setresuid_and_setresgid() {
    let setuid = CapSet::of(&[Capability::Setuid]);
    for (privileged, from, to, expected) in [
        (
            false,
            [1, 2, 3, 2],
            [Some(3), Some(1), Some(2)],
            Ok([3, 1, 2, 1]),
        ),
        (false, [1, 2, 3, 2], [None, None, Some(1)], Ok([1, 2, 1, 2])),
        (false, [1, 2, 3, 2], [None, None, Some(9)], EPERM),
        (false, [1, 2, 3, 2], [Some(1), Some(9), None], EPERM),
        (
            true,
            [1, 2, 3, 2],
            [Some(7), Some(8), Some(9)],
            Ok([7, 8, 9, 8]),
        ),
        // Even a call that names no id brings the filesystem id back.
        (false, [1, 2, 3, 1], [None, None, None], Ok([1, 2, 3, 2])),
    ] {
        let mut cred = with_uids(from);
        if privileged {
            cred.effective = setuid;
        }
        let case = format!("{from:?} to {to:?}");
        assert_eq!(cred.setresuid(to).map(|()| uids(&cred)), expected, "{case}");
        let mut cred = with_gids(from, privileged);
        assert_eq!(cred.setresgid(to).map(|()| gids(&cred)), expected, "{case}");
    }
}

#[test]
fn filesystem_ids_go_to_own_ids_only() {
    let mut cred = with_uids([1, 2, 3, 2]);
    for (to, old, now) in [(1, 2, 1), (3, 1, 3), (9, 3, 3), (u32::MAX, 3, 3)] {
        assert_eq!(cred.setfsuid(to), old);
        assert_eq!(cred.fsuid, now);
    }
    let mut cred = with_gids([1, 2, 3, 2], false);
    for (to, old, now) in [(1, 2, 1), (3, 1, 3), (9, 3, 3), (u32::MAX, 3, 3)] {
        assert_eq!(cred.setfsgid(to), old);
        assert_eq!(cred.fsgid, now);
    }
    let mut root = Cred::root();
    assert_eq!(root.setfsuid(9), 0);
    assert_eq!(root.fsuid, 9);
    assert_eq!(root.setfsuid(u32::MAX), 9);
    assert_eq!(root.fsuid, 9);
}

#[test]
fn filesystem_user_moves_the_filesystem_capabilities() {
    let mut cred = Cred::root();
    cred.setfsuid(1000);
    assert!(!cred.capable(Capability::DacOverride));
    assert!(!cred.capable(Capability::Chown));
    assert!(cred.capable(Capability::Setuid));
    assert_eq!(cred.permitted, CapSet::FULL);
    cred.setfsuid(0);
    assert_eq!(cred.effective, CapSet::FULL);
}

#[test]
fn groups_are_sorted_and_need_setgid() {
    let mut cred = Cred::root();
    cred.setgroups(vec![30, 10, 20]).unwrap();
    assert_eq!(*cred.groups, [10, 20, 30]);
    assert!(cred.in_group(20) && cred.in_group(0) && !cred.in_group(15));
    assert_eq!(cred.setgroups(vec![1; 65537]), Err(Errno::EINVAL));
    assert_eq!(cred.setgroups(vec![u32::MAX]), Err(Errno::EINVAL));
    let mut user = Cred::user(1000, 1000);
    assert_eq!(user.setgroups(vec![]), Err(Errno::EPERM));
}

#[test]
fn leaving_root_empties_the_sets() {
    let mut cred = Cred::root();
    cred.setuid(1000).unwrap();
    assert_eq!(cred.permitted, CapSet::EMPTY);
    assert_eq!(cred.effective, CapSet::EMPTY);
    assert_eq!(cred.bounding, CapSet::FULL);
    assert_eq!(cred.setuid(0), Err(Errno::EPERM));
}

#[test]
fn effective_id_away_and_back() {
    let mut cred = Cred::root();
    cred.setresuid([None, Some(1000), None]).unwrap();
    assert_eq!(cred.permitted, CapSet::FULL);
    assert_eq!(cred.effective, CapSet::EMPTY);
    cred.setresuid([None, Some(0), None]).unwrap();
    assert_eq!(cred.effective, CapSet::FULL);
}

#[test]
fn keepcaps_keeps_only_the_permitted_set() {
    let mut cred = Cred::root();
    cred.inheritable = CapSet::FULL;
    cred.ambient = CapSet::of(&[Capability::NetRaw]);
    cred.set_keepcaps(true).unwrap();
    cred.setuid(1000).unwrap();
    assert_eq!(cred.permitted, CapSet::FULL);
    assert_eq!(cred.effective, CapSet::EMPTY);
    assert_eq!(cred.ambient, CapSet::EMPTY);
}

#[test]
fn no_setuid_fixup_leaves_the_sets_alone() {
    let mut cred = Cred::root();
    cred.set_securebits(Securebits::NO_SETUID_FIXUP.bits().into())
        .unwrap();
    cred.setuid(1000).unwrap();
    assert_eq!(cred.effective, CapSet::FULL);
    cred.setfsuid(0);
    cred.setfsuid(1000);
    assert_eq!(cred.effective, CapSet::FULL);
}

#[test]
fn access_checks_with_the_real_user() {
    let mut setuid_root = Cred::user(1000, 1000);
    setuid_root.euid = 0;
    setuid_root.fsuid = 0;
    setuid_root.permitted = CapSet::FULL;
    setuid_root.effective = CapSet::FULL;
    let real = setuid_root.for_access();
    assert_eq!((real.fsuid, real.effective), (1000, CapSet::EMPTY));

    let mut root_as_user = Cred::root();
    root_as_user.setresuid([None, Some(1000), None]).unwrap();
    assert!(root_as_user.for_access().capable(Capability::DacOverride));
}

#[test]
fn access_borrows_only_unchanged_credentials() {
    use std::borrow::Cow;

    for mut cred in [Cred::root(), Cred::user(1000, 1001)] {
        assert!(matches!(cred.for_access(), Cow::Borrowed(_)));
        cred.fsgid = 2000;
        assert_eq!(cred.for_access().fsgid, cred.gid);
        assert_eq!(cred.fsgid, 2000);
        cred.fsgid = cred.gid;
        let expected = cred.effective;
        cred.effective = if cred.uid == 0 {
            CapSet::EMPTY
        } else {
            CapSet::FULL
        };
        assert_eq!(cred.for_access().effective, expected);
    }
    let mut cred = Cred::root();
    cred.set_securebits(Securebits::NO_SETUID_FIXUP.bits().into())
        .unwrap();
    cred.setuid(1000).unwrap();
    assert_eq!(cred.for_access().effective, CapSet::FULL);
    assert!(matches!(cred.for_access(), Cow::Borrowed(_)));
}

#[test]
fn who_may_act_on_whom() {
    let (alice, bob) = (Cred::user(1000, 1000), Cred::user(1001, 1001));
    let root = Cred::root();
    assert!(alice.may_signal(&alice) && !alice.may_signal(&bob) && root.may_signal(&bob));
    assert!(alice.may_limit(&alice) && !alice.may_limit(&bob) && root.may_limit(&bob));
    assert!(alice.may_schedule(&alice) && !alice.may_schedule(&root));
    let mut able = alice.clone();
    able.permitted = CapSet::of(&[Capability::Chown]);
    assert!(alice.may_schedule(&able) && alice.is_outranked_by(&able));
    assert!(!able.is_outranked_by(&able) && !able.is_outranked_by(&alice));
    assert!(!root.is_outranked_by(&able));
    assert!(alice.may_inspect(&alice, None) && !alice.may_inspect(&bob, None));
    assert!(
        !alice.may_inspect(&alice, Some(&UserNs::INITIAL))
            && root.may_inspect(&alice, Some(&UserNs::INITIAL))
    );

    // A set-user-ID program alice runs: she may signal it, since it is
    // hers, but neither look into it nor limit it.
    let mut setuid = alice.clone();
    setuid.euid = 1001;
    setuid.suid = 1001;
    assert!(alice.may_signal(&setuid));
    assert!(!alice.may_inspect(&setuid, None) && !alice.may_limit(&setuid));
    // Bob may not signal it either, though it acts as him.
    assert!(bob.may_signal(&setuid), "the saved id is his");
    setuid.suid = 1000;
    assert!(!bob.may_signal(&setuid));

    // One that holds capabilities its user lacks stays closed to them.
    let mut capable = alice.clone();
    capable.permitted = CapSet::of(&[Capability::NetRaw]);
    assert!(!alice.may_inspect(&capable, None));
}

#[test]
fn who_may_trace_whom() {
    let (alice, bob) = (Cred::user(1000, 1000), Cred::user(1001, 1001));
    let root = Cred::root();
    assert!(alice.may_trace(&alice, None) && !alice.may_trace(&bob, None));
    assert!(
        !alice.may_trace(&alice, Some(&UserNs::INITIAL))
            && root.may_trace(&alice, Some(&UserNs::INITIAL))
    );

    // It goes by who the caller is, not by whom it acts as.
    let mut acting = alice.clone();
    acting.euid = 1001;
    acting.fsuid = 1001;
    assert!(!acting.may_trace(&bob, None) && acting.may_trace(&alice, None));
    assert!(!alice.may_trace(&acting, None));

    // And by what it could have in effect.
    let mut capable = alice.clone();
    capable.permitted = CapSet::of(&[Capability::NetRaw]);
    assert!(!alice.may_trace(&capable, None) && capable.may_trace(&capable, None));
    assert!(capable.effective.is_empty() && capable.may_trace(&alice, None));
}
