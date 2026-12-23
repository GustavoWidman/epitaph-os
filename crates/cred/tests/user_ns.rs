//! User namespaces: the maps of ids, who may write them, and over what a
//! capability holds.

use abi::Errno;
use cred::{
    CapSet, Capability, Cred, ExecFile, Extent, FileCaps, IdKind, IdMap, NsKind, Securebits,
    UserNs, OVERFLOW_ID,
};

const ALICE: u32 = 1000;

fn alice() -> Cred {
    Cred::user(ALICE, ALICE)
}

/// Alice as the first member of a namespace she made, which maps nothing.
fn unmapped() -> Cred {
    alice().enter_new_user_ns(1).unwrap()
}

/// The same once root mapped ids 0 to 9 to 1000 to 1009.
fn inside() -> Cred {
    let cred = unmapped();
    let root = Cred::root();
    for kind in [IdKind::User, IdKind::Group] {
        cred.user_ns
            .set_map(kind, b"0 1000 10\n", &root, &root)
            .unwrap();
    }
    cred
}

#[test]
fn maps_are_parsed_as_linux_parses_them() {
    let map = IdMap::parse(b"         0       1000          1\n 1 100000 65536\n").unwrap();
    let extent = |inside, outside, count| Extent {
        inside,
        outside,
        count,
    };
    assert_eq!(
        map.extents(),
        [extent(0, 1000, 1), extent(1, 100_000, 65536)]
    );
    assert!(IdMap::parse(b"0 0 4294967295").is_ok());
    for wrong in [
        &b""[..],
        b"\n",
        b"0 0",
        b"0 0 1 1",
        b"0 0 0",
        b"a 0 1",
        b"0 -1 1",
        b"4294967295 0 1",
        b"1 1 4294967295",
        b"0 0 1\n\n",
        b"0 0 10\n5 100 1",
        b"0 0 10\n100 9 1",
    ] {
        let text = String::from_utf8_lossy(wrong);
        assert_eq!(IdMap::parse(wrong), Err(Errno::EINVAL), "{text:?}");
    }
    let lines = |count: u32| -> Vec<u8> {
        let lines = (0..count).map(|id| format!("{id} {id} 1\n"));
        lines.collect::<String>().into_bytes()
    };
    assert!(IdMap::parse(&lines(340)).is_ok());
    assert_eq!(IdMap::parse(&lines(341)), Err(Errno::EINVAL));
}

#[test]
fn ids_translate_both_ways() {
    let ns = UserNs::INITIAL;
    assert_eq!((ns.global_uid(7), ns.local_uid(7)), (Some(7), Some(7)));
    assert_eq!(ns.global_uid(u32::MAX), None);

    let ns = unmapped().user_ns;
    assert_eq!(ns.global_uid(0), None);
    assert_eq!(ns.shown_uid(ALICE), OVERFLOW_ID);

    let ns = inside().user_ns;
    assert_eq!(ns.global_uid(0), Some(1000));
    assert_eq!(ns.global_gid(9), Some(1009));
    assert_eq!(ns.global_uid(10), None);
    assert_eq!(ns.shown_uid(1009), 9);
    assert_eq!(ns.shown_uid(1010), OVERFLOW_ID);
    assert_eq!(ns.shown_uid(0), OVERFLOW_ID);
}

#[test]
fn nested_maps_go_through_the_parent() {
    let outer = inside();
    let inner = outer.enter_new_user_ns(2).unwrap();
    let ns = &inner.user_ns;
    // The parent has no id 10.
    let beyond = ns.set_map(IdKind::User, b"0 5 6", &outer, &outer);
    assert_eq!(beyond, Err(Errno::EPERM));
    ns.set_map(IdKind::User, b"100 5 5", &outer, &outer)
        .unwrap();
    assert_eq!(ns.global_uid(100), Some(1005));
    assert_eq!(ns.global_uid(105), None);
    assert_eq!(ns.shown_uid(1009), 104);
    let shown = |reader: &UserNs| ns.shown_map(IdKind::User, reader)[0].outside;
    assert_eq!(shown(ns), 5);
    assert_eq!(shown(&outer.user_ns), 5);
    assert_eq!(shown(&UserNs::INITIAL), 1005);
    assert_eq!(shown(&unmapped().user_ns), u32::MAX);
}

#[test]
fn a_member_maps_only_itself() {
    let alice = alice();
    let cred = unmapped();
    let write = |kind, text: &[u8]| cred.user_ns.set_map(kind, text, &cred, &cred);
    for wrong in [&b"0 0 1"[..], b"0 1001 1", b"0 1000 2"] {
        assert_eq!(write(IdKind::User, wrong), Err(Errno::EPERM));
    }
    write(IdKind::User, b"0 1000 1").unwrap();
    assert_eq!(write(IdKind::User, b"0 1000 1"), Err(Errno::EPERM));
    // A group may have fewer rights than everyone, which leaving it would
    // take away.
    assert_eq!(write(IdKind::Group, b"0 1000 1"), Err(Errno::EPERM));
    cred.user_ns.set_allows_setgroups(false).unwrap();
    assert_eq!(cred.user_ns.set_allows_setgroups(true), Err(Errno::EPERM));
    write(IdKind::Group, b"0 1000 1").unwrap();

    // Its owner outside may do the same, and another user may not.
    let cred = unmapped();
    let bob = Cred::user(1001, 1001);
    let write = |by: &Cred| cred.user_ns.set_map(IdKind::User, b"0 1000 1", by, by);
    assert_eq!(write(&bob), Err(Errno::EPERM));
    assert_eq!(write(&alice), Ok(()));
}

#[test]
fn both_who_opened_a_map_and_who_writes_it_must_be_allowed() {
    let root = Cred::root();
    let ns = unmapped().user_ns;
    let write = |opener: &Cred, writer: &Cred| ns.set_map(IdKind::User, b"0 0 10", opener, writer);
    assert_eq!(write(&alice(), &root), Err(Errno::EPERM));
    assert_eq!(write(&root, &alice()), Err(Errno::EPERM));
    let stranger = unmapped();
    assert_eq!(write(&stranger, &stranger), Err(Errno::EPERM));
    assert_eq!(write(&root, &root), Ok(()));
}

#[test]
fn mapping_the_parents_root_takes_the_right_to_give_file_capabilities() {
    let weaker = Cred {
        effective: CapSet::FULL & !CapSet::of(&[Capability::Setfcap]),
        ..Cred::root()
    };
    let write = |maker: &Cred, by_member: bool| {
        let member = maker.enter_new_user_ns(1).unwrap();
        let by = if by_member { &member } else { maker };
        member.user_ns.set_map(IdKind::User, b"0 0 1", by, by)
    };
    assert_eq!(write(&weaker, true), Err(Errno::EPERM));
    assert_eq!(write(&weaker, false), Err(Errno::EPERM));
    assert_eq!(write(&Cred::root(), true), Ok(()));
    assert_eq!(write(&Cred::root(), false), Ok(()));
}

#[test]
fn a_capability_holds_over_its_namespace_and_those_below() {
    let outer = inside();
    let inner = outer.enter_new_user_ns(2).unwrap();
    let admin = |cred: &Cred, ns: &UserNs| cred.capable_in(ns, Capability::SysAdmin);
    let (root, host) = (Cred::root(), UserNs::INITIAL);
    assert!(admin(&root, &inner.user_ns));
    assert!(admin(&outer, &outer.user_ns) && admin(&outer, &inner.user_ns));
    assert!(!admin(&outer, &host) && !admin(&inner, &host));
    assert!(!admin(&inner, &outer.user_ns));
    assert!(!outer.capable(Capability::SysAdmin));
    // The owner has every capability over what it made, and nobody else.
    assert!(admin(&alice(), &outer.user_ns) && admin(&alice(), &inner.user_ns));
    assert!(!admin(&Cred::user(1001, 1001), &outer.user_ns));
    // Two that the same user made are nothing to each other.
    assert!(!admin(&outer, &inside().user_ns));
}

#[test]
fn files_take_a_name_for_their_owner() {
    let cred = inside();
    let over = |uid, gid| cred.capable_over_file(uid, gid, Capability::DacOverride);
    assert!(over(1000, 1009));
    assert!(!over(0, 1000) && !over(1000, 0) && !over(1010, 1000));
}

#[test]
fn entering_a_namespace_starts_with_every_capability_in_it() {
    let mut from = alice();
    from.inheritable = CapSet::FULL;
    from.bounding = CapSet::EMPTY;
    let cred = from.enter_new_user_ns(1).unwrap();
    assert_eq!((cred.uid, cred.egid), (ALICE, ALICE));
    assert_eq!(
        (cred.effective, cred.permitted),
        (CapSet::FULL, CapSet::FULL)
    );
    assert_eq!(
        (cred.bounding, cred.inheritable),
        (CapSet::FULL, CapSet::EMPTY)
    );
    assert_eq!(cred.securebits, Securebits::default());
    assert!(!from.changes_identity(&cred));
    // One without a name for its own ids cannot say who owns the next.
    assert_eq!(unmapped().enter_new_user_ns(2).err(), Some(Errno::EPERM));
}

#[test]
fn joining_takes_admin_over_the_namespace() {
    let member = inside();
    let ns = &member.user_ns;
    let joined = alice().join_user_ns(ns).unwrap();
    assert!(joined.user_ns == *ns && joined.effective == CapSet::FULL);
    assert_eq!(member.join_user_ns(ns), Err(Errno::EINVAL));
    let bob = Cred::user(1001, 1001);
    assert_eq!(bob.join_user_ns(ns), Err(Errno::EPERM));
    assert_eq!(member.join_user_ns(&UserNs::INITIAL), Err(Errno::EPERM));
}

#[test]
fn user_0_of_a_namespace_is_its_root() {
    let cred = inside();
    // To the ids the maps say 1 and 0 are.
    let mut user = cred.clone();
    user.setuid(1001).unwrap();
    assert_eq!(
        (user.permitted, user.effective),
        (CapSet::EMPTY, CapSet::EMPTY)
    );
    let run = |cred: &Cred, file: ExecFile| cred.exec(&file).unwrap().cred;
    assert_eq!(run(&user, ExecFile::default()).effective, CapSet::EMPTY);
    assert_eq!(run(&cred, ExecFile::default()).effective, CapSet::FULL);

    let setuid = |uid| ExecFile {
        setuid: Some(uid),
        ..ExecFile::default()
    };
    assert_eq!(run(&user, setuid(1000)).effective, CapSet::FULL);
    // The host's root has no name in there, so its programs give nothing.
    let same = run(&user, setuid(0));
    assert_eq!((same.euid, same.effective), (1001, CapSet::EMPTY));
    // Without a map nobody is root.
    assert_eq!(
        run(&unmapped(), ExecFile::default()).effective,
        CapSet::EMPTY
    );
}

#[test]
fn setgroups_waits_for_the_map_and_for_leave() {
    let mut cred = unmapped();
    assert_eq!(cred.setgroups(vec![]), Err(Errno::EPERM));
    let mut cred_mapped = inside();
    assert_eq!(cred_mapped.setgroups(vec![1001]), Ok(()));
    cred.user_ns.set_allows_setgroups(false).unwrap();
    let root = Cred::root();
    cred.user_ns
        .set_map(IdKind::Group, b"0 1000 1", &root, &root)
        .unwrap();
    assert_eq!(cred.setgroups(vec![]), Err(Errno::EPERM));
    // What a namespace denies, those below it do too.
    cred.user_ns
        .set_map(IdKind::User, b"0 1000 1", &root, &root)
        .unwrap();
    let below = cred.enter_new_user_ns(2).unwrap();
    assert!(!below.user_ns.allows_setgroups());
    let late = inside().user_ns.set_allows_setgroups(false);
    assert_eq!(late, Err(Errno::EPERM));
}

#[test]
fn an_undumpable_process_is_guarded_by_where_its_program_started() {
    let member = inside();
    let host = UserNs::INITIAL;
    // Alice's process, which went into the namespace.
    assert!(member.may_inspect(&member, None));
    assert!(member.may_inspect(&member, Some(&member.user_ns)));
    assert!(!member.may_inspect(&member, Some(&host)));
    assert!(!member.may_inspect(&alice(), None));
    assert!(alice().may_inspect(&member, None));
}

#[test]
fn who_is_outside_is_out_of_reach() {
    let member = inside();
    let root = Cred::root();
    assert!(!member.may_signal(&root));
    assert!(!member.may_limit(&root));
    assert!(!member.may_schedule(&root));
    assert!(root.may_signal(&member));
    // The same user signals itself across namespaces.
    assert!(member.may_signal(&alice()));
}

#[test]
fn file_capabilities_belong_to_the_root_that_gave_them() {
    let attribute = |root: Option<u32>| {
        let revision: u32 = if root.is_some() { 3 } else { 2 };
        let mut words = vec![revision << 24 | 1, 1 << 13, 0, 0, 0];
        words.extend(root);
        let bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        FileCaps::parse(&bytes).unwrap()
    };
    let member = inside();
    let host = UserNs::INITIAL;
    // The host's hold everywhere, and a namespace's in it and below.
    assert!(attribute(None).holds_in(&host) && attribute(None).holds_in(&member.user_ns));
    assert!(attribute(Some(1000)).holds_in(&member.user_ns));
    assert!(!attribute(Some(1000)).holds_in(&host));
    assert!(!attribute(Some(1001)).holds_in(&member.user_ns));
}

#[test]
fn namespaces_count_for_everyone_above() {
    let member = inside();
    let ns = &member.user_ns;
    let host = UserNs::INITIAL;
    ns.set_limit(NsKind::Uts, 1);
    let first = ns.count(NsKind::Uts, 1000).unwrap();
    assert_eq!(ns.count(NsKind::Uts, 1000).err(), Some(Errno::ENOSPC));
    let other = ns.count(NsKind::Uts, 1001).unwrap();
    drop((first, other));
    ns.set_limit(NsKind::Uts, 9);
    // Nothing is left counted for Alice on the host, whose limit holds too.
    host.set_limit(NsKind::Uts, 1);
    let last = ns.count(NsKind::Uts, 1000).unwrap();
    assert_eq!(ns.count(NsKind::Uts, 1000).err(), Some(Errno::ENOSPC));
    assert_eq!(host.count(NsKind::Uts, 1000).err(), Some(Errno::ENOSPC));
    drop(last);
    assert!(host.count(NsKind::Uts, 1000).is_ok());
}

#[test]
fn the_owner_of_the_outermost_namespace_answers_for_its_users() {
    assert_eq!(UserNs::INITIAL.answers_for(ALICE), ALICE);
    let cred = inside();
    assert_eq!(cred.user_ns.answers_for(1005), ALICE);
    let within = cred.enter_new_user_ns(2).unwrap();
    assert_eq!(within.user_ns.answers_for(1005), ALICE);
}
