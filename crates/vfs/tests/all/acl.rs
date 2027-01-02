//! Access control lists: which values make one, whom one lets do what, what
//! `chmod` makes of it and what new files get.

use crate::common;

use abi::{AtFlags, OpenFlags, AT_FDCWD};
use common::*;
use cred::{CapSet, Capability, IdKind, UserNs};
use vfs::AclKind::{Access as Who, Default as Start};
use vfs::{Access, Acl, AclKind, Cred, Dev, Errno, MountFlags, Path, Result, S_ISGID};

const USER_OBJ: u16 = 1;
const USER: u16 = 2;
const GROUP_OBJ: u16 = 4;
const GROUP: u16 = 8;
const MASK: u16 = 16;
const OTHER: u16 = 32;

type Entry = (u16, u16, u32);

/// The id of an entry that names nobody.
const NO_ID: u32 = u32::MAX;

/// The value of an attribute that holds these entries.
fn value(entries: &[Entry]) -> Vec<u8> {
    let mut value = 2u32.to_le_bytes().to_vec();
    for (tag, perm, id) in entries {
        value.extend(tag.to_le_bytes());
        value.extend(perm.to_le_bytes());
        value.extend(id.to_le_bytes());
    }
    value
}

/// What `mode` says, and `named` entries under `mask`.
fn list(mode: u16, named: &[Entry], mask: u16) -> Vec<u8> {
    let mut entries = vec![
        (USER_OBJ, mode >> 6 & 7, NO_ID),
        (GROUP_OBJ, mode >> 3 & 7, NO_ID),
        (MASK, mask, NO_ID),
        (OTHER, mode & 7, NO_ID),
    ];
    entries.extend(named);
    entries.sort_by_key(|entry| entry.0);
    value(&entries)
}

/// User and group `id` with `groups` besides.
fn member(id: u32, groups: &[u32]) -> Cred {
    Cred {
        groups: groups.into(),
        ..Cred::user(id, id)
    }
}

fn with(capabilities: &[Capability], cred: Cred) -> Cred {
    let set = CapSet::of(capabilities);
    Cred {
        permitted: set,
        effective: set,
        ..cred
    }
}

fn mode(path: &Path) -> u32 {
    path.stat().mode & 0o7777
}

/// A world with `/file` of user 1 and group 2, and the file.
fn file() -> (World, Path) {
    let world = World::new();
    world.write_file("/file", b"data");
    let file = world.lookup("/file").unwrap();
    file.chown(&world.cred, Some(1), Some(2)).unwrap();
    (world, file)
}

/// Numbers that are the same at every run.
struct Dice(u64);

impl Dice {
    fn below(&mut self, limit: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 20) % limit
    }
}

/// What the manual page acl(5) says of a process that is none of root.
fn model(entries: &[Entry], cred: &Cred, want: u16) -> bool {
    let has = |perm: u16| perm & want == want;
    let find = |tag| entries.iter().find(|entry| entry.0 == tag);
    let mask = find(MASK).map_or(7, |entry| entry.1);
    if cred.fsuid == 1 {
        return has(find(USER_OBJ).unwrap().1);
    }
    for &(tag, perm, id) in entries {
        if tag == USER && id == cred.fsuid {
            return has(perm & mask);
        }
    }
    let mut in_one = false;
    for &(tag, perm, id) in entries {
        let matches = tag == GROUP_OBJ && cred.in_group(2) || tag == GROUP && cred.in_group(id);
        if matches && has(perm & mask) {
            return true;
        }
        in_one |= matches;
    }
    !in_one && has(find(OTHER).unwrap().1)
}

#[test]
fn access_and_open_see_each_change_of_list_and_mask() {
    let (world, file) = file();
    let reader = user(1000);
    let check = |expected| {
        let caller = world.as_user(&reader);
        let opened = world.vfs.open(&caller, AT_FDCWD, b"/file", RDONLY, 0);
        assert_eq!(opened.map(drop), expected);
        assert_eq!(world.vfs.access(&file, &reader, Access::READ), expected);
    };
    for bits in [4, 0, 4] {
        let acl = list(0o604, &[(USER, bits, 1000)], 4);
        file.set_acl(&world.cred, Who, &acl).unwrap();
        check(if bits == 4 {
            Ok(())
        } else {
            Err(Errno::EACCES)
        });
    }
    file.chmod(&world.cred, 0o600).unwrap();
    check(Err(Errno::EACCES));
    file.chmod(&world.cred, 0o640).unwrap();
    check(Ok(()));
}

#[test]
fn a_list_lets_everyone_do_what_acl_5_says() {
    let (world, file) = file();
    let mut dice = Dice(0x9e37_79b9_7f4a_7c15);
    for _ in 0..20_000 {
        let mut entries = vec![(USER_OBJ, dice.below(8) as u16, NO_ID)];
        for _ in 0..dice.below(3) {
            entries.push((USER, dice.below(8) as u16, dice.below(5) as u32));
        }
        entries.push((GROUP_OBJ, dice.below(8) as u16, NO_ID));
        for _ in 0..dice.below(4) {
            entries.push((GROUP, dice.below(8) as u16, dice.below(5) as u32));
        }
        if entries.len() > 2 || dice.below(2) == 0 {
            // With an empty mask the group bits are empty, which is
            // a_list_whose_mask_is_empty_is_not_asked.
            entries.push((MASK, 1 + dice.below(7) as u16, NO_ID));
        }
        entries.push((OTHER, dice.below(8) as u16, NO_ID));
        file.set_acl(&world.cred, Who, &value(&entries)).unwrap();

        let mut groups: Vec<u32> = (0..dice.below(4)).map(|_| dice.below(5) as u32).collect();
        groups.sort_unstable();
        let cred = Cred {
            fsgid: dice.below(5) as u32,
            ..member(dice.below(5) as u32, &groups)
        };
        for want in 0..8 {
            let allowed = file.access(&cred, Access::from_bits(want.into()).unwrap());
            let expected = match model(&entries, &cred, want) {
                true => Ok(()),
                false => Err(Errno::EACCES),
            };
            assert_eq!(allowed, expected, "{entries:?} {cred:?} {want}");
        }
        // What the bits show are the owner, the most of a group and others.
        let shown = file.stat().mode;
        for (cred, bits) in [(Cred::user(1, 1), shown >> 6), (Cred::user(9, 9), shown)] {
            let allowed = file.access(&cred, Access::from_bits(bits & 7).unwrap());
            assert_eq!(allowed, Ok(()));
        }
    }
}

#[test]
fn a_list_whose_mask_is_empty_is_not_asked() {
    let (world, file) = file();
    let named = [(USER, 7, 5), (GROUP, 7, 6)];
    file.set_acl(&world.cred, Who, &list(0o774, &named, 0))
        .unwrap();
    assert_eq!(mode(&file), 0o704);
    // Whoever is named is one of the others then.
    for cred in [member(5, &[]), member(9, &[6]), member(9, &[])] {
        assert_eq!(file.access(&cred, Access::READ), Ok(()));
        assert_eq!(file.access(&cred, Access::WRITE), Err(Errno::EACCES));
    }
    assert_eq!(
        file.access(&member(9, &[2]), Access::READ),
        Err(Errno::EACCES)
    );
}

#[test]
fn capabilities_stand_in_for_a_list() {
    let (world, file) = file();
    let deny = list(0o600, &[(USER, 0, 5)], 4);
    file.set_acl(&world.cred, Who, &deny).unwrap();
    let user = member(5, &[]);
    assert_eq!(file.access(&user, Access::READ), Err(Errno::EACCES));
    let reader = with(&[Capability::DacReadSearch], user.clone());
    assert_eq!(file.access(&reader, Access::READ), Ok(()));
    assert_eq!(file.access(&reader, Access::WRITE), Err(Errno::EACCES));
    let writer = with(&[Capability::DacOverride], user);
    assert_eq!(file.access(&writer, Access::READ | Access::WRITE), Ok(()));
    // No class has the right to run it.
    assert_eq!(file.access(&writer, Access::EXEC), Err(Errno::EACCES));
}

#[test]
fn only_whole_lists_in_order_are_lists() {
    let (world, file) = file();
    let set = |value: &[u8]| file.set_acl(&world.cred, Who, value);
    let whole = [
        (USER_OBJ, 6, NO_ID),
        (USER, 4, 9),
        // No id is too often or out of order.
        (USER, 2, 3),
        (USER, 1, 9),
        (GROUP_OBJ, 4, NO_ID),
        (GROUP, 4, 3),
        (MASK, 6, NO_ID),
        (OTHER, 0, NO_ID),
    ];
    assert_eq!(set(&value(&whole)), Ok(()));
    assert_eq!(file.acl(&world.cred, Who), Ok(value(&whole)));
    for missing in [0, 4, 6, 7] {
        let mut entries = whole.to_vec();
        entries.remove(missing);
        assert_eq!(set(&value(&entries)), Err(Errno::EINVAL), "{entries:?}");
    }
    for at in 0..whole.len() - 1 {
        let mut entries = whole.to_vec();
        entries.swap(at, at + 1);
        let expected = match whole[at].0 == whole[at + 1].0 {
            true => Ok(()),
            false => Err(Errno::EINVAL),
        };
        assert_eq!(set(&value(&entries)), expected, "{entries:?}");
    }
    for at in 0..whole.len() {
        let mut wrong = whole;
        wrong[at].1 |= 8;
        assert_eq!(set(&value(&wrong)), Err(Errno::EINVAL));
        let mut wrong = whole;
        wrong[at].0 = 64;
        assert_eq!(set(&value(&wrong)), Err(Errno::EINVAL));
        // Only who is named has an id.
        let mut other = whole;
        other[at].2 = u32::MAX;
        let expected = match whole[at].0 {
            USER | GROUP => Err(Errno::EINVAL),
            _ => Ok(()),
        };
        assert_eq!(set(&value(&other)), expected);
    }
    let twice = [whole[0], whole[0], whole[4], whole[7]];
    assert_eq!(set(&value(&twice)), Err(Errno::EINVAL));

    assert_eq!(set(&[2, 0, 0]), Err(Errno::EINVAL));
    assert_eq!(set(&value(&whole)[..15]), Err(Errno::EINVAL));
    let mut version = value(&whole);
    version[0] = 1;
    assert_eq!(set(&version), Err(Errno::EOPNOTSUPP));
    // Nothing of these has taken the list away, and no entries do.
    assert!(file.metadata().may_have_acl);
    assert_eq!(set(&value(&[])), Ok(()));
    assert_eq!(file.acl(&world.cred, Who), Err(Errno::ENODATA));
}

#[test]
fn a_list_and_the_mode_stay_in_step() {
    let (_world, file) = file();
    let owner = Cred::user(1, 2);
    let minimal = value(&[
        (USER_OBJ, 7, NO_ID),
        (GROUP_OBJ, 5, NO_ID),
        (OTHER, 1, NO_ID),
    ]);
    file.set_acl(&owner, Who, &minimal).unwrap();
    assert_eq!(mode(&file), 0o751);
    assert_eq!(file.acl(&owner, Who), Err(Errno::ENODATA));
    assert!(!file.metadata().may_have_acl);

    let named = [(USER, 7, 5)];
    file.set_acl(&owner, Who, &list(0o640, &named, 6)).unwrap();
    assert_eq!(mode(&file), 0o660);
    // The group bits are the mask, and the group keeps its entry.
    file.chmod(&owner, 0o4751).unwrap();
    assert_eq!(mode(&file), 0o4751);
    assert_eq!(file.acl(&owner, Who), Ok(list(0o741, &named, 5)));
    // Without the list the mask's bits are the group's.
    file.set_acl(&owner, Who, b"").unwrap();
    assert_eq!(mode(&file), 0o4751);
    assert_eq!(file.set_acl(&owner, Who, b""), Ok(()));
}

#[test]
fn the_owner_sets_lists_where_there_are_lists() {
    let (world, file) = file();
    let acl = list(0o640, &[(USER, 7, 5)], 6);
    assert_eq!(file.set_acl(&member(5, &[]), Who, &acl), Err(Errno::EPERM));
    let fowner = with(&[Capability::Fowner], member(5, &[]));
    assert_eq!(file.set_acl(&fowner, Who, &acl), Ok(()));
    assert_eq!(file.acl(&member(5, &[]), Who), Ok(acl.clone()));

    // A default list is a directory's, and to take what cannot be there is
    // nothing to anyone.
    assert_eq!(file.set_acl(&fowner, Start, &acl), Err(Errno::EACCES));
    assert_eq!(file.set_acl(&member(5, &[]), Start, b""), Ok(()));
    assert_eq!(file.acl(&fowner, Start), Err(Errno::ENODATA));

    world.symlink("file", "/link").unwrap();
    let nofollow = AtFlags::AT_SYMLINK_NOFOLLOW;
    let link = world
        .vfs
        .lookup(&world.caller(), AT_FDCWD, b"/link", nofollow)
        .unwrap();
    assert_eq!(link.set_acl(&world.cred, Who, &acl), Err(Errno::EOPNOTSUPP));
    assert_eq!(link.acl(&world.cred, Who), Err(Errno::EOPNOTSUPP));

    world.mkdir("/ram").unwrap();
    let ramfs = vfs::tmpfs::Tmpfs::ramfs(Dev::new(0, 7), world.clock.clone(), &world.cred);
    let at = world.lookup("/ram").unwrap();
    world
        .mounts
        .mount(&at, ramfs, MountFlags::default())
        .unwrap();
    let ram = world.lookup("/ram").unwrap();
    assert_eq!(ram.set_acl(&world.cred, Who, &acl), Err(Errno::EOPNOTSUPP));
    assert_eq!(ram.acl(&world.cred, Who), Err(Errno::EOPNOTSUPP));
}

#[test]
fn set_group_id_takes_the_group_to_keep() {
    let (world, file) = file();
    let acl = list(0o770, &[(USER, 7, 5)], 7);
    for (owner, kept) in [(member(1, &[]), 0), (member(1, &[2]), S_ISGID)] {
        for value in [&acl[..], b""] {
            file.chmod(&world.cred, 0o2770).unwrap();
            file.set_acl(&owner, Who, value).unwrap();
            assert_eq!(mode(&file), kept | 0o770);
        }
    }
}

#[test]
fn new_files_start_with_the_default_list() {
    let world = World::new();
    world.fs.set_umask(0o077);
    world.mkdir("/dir").unwrap();
    let dir = world.lookup("/dir").unwrap();
    let named = [(USER, 7, 5), (GROUP, 6, 6)];
    let default = list(0o754, &named, 7);
    dir.set_acl(&world.cred, Start, &default).unwrap();
    assert_eq!(dir.acl(&world.cred, Start), Ok(default.clone()));
    assert_eq!(dir.acl(&world.cred, Who), Err(Errno::ENODATA));
    assert_eq!(mode(&dir), 0o700);

    // Each class gets what the program asks for and the list has.
    let fd = world.open("/dir/file", WRONLY | CREAT, 0o646).unwrap();
    let file = world.file(fd).path().unwrap().clone();
    assert_eq!(mode(&file), 0o644);
    assert_eq!(file.acl(&world.cred, Who), Ok(list(0o654, &named, 4)));
    assert_eq!(file.acl(&world.cred, Start), Err(Errno::ENODATA));
    let flags = OpenFlags::O_TMPFILE | OpenFlags::O_DIRECTORY | WRONLY;
    let unnamed = world.open("/dir", flags, 0o600).unwrap();
    let unnamed = world.file(unnamed).path().unwrap().clone();
    assert_eq!(unnamed.acl(&world.cred, Who), Ok(list(0o650, &named, 0)));

    let caller = world.caller();
    let made = world.vfs.mkdirat(&caller, AT_FDCWD, b"/dir/sub", 0o1777);
    assert_eq!(made, Ok(()));
    let sub = world.lookup("/dir/sub").unwrap();
    assert_eq!(mode(&sub), 0o1774);
    assert_eq!(sub.acl(&world.cred, Who), Ok(default.clone()));
    assert_eq!(sub.acl(&world.cred, Start), Ok(default));

    world.symlink("file", "/dir/link").unwrap();
    assert_eq!(world.lstat("/dir/link").unwrap().mode & 0o777, 0o777);

    // Without a mask it is as good as a umask.
    let minimal = value(&[
        (USER_OBJ, 6, NO_ID),
        (GROUP_OBJ, 4, NO_ID),
        (OTHER, 4, NO_ID),
    ]);
    dir.set_acl(&world.cred, Start, &minimal).unwrap();
    world.open("/dir/plain", WRONLY | CREAT, 0o666).unwrap();
    let plain = world.lookup("/dir/plain").unwrap();
    assert_eq!(mode(&plain), 0o644);
    assert!(!plain.metadata().may_have_acl);

    dir.set_acl(&world.cred, Start, b"").unwrap();
    world.open("/dir/masked", WRONLY | CREAT, 0o666).unwrap();
    assert_eq!(world.stat("/dir/masked").unwrap().mode & 0o777, 0o600);
}

#[test]
fn walks_and_changes_of_names_go_by_the_list() {
    let world = World::new();
    world.mkdir("/dir").unwrap();
    world.write_file("/dir/file", b"data");
    let dir = world.lookup("/dir").unwrap();
    let friend = member(5, &[]);
    let give = |perm: u16| {
        let acl = list(0o700, &[(USER, perm, 5)], 7);
        dir.set_acl(&world.cred, Who, &acl).unwrap();
    };
    let caller = world.as_user(&friend);
    let look = || {
        let flags = AtFlags::empty();
        let found = world.vfs.lookup(&caller, AT_FDCWD, b"/dir/file", flags);
        found.map(drop)
    };
    let remove = || {
        let flags = AtFlags::empty();
        world.vfs.unlinkat(&caller, AT_FDCWD, b"/dir/file", flags)
    };
    let list = || {
        let flags = RDONLY | OpenFlags::O_DIRECTORY;
        let opened = world.vfs.openat(&caller, AT_FDCWD, b"/dir", flags, 0);
        opened.map(drop)
    };
    give(6);
    assert_eq!((look(), list()), (Err(Errno::EACCES), Ok(())));
    give(1);
    assert_eq!((look(), list()), (Ok(()), Err(Errno::EACCES)));
    assert_eq!(remove(), Err(Errno::EACCES));
    give(3);
    assert_eq!(remove(), Ok(()));
}

/// The mode says that everyone may go through the directory, and the list
/// that one user may not.
#[test]
fn a_list_keeps_one_user_out_of_an_open_directory() {
    let world = World::new();
    world.mkdir("/outer").unwrap();
    world.mkdir("/outer/dir").unwrap();
    world.write_file("/outer/dir/file", b"data");
    let outer = world.lookup("/outer").unwrap();
    let acl = list(0o755, &[(USER, 0, 5)], 7);
    outer.set_acl(&world.cred, Who, &acl).unwrap();
    assert_eq!(mode(&outer) & 0o111, 0o111);
    for _ in 0..2 {
        for (uid, wanted) in [(6, Ok(())), (5, Err(Errno::EACCES))] {
            let (cred, flags) = (member(uid, &[]), AtFlags::empty());
            let caller = world.as_user(&cred);
            let found = world
                .vfs
                .lookup(&caller, AT_FDCWD, b"/outer/dir/file", flags);
            assert_eq!(found.map(drop), wanted, "user {uid}");
        }
    }
}

/// A user namespace whose ids from 0 to 999 are those from `first` on
/// outside.
fn namespace(first: u32) -> UserNs {
    let root = Cred::root();
    let member = root.enter_new_user_ns(7).unwrap();
    let map = format!("0 {first} 1000");
    for kind in [IdKind::User, IdKind::Group] {
        let map = member.user_ns.set_map(kind, map.as_bytes(), &root, &root);
        map.unwrap();
    }
    member.user_ns
}

#[test]
fn ids_are_those_of_the_caller_and_the_mount() {
    let (world, file) = file();
    let named = |user, group| list(0o700, &[(USER, 4, user), (GROUP, 4, group)], 7);
    // In a user namespace the list has its names.
    let inside = Cred {
        user_ns: namespace(10_000),
        ..Cred::user(1, 1)
    };
    file.set_acl(&inside, Who, &named(5, 6)).unwrap();
    assert_eq!(file.acl(&inside, Who), Ok(named(5, 6)));
    assert_eq!(file.acl(&world.cred, Who), Ok(named(10_005, 10_006)));
    assert_eq!(file.access(&member(10_005, &[]), Access::READ), Ok(()));
    assert_eq!(file.access(&member(9, &[10_006]), Access::READ), Ok(()));
    let unknown = file.set_acl(&inside, Who, &named(1000, 6));
    assert_eq!(unknown, Err(Errno::EINVAL));
    // Who has no name there is -1, not whoever files of others belong to.
    file.set_acl(&world.cred, Who, &named(5, 10_006)).unwrap();
    assert_eq!(file.acl(&inside, Who), Ok(named(NO_ID, 6)));

    // Through a mount with other owners it is about those.
    let root = world.lookup("/").unwrap();
    let (root, apart) = world.mounts.copy_apart(&root, false).unwrap();
    let owners = namespace(20_000);
    let owners = Some((&owners, &*world.cred));
    apart
        .set_flags(&root, false, owners, |flags| flags)
        .unwrap();
    world.mkdir("/mnt").unwrap();
    let at = world.lookup("/mnt").unwrap();
    world.mounts.move_mount(&root, &at).unwrap();
    let mapped = world.lookup("/mnt/file").unwrap();
    assert_eq!(mapped.acl(&world.cred, Who), Ok(named(20_005, NO_ID)));
    let reads = |id| mapped.access(&member(id, &[]), Access::READ);
    assert_eq!((reads(20_005), reads(5)), (Ok(()), Err(Errno::EACCES)));
    let acl = named(20_007, 20_008);
    mapped.set_acl(&world.cred, Who, &acl).unwrap();
    assert_eq!(mapped.acl(&world.cred, Who), Ok(acl));
    assert_eq!(file.acl(&world.cred, Who), Ok(named(7, 8)));
    let outside = mapped.set_acl(&world.cred, Who, &named(7, 20_008));
    assert_eq!(outside, Err(Errno::EINVAL));
}

#[test]
fn the_attributes_have_names_and_values() {
    let kinds = [Who, Start];
    let names = kinds.map(|kind: AclKind| String::from_utf8(kind.xattr().to_vec()).unwrap());
    let known = ["system.posix_acl_access", "system.posix_acl_default"];
    assert_eq!(names, known);
    assert_eq!(AclKind::of_xattr(b"system.posix_acl_default"), Some(Start));
    assert_eq!(AclKind::of_xattr(b"system.posix_acl"), None);

    let same = |_, id| Some(id);
    let acl = list(0o754, &[(USER, 7, 5), (GROUP, 6, 6)], 7);
    let read: Result<Option<Acl>> = Acl::from_xattr(&acl);
    assert_eq!(read.unwrap().unwrap().to_xattr(same), acl);

    let (world, file) = file();
    file.inode().setxattr(b"user.note", b"x", 0).unwrap();
    file.set_acl(&world.cred, Who, &acl).unwrap();
    let listed = file.inode().listxattr().unwrap();
    assert_eq!(listed, b"system.posix_acl_access\0user.note\0");
}
