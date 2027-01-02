//! What files let threads without every privilege do, and the capability
//! that stands in for each permission.

use crate::common;

use abi::{AtFlags, OpenFlags, AT_FDCWD};
use common::*;
use cred::{CapSet, Capability, FILE_CAPS_XATTR};
use vfs::{Access, Cred, Dev, Errno, MountFlags, TimeSet, S_ISVTX};

/// User 1000 with `capabilities` in effect.
fn with(capabilities: &[Capability]) -> Cred {
    let set = CapSet::of(capabilities);
    Cred {
        permitted: set,
        effective: set,
        ..user(1000)
    }
}

/// Root's ids without any capability.
fn powerless_root() -> Cred {
    Cred::user(0, 0)
}

#[test]
fn capabilities_stand_in_for_permission_bits() {
    let world = World::new();
    world.write_file("/file", b"data");
    world.mkdir("/dir").unwrap();
    let file = world.lookup("/file").unwrap();
    let dir = world.lookup("/dir").unwrap();
    file.chmod(&world.cred, 0o600).unwrap();
    dir.chmod(&world.cred, 0o700).unwrap();
    let (read, write, exec) = (Access::READ, Access::WRITE, Access::EXEC);
    let denied = Err(Errno::EACCES);

    let reader = with(&[Capability::DacReadSearch]);
    assert_eq!(file.access(&reader, read), Ok(()));
    assert_eq!(file.access(&reader, write), denied);
    assert_eq!(file.access(&reader, read | write), denied);
    assert_eq!(dir.access(&reader, read | exec), Ok(()));
    assert_eq!(dir.access(&reader, write), denied);

    let writer = with(&[Capability::DacOverride]);
    assert_eq!(file.access(&writer, read | write), Ok(()));
    assert_eq!(file.access(&writer, exec), denied);
    assert_eq!(dir.access(&writer, read | write | exec), Ok(()));

    // The user id 0 is an owner like any other.
    file.chown(&world.cred, Some(1000), Some(1000)).unwrap();
    assert_eq!(file.access(&powerless_root(), read), denied);
    assert_eq!(file.access(&user(1000), read | write), Ok(()));
    // The owner's bits apply to the owner even where others have more.
    file.chmod(&world.cred, 0o077).unwrap();
    assert_eq!(file.access(&user(1000), read), denied);
    assert_eq!(file.access(&user(1001), read), Ok(()));
}

#[test]
fn ownership_changes_take_their_capabilities() {
    let world = World::new();
    world.write_file("/file", b"data");
    let file = world.lookup("/file").unwrap();
    let denied = Err(Errno::EPERM);

    assert_eq!(file.chmod(&powerless_root(), 0o644), Ok(()));
    assert_eq!(file.chmod(&user(1000), 0o644), denied);
    assert_eq!(file.chmod(&with(&[Capability::Fowner]), 0o2755), Ok(()));
    // Set-group-ID for a group the caller is not in takes CAP_FSETID.
    assert_eq!(file.stat().mode & 0o7777, 0o755);
    let fsetid = with(&[Capability::Fowner, Capability::Fsetid]);
    assert_eq!(file.chmod(&fsetid, 0o2755), Ok(()));
    assert_eq!(file.stat().mode & 0o7777, 0o2755);

    assert_eq!(file.chown(&powerless_root(), Some(1000), None), denied);
    let chowner = with(&[Capability::Chown]);
    // Taking the set-ID bit away takes ownership too.
    assert_eq!(file.chown(&chowner, Some(1000), None), denied);
    file.chmod(&world.cred, 0o755).unwrap();
    assert_eq!(file.chown(&chowner, Some(1001), Some(1001)), Ok(()));
    assert_eq!((file.stat().uid, file.stat().gid), (1001, 1001));

    let (now, other) = (Some(TimeSet::Now), user(1000));
    assert_eq!(file.set_times(&other, now, now), Err(Errno::EACCES));
    file.chmod(&world.cred, 0o666).unwrap();
    assert_eq!(file.set_times(&other, now, now), Ok(()));
    assert_eq!(file.set_times(&other, now, None), denied);
}

#[test]
fn a_new_owner_or_writer_gets_no_privileges() {
    let world = World::new();
    world.write_file("/tool", b"program");
    let tool = world.lookup("/tool").unwrap();
    let root = &world.cred;
    let arm = || {
        tool.chown(root, Some(0), Some(0)).unwrap();
        tool.chmod(root, 0o6777).unwrap();
        tool.inode().setxattr(FILE_CAPS_XATTR, b"any", 0).unwrap();
        assert!(tool.inode().privileged());
    };
    let disarmed = || {
        assert_eq!(tool.stat().mode & 0o7777, 0o777);
        assert_eq!(
            tool.inode().getxattr(FILE_CAPS_XATTR).err(),
            Some(Errno::ENODATA)
        );
        assert!(!tool.inode().privileged());
    };

    arm();
    tool.chown(root, None, None).unwrap();
    disarmed();
    arm();
    tool.shed_privileges(&user(1000)).unwrap();
    disarmed();
    arm();
    tool.truncate(&user(1000), 0).unwrap();
    disarmed();
    arm();
    let flags = WRONLY | OpenFlags::O_TRUNC;
    world
        .vfs
        .open(&world.as_user(&user(1000)), AT_FDCWD, b"/tool", flags, 0)
        .unwrap();
    disarmed();

    // With CAP_FSETID the bits stay, and the file capabilities still go.
    arm();
    tool.shed_privileges(root).unwrap();
    assert_eq!(tool.stat().mode & 0o7777, 0o6777);
    assert!(tool.inode().getxattr(FILE_CAPS_XATTR).is_err());
}

#[test]
fn sticky_directories_protect_their_entries() {
    let world = World::new();
    world.mkdir("/tmp").unwrap();
    let tmp = world.lookup("/tmp").unwrap();
    tmp.chmod(&world.cred, 0o777 | S_ISVTX).unwrap();
    world.write_file("/tmp/file", b"");
    let file = world.lookup("/tmp/file").unwrap();
    file.chown(&world.cred, Some(1000), None).unwrap();
    let unlink = |cred: &Cred| {
        world.vfs.unlinkat(
            &world.as_user(cred),
            AT_FDCWD,
            b"/tmp/file",
            AtFlags::empty(),
        )
    };
    assert_eq!(unlink(&user(1001)), Err(Errno::EPERM));
    assert_eq!(unlink(&user(1000)), Ok(()));
    world.write_file("/tmp/file", b"");
    assert_eq!(unlink(&user(1000)), Err(Errno::EPERM));
    assert_eq!(unlink(&with(&[Capability::Fowner])), Ok(()));
}

#[test]
fn mounts_hold_back_programs_and_devices() {
    let world = World::new();
    world.mkdir("/mnt").unwrap();
    let at = world.lookup("/mnt").unwrap();
    let flags = MountFlags::NOEXEC | MountFlags::NODEV;
    world.mounts.mount(&at, world.tmpfs(2), flags).unwrap();
    world.write_file("/mnt/tool", b"program");
    world.write_file("/tool", b"program");
    let program = |path: &[u8], cred: &Cred| {
        world
            .vfs
            .open_program(&world.as_user(cred), AT_FDCWD, path, AtFlags::empty())
            .map(drop)
    };
    for path in ["/tool", "/mnt/tool"] {
        world
            .lookup(path)
            .unwrap()
            .chmod(&world.cred, 0o711)
            .unwrap();
    }
    // Execute permission is enough to run a program.
    assert_eq!(program(b"/tool", &user(1000)), Ok(()));
    assert_eq!(program(b"/mnt/tool", &user(1000)), Err(Errno::EACCES));
    assert_eq!(program(b"/mnt", &user(1000)), Err(Errno::EACCES));
    let may = |path, access| {
        let target = world.lookup(path).unwrap();
        world.vfs.access(&target, &world.cred, access)
    };
    assert_eq!(may("/tool", Access::EXEC), Ok(()));
    assert_eq!(may("/mnt/tool", Access::EXEC), Err(Errno::EACCES));
    assert_eq!(may("/mnt/tool", Access::READ), Ok(()));
    assert_eq!(may("/mnt", Access::EXEC), Ok(()));
    let root = world.lookup("/mnt").unwrap();
    world
        .mounts
        .set_flags(&root, false, None, |_| MountFlags::NODEV)
        .unwrap();
    assert_eq!(program(b"/mnt/tool", &user(1000)), Ok(()));

    let null = NULL_DEV;
    let mknod = |cred: &Cred, path: &[u8], dev: Dev| {
        world
            .vfs
            .mknodat(&world.as_user(cred), AT_FDCWD, path, 0o020666, dev)
    };
    root.chmod(&world.cred, 0o777).unwrap();
    assert_eq!(mknod(&user(1000), b"/mnt/null", null), Err(Errno::EPERM));
    assert_eq!(mknod(&user(1000), b"/mnt/gone", Dev::new(0, 0)), Ok(()));
    assert_eq!(mknod(&world.cred, b"/mnt/null", null), Ok(()));
    assert_eq!(
        world.open("/mnt/null", RDONLY, 0).err(),
        Some(Errno::EACCES)
    );
    world
        .mounts
        .set_flags(&root, false, None, |_| MountFlags::default())
        .unwrap();
    assert!(world.open("/mnt/null", RDONLY, 0).is_ok());
}

#[test]
fn only_the_owner_hides_its_reads() {
    let world = World::new();
    world.write_file("/file", b"data");
    let open = |cred: &Cred| {
        world
            .vfs
            .open(
                &world.as_user(cred),
                AT_FDCWD,
                b"/file",
                OpenFlags::O_NOATIME,
                0,
            )
            .map(drop)
    };
    assert_eq!(open(&user(1000)), Err(Errno::EPERM));
    assert_eq!(open(&with(&[Capability::Fowner])), Ok(()));
    assert_eq!(open(&powerless_root()), Ok(()));
}

#[test]
fn extended_attributes_stay_bounded() {
    let world = World::new();
    world.write_file("/file", b"data");
    let file = world.lookup("/file").unwrap();
    let inode = file.inode();
    inode.setxattr(b"user.a", b"1", vfs::XATTR_CREATE).unwrap();
    assert_eq!(
        inode.setxattr(b"user.a", b"2", vfs::XATTR_CREATE),
        Err(Errno::EEXIST)
    );
    assert_eq!(
        inode.setxattr(b"user.b", b"2", vfs::XATTR_REPLACE),
        Err(Errno::ENODATA)
    );
    inode.setxattr(b"trusted.b", b"2", 0).unwrap();
    assert_eq!(inode.listxattr().unwrap(), b"trusted.b\0user.a\0");
    assert_eq!(
        inode.setxattr(b"system.other", b"", 0),
        Err(Errno::EOPNOTSUPP)
    );
    for i in 0..126 {
        inode
            .setxattr(format!("user.n{i}").as_bytes(), b"", 0)
            .unwrap();
    }
    assert_eq!(inode.setxattr(b"user.more", b"", 0), Err(Errno::ENOSPC));
    inode.setxattr(b"user.a", b"3", 0).unwrap();
    assert_eq!(inode.getxattr(b"user.a").unwrap(), b"3");
    inode.removexattr(b"user.a").unwrap();
    assert_eq!(inode.removexattr(b"user.a"), Err(Errno::ENODATA));
}
