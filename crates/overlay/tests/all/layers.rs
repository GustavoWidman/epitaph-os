//! What the layers hold: how what is in them shows, and what changes leave
//! in the upper one.

use crate::common;

use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

use abi::{AtFlags, Errno, OpenFlags, Timespec, AT_FDCWD};
use common::{acl, asked, at, getxattr, mkdirs, mount, setxattr, unmount, write_at, World};
use common::{ACCESS_ACL, DEFAULT_ACL};
use cred::{Cred, IdKind, UserNs};
use overlay::Overlay;
use vfs::{
    Access, Dev, DirEntry, FileSystem, FileType, Host, Inode, Listing, Metadata, MountFlags,
    NameLock, SetAttr, LISTING_END, WHITEOUT_DEV,
};

const LAYERS: &str = "lowerdir=/a:/b,upperdir=/u,workdir=/w";
const OPAQUE: &str = "trusted.overlay.opaque";
const REDIRECT: &str = "trusted.overlay.redirect";
const ORIGIN: &str = "trusted.overlay.origin";
const METACOPY: &str = "trusted.overlay.metacopy";

fn world() -> World {
    let world = World::new();
    mkdirs(&world, &["/a", "/b", "/u", "/w", "/m"]);
    world
}

fn whiteout(world: &World, path: &str) {
    let made = world.vfs.mknodat(
        &world.caller(),
        AT_FDCWD,
        path.as_bytes(),
        0o020000,
        WHITEOUT_DEV,
    );
    made.unwrap();
}

fn is_whiteout(world: &World, path: &str) -> bool {
    let stat = world.lstat(path).unwrap();
    stat.mode & 0o170000 == 0o020000 && stat.rdev == 0
}

fn names(world: &World, path: &str) -> Vec<String> {
    let mut names = world.list(path);
    names.retain(|name| name != "." && name != "..");
    names.sort();
    names
}

#[test]
fn layers_show_as_one_directory() {
    let world = world();
    mkdirs(&world, &["/a/d", "/b/d", "/u/d", "/b/o", "/a/o", "/b/gone"]);
    world.write_file("/a/d/both", b"a");
    world.write_file("/b/d/both", b"b");
    world.write_file("/b/d/low", b"b");
    world.write_file("/u/d/up", b"u");
    world.write_file("/b/o/hidden", b"b");
    setxattr(&world, "/a/o", OPAQUE, b"y").unwrap();
    whiteout(&world, "/a/gone");
    whiteout(&world, "/u/d/low");
    mount(&world, "/m", LAYERS).unwrap();
    assert_eq!(names(&world, "/m"), ["d", "o"]);
    assert_eq!(names(&world, "/m/d"), ["both", "up"]);
    assert_eq!(world.read_file("/m/d/both").unwrap(), b"a");
    assert_eq!(world.stat("/m/d/low").err(), Some(Errno::ENOENT));
    assert_eq!(names(&world, "/m/o"), [""; 0]);
    assert_eq!(world.stat("/m/o/hidden").err(), Some(Errno::ENOENT));
    assert_eq!(world.stat("/m/gone").err(), Some(Errno::ENOENT));
    // A merged directory does not count those in it.
    assert_eq!(world.stat("/m/d").unwrap().nlink, 1);
}

#[test]
fn whiteouts_may_be_files_with_an_attribute() {
    let world = world();
    mkdirs(&world, &["/a/d", "/b/d"]);
    for name in ["gone", "empty", "full"] {
        world.write_file(&format!("/b/d/{name}"), b"below");
        world.write_file(&format!("/a/d/{name}"), b"");
    }
    setxattr(&world, "/a/d", OPAQUE, b"x").unwrap();
    setxattr(&world, "/a/d/gone", "trusted.overlay.whiteout", b"y").unwrap();
    world.write_file("/a/d/full", b"above");
    setxattr(&world, "/a/d/full", "trusted.overlay.whiteout", b"y").unwrap();
    mount(&world, "/m", LAYERS).unwrap();
    assert_eq!(names(&world, "/m/d"), ["empty", "full"]);
    assert_eq!(world.stat("/m/d/gone").err(), Some(Errno::ENOENT));
    assert_eq!(world.read_file("/m/d/empty").unwrap(), b"");
    assert_eq!(world.read_file("/m/d/full").unwrap(), b"above");
}

#[test]
fn a_change_copies_the_file_with_all_it_has() {
    let world = world();
    mkdirs(&world, &["/b/d", "/b/d/e"]);
    world.write_file("/b/d/e/f", b"0123456789");
    let file = at(&world, "/b/d/e/f");
    file.chown(&world.cred, Some(7), Some(8)).unwrap();
    file.chmod(&world.cred, 0o4750).unwrap();
    setxattr(&world, "/b/d/e/f", "user.note", b"kept").unwrap();
    setxattr(&world, "/b/d/e/f", ACCESS_ACL, &acl(0o740, 9, 5)).unwrap();
    setxattr(&world, "/b/d/e", DEFAULT_ACL, &acl(0o700, 9, 7)).unwrap();
    world.clock.advance(100);
    mount(&world, "/m", LAYERS).unwrap();
    let (dir, before) = (world.stat("/m/d").unwrap(), world.stat("/m/d/e/f").unwrap());
    world.clock.advance(100);
    at(&world, "/m/d/e/f").chmod(&world.cred, 0o640).unwrap();
    let after = world.stat("/m/d/e/f").unwrap();
    assert_eq!((after.mode, after.uid, after.gid), (0o100640, 7, 8));
    assert_eq!((after.ino, after.dev), (before.ino, before.dev));
    assert_eq!(after.mtime, before.mtime);
    assert_eq!(world.stat("/m/d").unwrap().ino, dir.ino);
    assert_eq!(world.stat("/m/d").unwrap().mtime, dir.mtime);
    assert_eq!(world.read_file("/u/d/e/f").unwrap(), b"0123456789");
    assert_eq!(getxattr(&world, "/u/d/e/f", "user.note").unwrap(), b"kept");
    // The mask follows the mode.
    let lists = [
        ("/u/d/e/f", ACCESS_ACL, acl(0o640, 9, 4)),
        ("/u/d/e", DEFAULT_ACL, acl(0o700, 9, 7)),
    ];
    for (path, name, list) in lists {
        assert_eq!(getxattr(&world, path, name), Ok(list));
    }
    // The layer below is what it was.
    assert_eq!(world.stat("/b/d/e/f").unwrap().mode, 0o104750);
    let below = getxattr(&world, "/b/d/e/f", ACCESS_ACL);
    assert_eq!(below, Ok(acl(0o740, 9, 5)));
    assert_eq!(
        getxattr(&world, "/u/d", "trusted.overlay.impure").unwrap(),
        b"y"
    );
    assert!(getxattr(&world, "/u/d/e/f", ORIGIN).is_ok());
    assert_eq!(getxattr(&world, "/m/d/e/f", ORIGIN), Err(Errno::ENODATA));
    assert_eq!(
        at(&world, "/m/d/e/f").inode().listxattr().unwrap().len(),
        34
    );
    assert_eq!(names(&world, "/w/work"), [""; 0]);
}

#[test]
fn a_copy_has_the_holes_of_the_file() {
    let world = world();
    world.write_file("/b/f", b"start");
    write_at(&world, "/b/f", b"end", 9 << 20).unwrap();
    let size = world.stat("/b/f").unwrap().size + 5000;
    at(&world, "/b/f").truncate(&world.cred, size).unwrap();
    mount(&world, "/m", LAYERS).unwrap();
    write_at(&world, "/m/f", b"S", 0).unwrap();
    let (low, up) = (world.stat("/b/f").unwrap(), world.stat("/u/f").unwrap());
    assert_eq!((up.size, up.blocks), (low.size, low.blocks));
    let data = world.read_file("/m/f").unwrap();
    assert_eq!(
        (&data[..5], &data[9 << 20..][..4]),
        (&b"Start"[..], &b"end\0"[..])
    );
}

/// Whoever calls is killed once it was asked for so many times.
struct Dying(AtomicUsize);

impl Host for Dying {
    fn now(&self) -> Timespec {
        Timespec::default()
    }

    fn is_killed(&self) -> bool {
        let left = |left: usize| left.checked_sub(1);
        let (set, get) = (Ordering::Relaxed, Ordering::Relaxed);
        self.0.try_update(set, get, left).is_err()
    }
}

#[test]
fn who_is_killed_copies_no_further() {
    let world = world();
    world.write_file("/b/f", &vec![7; 5 << 20]);
    let mut minor = 700;
    let mut new_dev = || {
        minor += 1;
        Dev::new(0, minor)
    };
    let host = Arc::new(Dying(AtomicUsize::new(3)));
    let asked = asked(&world, LAYERS).unwrap();
    let overlay = Overlay::new(
        asked,
        &world.cred,
        &world.mounts,
        host.clone(),
        &mut new_dev,
    );
    let place = world.lookup("/m").unwrap();
    let flags = MountFlags::default();
    world.mounts.mount(&place, overlay.unwrap(), flags).unwrap();

    assert_eq!(write_at(&world, "/m/f", b"new", 0), Err(Errno::EINTR));
    assert_eq!(world.stat("/u/f").err(), Some(Errno::ENOENT));
    assert_eq!(names(&world, "/w/work"), [""; 0]);
    host.0.store(100, Ordering::Relaxed);
    assert_eq!(write_at(&world, "/m/f", b"new", 0), Ok(()));
    assert_eq!(world.read_file("/m/f").unwrap()[..4], *b"new\x07");
}

#[test]
fn a_file_is_one_file_before_and_after_it_is_copied() {
    let world = world();
    world.write_file("/b/f", b"old");
    mount(&world, "/m", LAYERS).unwrap();
    let before = world.open("/m/f", OpenFlags::O_RDONLY, 0).unwrap();
    let mapped = world.file(before).holder().unwrap();
    write_at(&world, "/m/f", b"new", 0).unwrap();
    let read = |fd: i32| {
        let mut data = [0; 3];
        world.file(fd).pread(&mut data, 0).unwrap();
        data
    };
    assert_eq!(&read(before), b"new");
    // But what was mapped stays the file it was.
    let mut data = [0; 3];
    mapped.read_at(0, &mut data).unwrap();
    assert_eq!(&data, b"old");
    let path = world.file(before).path().cloned().unwrap();
    assert!(path.same(&at(&world, "/m/f")));
}

#[test]
fn an_open_file_outlives_its_name() {
    let world = world();
    world.write_file("/b/f", b"old");
    mount(&world, "/m", LAYERS).unwrap();
    let fd = world.open("/m/f", OpenFlags::O_RDONLY, 0).unwrap();
    world.unlink("/m/f").unwrap();
    assert!(is_whiteout(&world, "/u/f"));
    let path = world.file(fd).path().cloned().unwrap();
    path.chmod(&world.cred, 0o600).unwrap();
    assert_eq!(path.metadata().perm, 0o600);
    assert_eq!(names(&world, "/m"), [""; 0]);
    assert!(is_whiteout(&world, "/u/f"));
    world.write_file("/m/f", b"another");
    let mut data = [0; 3];
    world.file(fd).pread(&mut data, 0).unwrap();
    assert_eq!(&data, b"old");
}

#[test]
fn what_is_made_where_something_was_hides_it() {
    let world = world();
    mkdirs(&world, &["/b/d"]);
    world.write_file("/b/d/f", b"old");
    mount(&world, "/m", LAYERS).unwrap();
    assert_eq!(world.rmdir("/m/d").err(), Some(Errno::ENOTEMPTY));
    world.unlink("/m/d/f").unwrap();
    assert!(is_whiteout(&world, "/u/d/f"));
    world.rmdir("/m/d").unwrap();
    assert!(is_whiteout(&world, "/u/d"));
    world.mkdir("/m/d").unwrap();
    assert_eq!(getxattr(&world, "/u/d", OPAQUE).unwrap(), b"y");
    assert_eq!(names(&world, "/m/d"), [""; 0]);
    world.rmdir("/m/d").unwrap();
    world.write_file("/m/d", b"a file");
    assert_eq!(world.read_file("/m/d").unwrap(), b"a file");
    assert_eq!(names(&world, "/w/work"), [""; 0]);
}

#[test]
fn a_directory_with_nothing_but_whiteouts_is_empty() {
    let world = world();
    mkdirs(&world, &["/b/d", "/b/e", "/b/top"]);
    world.write_file("/b/d/f", b"old");
    world.write_file("/b/e/f", b"old");
    mount(&world, "/m", LAYERS).unwrap();
    for dir in ["d", "e"] {
        world.unlink(&format!("/m/{dir}/f")).unwrap();
        assert_eq!(names(&world, &format!("/u/{dir}")), ["f"]);
    }
    mkdirs(&world, &["/m/new", "/m/other"]);
    world.write_file("/m/new/g", b"new");
    world.rename("/m/new", "/m/d", 0).unwrap();
    assert_eq!(names(&world, "/m/d"), ["g"]);
    assert_eq!(world.stat("/m/new").err(), Some(Errno::ENOENT));
    world.rename("/m/e", "/m/other/e", 0).unwrap_err();
    world.rmdir("/m/e").unwrap();
    assert!(is_whiteout(&world, "/u/e"));
    // A whiteout stays where the moved directory covered something.
    world.rename("/m/d", "/m/e", 0).unwrap();
    assert!(is_whiteout(&world, "/u/d"));
    assert_eq!(names(&world, "/m"), ["e", "other", "top"]);
    assert_eq!(names(&world, "/w/work"), [""; 0]);
}

#[test]
fn a_directory_moves_only_if_it_may_say_where_it_was() {
    let world = world();
    mkdirs(&world, &["/b/d", "/b/d/in", "/b/to"]);
    world.write_file("/b/d/in/f", b"deep");
    mount(&world, "/m", LAYERS).unwrap();
    assert_eq!(world.rename("/m/d", "/m/e", 0), Err(Errno::EXDEV));
    world.mkdir("/m/own").unwrap();
    world.rename("/m/own", "/m/to/own", 0).unwrap();
    unmount(&world, "/m");
    mount(&world, "/m", &format!("{LAYERS},redirect_dir=on")).unwrap();
    world.rename("/m/d", "/m/e", 0).unwrap();
    assert_eq!(getxattr(&world, "/u/e", REDIRECT).unwrap(), b"d");
    world.rename("/m/e/in", "/m/to/out", 0).unwrap();
    assert_eq!(getxattr(&world, "/u/to/out", REDIRECT).unwrap(), b"/d/in");
    assert_eq!(world.read_file("/m/to/out/f").unwrap(), b"deep");
    unmount(&world, "/m");
    // A mount that only follows them reads what another wrote.
    mount(&world, "/m", LAYERS).unwrap();
    assert_eq!(world.read_file("/m/to/out/f").unwrap(), b"deep");
    assert_eq!(names(&world, "/m/e"), [""; 0]);
    unmount(&world, "/m");
    mount(&world, "/m", &format!("{LAYERS},redirect_dir=nofollow")).unwrap();
    assert_eq!(world.stat("/m/to/out").err(), Some(Errno::EPERM));
}

#[test]
fn a_redirect_leads_nowhere_but_down() {
    let world = world();
    mkdirs(&world, &["/secret", "/u/d", "/u/e", "/u/f"]);
    for (dir, redirect) in [("d", &b"../secret"[..]), ("e", b"/../secret"), ("f", b"")] {
        setxattr(&world, &format!("/u/{dir}"), REDIRECT, redirect).unwrap();
    }
    mount(&world, "/m", LAYERS).unwrap();
    assert_eq!(world.stat("/m/d").err(), Some(Errno::EINVAL));
    assert_eq!(world.stat("/m/e").err(), Some(Errno::EACCES));
    assert_eq!(world.stat("/m/f").err(), Some(Errno::EINVAL));
}

#[test]
fn a_file_may_be_copied_without_its_data() {
    let world = world();
    world.write_file("/b/f", b"data");
    let layers = format!("{LAYERS},metacopy=on");
    mount(&world, "/m", &layers).unwrap();
    at(&world, "/m/f").chmod(&world.cred, 0o600).unwrap();
    assert_eq!(getxattr(&world, "/u/f", METACOPY).unwrap(), b"");
    assert_eq!(world.read_file("/u/f").unwrap(), [0; 4]);
    assert_eq!(
        world.stat("/m/f").unwrap().blocks,
        world.stat("/b/f").unwrap().blocks
    );
    world.rename("/m/f", "/m/g", 0).unwrap();
    assert_eq!(getxattr(&world, "/u/g", REDIRECT).unwrap(), b"f");
    unmount(&world, "/m");
    mount(&world, "/m", &layers).unwrap();
    assert_eq!(world.read_file("/m/g").unwrap(), b"data");
    write_at(&world, "/m/g", b"D", 0).unwrap();
    assert_eq!(getxattr(&world, "/u/g", METACOPY), Err(Errno::ENODATA));
    assert_eq!(world.read_file("/u/g").unwrap(), b"Data");
    unmount(&world, "/m");
    // A mount without metacopy does not trust such a file.
    setxattr(&world, "/u/g", METACOPY, b"").unwrap();
    mount(&world, "/m", &format!("{LAYERS},redirect_dir=on")).unwrap();
    assert_eq!(world.stat("/m/g").err(), Some(Errno::EPERM));
}

#[test]
fn data_may_be_in_layers_of_its_own() {
    let world = world();
    mkdirs(
        &world,
        &["/data", "/more", "/data/objects", "/more/objects"],
    );
    world.write_file("/data/objects/1", b"first");
    world.write_file("/more/objects/2", b"second");
    for (name, object, size) in [("one", "1", 5), ("two", "2", 6), ("lost", "3", 1)] {
        let path = format!("/a/{name}");
        world.write_file(&path, b"");
        at(&world, &path).truncate(&world.cred, size).unwrap();
        setxattr(&world, &path, METACOPY, b"").unwrap();
        setxattr(
            &world,
            &path,
            REDIRECT,
            format!("/objects/{object}").as_bytes(),
        )
        .unwrap();
    }
    mount(
        &world,
        "/m",
        "lowerdir=/a::/data::/more,upperdir=/u,workdir=/w",
    )
    .unwrap();
    assert_eq!(names(&world, "/m"), ["lost", "one", "two"]);
    assert_eq!(world.read_file("/m/one").unwrap(), b"first");
    assert_eq!(world.stat("/m/two").unwrap().size, 6);
    assert_eq!(world.read_file("/m/two").unwrap(), b"second");
    assert_eq!(world.stat("/m/lost").unwrap().size, 1);
    assert_eq!(world.read_file("/m/lost"), Err(Errno::ENOENT));
    write_at(&world, "/m/one", b"F", 0).unwrap();
    assert_eq!(world.read_file("/u/one").unwrap(), b"First");
}

#[test]
fn a_digest_that_nobody_can_check_is_refused() {
    let world = world();
    mkdirs(&world, &["/data"]);
    world.write_file("/data/1", b"x");
    for (name, mark) in [("with", &[0u8, 4, 0, 1][..]), ("without", b"")] {
        world.write_file(&format!("/a/{name}"), b"x");
        setxattr(&world, &format!("/a/{name}"), METACOPY, mark).unwrap();
        setxattr(&world, &format!("/a/{name}"), REDIRECT, b"/1").unwrap();
    }
    for (verity, with, without) in [
        ("off", Ok(()), Ok(())),
        ("on", Err(Errno::EIO), Ok(())),
        ("require", Err(Errno::EIO), Err(Errno::EIO)),
    ] {
        let options = format!("lowerdir=/a::/data,verity={verity}");
        mount(&world, "/m", &options).unwrap();
        assert_eq!(world.read_file("/m/with").map(drop), with, "{verity}");
        assert_eq!(world.read_file("/m/without").map(drop), without, "{verity}");
        unmount(&world, "/m");
    }
}

#[test]
fn links_part_unless_there_is_an_index() {
    for (options, data, nlink) in [("", &b"old"[..], 2), (",index=on", b"new", 2)] {
        let world = world();
        world.write_file("/b/one", b"old");
        world.link("/b/one", "/b/two").unwrap();
        mount(&world, "/m", &format!("{LAYERS}{options}")).unwrap();
        write_at(&world, "/m/one", b"new", 0).unwrap();
        assert_eq!(world.read_file("/m/one").unwrap(), b"new");
        assert_eq!(world.read_file("/m/two").unwrap(), data, "{options}");
        assert_eq!(world.stat("/m/two").unwrap().nlink, nlink);
        if !options.is_empty() {
            assert_eq!(
                world.stat("/m/one").unwrap().ino,
                world.stat("/m/two").unwrap().ino
            );
            world.link("/m/two", "/m/three").unwrap();
            assert_eq!(world.stat("/m/one").unwrap().nlink, 3);
            for name in ["one", "two", "three"] {
                assert_eq!(names(&world, "/w/index").len(), 1);
                world.unlink(&format!("/m/{name}")).unwrap();
            }
            assert_eq!(names(&world, "/w/index"), [""; 0]);
        }
    }
}

#[test]
fn a_listing_goes_on_while_the_directory_is_copied_up() {
    let world = world();
    mkdirs(&world, &["/b/d"]);
    for number in 0..500 {
        world.write_file(&format!("/b/d/file-{number}"), b"");
    }
    mount(&world, "/m", LAYERS).unwrap();
    let flags = OpenFlags::O_RDONLY | OpenFlags::O_DIRECTORY;
    let fd = world.open("/m/d", flags, 0).unwrap();
    let dir = world.file(fd);
    let mut seen = Vec::new();
    loop {
        let some = common::world::getdents(&dir, 700).unwrap();
        if some.is_empty() {
            break;
        }
        for record in some
            .into_iter()
            .filter(|record| !record.name.starts_with('.'))
        {
            world.unlink(&format!("/m/d/{}", record.name)).unwrap();
            seen.push(record.name);
        }
    }
    assert_eq!(seen.len(), 500);
    assert_eq!(names(&world, "/m/d"), [""; 0]);
    world.rmdir("/m/d").unwrap();
}

#[test]
fn a_merged_listing_resumes_where_it_was() {
    let world = world();
    mkdirs(&world, &["/a/d", "/b/d"]);
    for number in 0..300 {
        let layer = if number % 2 == 0 { "a" } else { "b" };
        world.write_file(&format!("/{layer}/d/file-{number}"), b"");
    }
    let mounted = mount(&world, "/m", LAYERS).unwrap();
    let flags = OpenFlags::O_RDONLY | OpenFlags::O_DIRECTORY;
    let fd = world.open("/m/d", flags, 0).unwrap();
    let mut seen = Vec::new();
    let mut round = 0;
    loop {
        let some = common::world::getdents(&world.file(fd), 500).unwrap();
        if some.is_empty() {
            break;
        }
        round += 1;
        match round % 3 {
            0 => drop(mounted.drop_caches()),
            1 => world.write_file(&format!("/m/d/late-{round}"), b""),
            _ => {}
        }
        for record in some {
            let path = format!("/m/d/{}", record.name);
            if record.name.starts_with("file-") {
                assert_eq!(world.stat(&path).unwrap().ino, record.ino);
                seen.push(record.name);
            }
        }
    }
    seen.sort();
    seen.dedup();
    assert_eq!(seen.len(), 300);
}

/// A directory whose names have positions that take all of 63 bits, two names
/// at each but the first, or the root above it, or a file in it.
struct Wide {
    ino: u64,
}

impl Wide {
    const NAMES: u64 = 201;
    const ROOT: u64 = 1;
    const DIR: u64 = 2;
    /// The number of the first file.
    const FILES: u64 = 3;

    fn position(name: u64) -> u64 {
        name.div_ceil(2) * (LISTING_END / Wide::NAMES.div_ceil(2)) + 5
    }
}

impl FileSystem for Wide {
    fn root(&self) -> Arc<dyn Inode> {
        Arc::new(Wide { ino: Wide::ROOT })
    }

    fn name_lock(&self) -> Option<&NameLock> {
        None
    }

    fn dev(&self) -> Dev {
        Dev::new(0, 831)
    }

    fn name(&self) -> &'static str {
        "wide"
    }
}

impl Inode for Wide {
    fn metadata(&self) -> Metadata {
        let file_type = match self.ino < Wide::FILES {
            true => FileType::Directory,
            false => FileType::Regular,
        };
        Metadata::kept_by_kernel(self.ino, file_type, 0o755)
    }

    fn setattr(&self, _: &SetAttr) -> vfs::Result<()> {
        Err(Errno::EROFS)
    }

    fn lookup(&self, name: &[u8]) -> vfs::Result<Arc<dyn Inode>> {
        let number = std::str::from_utf8(name).unwrap().parse::<u64>();
        let ino = match (self.ino, number) {
            (Wide::ROOT, _) if name == b"d" => Wide::DIR,
            (Wide::DIR, Ok(number)) if number < Wide::NAMES => Wide::FILES + number,
            _ => return Err(Errno::ENOENT),
        };
        Ok(Arc::new(Wide { ino }))
    }

    fn readdir(&self, cookie: u64, emit: &mut dyn FnMut(DirEntry<'_>) -> bool) -> vfs::Result<()> {
        self.readdir_from(&mut Listing::default(), cookie, emit)
    }

    fn readdir_from(
        &self,
        listing: &mut Listing,
        cookie: u64,
        emit: &mut dyn FnMut(DirEntry<'_>) -> bool,
    ) -> vfs::Result<()> {
        let after = std::str::from_utf8(&listing.after).unwrap().parse();
        let after = after.ok().filter(|&after| Wide::position(after) == cookie);
        for name in (0..Wide::NAMES).filter(|&name| Wide::position(name) >= cookie) {
            if after.is_some_and(|after| name <= after) {
                continue;
            }
            let text = name.to_string();
            let entry = DirEntry {
                ino: name + Wide::FILES,
                file_type: Some(FileType::Regular),
                name: text.as_bytes(),
                next: Wide::position(name) + u64::from(name % 2 == 0),
            };
            if !emit(entry) {
                break;
            }
        }
        Ok(())
    }
}

fn mount_wide(world: &World) {
    mkdirs(world, &["/wide", "/none", "/m2"]);
    let fs = Arc::new(Wide { ino: Wide::ROOT });
    let flags = MountFlags::default();
    world.mounts.mount(&at(world, "/wide"), fs, flags).unwrap();
}

/// The files with a number for a name in the directory at `path`, read with a
/// buffer of `len` bytes, and `between` after each call.
fn numbers(world: &World, path: &str, len: usize, between: impl Fn()) -> Vec<u64> {
    let flags = OpenFlags::O_RDONLY | OpenFlags::O_DIRECTORY;
    let dir = world.file(world.open(path, flags, 0).unwrap());
    let mut seen = Vec::new();
    loop {
        let some = common::world::getdents(&dir, len).unwrap();
        if some.is_empty() {
            return seen;
        }
        let some = some.iter().map(|record| record.name.parse::<u64>());
        seen.extend(some.filter_map(|number| number.ok()));
        assert!(seen.len() <= 201, "{path}, {len} bytes: {seen:?}");
        between();
    }
}

/// The listing of a directory that one layer has alone goes on at whatever
/// positions the layer gives, through an overlay on an overlay as well.
#[test]
fn a_layer_may_have_any_positions() {
    let world = world();
    mount_wide(&world);
    mount(&world, "/m", "lowerdir=/wide:/none").unwrap();
    mount(&world, "/m2", "lowerdir=/m:/none").unwrap();
    let all: Vec<_> = (0..Wide::NAMES).collect();
    for path in ["/m/d", "/m2/d"] {
        for len in [24, 100, 8192] {
            let seen = numbers(&world, path, len, || {});
            assert_eq!(seen, all, "{path}, {len} bytes");
        }
    }
}

/// So it does when a new name brings the directory into the upper layer.
#[test]
fn a_listing_keeps_its_positions_when_the_directory_is_copied_up() {
    for len in [24, 100, 4096] {
        let world = world();
        mount_wide(&world);
        let options = "lowerdir=/wide:/none,upperdir=/u,workdir=/w";
        mount(&world, "/m", options).unwrap();
        let mut seen = numbers(&world, "/m/d", len, || {
            world.write_file("/m/d/new", b"");
        });
        // The first call may have room for `.` alone, and the listing begin
        // as that of a merged directory.
        seen.sort();
        let all: Vec<_> = (0..Wide::NAMES).collect();
        assert_eq!(seen, all, "{len} bytes");
        assert_eq!(names(&world, "/u/d"), ["new"]);
    }
}

#[test]
fn numbers_tell_the_files_of_layers_apart() {
    for (options, one_dev) in [("", false), (",xino=on", true)] {
        let world = world();
        for (minor, dir) in [(50, "/a"), (51, "/b")] {
            let place = world.lookup(dir).unwrap();
            world
                .mounts
                .mount(&place, world.tmpfs(minor), vfs::MountFlags::default())
                .unwrap();
            world.mkdir(&format!("{dir}/dir{minor}")).unwrap();
            world.write_file(&format!("{dir}/file{minor}"), b"");
        }
        world.write_file("/u/own", b"");
        let overlay = mount(&world, "/m", &format!("{LAYERS}{options}")).unwrap();
        let dev = overlay.dev().encode();
        let stats: Vec<_> = ["file50", "file51", "own"]
            .iter()
            .map(|name| world.stat(&format!("/m/{name}")).unwrap())
            .collect();
        assert_eq!(world.stat("/m/dir50").unwrap().dev, dev);
        assert_eq!(world.stat("/m/dir51").unwrap().dev, dev);
        assert_eq!(
            stats.iter().all(|stat| stat.dev == dev),
            one_dev,
            "{options}"
        );
        let mut ids: Vec<_> = stats.iter().map(|stat| (stat.dev, stat.ino)).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), 3);
        write_at(&world, "/m/file51", b"x", 0).unwrap();
        let after = world.stat("/m/file51").unwrap();
        assert_eq!((after.dev, after.ino), (stats[1].dev, stats[1].ino));
        unmount(&world, "/m");
        mount(&world, "/m", &format!("{LAYERS}{options}")).unwrap();
        assert_eq!(world.stat("/m/file51").unwrap().ino, after.ino);
    }
}

#[test]
fn the_mounter_has_to_have_access_too() {
    let mut world = world();
    for dir in ["/a", "/b", "/u", "/w", "/m"] {
        at(&world, dir)
            .chown(&world.cred, Some(5), Some(5))
            .unwrap();
    }
    for (name, mode) in [("mine", 0o600), ("other", 0o604)] {
        let path = format!("/b/{name}");
        world.write_file(&path, b"x");
        at(&world, &path).chmod(&world.cred, mode).unwrap();
    }
    for option in ["", ",override_creds", ",nooverride_creds"] {
        world.cred = std::sync::Arc::new(Cred::user(5, 5));
        mount(&world, "/m", &format!("{LAYERS},userxattr{option}")).unwrap();
        world.cred = std::sync::Arc::new(Cred::root());
        assert_eq!(world.read_file("/m/mine"), Err(Errno::EACCES), "{option}");
        assert_eq!(world.read_file("/m/other").unwrap(), b"x");
    }
    // The copy is the mounter's to make, though the file is not theirs.
    write_at(&world, "/m/other", b"y", 0).unwrap();
    assert_eq!(world.read_file("/b/other").unwrap(), b"x");
    assert!(getxattr(&world, "/u/other", "user.overlay.origin").is_ok());
}

/// The way through a directory too, for its owner as well.
#[test]
fn the_mounter_has_to_get_through_directories_too() {
    let mut world = world();
    for dir in ["/a", "/b", "/u", "/w", "/m"] {
        at(&world, dir)
            .chown(&world.cred, Some(5), Some(5))
            .unwrap();
    }
    for (name, mode) in [("private", 0o700), ("open", 0o711)] {
        let path = format!("/b/{name}");
        mkdirs(&world, &[&path, &format!("{path}/dir")]);
        world.write_file(&format!("{path}/dir/file"), b"x");
        at(&world, &path)
            .chown(&world.cred, Some(7), Some(7))
            .unwrap();
        at(&world, &path).chmod(&world.cred, mode).unwrap();
    }
    world.cred = std::sync::Arc::new(Cred::user(5, 5));
    mount(&world, "/m", &format!("{LAYERS},userxattr")).unwrap();
    world.cred = std::sync::Arc::new(Cred::user(7, 7));
    for _ in 0..2 {
        assert_eq!(world.read_file("/b/private/dir/file").unwrap(), b"x");
        assert_eq!(world.read_file("/m/open/dir/file").unwrap(), b"x");
        assert_eq!(world.read_file("/m/private/dir/file"), Err(Errno::EACCES));
    }
}

#[test]
fn attributes_of_an_overlay_show_by_another_name_in_one_within() {
    let world = world();
    mkdirs(&world, &["/b/d"]);
    mount(&world, "/m", LAYERS).unwrap();
    setxattr(&world, "/m/d", OPAQUE, b"y").unwrap();
    let stored = getxattr(&world, "/u/d", "trusted.overlay.overlay.opaque");
    assert_eq!(stored.unwrap(), b"y");
    assert_eq!(getxattr(&world, "/m/d", OPAQUE).unwrap(), b"y");
    let names = at(&world, "/m/d").inode().listxattr().unwrap();
    assert_eq!(names, b"trusted.overlay.opaque\0");
}

#[test]
fn without_an_upper_layer_nothing_changes() {
    let world = world();
    world.write_file("/b/f", b"x");
    let overlay = mount(&world, "/m", "lowerdir=/a:/b").unwrap();
    assert!(overlay.read_only());
    assert_eq!(overlay.remount(false), Err(Errno::EROFS));
    assert_eq!(world.mkdir("/m/d"), Err(Errno::EROFS));
    assert_eq!(world.unlink("/m/f"), Err(Errno::EROFS));
    assert_eq!(
        world.open("/m/f", OpenFlags::O_WRONLY, 0),
        Err(Errno::EROFS)
    );
    let file = at(&world, "/m/f");
    assert_eq!(file.inode().setattr(&SetAttr::default()), Err(Errno::EROFS));
}

#[test]
fn files_without_a_name_are_in_the_upper_layer() {
    let world = world();
    mkdirs(&world, &["/b/d"]);
    mount(&world, "/m", LAYERS).unwrap();
    let flags = OpenFlags::O_RDWR | OpenFlags::O_TMPFILE;
    let fd = world.open("/m/d", flags, 0o600).unwrap();
    world.file(fd).write(b"new").unwrap();
    let linked = world.vfs.linkat(
        &world.caller(),
        fd,
        b"",
        AT_FDCWD,
        b"/m/d/f",
        AtFlags::AT_EMPTY_PATH,
    );
    linked.unwrap();
    assert_eq!(world.read_file("/u/d/f").unwrap(), b"new");
    assert_eq!(names(&world, "/m/d"), ["f"]);
    assert_eq!(getxattr(&world, "/u/d/f", ORIGIN), Err(Errno::ENODATA));
}

#[test]
fn a_whiteout_is_not_made_by_hand() {
    let world = world();
    mount(&world, "/m", LAYERS).unwrap();
    let made = |dev| {
        let kind = 0o020000;
        world
            .vfs
            .mknodat(&world.caller(), AT_FDCWD, b"/m/dev", kind, dev)
    };
    assert_eq!(made(WHITEOUT_DEV), Err(Errno::EPERM));
    assert_eq!(made(Dev::new(1, 3)), Ok(()));
    let moved = world.rename("/m/dev", "/m/null", vfs::RENAME_WHITEOUT);
    assert_eq!(moved, Err(Errno::EINVAL));
}

/// A user namespace whose user 0 is `first` outside.
fn owners(first: u32) -> UserNs {
    let root = Cred::root();
    let member = root.enter_new_user_ns(7).unwrap();
    let map = format!("0 {first} 1000");
    for kind in [IdKind::User, IdKind::Group] {
        let set = member.user_ns.set_map(kind, map.as_bytes(), &root, &root);
        set.unwrap();
    }
    member.user_ns
}

/// Gives the files of the mount at `path` other owners, and mounts it over
/// itself.
fn give(world: &World, path: &str, owners: &UserNs) {
    let at = world.lookup(path).unwrap();
    let (root, apart) = world.mounts.copy_apart(&at, false).unwrap();
    let owners = Some((owners, &*world.cred));
    apart
        .set_flags(&root, false, owners, |flags| flags)
        .unwrap();
    world.mounts.move_mount(&root, &at).unwrap();
}

#[test]
fn layers_and_the_overlay_may_have_other_owners() {
    let world = world();
    mkdirs(&world, &["/b/d", "/up", "/up/u", "/up/w"]);
    world.write_file("/b/d/f", b"data");
    let file = at(&world, "/b/d/f");
    file.chown(&world.cred, Some(3), Some(4)).unwrap();
    give(&world, "/b", &owners(10_000));
    let options = "lowerdir=/b,upperdir=/up/u,workdir=/up/w";
    mount(&world, "/m", options).unwrap();
    let owner = |path: &str| {
        let stat = world.stat(path).unwrap();
        (stat.uid, stat.gid)
    };
    // What is copied up belongs to whom it showed as belonging to.
    assert_eq!(owner("/m/d/f"), (10_003, 10_004));
    write_at(&world, "/m/d/f", b"new", 0).unwrap();
    assert_eq!(owner("/m/d/f"), (10_003, 10_004));
    assert_eq!(owner("/up/u/d/f"), (10_003, 10_004));
    unmount(&world, "/m");

    // An upper layer keeps what its filesystem calls the owners.
    give(&world, "/up", &owners(10_000));
    at(&world, "/up/u")
        .chown(&world.cred, Some(10_000), None)
        .unwrap();
    let anyone = world
        .vfs
        .mkdirat(&world.caller(), AT_FDCWD, b"/up/u/x", 0o755);
    assert_eq!(anyone, Err(Errno::EOVERFLOW));
}

#[test]
fn capabilities_are_for_the_root_that_the_overlay_shows() {
    let mut world = world();
    mkdirs(&world, &["/up", "/up/u", "/up/w"]);
    world.write_file("/b/f", b"data");
    // Revision 2 of `struct vfs_cap_data`, which names no root and so is for
    // user 0, and revision 3, which ends in the root's id.
    let plain = [[0, 0, 0, 2], [0, 4, 0, 0], [0; 4], [0; 4], [0; 4]].concat();
    let of = |root: u32| {
        let mut caps = plain.clone();
        caps[3] = 3;
        caps.extend(root.to_le_bytes());
        caps
    };
    let name = "security.capability";
    setxattr(&world, "/b/f", name, &plain).unwrap();
    give(&world, "/b", &owners(10_000));
    let options = "lowerdir=/b,upperdir=/up/u,workdir=/up/w";
    mount(&world, "/m", options).unwrap();
    assert_eq!(getxattr(&world, "/m/f", name), Ok(of(10_000)));
    at(&world, "/m/f").chmod(&world.cred, 0o755).unwrap();
    assert_eq!(getxattr(&world, "/up/u/f", name), Ok(of(10_000)));
    assert_eq!(getxattr(&world, "/m/f", name), Ok(of(10_000)));
    unmount(&world, "/m");

    world.unlink("/up/u/f").unwrap();
    give(&world, "/up", &owners(10_000));
    // Somebody the upper layer has a name for.
    let mut cred = Cred::root();
    (cred.fsuid, cred.fsgid) = (10_000, 10_000);
    world.cred = Arc::new(cred);
    mount(&world, "/m", options).unwrap();
    at(&world, "/m/f").chmod(&world.cred, 0o700).unwrap();
    assert_eq!(getxattr(&world, "/up/u/f", name), Ok(plain.clone()));
    setxattr(&world, "/m/f", name, &of(10_005)).unwrap();
    assert_eq!(getxattr(&world, "/up/u/f", name), Ok(of(5)));
    assert_eq!(getxattr(&world, "/m/f", name), Ok(of(10_005)));
}

/// Whether user `id` may read `path`.
fn reads(world: &World, path: &str, id: u32) -> Result<(), Errno> {
    at(world, path).access(&Cred::user(id, id), Access::READ)
}

#[test]
fn lists_belong_to_the_file_the_overlay_shows() {
    let world = world();
    mkdirs(&world, &["/b/d"]);
    world.write_file("/b/d/f", b"data");
    world.write_file("/b/d/g", b"data");
    at(&world, "/b/d/f").chmod(&world.cred, 0o600).unwrap();
    setxattr(&world, "/b/d", DEFAULT_ACL, &acl(0o700, 8, 7)).unwrap();
    mount(&world, "/m", LAYERS).unwrap();
    assert_eq!(reads(&world, "/m/d/f", 9), Err(Errno::EACCES));
    setxattr(&world, "/m/d/f", ACCESS_ACL, &acl(0o600, 9, 4)).unwrap();
    assert_eq!(reads(&world, "/m/d/f", 9), Ok(()));
    assert_eq!(getxattr(&world, "/b/d/f", ACCESS_ACL), Err(Errno::ENODATA));
    // What is made in a directory gets its default list, also where a
    // whiteout was.
    for name in ["/m/d/new", "/m/d/g"] {
        let _ = world.unlink(name);
        world.write_file(name, b"");
        assert_eq!(getxattr(&world, name, ACCESS_ACL), Ok(acl(0o600, 8, 4)));
        assert_eq!(world.stat(name).unwrap().mode, 0o100640);
    }
    unmount(&world, "/m");
    mount(&world, "/m", "lowerdir=/u:/b").unwrap();
    assert_eq!(reads(&world, "/m/d/f", 9), Ok(()));
    assert_eq!(reads(&world, "/m/d/f", 10), Err(Errno::EACCES));
    unmount(&world, "/m");

    // To remove what a lower file does not have copies nothing.
    mount(&world, "/m", "lowerdir=/b,upperdir=/u,workdir=/w").unwrap();
    world.write_file("/b/plain", b"data");
    let removed = setxattr(&world, "/m/plain", ACCESS_ACL, b"");
    assert_eq!(removed, Err(Errno::ENODATA));
    assert!(world.lookup("/u/plain").is_err());
    assert_eq!(setxattr(&world, "/m/d/f", ACCESS_ACL, b""), Ok(()));
    assert_eq!(setxattr(&world, "/m/d/f", ACCESS_ACL, b""), Ok(()));
}

#[test]
fn a_layer_without_lists_takes_no_file_with_one() {
    let world = world();
    mkdirs(&world, &["/ram", "/b/d"]);
    world.write_file("/b/d/f", b"data");
    world.write_file("/b/d/plain", b"data");
    setxattr(&world, "/b/d/f", ACCESS_ACL, &acl(0o600, 9, 4)).unwrap();
    let ramfs = vfs::tmpfs::Tmpfs::ramfs(Dev::new(0, 77), world.clock.clone(), &world.cred);
    let place = at(&world, "/ram");
    let flags = vfs::MountFlags::default();
    world.mounts.mount(&place, ramfs, flags).unwrap();
    mkdirs(&world, &["/ram/u", "/ram/w"]);
    mount(&world, "/m", "lowerdir=/b,upperdir=/ram/u,workdir=/ram/w").unwrap();
    let changed = at(&world, "/m/d/f").chmod(&world.cred, 0o600);
    assert_eq!(changed, Err(Errno::EOPNOTSUPP));
    assert_eq!(at(&world, "/m/d/plain").chmod(&world.cred, 0o600), Ok(()));
    let set = setxattr(&world, "/m/d/plain", ACCESS_ACL, &acl(0o600, 9, 4));
    assert_eq!(set, Err(Errno::EOPNOTSUPP));
    assert_eq!(reads(&world, "/m/d/f", 9), Ok(()));
}

#[test]
fn lists_have_the_owners_of_the_layer_and_the_overlay() {
    let world = world();
    mkdirs(&world, &["/b/d"]);
    world.write_file("/b/d/f", b"data");
    world.write_file("/b/d/g", b"data");
    setxattr(&world, "/b/d/f", ACCESS_ACL, &acl(0o600, 9, 4)).unwrap();
    setxattr(&world, "/b/d/g", ACCESS_ACL, &acl(0o600, 5000, 4)).unwrap();
    give(&world, "/b", &owners(10_000));
    mount(&world, "/m", LAYERS).unwrap();
    let list = |path: &str| getxattr(&world, path, ACCESS_ACL);
    assert_eq!(list("/m/d/f"), Ok(acl(0o600, 10_009, 4)));
    assert_eq!(list("/m/d/g"), Ok(acl(0o600, u32::MAX, 4)));
    assert_eq!(reads(&world, "/m/d/f", 10_009), Ok(()));
    assert_eq!(reads(&world, "/m/d/f", 9), Err(Errno::EACCES));
    let copy = |path: &str| at(&world, path).chmod(&world.cred, 0o660);
    assert_eq!(copy("/m/d/f"), Ok(()));
    assert_eq!(list("/u/d/f"), Ok(acl(0o600, 10_009, 6)));
    // Who the list names has no name in the layer above.
    assert_eq!(copy("/m/d/g"), Err(Errno::EINVAL));
}

#[test]
fn an_overlay_gives_its_files_other_owners() {
    let world = world();
    mkdirs(&world, &["/b/d"]);
    world.write_file("/b/d/f", b"data");
    mount(&world, "/m", LAYERS).unwrap();
    give(&world, "/m", &owners(10_000));
    let file = at(&world, "/m/d/f");
    assert_eq!(file.metadata().uid, 10_000);
    file.chown(&world.cred, Some(10_009), None).unwrap();
    assert_eq!(world.stat("/m/d/f").unwrap().uid, 10_009);
    assert_eq!(world.stat("/u/d/f").unwrap().uid, 9);
}
