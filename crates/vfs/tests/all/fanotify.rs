//! The groups of fanotify: what each kind of group is told, what its marks
//! hear and ignore, when they end, and what its events and marks take of its
//! user's memory. `user::fanotify` checks the events of each operation against
//! Linux.

use crate::common;

use std::any::Any;
use std::cell::RefCell;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::thread;
use std::time::{Duration, Instant};

use abi::{
    FanFlags, FanInfo, FanMarkFlags, FanMask, FanotifyEventMetadata, FanotifyInfoFid, FileHandle,
    Pod, WatchMask,
};
use common::{World, RDONLY, WRONLY};
use vfs::notify::{self, Actor, Extent, Group, Happened, Instance, GROUP_LIMITS};
use vfs::{
    Dev, Errno, FileSystem, FileType, Handle, Inode, Metadata, MountFlags, NameLock, Path, SetAttr,
    Tag,
};

const FID: FanFlags = FanFlags::FAN_REPORT_FID;
const DIR_FID: FanFlags = FanFlags::FAN_REPORT_DIR_FID;
const NAME: FanFlags = FanFlags(DIR_FID.0 | FanFlags::FAN_REPORT_NAME.0);
const TARGET: FanFlags = FanFlags(NAME.0 | FID.0 | FanFlags::FAN_REPORT_TARGET_FID.0);
const PATHS: FanFlags = FanFlags(0);

const ADD: FanMarkFlags = FanMarkFlags(0);
const NOTHING: FanMask = FanMask(0);
const FSID: Option<([i32; 2], bool)> = Some(([7, 8], false));

/// The user of the groups whose limits no test reaches.
const USER: u32 = 1;

thread_local! {
    /// Who acts on this thread: every test has threads of its own.
    static ACTOR: RefCell<Option<Actor>> = const { RefCell::new(None) };
}

/// From here on another process acts on this thread.
fn act_as_another() {
    act_as_one_with(None);
}

fn act_as_one_with(names: Option<(Arc<dyn Any + Send + Sync>, usize)>) {
    notify::set_actor(|_| ACTOR.with(|actor| actor.borrow().clone()));
    static LAST: AtomicU64 = AtomicU64::new(0);
    let actor = Actor {
        serial: LAST.fetch_add(1, Ordering::Relaxed) + 1,
        id: 1,
        names,
    };
    ACTOR.with(|current| *current.borrow_mut() = Some(actor));
}

/// A world that no mark on a filesystem of another test reaches.
fn world() -> World {
    static MINOR: AtomicU32 = AtomicU32::new(1000);
    World::on(Dev::new(0, MINOR.fetch_add(1, Ordering::Relaxed)))
}

fn group(user: u32, flags: FanFlags) -> Group {
    Group::new(user, flags, || {}).unwrap()
}

/// A group of `flags` whose mark on the file at `path` wants `mask`.
fn marked(world: &World, flags: FanFlags, path: &str, mask: FanMask) -> Group {
    let group = group(USER, flags);
    mark(world, &group, path, Extent::File, mask, ADD).unwrap();
    group
}

fn mark(
    world: &World,
    group: &Group,
    path: &str,
    extent: Extent,
    mask: FanMask,
    flags: FanMarkFlags,
) -> vfs::Result<()> {
    group.mark(&world.lookup(path).unwrap(), extent, mask, flags, FSID)
}

/// The handles that the records of events have, with the names that a test
/// expects them under.
struct Names(Vec<(String, Handle)>);

impl Names {
    fn of(world: &World, paths: &[&str]) -> Names {
        let handle = |path: &&str| {
            let handle = Handle::of(&**world.lookup(path).unwrap().inode());
            (path.to_string(), handle)
        };
        Names(paths.iter().map(handle).collect())
    }

    fn find(&self, kind: i32, bytes: &[u8]) -> &str {
        let is_it = |handle: &Handle| handle.kind == kind && handle.bytes == bytes;
        let found = self.0.iter().find(|(_, handle)| is_it(handle));
        found.map_or("?", |(name, _)| name)
    }
}

fn shown_mask(mask: u64) -> String {
    let names = [
        (FanMask::FAN_ACCESS, "ACCESS"),
        (FanMask::FAN_MODIFY, "MODIFY"),
        (FanMask::FAN_ATTRIB, "ATTRIB"),
        (FanMask::FAN_CLOSE_WRITE, "CLOSE_WRITE"),
        (FanMask::FAN_CLOSE_NOWRITE, "CLOSE_NOWRITE"),
        (FanMask::FAN_OPEN, "OPEN"),
        (FanMask::FAN_MOVED_FROM, "MOVED_FROM"),
        (FanMask::FAN_MOVED_TO, "MOVED_TO"),
        (FanMask::FAN_CREATE, "CREATE"),
        (FanMask::FAN_DELETE, "DELETE"),
        (FanMask::FAN_DELETE_SELF, "DELETE_SELF"),
        (FanMask::FAN_MOVE_SELF, "MOVE_SELF"),
        (FanMask::FAN_Q_OVERFLOW, "Q_OVERFLOW"),
        (FanMask::FAN_RENAME, "RENAME"),
        (FanMask::FAN_ONDIR, "ONDIR"),
    ];
    let mut rest = mask;
    let mut shown = Vec::new();
    for (bit, name) in names {
        if rest & bit.0 != 0 {
            shown.push(name.to_owned());
            rest &= !bit.0;
        }
    }
    if rest != 0 {
        shown.push(format!("{rest:#x}"));
    }
    shown.join("|")
}

/// Reads the events that `group` holds: each with its mask, the path that a
/// descriptor would be of, and its records.
fn events(group: &Group, names: &Names) -> Vec<String> {
    let mut shown = Vec::new();
    let mut buf = [0xff; 4096];
    let pending = group.pending(0);
    let mut read = 0;
    while let Some(event) = group.next(buf.len(), 0) {
        let event = event.unwrap();
        let len = group.write(&event, -1, 42, 0, &mut buf);
        assert_eq!(len, group.len_of(&event));
        read += len;
        let head_len = size_of::<FanotifyEventMetadata>();
        let head = FanotifyEventMetadata::read_from(&buf[..head_len]).unwrap();
        assert_eq!((head.event_len as usize, head.pid), (len, 42));
        let mut line = shown_mask(head.mask);
        if let Some(path) = event.file() {
            let name = names
                .0
                .iter()
                .find(|(_, handle)| *handle == Handle::of(&**path.inode()));
            line += &format!(" file {}", name.map_or("?", |(name, _)| name));
        }
        let mut rest = &buf[head_len..len];
        while !rest.is_empty() {
            line += &record(&mut rest, names);
        }
        shown.push(line);
    }
    assert_eq!(read, pending, "what FIONREAD says");
    shown
}

/// Takes the first record off `rest`.
fn record(rest: &mut &[u8], names: &Names) -> String {
    let (info_len, file_len) = (size_of::<FanotifyInfoFid>(), size_of::<FileHandle>());
    let info = FanotifyInfoFid::read_from(&rest[..info_len]).unwrap();
    assert_eq!(info.fsid, FSID.unwrap().0);
    let (record, others) = rest.split_at(info.hdr.len as usize);
    *rest = others;
    let file = FileHandle::read_from(&record[info_len..info_len + file_len]).unwrap();
    let (handle, name) = record[info_len + file_len..].split_at(file.handle_bytes as usize);
    let shown = names.find(file.handle_type, handle);
    let name = String::from_utf8(name.to_vec()).unwrap();
    let name = name.trim_end_matches('\0');
    match FanInfo(info.hdr.info_type) {
        FanInfo::FAN_EVENT_INFO_TYPE_FID => format!(" fid({shown})"),
        FanInfo::FAN_EVENT_INFO_TYPE_DFID => format!(" dfid({shown})"),
        FanInfo::FAN_EVENT_INFO_TYPE_DFID_NAME => format!(" at({shown} {name})"),
        FanInfo::FAN_EVENT_INFO_TYPE_OLD_DFID_NAME => format!(" old({shown} {name})"),
        FanInfo::FAN_EVENT_INFO_TYPE_NEW_DFID_NAME => format!(" new({shown} {name})"),
        other => panic!("a record of the type {}", other.0),
    }
}

fn all(masks: &[FanMask]) -> FanMask {
    masks.iter().fold(NOTHING, |all, &mask| all | mask)
}

/// What a file gets when it is made, opened and closed.
fn from_birth() -> FanMask {
    all(&[
        FanMask::FAN_CREATE,
        FanMask::FAN_OPEN,
        FanMask::FAN_CLOSE_WRITE,
        FanMask::FAN_EVENT_ON_CHILD,
    ])
}

#[test]
fn the_flags_of_a_group_say_what_its_events_show() {
    let world = world();
    world.mkdir("/dir").unwrap();
    let kinds: [(FanFlags, &[&str]); 6] = [
        (PATHS, &["CLOSE_WRITE|OPEN file /dir/new"]),
        (FID, &["CREATE fid(/dir)", "CLOSE_WRITE|OPEN fid(/dir/new)"]),
        (DIR_FID, &["CLOSE_WRITE|OPEN|CREATE dfid(/dir)"]),
        (NAME, &["CLOSE_WRITE|OPEN|CREATE at(/dir new)"]),
        (
            NAME | FID,
            &[
                "CREATE at(/dir new)",
                "CLOSE_WRITE|OPEN at(/dir new) fid(/dir/new)",
            ],
        ),
        (
            TARGET,
            &["CLOSE_WRITE|OPEN|CREATE at(/dir new) fid(/dir/new)"],
        ),
    ];
    let groups = kinds.map(|(flags, _)| marked(&world, flags, "/dir", from_birth()));
    world.write_file("/dir/new", b"data");
    let names = Names::of(&world, &["/dir", "/dir/new"]);
    for ((flags, want), group) in kinds.iter().zip(&groups) {
        assert_eq!(events(group, &names), *want, "with {:#x}", flags.0);
    }
}

#[test]
fn a_directory_stands_for_itself() {
    let world = world();
    world.mkdir("/dir").unwrap();
    let mask = all(&[
        FanMask::FAN_OPEN,
        FanMask::FAN_CREATE,
        FanMask::FAN_ONDIR,
        FanMask::FAN_EVENT_ON_CHILD,
    ]);
    let kinds: [(FanFlags, &[&str]); 4] = [
        (PATHS, &["OPEN file /dir"]),
        (FID, &["OPEN|ONDIR fid(/dir)", "CREATE|ONDIR fid(/dir)"]),
        (
            NAME,
            &["OPEN|ONDIR at(/dir .)", "CREATE|ONDIR at(/dir sub)"],
        ),
        (
            TARGET,
            &[
                "OPEN|ONDIR at(/dir .)",
                "CREATE|ONDIR at(/dir sub) fid(/dir/sub)",
            ],
        ),
    ];
    let groups = kinds.map(|(flags, _)| marked(&world, flags, "/dir", mask));
    let without = marked(
        &world,
        NAME,
        "/dir",
        FanMask::FAN_OPEN | FanMask::FAN_CREATE,
    );
    world.open("/dir", RDONLY, 0).unwrap();
    act_as_another();
    world.mkdir("/dir/sub").unwrap();
    let names = Names::of(&world, &["/dir", "/dir/sub"]);
    for ((flags, want), group) in kinds.iter().zip(&groups) {
        assert_eq!(events(group, &names), *want, "with {:#x}", flags.0);
    }
    assert!(events(&without, &names).is_empty(), "without FAN_ONDIR");
}

#[test]
fn a_rename_shows_the_places_that_are_marked() {
    let world = world();
    world.mkdir("/from").unwrap();
    world.mkdir("/to").unwrap();
    world.write_file("/from/a", b"");
    let names = Names::of(&world, &["/from", "/to", "/from/a"]);
    let marks: [&[(&str, Extent)]; 4] = [
        &[("/from", Extent::File)],
        &[("/to", Extent::File)],
        &[("/from", Extent::File), ("/to", Extent::File)],
        &[("/", Extent::Filesystem)],
    ];
    let want = [
        "RENAME old(/from a) fid(/from/a)",
        "RENAME new(/to b) fid(/from/a)",
        "RENAME old(/from a) new(/to b) fid(/from/a)",
        "RENAME old(/from a) new(/to b) fid(/from/a)",
    ];
    let groups = marks.map(|places| {
        let group = group(USER, TARGET);
        for &(path, extent) in places {
            mark(&world, &group, path, extent, FanMask::FAN_RENAME, ADD).unwrap();
        }
        group
    });
    let moves = FanMask::FAN_MOVED_FROM | FanMask::FAN_MOVED_TO;
    let halves = group(USER, NAME);
    mark(&world, &halves, "/", Extent::Filesystem, moves, ADD).unwrap();
    let itself = marked(&world, FID, "/from/a", FanMask::FAN_MOVE_SELF);
    world.rename("/from/a", "/to/b", 0).unwrap();
    for (group, want) in groups.iter().zip(want) {
        assert_eq!(events(group, &names), [want]);
    }
    let want = ["MOVED_FROM at(/from a)", "MOVED_TO at(/to b)"];
    assert_eq!(events(&halves, &names), want);
    assert_eq!(events(&itself, &names), ["MOVE_SELF fid(/from/a)"]);
}

#[test]
fn only_events_of_one_process_and_file_are_merged() {
    let world = world();
    world.write_file("/a", b"");
    world.write_file("/b", b"");
    let woken = Arc::new(AtomicUsize::new(0));
    let count = woken.clone();
    let group = Group::new(USER, FID, move || {
        count.fetch_add(1, Ordering::Relaxed);
    })
    .unwrap();
    for path in ["/a", "/b"] {
        let mask = FanMask::FAN_OPEN | FanMask::FAN_CLOSE_NOWRITE;
        mark(&world, &group, path, Extent::File, mask, ADD).unwrap();
    }
    let read = |path| world.read_file(path).unwrap();
    act_as_another();
    read("/a");
    read("/b");
    read("/a");
    act_as_another();
    read("/a");
    assert_eq!(woken.load(Ordering::Relaxed), 3);
    let names = Names::of(&world, &["/a", "/b"]);
    let want = [
        "CLOSE_NOWRITE|OPEN fid(/a)",
        "CLOSE_NOWRITE|OPEN fid(/b)",
        "CLOSE_NOWRITE|OPEN fid(/a)",
    ];
    assert_eq!(events(&group, &names), want);
    // What was read takes no more.
    read("/a");
    assert_eq!(events(&group, &names), want[..1]);
}

#[test]
fn each_of_many_groups_hears_once() {
    let _alone = AT_LIMITS.lock();
    let world = world();
    world.mkdir("/dir").unwrap();
    world.write_file("/dir/file", b"");
    let names = Names::of(&world, &["/dir/file"]);
    let places = [
        ("/dir/file", Extent::File),
        ("/dir", Extent::File),
        ("/", Extent::Mount),
        ("/", Extent::Filesystem),
    ];
    // Each place has a mark that wants the open, one that ignores it, or none.
    let kinds = 3usize.pow(places.len() as u32);
    let wants = |kind: usize| (0..places.len()).map(move |at| kind / 3usize.pow(at as u32) % 3);
    let groups: Vec<Group> = (0..kinds)
        .map(|kind| {
            let group = group(USER, FID);
            for ((path, extent), wants) in places.into_iter().zip(wants(kind)) {
                let flags = match wants {
                    0 => continue,
                    1 => ADD,
                    _ => FanMarkFlags::FAN_MARK_IGNORE | FanMarkFlags::FAN_MARK_IGNORED_SURV_MODIFY,
                };
                let mask = FanMask::FAN_OPEN | FanMask::FAN_EVENT_ON_CHILD;
                mark(&world, &group, path, extent, mask, flags).unwrap();
            }
            group
        })
        .collect();
    world.open("/dir/file", RDONLY, 0).unwrap();
    for (kind, group) in groups.iter().enumerate() {
        let is_told = wants(kind).any(|it| it == 1) && !wants(kind).any(|it| it == 2);
        let want: &[&str] = if is_told {
            &["OPEN fid(/dir/file)"]
        } else {
            &[]
        };
        assert_eq!(events(group, &names), want, "group {kind}");
    }
}

#[test]
fn what_is_ignored_reaches_a_group_by_no_mark() {
    let world = world();
    world.write_file("/file", b"data");
    let names = Names::of(&world, &["/file"]);
    let group = group(USER, FID);
    let mask = FanMask::FAN_OPEN | FanMask::FAN_CLOSE_NOWRITE | FanMask::FAN_MODIFY;
    mark(&world, &group, "/", Extent::Filesystem, mask, ADD).unwrap();
    let ignored = FanMarkFlags::FAN_MARK_IGNORED_MASK;
    let ignore = |flags| {
        let open = FanMask::FAN_OPEN;
        mark(&world, &group, "/file", Extent::File, open, flags).unwrap();
    };
    ignore(ignored);
    world.read_file("/file").unwrap();
    assert_eq!(events(&group, &names), ["CLOSE_NOWRITE fid(/file)"]);

    // Written to, the file is another one, and what was ignored is not.
    let fd = world.open("/file", WRONLY, 0).unwrap();
    assert!(events(&group, &names).is_empty());
    let write = || {
        let file = world.file(fd);
        file.modified(file.write(b"new").unwrap());
    };
    write();
    world.read_file("/file").unwrap();
    let want = ["MODIFY|CLOSE_NOWRITE|OPEN fid(/file)"];
    assert_eq!(events(&group, &names), want);

    ignore(ignored | FanMarkFlags::FAN_MARK_IGNORED_SURV_MODIFY);
    write();
    world.read_file("/file").unwrap();
    assert_eq!(events(&group, &names), ["MODIFY|CLOSE_NOWRITE fid(/file)"]);
}

#[test]
fn an_exact_mask_ignores_directories_only_if_it_says_so() {
    let world = world();
    world.mkdir("/dir").unwrap();
    world.write_file("/dir/file", b"");
    let names = Names::of(&world, &["/dir", "/dir/file"]);
    let surviving = FanMarkFlags::FAN_MARK_IGNORED_SURV_MODIFY;
    let exact = FanMarkFlags::FAN_MARK_IGNORE | surviving;
    let older = FanMarkFlags::FAN_MARK_IGNORED_MASK | surviving;
    let (open, on_dir) = (FanMask::FAN_OPEN, FanMask::FAN_ONDIR);
    let on_child = FanMask::FAN_EVENT_ON_CHILD;
    let (of_dir, of_file) = ("OPEN|ONDIR fid(/dir)", "OPEN fid(/dir/file)");
    let cases: [(FanMask, FanMarkFlags, &[&str]); 5] = [
        (open, exact, &[of_dir, of_file]),
        (open | on_dir, exact, &[of_file]),
        (open | on_child, exact, &[of_dir]),
        (open | on_dir | on_child, exact, &[]),
        (open, older, &[of_file]),
    ];
    for (mask, flags, want) in cases {
        let group = group(USER, FID);
        let wanted = open | on_dir;
        mark(&world, &group, "/", Extent::Filesystem, wanted, ADD).unwrap();
        mark(&world, &group, "/dir", Extent::File, mask, flags).unwrap();
        world.open("/dir", RDONLY, 0).unwrap();
        world.open("/dir/file", RDONLY, 0).unwrap();
        assert_eq!(events(&group, &names), want, "{:#x} {:#x}", mask.0, flags.0);
    }
}

#[test]
fn a_mark_on_a_mount_hears_what_goes_through_it() {
    let world = world();
    for dir in ["/one", "/two"] {
        world.mkdir(dir).unwrap();
    }
    let place = world.lookup("/one").unwrap();
    let tmpfs = world.tmpfs(9);
    let mounted = world.mounts.mount(&place, tmpfs, MountFlags::default());
    mounted.unwrap();
    world.write_file("/one/file", b"");
    let (from, to) = (world.lookup("/one").unwrap(), world.lookup("/two").unwrap());
    world.mounts.bind(&from, &to, false).unwrap();
    drop((from, to));
    let names = Names::of(&world, &["/one", "/one/file"]);
    let (open, attrib) = (FanMask::FAN_OPEN, FanMask::FAN_ATTRIB);

    let on_mount = group(USER, PATHS);
    mark(&world, &on_mount, "/one", Extent::Mount, open, ADD).unwrap();
    let on_filesystem = group(USER, FID);
    let both = open | attrib;
    mark(
        &world,
        &on_filesystem,
        "/two",
        Extent::Filesystem,
        both,
        ADD,
    )
    .unwrap();
    let open = |path| {
        let fd = world.open(path, RDONLY, 0).unwrap();
        world.files.close(fd).unwrap();
    };
    open("/two/file");
    assert!(events(&on_mount, &names).is_empty());
    assert_eq!(events(&on_filesystem, &names), ["OPEN fid(/one/file)"]);
    open("/one/file");
    open("/one");
    assert_eq!(events(&on_mount, &names), ["OPEN file /one/file"]);
    assert_eq!(events(&on_filesystem, &names), ["OPEN fid(/one/file)"]);
    let fd = world.open("/one/file", RDONLY, 0).unwrap();
    let path = world.lookup("/one/file").unwrap();
    path.chmod(&world.cred, 0o600).unwrap();
    drop(path);
    world.files.close(fd).unwrap();
    assert_eq!(
        events(&on_filesystem, &names),
        ["ATTRIB|OPEN fid(/one/file)"]
    );
    assert_eq!(events(&on_mount, &names), ["OPEN file /one/file"]);

    // A mount takes its marks along, and the last one those on the filesystem.
    let marks = |group: &Group| {
        let mut out = String::new();
        group.fdinfo(&mut out).unwrap();
        out.lines().count()
    };
    let unmount = |path| {
        let at = world.lookup(path).unwrap();
        world.mounts.unmount(at, false).unwrap();
    };
    unmount("/one");
    assert_eq!((marks(&on_mount), marks(&on_filesystem)), (0, 1));
    unmount("/two");
    assert_eq!(marks(&on_filesystem), 0);
    assert!(events(&on_filesystem, &names).is_empty());
}

#[test]
fn the_end_of_a_file_is_told_once_and_ends_its_mark() {
    let world = world();
    world.write_file("/file", b"");
    world.link("/file", "/other").unwrap();
    let names = Names::of(&world, &["/", "/file"]);
    let mask = FanMask::FAN_DELETE_SELF | FanMask::FAN_DELETE;
    let on_file = marked(&world, FID, "/file", FanMask::FAN_DELETE_SELF);
    let on_filesystem = group(USER, TARGET);
    mark(&world, &on_filesystem, "/", Extent::Filesystem, mask, ADD).unwrap();
    let inode = Arc::downgrade(world.lookup("/file").unwrap().inode());
    world.unlink("/other").unwrap();
    assert!(events(&on_file, &names).is_empty());
    let want = ["DELETE at(/ other) fid(/file)"];
    assert_eq!(events(&on_filesystem, &names), want);
    world.unlink("/file").unwrap();
    assert_eq!(events(&on_file, &names), ["DELETE_SELF fid(/file)"]);
    let want = ["DELETE_SELF fid(/file)", "DELETE at(/ file) fid(/file)"];
    assert_eq!(events(&on_filesystem, &names), want);
    assert!(inode.upgrade().is_none(), "the mark kept the file");
    let mut marks = String::new();
    on_file.fdinfo(&mut marks).unwrap();
    assert_eq!(marks, "");
}

#[test]
fn a_mark_goes_with_the_last_it_wants() {
    let world = world();
    world.write_file("/file", b"");
    let path = world.lookup("/file").unwrap();
    let (open, close) = (FanMask::FAN_OPEN, FanMask::FAN_CLOSE_NOWRITE);
    let child = FanMask::FAN_EVENT_ON_CHILD;
    let group = marked(&world, FID, "/file", open | close);
    let take = |mask, kept| group.unmark(&path, Extent::File, mask, ADD, kept);
    let names = Names::of(&world, &["/file"]);
    take(close, NOTHING).unwrap();
    world.read_file("/file").unwrap();
    assert_eq!(events(&group, &names), ["OPEN fid(/file)"]);
    take(open, NOTHING).unwrap();
    assert_eq!(take(open, NOTHING), Err(Errno::ENOENT));

    // What the group adds to each mark itself does not keep one.
    mark(&world, &group, "/file", Extent::File, open | child, ADD).unwrap();
    take(open | child, child).unwrap();
    assert_eq!(take(open, child), Err(Errno::ENOENT));

    mark(&world, &group, "/file", Extent::File, open, ADD).unwrap();
    mark(&world, &group, "/", Extent::Filesystem, open, ADD).unwrap();
    group.flush(Extent::File);
    assert_eq!(take(open, NOTHING), Err(Errno::ENOENT));
    world.read_file("/file").unwrap();
    assert_eq!(events(&group, &names), ["OPEN fid(/file)"]);
    group.flush(Extent::Filesystem);
    world.read_file("/file").unwrap();
    assert!(events(&group, &names).is_empty());
}

#[test]
fn a_group_tells_its_filesystems_apart() {
    let world = world();
    world.mkdir("/mnt").unwrap();
    let place = world.lookup("/mnt").unwrap();
    let tmpfs = world.tmpfs(9);
    let mounted = world.mounts.mount(&place, tmpfs, MountFlags::default());
    mounted.unwrap();
    let group = group(USER, FID);
    let set = |path: &str, is_weak| {
        let path = world.lookup(path).unwrap();
        let fsid = Some(([0, 0], is_weak));
        group.mark(&path, Extent::File, FanMask::FAN_OPEN, ADD, fsid)
    };
    set("/", true).unwrap();
    assert_eq!(set("/mnt", true), Err(Errno::EXDEV));
    assert_eq!(set("/mnt", false), Err(Errno::EXDEV));
    group.flush(Extent::File);
    set("/", false).unwrap();
    set("/mnt", false).unwrap();
}

#[test]
fn no_group_hears_of_a_descriptor_that_an_event_gives() {
    let world = world();
    world.write_file("/file", b"data");
    let path = world.lookup("/file").unwrap();
    let mask = FanMask::FAN_ACCESS | FanMask::FAN_OPEN | FanMask::FAN_CLOSE_NOWRITE;
    let group = marked(&world, PATHS, "/file", mask);
    let file = world.vfs.open_unheard(&world.cred, path, RDONLY).unwrap();
    assert_eq!(common::read_to_end(&file), b"data");
    file.accessed(4);
    drop(file);
    assert!(events(&group, &Names(Vec::new())).is_empty());
}

#[test]
fn an_event_waits_for_a_buffer_with_room() {
    let world = world();
    world.write_file("/file", b"");
    let group = marked(&world, FID, "/file", FanMask::FAN_OPEN);
    world.read_file("/file").unwrap();
    let len = group.pending(0);
    assert_eq!(group.pending(8), len + 8);
    let next = |room, extra| group.next(room, extra).map(|event| event.err());
    assert_eq!(next(len - 1, 0), Some(Some(Errno::EINVAL)));
    assert_eq!(next(len + 7, 8), Some(Some(Errno::EINVAL)));
    assert_eq!(next(len + 8, 8), Some(None));
    assert_eq!(next(len, 0), None);
}

/// Held by the one test that changes a limit, and by those whose groups
/// have many marks.
static AT_LIMITS: Mutex<()> = Mutex::new(());

#[test]
fn each_user_has_limits_of_its_own() {
    let _alone = AT_LIMITS.lock();
    let world = world();
    let limit = GROUP_LIMITS.user_groups.load(Ordering::Relaxed);
    let mut groups: Vec<Group> = (0..limit).map(|_| group(20, FID)).collect();
    let refused = Group::new(20, FID, || {}).err();
    assert_eq!(refused, Some(Errno::EMFILE));
    group(21, FID);
    groups.pop();
    group(20, FID);
    drop(groups);

    for name in ["/a", "/b", "/c"] {
        world.write_file(name, b"");
    }
    let marks = GROUP_LIMITS.user_marks.swap(200, Ordering::Relaxed);
    let few = group(22, FID);
    let set =
        |group: &Group, name: &str| mark(&world, group, name, Extent::File, FanMask::FAN_OPEN, ADD);
    for number in 0..200 {
        let name = format!("/{number}");
        world.write_file(&name, b"");
        set(&few, &name).unwrap();
    }
    assert_eq!(set(&few, "/a"), Err(Errno::ENOSPC));
    set(&few, "/0").unwrap();
    let unlimited = group(22, FID | FanFlags::FAN_UNLIMITED_MARKS);
    set(&unlimited, "/a").unwrap();
    world.unlink("/0").unwrap();
    set(&few, "/b").unwrap();
    assert_eq!(set(&few, "/c"), Err(Errno::ENOSPC));
    GROUP_LIMITS.user_marks.store(marks, Ordering::Relaxed);
}

#[test]
fn a_full_group_says_so_and_leaves_the_instances_of_its_user_their_share() {
    let world = world();
    world.mkdir("/dir").unwrap();
    let dir = world.lookup("/dir").unwrap();
    // The names differ, or the events would be one.
    let make = |event: WatchMask, events: usize| {
        for number in 0..events {
            let name = format!("{number:0255}");
            notify::tell(event, || {
                Happened::in_directory(&**dir.inode(), name.as_bytes())
            });
        }
    };
    let on_dir = |flags| {
        let group = group(30, flags);
        let mask = FanMask::FAN_CREATE;
        mark(&world, &group, "/dir", Extent::File, mask, ADD).unwrap();
        group
    };
    let last = |group: &Group| {
        let events = events(group, &Names::of(&world, &["/dir"]));
        assert!(!events[..events.len() - 1].contains(&"Q_OVERFLOW".to_owned()));
        (events.len(), events.last().unwrap().clone())
    };
    let queued = GROUP_LIMITS.queued_events.load(Ordering::Relaxed) as usize;
    let limited = on_dir(NAME);
    make(WatchMask::IN_CREATE, queued + 10);
    assert_eq!(last(&limited), (queued + 1, "Q_OVERFLOW".to_owned()));
    make(WatchMask::IN_CREATE, 1);
    assert_eq!(last(&limited).0, 1, "a group that was read");
    drop(limited);

    // Without a limit on their number, events stop at the memory.
    let full = on_dir(NAME | FanFlags::FAN_UNLIMITED_QUEUE);
    make(WatchMask::IN_CREATE, 200_000);
    let instances = [(); 2].map(|()| Instance::new(30, || {}).unwrap());
    for instance in &instances {
        instance.watch(&dir, WatchMask::IN_DELETE).unwrap();
    }
    let own = (256 << 10) / 512;
    make(WatchMask::IN_DELETE, own);
    for instance in &instances {
        assert_eq!(instance.pending(), own * (16 + 256), "events of its own");
    }
    let (count, newest) = last(&full);
    assert_eq!(newest, "Q_OVERFLOW");
    assert!(count > queued && count * 256 < 64 << 20, "{count} events");
}

#[test]
fn what_names_a_process_counts_until_the_event_is_read() {
    let world = world();
    world.write_file("/file", b"");
    let group = group(31, FID | FanFlags::FAN_UNLIMITED_QUEUE);
    let open = FanMask::FAN_OPEN;
    mark(&world, &group, "/file", Extent::File, open, ADD).unwrap();
    let names: Arc<dyn Any + Send + Sync> = Arc::new(());
    let open_as_many = |processes: usize| {
        for _ in 0..processes {
            act_as_one_with(Some((names.clone(), 1 << 20)));
            world.read_file("/file").unwrap();
        }
        act_as_another();
    };
    open_as_many(100);
    let of_file = Names::of(&world, &["/file"]);
    let heard = events(&group, &of_file);
    assert_eq!(heard.last().unwrap(), "Q_OVERFLOW");
    assert_eq!(
        heard.len(),
        64,
        "names of 1 MiB in 64 MiB, and what says so"
    );
    assert_eq!(Arc::strong_count(&names), 1);
    open_as_many(1);
    assert_eq!(events(&group, &of_file), ["OPEN fid(/file)"]);
}

/// Files that are in memory only as long as somebody holds them.
struct Passing;

struct Passer {
    number: u64,
    tag: Tag,
}

impl Passing {
    fn get(number: u64) -> Arc<dyn Inode> {
        let tag = Tag::default();
        Arc::new(Passer { number, tag })
    }
}

impl FileSystem for Passing {
    fn name_lock(&self) -> Option<&NameLock> {
        None
    }

    fn root(&self) -> Arc<dyn Inode> {
        Passing::get(0)
    }

    fn dev(&self) -> Dev {
        Dev::new(0, 999)
    }

    fn name(&self) -> &'static str {
        "passing"
    }

    fn by_handle(&self, handle: &Handle) -> vfs::Result<Arc<dyn Inode>> {
        let number = handle.bytes[..].try_into().unwrap();
        Ok(Passing::get(u64::from_ne_bytes(number)))
    }
}

impl Inode for Passer {
    fn metadata(&self) -> Metadata {
        let file_type = match self.number {
            0 => FileType::Directory,
            _ => FileType::Regular,
        };
        Metadata::kept_by_kernel(self.number + 1, file_type, 0o755)
    }

    fn setattr(&self, _attr: &SetAttr) -> vfs::Result<()> {
        Err(Errno::EROFS)
    }

    fn tag(&self) -> Option<&Tag> {
        Some(&self.tag)
    }
}

/// Has the files of a [`Passing`] at `/on`.
fn with_passing() -> (World, Path) {
    let world = world();
    world.mkdir("/on").unwrap();
    let at = world.lookup("/on").unwrap();
    let flags = MountFlags::default();
    world.mounts.mount(&at, Arc::new(Passing), flags).unwrap();
    let on = world.lookup("/on").unwrap();
    (world, on)
}

/// A file that nobody else has.
fn passing_file(world: &World, on: &Path) -> Path {
    let bytes = 1u64.to_ne_bytes().to_vec();
    let path = world.vfs.by_handle(on, &Handle { kind: 1, bytes });
    path.unwrap()
}

/// Whether `inode` leaves memory. Another test may hold it for a moment, as it
/// goes through the marks of all groups.
fn leaves_memory(inode: &Weak<dyn Inode>) -> bool {
    let start = Instant::now();
    while inode.strong_count() > 0 {
        if start.elapsed() > Duration::from_secs(10) {
            return false;
        }
        thread::sleep(Duration::from_millis(1));
    }
    true
}

#[test]
fn an_evictable_mark_does_not_hold_its_file() {
    let (world, on) = with_passing();
    let group = group(USER, FID);
    let set = |file: &Path, flags| group.mark(file, Extent::File, FanMask::FAN_OPEN, flags, FSID);
    let evictable = FanMarkFlags::FAN_MARK_EVICTABLE;

    let file = passing_file(&world, &on);
    set(&file, evictable).unwrap();
    set(&file, evictable).unwrap();
    let inode = Arc::downgrade(file.inode());
    drop(file);
    assert!(leaves_memory(&inode), "an evictable mark holds its file");

    let file = passing_file(&world, &on);
    set(&file, evictable).unwrap();
    set(&file, ADD).unwrap();
    assert_eq!(set(&file, evictable), Err(Errno::EEXIST));
    let inode = Arc::downgrade(file.inode());
    drop(file);
    assert!(inode.upgrade().is_some(), "a mark lets go of its file");
    drop(group);
    assert!(leaves_memory(&inode), "a mark that is gone holds its file");
}

#[test]
fn marks_on_what_left_memory_make_room() {
    let _alone = AT_LIMITS.lock();
    let (world, on) = with_passing();
    let mark_next = |group: &Group| {
        let path = passing_file(&world, &on);
        let evictable = FanMarkFlags::FAN_MARK_EVICTABLE;
        let marked = group.mark(&path, Extent::File, FanMask::FAN_OPEN, evictable, FSID);
        marked.map(|()| path)
    };
    // A group that never comes near the limit lets go of what is of no use,
    // or the other one had no room.
    let (passing, holding) = (group(32, FID), group(32, FID));
    for _ in 0..5000 {
        mark_next(&passing).unwrap();
    }
    let mut held: Vec<Path> = (0..8000).map(|_| mark_next(&holding).unwrap()).collect();
    held.extend(std::iter::from_fn(|| mark_next(&holding).ok()));
    assert_eq!(mark_next(&holding).err(), Some(Errno::ENOSPC));
    held.truncate(100);
    for _ in 0..20_000 {
        mark_next(&holding).unwrap();
    }
}
