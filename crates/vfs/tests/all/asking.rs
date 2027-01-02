//! A filesystem that asks somebody else: it decides over access itself, is
//! told of each opening and closing, and lists its directories with offsets
//! of its own.

use std::sync::{Arc, Mutex};

use abi::{OpenFlags, Timespec, WatchMask, AT_FDCWD};
use vfs::{
    notify::{Identity, Instance},
    Access, Acls, Created, Cred, Dev, DirEntry, Errno, FileSystem, FileType, FileUsage, Flow,
    Inode, Metadata, MountFlags, NameLock, NewNode, NodeKind, Refresh, Result, SetAttr, Shown,
    TimeSet, Whence, WriteAt,
};

use crate::common;
use common::{getdents, user, World, CREAT, RDONLY, RDWR};

type Log = Arc<Mutex<Vec<String>>>;

struct Far {
    names: NameLock,
    root: Arc<Node>,
}

struct Node {
    log: Log,
    file_type: FileType,
    /// The one file of the root.
    file: Option<Arc<Node>>,
    size: Mutex<u64>,
    /// How it is open the next time.
    flow: Mutex<Flow>,
    refuses: Mutex<bool>,
    usage: FileUsage,
}

/// One opening of a node.
struct View {
    node: Arc<Node>,
    how: &'static str,
    flow: Flow,
}

fn node(log: &Log, file_type: FileType, file: Option<Arc<Node>>) -> Arc<Node> {
    Arc::new(Node {
        log: log.clone(),
        file_type,
        file,
        size: Mutex::new(0),
        flow: Mutex::default(),
        refuses: Mutex::default(),
        usage: FileUsage::default(),
    })
}

impl Node {
    fn say(&self, what: impl Into<String>) {
        self.log.lock().unwrap().push(what.into());
    }

    fn view(&self, how: &'static str) -> Option<Arc<dyn Inode>> {
        let node = node(&self.log, self.file_type, self.file.clone());
        let flow = *self.flow.lock().unwrap();
        Some(Arc::new(View { node, how, flow }))
    }
}

impl FileSystem for Far {
    fn root(&self) -> Arc<dyn Inode> {
        self.root.clone()
    }

    fn name_lock(&self) -> Option<&NameLock> {
        Some(&self.names)
    }

    fn dev(&self) -> Dev {
        Dev::new(0, 77)
    }

    fn name(&self) -> &'static str {
        "far"
    }
}

impl Inode for Node {
    /// Nobody but root gets anywhere by these bits, and the server counts no
    /// links.
    fn metadata(&self) -> Metadata {
        Metadata {
            size: *self.size.lock().unwrap(),
            nlink: 0,
            is_decided_elsewhere: true,
            ..Metadata::kept_by_kernel(5, self.file_type, 0o1000)
        }
    }

    fn setattr(&self, _attr: &SetAttr) -> Result<()> {
        self.say("set");
        Ok(())
    }

    fn heeds_owner(&self) -> bool {
        self.file.is_some()
    }

    fn is_removed(&self) -> bool {
        false
    }

    fn refresh(&self, _mask: u32, _how: Refresh) -> Result<Shown> {
        *self.size.lock().unwrap() = 100;
        Ok(Shown::All)
    }

    fn decides(&self, cred: &Cred, access: Access) -> Option<Result<()>> {
        self.say(format!("decide {}", access.bits()));
        Some(match cred.fsuid {
            13 => Err(Errno::EACCES),
            _ => Ok(()),
        })
    }

    fn heeds_umask(&self) -> bool {
        false
    }

    fn open_view(&self, _flags: OpenFlags) -> Result<Option<Arc<dyn Inode>>> {
        self.say("open");
        match *self.refuses.lock().unwrap() {
            true => Err(Errno::ESTALE),
            false => Ok(self.view("opened")),
        }
    }

    fn usage(&self) -> Option<&FileUsage> {
        Some(&self.usage)
    }

    fn writer_closed(&self) {
        self.say("written");
    }

    fn lookup(&self, name: &[u8]) -> Result<Arc<dyn Inode>> {
        match (&self.file, name) {
            (Some(file), b"file") => Ok(file.clone()),
            (Some(_), _) => Err(Errno::ENOENT),
            (None, _) => Err(Errno::ENOTDIR),
        }
    }

    fn will_name(&self, name: &[u8]) {
        self.say(format!("name {}", String::from_utf8_lossy(name)));
    }

    fn create_open(&self, _: &[u8], made: NewNode<'_>, _: OpenFlags) -> Result<Created> {
        self.say(format!("create {:o}", made.perm));
        let inode = node(&self.log, FileType::Regular, None);
        let view = inode.view("created");
        Ok(Created { inode, view })
    }

    fn unnamed_open(&self, _: NewNode<'_>, _: bool, flags: OpenFlags) -> Result<Created> {
        self.create_open(b"", NEW, flags)
    }
}

const NEW: NewNode<'static> = NewNode {
    kind: NodeKind::Regular,
    perm: 0o600,
    uid: 0,
    gid: 0,
    acls: Acls {
        access: None,
        default: None,
    },
};

impl Inode for View {
    fn metadata(&self) -> Metadata {
        self.node.metadata()
    }

    fn setattr(&self, attr: &SetAttr) -> Result<()> {
        self.node.say(format!("resize {:?}", attr.size));
        Ok(())
    }

    fn refresh(&self, mask: u32, how: Refresh) -> Result<Shown> {
        self.node.refresh(mask, how)
    }

    fn identity(&self) -> Identity {
        self.node.identity()
    }

    fn is_removed(&self) -> bool {
        self.node.is_removed()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        self.node.say(format!("read {offset}"));
        let how = self.how.as_bytes();
        buf[..how.len()].copy_from_slice(how);
        Ok(how.len())
    }

    fn flow(&self) -> Flow {
        self.flow
    }

    fn seek_data(&self, offset: u64, hole: bool) -> Option<Result<u64>> {
        Some(match hole {
            true => Err(Errno::ENXIO),
            false => Ok(offset + 1000),
        })
    }

    fn direct_alignment(&self) -> Option<u64> {
        Some(1)
    }

    /// In two pieces.
    fn read_direct(
        &self,
        _offset: u64,
        _len: usize,
        sink: &mut dyn FnMut(&[u8]) -> Result<usize>,
    ) -> Result<usize> {
        let (start, end) = self.how.as_bytes().split_at(2);
        Ok(sink(start)? + sink(end)?)
    }

    fn write_at(&self, _at: WriteAt, buf: &[u8]) -> Result<(usize, u64)> {
        Ok((buf.len(), buf.len() as u64))
    }

    fn descriptor_closed(&self, _table: u64) -> Result<()> {
        self.node.say("flush");
        Err(Errno::EDQUOT)
    }

    fn list_itself(
        &self,
        offset: u64,
        room: usize,
        emit: &mut dyn FnMut(DirEntry<'_>) -> bool,
    ) -> Option<Result<()>> {
        self.node.say(format!("list {room}"));
        let all = [
            (&b"."[..], Some(FileType::Directory), 1 << 63),
            (b"file", None, 7),
        ];
        let from = match offset {
            0 => 0,
            0x8000_0000_0000_0000 => 1,
            _ => 2,
        };
        for (name, file_type, next) in all[from..].iter().copied() {
            let entry = DirEntry {
                ino: 5,
                file_type,
                name,
                next,
            };
            if !emit(entry) {
                break;
            }
        }
        Some(Ok(()))
    }
}

impl Drop for View {
    fn drop(&mut self) {
        self.node.say("release");
    }
}

fn world() -> (World, Log) {
    let world = World::new();
    world.mkdir("/far").unwrap();
    let log = Log::default();
    let file = node(&log, FileType::Regular, None);
    let root = node(&log, FileType::Directory, Some(file));
    let at = world.lookup("/far").unwrap();
    let flags = MountFlags::default();
    let names = NameLock::new();
    world
        .mounts
        .mount(&at, Arc::new(Far { root, names }), flags)
        .unwrap();
    (world, log)
}

fn said(log: &Log) -> Vec<String> {
    std::mem::take(&mut *log.lock().unwrap())
}

#[test]
fn the_filesystem_decides_and_not_the_mode() {
    let (world, log) = world();
    let open = |uid| {
        let caller = &world.as_user(&user(uid));
        world.vfs.openat(caller, AT_FDCWD, b"/far/file", RDWR, 0)
    };
    assert_eq!(open(13), Err(Errno::EACCES));
    assert_eq!(said(&log), ["decide 1"]);
    open(12).unwrap();
    assert_eq!(said(&log), ["decide 1", "decide 6", "open"]);
}

#[test]
fn who_only_asks_is_told_apart() {
    let (world, log) = world();
    let file = world.lookup("/far/file").unwrap();
    said(&log);
    world.vfs.access(&file, &user(12), Access::READ).unwrap();
    assert_eq!(said(&log), ["decide 12"]);
    world.chdir("/far").unwrap();
    assert_eq!(said(&log), ["decide 9"]);
}

#[test]
fn others_change_what_the_filesystem_lets_them() {
    let (world, log) = world();
    let (dir, file) = (world.lookup("/far").unwrap(), world.lookup("/far/file"));
    let file = file.unwrap();
    said(&log);
    let other = &user(12);
    let time = Some(TimeSet::At(Timespec::default()));
    assert_eq!(dir.chmod(other, 0o777), Err(Errno::EPERM));
    assert_eq!(dir.set_times(other, time, None), Err(Errno::EPERM));
    assert_eq!(said(&log), Vec::<String>::new());
    file.chmod(other, 0o777).unwrap();
    file.chown(other, Some(12), None).unwrap();
    file.set_times(other, time, None).unwrap();
    assert_eq!(said(&log), ["set"; 3]);
}

#[test]
fn each_opening_has_a_view_of_its_own() {
    let (world, log) = world();
    let fd = world.open("/far/file", RDWR, 0).unwrap();
    let copy = world.files.dup(fd).unwrap();
    said(&log);
    let mut buf = [0; 16];
    assert_eq!(world.file(fd).read(&mut buf), Ok(6));
    assert_eq!(&buf[..6], b"opened");
    assert_eq!(said(&log), ["read 0"]);
    world.file(fd).truncate(3).unwrap();
    assert_eq!(said(&log), ["resize Some(3)"]);
    // Every descriptor that closes is told, and the last one ends the view.
    assert_eq!(world.files.close(copy), Err(Errno::EDQUOT));
    assert_eq!(said(&log), ["flush"]);
    assert_eq!(world.files.close(fd), Err(Errno::EDQUOT));
    assert_eq!(said(&log), ["flush", "written", "release"]);
    assert_eq!(world.files.close(fd), Err(Errno::EBADF));
}

#[test]
fn nobody_hears_of_a_file_that_was_not_opened() {
    let (world, log) = world();
    let file = world.lookup("/far/file").unwrap();
    let any: &dyn std::any::Any = &**file.inode();
    let node = any.downcast_ref::<Node>().unwrap();
    let watches = Instance::new(1, || {}).unwrap();
    watches.watch(&file, WatchMask::IN_ALL_EVENTS).unwrap();
    *node.refuses.lock().unwrap() = true;
    said(&log);
    assert_eq!(world.open("/far/file", RDWR, 0), Err(Errno::ESTALE));
    // The name may lead to another file, so it is tried once more.
    let once = ["decide 1", "decide 6", "open"];
    assert_eq!(said(&log), [once, once].concat());
    assert_eq!(watches.read(&mut [0; 64]), None);
    // It does not count as open for writing either.
    let running = file.run().unwrap();
    // A program that runs is not opened, as that could empty it.
    let empties = RDWR | OpenFlags::O_TRUNC;
    assert_eq!(world.open("/far/file", empties, 0), Err(Errno::ETXTBSY));
    assert_eq!(said(&log), ["decide 1", "decide 6"]);
    drop(running);
    *node.refuses.lock().unwrap() = false;
    let fd = world.open("/far/file", RDWR, 0).unwrap();
    assert_eq!(file.run().err(), Some(Errno::ETXTBSY));
    let _ = world.files.close(fd);
    file.run().unwrap();
}

#[test]
fn a_direct_read_can_come_in_pieces() {
    let (world, _) = world();
    let flags = RDONLY | OpenFlags::O_DIRECT;
    let fd = world.open("/far/file", flags, 0).unwrap();
    let mut buf = [0; 16];
    assert_eq!(world.file(fd).read(&mut buf), Ok(6));
    assert_eq!(&buf[..8], b"opened\0\0");
}

#[test]
fn a_file_can_be_open_as_it_is_made() {
    let (world, log) = world();
    let fd = world.open("/far/new", RDWR | CREAT, 0o666).unwrap();
    // The umask is the filesystem's to take.
    assert_eq!(said(&log), ["decide 1", "decide 3", "create 666"]);
    let mut buf = [0; 16];
    assert_eq!(world.file(fd).read(&mut buf), Ok(7));
    assert_eq!(&buf[..7], b"created");
}

#[test]
fn a_file_without_a_name_can_be_open_as_it_is_made() {
    let (world, _) = world();
    let fd = world.open("/far", RDWR | OpenFlags::O_TMPFILE, 0o600);
    let mut buf = [0; 16];
    assert_eq!(world.file(fd.unwrap()).read(&mut buf), Ok(7));
    assert_eq!(&buf[..7], b"created");
}

#[test]
fn the_end_is_asked_for_and_other_places_are_not() {
    let (world, _) = world();
    let fd = world.open("/far/file", RDONLY, 0).unwrap();
    let file = world.file(fd);
    assert_eq!(file.seek(5, Whence::Set), Ok(5));
    assert_eq!(file.path().unwrap().metadata().size, 0);
    assert_eq!(file.seek(0, Whence::End), Ok(100));
}

/// What is remembered of a name does not do for a call that fails if it is
/// there, or that puts another file in its place.
#[test]
fn who_makes_a_name_says_so_first() {
    let (world, log) = world();
    let named = |log: &Log| -> Vec<String> {
        let all = said(log).into_iter();
        all.filter(|what| what.starts_with("name")).collect()
    };
    let taken = Err(Errno::EEXIST);
    assert_eq!(world.mkdir("/far/file"), taken);
    assert_eq!(world.symlink("to", "/far/file"), taken);
    assert_eq!(world.link("/far/file", "/far/file"), taken);
    let exclusive = RDWR | CREAT | OpenFlags::O_EXCL;
    assert_eq!(
        world.open("/far/file", exclusive, 0o600),
        Err(Errno::EEXIST)
    );
    assert_eq!(named(&log), ["name file"; 4]);
    world.rename("/far/file", "/far/other", 0).unwrap_err();
    assert_eq!(named(&log), ["name other"]);
    world.open("/far/file", RDWR | CREAT, 0o600).unwrap();
    assert_eq!(named(&log), Vec::<String>::new());
}

#[test]
fn the_filesystem_looks_for_holes() {
    let (world, _) = world();
    let fd = world.open("/far/file", RDONLY, 0).unwrap();
    let file = world.file(fd);
    assert_eq!(file.seek(5, Whence::Data), Ok(1005));
    assert_eq!(file.seek(0, Whence::Cur), Ok(1005));
    assert_eq!(file.seek(5, Whence::Hole), Err(Errno::ENXIO));
    assert_eq!(file.seek(-1, Whence::Data), Err(Errno::ENXIO));
}

#[test]
fn an_opening_can_have_no_offsets() {
    let (world, log) = world();
    let file = world.lookup("/far/file").unwrap();
    let any: &dyn std::any::Any = &**file.inode();
    let node = any.downcast_ref::<Node>().unwrap();
    let mut buf = [0; 16];
    for (flow, reads) in [
        (Flow::InOrder, ["read 0", "read 6"]),
        (Flow::Stream, ["read 0", "read 0"]),
    ] {
        *node.flow.lock().unwrap() = flow;
        let fd = world.open("/far/file", RDWR, 0).unwrap();
        let file = world.file(fd);
        said(&log);
        assert_eq!(file.seek(0, Whence::Set), Err(Errno::ESPIPE));
        assert_eq!(file.pread(&mut buf, 0), Err(Errno::ESPIPE));
        assert_eq!(file.pwrite(&buf, 0), Err(Errno::ESPIPE));
        assert!(!file.has_offsets() && !file.reads_whole());
        assert_eq!(file.read(&mut buf), Ok(6));
        assert_eq!(file.read(&mut buf), Ok(6));
        assert_eq!(said(&log), reads);
    }
}

#[test]
fn a_listing_keeps_the_offsets_it_is_given() {
    let (world, log) = world();
    let flags = RDONLY | OpenFlags::O_DIRECTORY;
    let fd = world.open("/far", flags, 0).unwrap();
    let file = world.file(fd);
    said(&log);
    let first = getdents(&file, 32).unwrap();
    assert_eq!(said(&log), ["list 32"]);
    assert_eq!((&*first[0].name, first[0].off), (".", i64::MIN));
    let second = getdents(&file, 32).unwrap();
    assert_eq!((&*second[0].name, second[0].off), ("file", 7));
    assert_eq!(second[0].file_type, 0);
    assert_eq!(getdents(&file, 32).unwrap(), []);
}
