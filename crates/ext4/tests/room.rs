//! Changes of names in a transaction that has a limit.

mod rw;

use ext4::{Error, Filesystem, NewNode, NodeKind, Rename, Time};
use rw::{assert_clean, mkfs, Mem, Model, EXT4};

const ROOT: u32 = 2;
const NOW: Time = Time {
    sec: 1_800_000_000,
    nsec: 0,
};

fn new_node(kind: NodeKind<'_>) -> NewNode<'_> {
    NewNode {
        kind,
        perm: 0o755,
        uid: 0,
        gid: 0,
        xattrs: &[],
    }
}

/// A filesystem of 256 small groups with a journal of 1024 blocks, whose
/// changes ask for room.
fn limited() -> (Filesystem<Mem>, Mem) {
    let features = format!("none,{EXT4},^resize_inode");
    #[rustfmt::skip]
    let args = ["-b", "1024", "-g", "256", "-N", "8192", "-J", "size=1", "-O", &features];
    let device = Mem::new(mkfs(64 << 20, &args));
    let mut fs = Filesystem::mount(device.clone(), NOW).unwrap();
    fs.limit_transaction(true);
    (fs, device)
}

/// Symlinks with a block each, until one finds no room; returns how many.
fn fill(fs: &mut Filesystem<Mem>, dir: u32, tag: &str) -> usize {
    let target = [b't'; 100];
    for i in 0.. {
        let name = format!("{tag}{i}");
        let node = new_node(NodeKind::Symlink(&target));
        match fs.create(dir, name.as_bytes(), node, NOW) {
            Ok(_) => assert!(fs.pending_blocks() <= fs.transaction_limit()),
            Err(err) => {
                assert_eq!(err, Error::TransactionFull);
                return i;
            }
        }
    }
    unreachable!()
}

#[test]
fn a_change_without_room_changes_nothing() {
    let (mut fs, device) = limited();
    let make = |fs: &mut Filesystem<Mem>, name: &[u8], kind| {
        let made = fs.create(ROOT, name, new_node(kind), NOW);
        made.unwrap().inode.ino
    };
    let dir = make(&mut fs, b"dir", NodeKind::Directory);
    let file = make(&mut fs, b"file", NodeKind::Regular);
    make(&mut fs, b"empty", NodeKind::Directory);
    fs.commit().unwrap();

    assert!(fill(&mut fs, dir, "link") > 100);
    // These need the least room of all, so nothing else finds any after them.
    let mut unnamed = Vec::new();
    while let Ok(file) = fs.create_unnamed(ROOT, new_node(NodeKind::Regular), NOW) {
        unnamed.push(file.ino);
    }
    let tree = |fs: &Filesystem<Mem>| format!("{:?}", Model::read(fs));
    let (before, pending) = (tree(&fs), fs.pending_blocks());
    let full = Err(Error::TransactionFull);
    let regular = new_node(NodeKind::Regular);
    let whiteout = Rename::Whiteout {
        replace: true,
        uid: 0,
        gid: 0,
    };
    assert_eq!(fs.create(ROOT, b"new", regular, NOW).map(drop), full);
    assert_eq!(fs.create_unnamed(ROOT, regular, NOW).map(drop), full);
    assert_eq!(fs.link(ROOT, b"new", file, NOW).map(drop), full);
    for how in [Rename::Replace, whiteout] {
        let renamed = fs.rename(ROOT, b"file", dir, b"new", how, NOW);
        assert_eq!(renamed.map(drop), full);
    }
    assert!(before == tree(&fs), "a refused change left a trace");
    assert_eq!(fs.pending_blocks(), pending);

    fs.commit().unwrap();
    fs.rename(ROOT, b"file", dir, b"new", whiteout, NOW)
        .unwrap();
    unnamed.push(fs.rmdir(ROOT, b"empty", NOW).unwrap().inode.ino);
    for ino in unnamed {
        fs.release(ino, NOW).unwrap();
    }
    fs.unmount().unwrap();
    assert_clean(&device.bytes());
}

#[test]
fn room_comes_back_with_the_end_of_a_change() {
    let (mut fs, device) = limited();
    let make = |fs: &mut Filesystem<Mem>, name: &[u8]| {
        let made = fs.create(ROOT, name, new_node(NodeKind::Directory), NOW);
        made.map(|made| made.inode.ino)
    };
    let dir = make(&mut fs, b"dir").unwrap();
    // What fails for another reason gives its room back too.
    for _ in 0..1000 {
        assert_eq!(make(&mut fs, b"dir"), Err(Error::Exists));
        assert_eq!(fs.rmdir(ROOT, b"none", NOW).err(), Some(Error::NotFound));
        // It has an inode by then, and gets no block.
        fs.fail_allocation(Some(1));
        let link = new_node(NodeKind::Symlink(&[b't'; 100]));
        let failed = fs.create(dir, b"link", link, NOW);
        assert_eq!(failed.err(), Some(Error::NoSpace));
    }
    fs.commit().unwrap();

    // Room that somebody has is not there for others.
    let gone = fs.rmdir(ROOT, b"dir", NOW).unwrap().inode;
    let mut rooms = Vec::new();
    while let Ok(room) = fs.room_to_release(&gone) {
        rooms.push(room);
    }
    assert!(rooms.len() > 1);
    // Nor does one that is refused give any of it away.
    for _ in 0..3 {
        assert!(fs.room_to_release(&gone).is_err());
    }
    drop(rooms.pop());
    let room = fs.room_to_release(&gone);
    assert!(room.is_ok());
    drop((room, rooms));
    fs.release(dir, NOW).unwrap();
    fs.unmount().unwrap();
    assert_clean(&device.bytes());
}

/// An empty transaction takes any change, or a large one would never run.
#[test]
fn an_empty_transaction_has_room() {
    let (mut fs, device) = limited();
    let file = fs
        .create(ROOT, b"file", new_node(NodeKind::Regular), NOW)
        .unwrap();
    let ino = file.inode.ino;
    // So large that it has blocks in most groups.
    for piece in 0..50 {
        fs.allocate_unwritten(ino, 1000 * piece, 1000).unwrap();
        if fs.pending_blocks() > fs.transaction_limit() {
            fs.commit().unwrap();
        }
    }
    let gone = fs.unlink(ROOT, b"file", NOW).unwrap().inode;
    fs.orphan(ino).unwrap();
    // The inode can wait on the orphan list, so this asks in any case.
    for is_limited in [false, true] {
        fs.limit_transaction(is_limited);
        let room = fs.room_to_release(&gone).map(drop);
        assert_eq!(room, Err(Error::TransactionFull));
    }
    fs.commit().unwrap();
    assert!(fs.room_to_release(&gone).is_ok());
    assert!(fs.room_asked() > fs.transaction_limit());
    fs.release(ino, NOW).unwrap();
    fs.unmount().unwrap();
    assert_clean(&device.bytes());
}
