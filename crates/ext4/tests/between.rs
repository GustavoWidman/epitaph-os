//! What one caller finds, or changes, between two steps of a change by
//! another, on every such spot of a few changes: wherever the first caller
//! holds no lock of the filesystem, or only one that the other waits for.

mod common;
mod rw;

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;
use std::thread;

use ext4::{BlockDevice, Error, Filesystem, Inode, NewNode, Newest, NodeKind, Rename};
use rw::locks::{tell_of_waits, with_beside, with_beside_a_layout};
use rw::shared::Shared;
use rw::{assert_clean, at, debugfs, debugfs_script, mkfs, Mem, EXT4};

type Fs = Filesystem<Mem>;

const ROOT: u32 = 2;
const BS: usize = 1024;

fn image() -> Vec<u8> {
    let features = format!("none,{EXT4}");
    #[rustfmt::skip]
    let args = ["-b", "1024", "-I", "256", "-N", "256", "-J", "size=1", "-O", &features];
    mkfs(8 << 20, &args)
}

fn mount(image: &[u8]) -> Fs {
    mount_at(image, 10)
}

/// The time of a mount decides which generations new files get.
fn mount_at(image: &[u8], sec: i64) -> Fs {
    Filesystem::mount(Mem::new(image.to_vec()), at(sec)).unwrap()
}

fn node(kind: NodeKind<'_>) -> NewNode<'_> {
    NewNode {
        kind,
        perm: 0o700,
        uid: 1,
        gid: 1,
        xattrs: &[],
    }
}

fn make(fs: &Fs, dir: u32, name: &[u8], kind: NodeKind<'_>) -> u32 {
    fs.create(dir, name, node(kind), at(11)).unwrap().inode.ino
}

/// Does `change` with `beside` at one of its spots, the first in the first
/// round and so on, and has `check` look at what the two did and left, until
/// there are no more spots.
fn at_each_spot<T: 'static, U>(
    mounted: impl Fn() -> Fs,
    change: impl Fn(&Fs) -> U,
    beside: impl Fn(&Fs) -> T + Clone + 'static,
    check: impl Fn(&Fs, U, T),
) {
    for spot in 0.. {
        let fs = Rc::new(mounted());
        let found = Rc::new(RefCell::new(None));
        let hook = {
            let (fs, found, beside) = (fs.clone(), found.clone(), beside.clone());
            let mut left = spot;
            move || {
                if left == 0 {
                    *found.borrow_mut() = Some(beside(&fs));
                }
                left = usize::wrapping_sub(left, 1);
            }
        };
        let changed = with_beside(hook, || change(&fs));
        let Some(found) = found.take() else {
            assert!(spot > 3, "only {spot} spots");
            return;
        };
        let mut fs = Rc::into_inner(fs).unwrap();
        check(&fs, changed, found);
        fs.unmount().unwrap();
        let mut fs = mount(&fs.source().bytes());
        fs.unmount().unwrap();
        assert_clean(&fs.source().bytes());
    }
}

/// A handle to a file that is gone finds nothing or a file without links
/// while another file gets its inode.
#[test]
fn a_handle_finds_no_half_made_file() {
    let mut fs = mount(&image());
    let old = fs
        .create_unnamed(ROOT, node(NodeKind::Regular), at(11))
        .unwrap();
    fs.release(old.ino, at(11)).unwrap();
    fs.unmount().unwrap();
    let image = fs.source().bytes();
    let (ino, generation) = (old.ino, old.generation);
    at_each_spot(
        || mount_at(&image, 20),
        |fs| make(fs, ROOT, b"new", NodeKind::Regular),
        move |fs| fs.inode_made_with(ino, generation),
        |_, made, found| {
            assert_eq!(made, ino);
            let found = found.unwrap();
            assert!(found.is_none_or(|inode| inode.links == 0));
        },
    );
}

/// The same for an inode that no file ever had, whose place on the disk is
/// full of junk.
#[test]
fn a_handle_finds_no_junk_in_an_inode_that_was_never_used() {
    let mut image = image();
    let first = {
        let fs = mount(&image);
        make(&fs, ROOT, b"new", NodeKind::Regular)
    };
    let table = debugfs(&image, &format!("imap <{first}>"));
    let (block, offset) = table
        .split("located at block ")
        .nth(1)
        .and_then(|rest| rest.trim().split_once(", offset 0x"))
        .unwrap();
    let place = block.parse::<usize>().unwrap() * BS + usize::from_str_radix(offset, 16).unwrap();
    image[place..place + 256].fill(0xDD);
    assert_clean(&image);
    at_each_spot(
        || mount(&image),
        |fs| make(fs, ROOT, b"new", NodeKind::Regular),
        move |fs| fs.inode_made_with(first, 0xDDDD_DDDD),
        |_, made, found| {
            assert_eq!(made, first);
            assert_eq!(found, Ok(None));
        },
    );
}

/// A name of 200 bytes, of which four fill a block.
fn long(i: usize) -> Vec<u8> {
    format!("{i:0200}").into_bytes()
}

/// A directory of the root with `names` long names and a directory `below`,
/// another of the root, `moved`, and the number of a long name for which the
/// first needs a block: it turns into one with an index, or a leaf of it
/// splits.
struct Growing {
    image: Vec<u8>,
    grown: u32,
    below: u32,
    names: usize,
    full: usize,
}

impl Growing {
    fn new(names: usize) -> Growing {
        let mut fs = mount(&image());
        let grown = make(&fs, ROOT, b"grown", NodeKind::Directory);
        let below = make(&fs, grown, b"below", NodeKind::Directory);
        make(&fs, ROOT, b"moved", NodeKind::Directory);
        for i in 0..names {
            make(&fs, grown, &long(i), NodeKind::Fifo);
        }
        let blocks = fs.inode(grown).unwrap().size;
        fs.unmount().unwrap();
        let image = fs.source().bytes();
        // Which leaf a name goes to depends on the seed of the image.
        let full = (names..names + 200)
            .find(|&i| {
                let fs = mount(&image);
                make(&fs, grown, &long(i), NodeKind::Fifo);
                fs.inode(grown).unwrap().size != blocks
            })
            .expect("a name that takes a block");
        Growing {
            image,
            grown,
            below,
            names,
            full,
        }
    }

    fn check<D: BlockDevice>(&self, fs: &Filesystem<D>) {
        let grown = fs.inode(self.grown).unwrap();
        for i in (0..self.names).chain([self.full]) {
            assert!(fs.lookup(&grown, &long(i)).unwrap().is_some());
        }
    }
}

/// A directory that is moved goes up from its new place by way of one that
/// gets a block at the time.
#[test]
fn a_move_looks_through_a_directory_that_grows() {
    for names in [4, 40] {
        let growing = Growing::new(names);
        let (grown, below) = (growing.grown, growing.below);
        at_each_spot(
            || mount(&growing.image),
            |fs| make(fs, grown, &long(growing.full), NodeKind::Fifo),
            move |fs| {
                let how = Rename::NoReplace;
                fs.rename(ROOT, b"moved", below, b"moved", how, at(12))
            },
            |fs, _, renamed| {
                assert!(renamed.unwrap().is_some());
                growing.check(fs);
            },
        );
    }
}

/// The same while the blocks of the directory and its inode do not fit
/// together: the move waits.
#[test]
fn a_move_waits_for_a_directory_that_grows() {
    for names in [4, 40] {
        let growing = Growing::new(names);
        let (grown, below) = (growing.grown, growing.below);
        for spot in 0.. {
            let device = Shared::new(growing.image.clone());
            let fs = Arc::new(Filesystem::mount(device, at(10)).unwrap());
            let mover = Rc::new(RefCell::new(None));
            let hook = {
                let (fs, mover, mut left) = (fs.clone(), mover.clone(), spot);
                move || {
                    if left == 0 {
                        let (tell, told) = tell_of_waits();
                        let fs = fs.clone();
                        *mover.borrow_mut() = Some(thread::spawn(move || {
                            tell();
                            let how = Rename::NoReplace;
                            fs.rename(ROOT, b"moved", below, b"moved", how, at(12))
                                .map(|renamed| renamed.is_some())
                        }));
                        let _ = told.recv();
                    }
                    left = usize::wrapping_sub(left, 1);
                }
            };
            let name = long(growing.full);
            with_beside_a_layout(hook, || {
                fs.create(grown, &name, node(NodeKind::Fifo), at(11))
                    .unwrap()
            });
            let Some(mover) = mover.take() else {
                assert!(spot > 3, "only {spot} spots");
                break;
            };
            assert_eq!(mover.join().unwrap(), Ok(true), "spot {spot}");
            let mut fs = Arc::into_inner(fs).unwrap();
            growing.check(&fs);
            fs.unmount().unwrap();
            assert_clean(&fs.source().bytes());
        }
    }
}

fn listed(fs: &Fs, dir: u32) -> Vec<Vec<u8>> {
    let mut names = Vec::new();
    fs.read_dir(&fs.inode(dir).unwrap(), 0, &mut |entry| {
        names.push(entry.name.to_vec());
        true
    })
    .unwrap();
    names
}

/// A listing beside a removal has the name or not, and all others.
#[test]
fn a_listing_sees_a_whole_block_beside_a_removal() {
    let mut fs = mount(&image());
    let dir = make(&fs, ROOT, b"dir", NodeKind::Directory);
    for name in [b"a", b"b", b"c"] {
        make(&fs, dir, name, NodeKind::Fifo);
    }
    fs.unmount().unwrap();
    let image = fs.source().bytes();
    for gone in [b"a", b"b", b"c"] {
        at_each_spot(
            || mount(&image),
            |fs| {
                let gone = fs.unlink(dir, gone, at(12)).unwrap().inode;
                fs.release(gone.ino, at(12)).unwrap();
            },
            move |fs| listed(fs, dir),
            |fs, (), mut found| {
                let left = listed(fs, dir);
                assert_eq!(left.len(), 2);
                found.retain(|name| name != gone);
                assert_eq!(found, left);
            },
        );
    }
}

/// A file with two names and one link, as on a damaged disk, whose names go at
/// the same time: one call takes the link, and the other finds the damage and
/// leaves the name.
#[test]
fn a_link_that_two_take_goes_once() {
    let mut fs = mount(&image());
    let dirs = [b"d", b"e"].map(|name| make(&fs, ROOT, name, NodeKind::Directory));
    let file = make(&fs, dirs[0], b"f", NodeKind::Regular);
    fs.link(dirs[1], b"f", file, at(11)).unwrap();
    make(&fs, dirs[0], b"other", NodeKind::Fifo);
    fs.unmount().unwrap();
    let script = format!("set_inode_field <{file}> links_count 1\n");
    let image = debugfs_script(&fs.source().bytes(), &script, &[]);
    let [first, second] = dirs;
    let unlink = move |fs: &Fs| fs.unlink(first, b"f", at(12)).map(|_| ());
    let replace = move |fs: &Fs| {
        let how = Rename::Replace;
        fs.rename(first, b"other", first, b"f", how, at(12))
            .map(|_| ())
    };
    for change in [&unlink as &dyn Fn(&Fs) -> Result<(), Error>, &replace] {
        for spot in 0.. {
            let fs = Rc::new(mount(&image));
            let found = Rc::new(RefCell::new(None));
            let hook = {
                let (fs, found, mut left) = (fs.clone(), found.clone(), spot);
                move || {
                    if left == 0 {
                        *found.borrow_mut() = Some(fs.unlink(second, b"f", at(12)).map(|_| ()));
                    }
                    left = usize::wrapping_sub(left, 1);
                }
            };
            let changed = with_beside(hook, || change(&fs));
            let Some(beside) = found.take() else {
                assert!(spot > 3, "only {spot} spots");
                break;
            };
            let damaged = |done: &Result<(), Error>| matches!(done, Err(Error::Corrupt(_)));
            assert!(
                (changed == Ok(()) && damaged(&beside)) || (damaged(&changed) && beside == Ok(())),
                "spot {spot}: {changed:?} and {beside:?}"
            );
            assert_eq!(fs.unlinked_inode(file).unwrap().links, 0);
            let has = |dir| {
                let dir = fs.inode(dir).unwrap();
                let entry = fs.lookup(&dir, b"f").unwrap();
                entry.is_some_and(|entry| entry.ino == file)
            };
            assert_eq!(
                [has(first), has(second)],
                [changed.is_err(), beside.is_err()]
            );
        }
    }
}

/// Of copies that come in the wrong order the newest stays, whether a change
/// returned it or a look.
#[test]
fn the_newest_copy_of_an_inode_stays() {
    let mut fs = mount(&image());
    let dir = make(&fs, ROOT, b"dir", NodeKind::Directory);
    let file = make(&fs, dir, b"a", NodeKind::Regular);
    let mut copies = vec![fs.unlinked_inode(file).unwrap()];
    copies.push(fs.link(dir, b"b", file, at(12)).unwrap().inode);
    copies.push(fs.unlinked_inode(file).unwrap());
    copies.push(fs.unlink(dir, b"a", at(13)).unwrap().inode);
    fs.commit().unwrap();
    copies.push(fs.unlinked_inode(file).unwrap());
    copies.push(fs.unlink(dir, b"b", at(14)).unwrap().inode);
    let links = |inode: &Inode| inode.links;
    assert_eq!(
        copies.iter().map(links).collect::<Vec<_>>(),
        [1, 2, 2, 1, 1, 0]
    );
    for first in 0..copies.len() {
        for second in 0..copies.len() {
            let mut newest = Newest::new(copies[first].clone());
            newest.offer(copies[second].clone());
            assert_eq!(newest.links, copies[first.max(second)].links);
        }
    }
}

/// A look at a copy finds what became of the file since it was read: that it
/// has other links, that it is gone, or that its number is another file's.
#[test]
fn a_copy_is_brought_up_to_date() {
    let mut fs = mount(&image());
    let file = make(&fs, ROOT, b"file", NodeKind::Regular);
    let beside = make(&fs, ROOT, b"beside", NodeKind::Regular);
    let copy = fs.inode(file).unwrap();
    let latest = |fs: &Fs, copy: &Inode| fs.latest_copy(copy.clone()).unwrap();
    // Another inode of its block changes.
    fs.link(ROOT, b"other", beside, at(12)).unwrap();
    assert_eq!(latest(&fs, &copy), Some(copy.clone()));
    fs.link(ROOT, b"second", file, at(13)).unwrap();
    assert_eq!(latest(&fs, &copy).map(|inode| inode.links), Some(2));
    fs.commit().unwrap();
    let copy = fs.inode(file).unwrap();
    assert_eq!(latest(&fs, &copy), Some(copy.clone()));
    fs.unlink(ROOT, b"file", at(14)).unwrap();
    fs.unlink(ROOT, b"second", at(15)).unwrap();
    assert_eq!(latest(&fs, &copy), None);
    fs.release(file, at(16)).unwrap();
    assert_eq!(latest(&fs, &copy), None);
    let next = make(&fs, ROOT, b"next", NodeKind::Directory);
    assert_eq!(next, file, "the number is not used again");
    assert_eq!(latest(&fs, &copy), None);
}

/// A directory gets another name in its parent while a file is made in it.
/// Whichever copy of it comes last, the one that knows its blocks stays.
#[test]
fn a_directory_keeps_its_blocks_when_it_gets_another_name() {
    let mut fs = mount(&image());
    let dir = make(&fs, ROOT, b"dir", NodeKind::Directory);
    for i in 0..4 {
        make(&fs, dir, &long(i), NodeKind::Fifo);
    }
    fs.unmount().unwrap();
    let image = fs.source().bytes();
    let create = move |fs: &Fs| {
        let made = fs.create(dir, &long(4), node(NodeKind::Fifo), at(12));
        made.unwrap().dir
    };
    let rename = move |fs: &Fs| {
        let renamed = fs.rename(ROOT, b"dir", ROOT, b"new", Rename::NoReplace, at(13));
        renamed.unwrap().unwrap().moved
    };
    let check = |fs: &Fs, one: Inode, other: Inode| {
        let now = fs.inode(dir).unwrap();
        assert_ne!(now.size, BS as u64);
        for (one, other) in [(&one, &other), (&other, &one)] {
            let mut newest = Newest::new(one.clone());
            newest.offer(other.clone());
            assert_eq!(*newest, now);
        }
    };
    at_each_spot(|| mount(&image), create, rename, check);
    at_each_spot(|| mount(&image), rename, create, check);
}
