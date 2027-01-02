//! A mounted filesystem at rest: its disk needs no journal, whoever mounts it
//! next finds everything, and the one that has it mounted may go on.

use crate::rw;

use ext4::{Error, Filesystem, NodeKind, Options, Rest};
use rw::churn::{churn, Rng};
use rw::cut::cut_at;
use rw::{at, crashed, ext4_image, fsck, Event, Mem, Model, Node, Rig, TempFile};

const MIB: u64 = 1 << 20;
const ROOT: u32 = 2;

/// A file without a name that somebody has open, with what is in it.
struct Held {
    ino: u32,
    content: Vec<u8>,
}

impl Held {
    fn new(rig: &mut Rig, tag: u32) -> Self {
        let name = format!("held{tag}").into_bytes();
        let content = rw::pattern(tag, 10_000 + 7000 * tag as usize);
        let ino = rig.create(ROOT, &name, NodeKind::Regular).unwrap();
        rig.write(ino, 0, &content).unwrap();
        let now = rig.now();
        let gone = rig.fs.unlink(ROOT, &name, now).unwrap();
        assert_eq!(gone.inode.links, 0);
        rig.fs.orphan(ino).unwrap();
        rig.model.nodes.remove(&ino);
        match rig.model.nodes.get_mut(&ROOT) {
            Some(Node::Dir(entries)) => entries.remove(&name),
            _ => panic!("no root in the model"),
        };
        Self { ino, content }
    }

    fn check(&self, rig: &Rig) {
        let inode = rig.fs.unlinked_inode(self.ino).unwrap();
        assert_eq!(inode.links, 0);
        let mut read = vec![0; self.content.len()];
        assert_eq!(rig.fs.read(&inode, 0, &mut read), Ok(read.len()));
        assert!(read == self.content, "inode {} has other bytes", self.ino);
    }

    fn close(self, rig: &mut Rig) {
        let now = rig.now();
        rig.fs.release(self.ino, now).unwrap();
    }
}

/// Brings `rig` to rest, and returns what its disk is known by.
fn rest(rig: &mut Rig) -> Rest {
    rig.fs.unmount().unwrap();
    let events = rig.dev.events.borrow().len();
    rig.commits.push((events, rig.model.clone()));
    rig.fs.check_rest().unwrap()
}

/// Whoever has nothing but the disk finds a filesystem that needs no journal.
fn check_disk(rig: &Rig) {
    let image = rig.dev.bytes();
    let read_only = Options { read_only: true };
    let fs = Filesystem::open(Mem::new(image.clone()), read_only).unwrap();
    assert!(!fs.needs_recovery(), "the disk at rest needs its journal");
    assert!(Model::read(&fs).nodes == rig.model.nodes);
    let sums = rw::debugfs(&image, "logdump -S");
    assert!(
        sums.contains("Start:                   0") || sums.contains("Journal starts at block 0"),
        "the journal is not empty:\n{sums}"
    );
}

/// Cuts the power after every write and flush of `rig` from event `from` on.
fn cut_after_each(base: &[u8], rig: &Rig, from: usize, rng: &mut Rng) {
    let events = rig.dev.events.borrow().len();
    for upto in from..=events {
        cut_at(base, rig, upto, rng);
    }
}

#[test]
#[ignore = "takes long"]
fn long_a_cut_at_rest_and_as_changes_go_on() {
    let base = ext4_image(32 * MIB, &[]);
    let mut rig = Rig::mount(base.clone());
    churn(&mut rig, 3, 200, 30_000);
    let held: Vec<Held> = (0..3).map(|tag| Held::new(&mut rig, tag)).collect();
    let from = rig.dev.events.borrow().len();
    rest(&mut rig);
    check_disk(&rig);
    held.iter().for_each(|held| held.check(&rig));

    // The first commit after the rest, with one of the files closed.
    let mut held = held;
    held.remove(1).close(&mut rig);
    rig.create(ROOT, b"after", NodeKind::Regular).unwrap();
    rig.commit();
    held.iter().for_each(|held| held.check(&rig));
    cut_after_each(&base, &rig, from, &mut Rng(17));
}

/// Linux and `e2fsck` throw a log away whose filesystem does not say that it
/// needs one. So from the first write to the log after a rest on, the disk
/// says so, whatever else of the commit is there.
#[test]
fn a_log_after_a_rest_counts() {
    let base = ext4_image(16 * MIB, &[]);
    let mut rig = Rig::mount(base.clone());
    rest(&mut rig);
    let from = rig.dev.events.borrow().len();
    rig.create(ROOT, b"after", NodeKind::Regular).unwrap();
    rig.commit();
    let events = rig.dev.events.borrow();
    let log = rw::journal_blocks(&base);
    let is_log = |event: &Event| matches!(event, Event::Write(at, _) if log.contains(&(at / 4096)));
    let first = from + events[from..].iter().position(is_log).unwrap();
    for upto in first..=events.len() {
        let image = crashed(&base, &events, upto, &mut || false);
        let fs = Filesystem::open(Mem::new(image), Options { read_only: true }).unwrap();
        assert!(
            fs.needs_recovery(),
            "not at event {upto}, the log at {first}"
        );
    }
}

/// Without a cut, `e2fsck` frees what is on the list and finds nothing else.
#[test]
fn e2fsck_finds_the_orphans_only() {
    let mut rig = Rig::mount(ext4_image(16 * MIB, &[]));
    churn(&mut rig, 5, 100, 30_000);
    for tag in 0..3 {
        Held::new(&mut rig, tag);
    }
    rest(&mut rig);
    let file = TempFile::new("rest");
    std::fs::write(&file.0, rig.dev.bytes()).unwrap();
    let out = std::process::Command::new("e2fsck")
        .arg("-fp")
        .arg(&file.0)
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&out.stdout);
    let cleared = said.matches("Clearing orphaned inode").count();
    assert_eq!((out.status.code(), cleared), (Some(0), 3), "{said}");
    let image = std::fs::read(&file.0).unwrap();
    rw::assert_clean(&image);
    let fs = Filesystem::open(Mem::new(image), Options { read_only: true }).unwrap();
    assert!(Model::read(&fs).nodes == rig.model.nodes);
}

/// Ten changes of kernel in a row, each with files that stay open, on the
/// smallest journal that `mke2fs` makes.
#[test]
fn ten_rests_in_a_row() {
    let features = format!("none,{}", rw::EXT4);
    let args = ["-b", "1024", "-I", "256", "-J", "size=1", "-O", &features];
    let base = rw::mkfs(24 * MIB, &args);
    let mut rig = Rig::mount(base.clone());
    let mut held: Vec<Held> = Vec::new();
    let mut rests: Vec<Rest> = Vec::new();
    let mut rng = Rng(23);
    for round in 0..10 {
        churn(&mut rig, 100 + round, 60, 20_000);
        held.push(Held::new(&mut rig, round as u32));
        if held.len() > 3 {
            held.remove(rng.below(3) as usize).close(&mut rig);
        }
        let from = rig.dev.events.borrow().len();
        let at_rest = rest(&mut rig);
        assert!(!rests.contains(&at_rest), "{at_rest:?} again");
        rests.push(at_rest);
        check_disk(&rig);
        held.iter().for_each(|held| held.check(&rig));
        let events = rig.dev.events.borrow().len();
        for _ in 0..3 {
            let upto = from + rng.below((events - from) as u64 + 1) as usize;
            cut_at(&base, &rig, upto, &mut rng);
        }
    }
    for held in held {
        held.close(&mut rig);
    }
    rig.finish();
}

/// A disk that fails at any write on the way to rest: the filesystem says so,
/// is not at rest, and the disk still has what was durable.
#[test]
fn a_disk_that_fails_on_the_way() {
    let base = ext4_image(16 * MIB, &[]);
    let made = || {
        let mut rig = Rig::mount(base.clone());
        churn(&mut rig, 7, 80, 30_000);
        Held::new(&mut rig, 1);
        rig
    };
    let mut rig = made();
    let from = rig.dev.events.borrow().len();
    rest(&mut rig);
    let events = rig.dev.events.borrow().len();
    for fail_at in from..events {
        let mut rig = made();
        *rig.dev.fail_at.borrow_mut() = Some(fail_at);
        assert_eq!(rig.fs.unmount(), Err(Error::Io), "at event {fail_at}");
        assert!(rig.fs.check_rest().is_err(), "at rest at event {fail_at}");
        let known = rig.model.clone();
        let written = rig.dev.events.borrow().clone();
        let image = crashed(&base, &written, written.len(), &mut || true);
        let mut fs = Filesystem::mount(Mem::new(image), at(1_800_000_000)).unwrap();
        let seen = Model::read(&fs);
        let durable = &rig.commits.last().unwrap().1;
        assert!(rw::cut::matches(&seen, durable, Some(&known)));
        fs.unmount().unwrap();
        rw::assert_clean(&fs.source().bytes());
    }
}

/// Neither blocks nor inodes are needed to come to rest, nor to go on.
#[test]
fn a_full_disk() {
    let base = ext4_image(16 * MIB, &["-N", "32"]);
    let mut rig = Rig::mount(base.clone());
    let held = Held::new(&mut rig, 2);
    let big = rig.create(ROOT, b"big", NodeKind::Regular).unwrap();
    let chunk = rw::pattern(9, 64 << 10);
    for at in 0.. {
        match rig.write(big, at * chunk.len() as u64, &chunk) {
            Ok(()) => rig.maybe_commit(),
            Err(Error::NoSpace) => break,
            Err(err) => panic!("{err}"),
        }
    }
    for n in 0.. {
        match rig.create(ROOT, format!("n{n}").as_bytes(), NodeKind::Fifo) {
            Ok(_) => {}
            Err(Error::NoSpace) => break,
            Err(err) => panic!("{err}"),
        }
    }
    let stats = rig.fs.stats();
    assert_eq!(stats.free_inodes, 0, "{stats:?}");
    let from = rig.dev.events.borrow().len();
    rest(&mut rig);
    check_disk(&rig);
    held.check(&rig);
    held.close(&mut rig);
    rig.unlink(ROOT, b"n0").unwrap();
    rig.commit();
    cut_after_each(&base, &rig, from, &mut Rng(31));
}

/// A filesystem that changed is not at rest, whether the change is durable
/// or not. One without a journal can be.
#[test]
fn what_is_not_at_rest() {
    let mut rig = Rig::mount(ext4_image(16 * MIB, &[]));
    assert_eq!(rig.fs.check_rest(), Err(Error::Invalid));
    let before = rest(&mut rig);
    assert_eq!(rig.fs.check_rest(), Ok(before));
    rig.create(ROOT, b"new", NodeKind::Regular).unwrap();
    assert_eq!(rig.fs.check_rest(), Err(Error::Invalid));
    rig.commit();
    assert_eq!(rig.fs.check_rest(), Err(Error::Invalid));
    let after = rest(&mut rig);
    assert_ne!(after.superblock, before.superblock);
    assert_ne!(after.sequence, before.sequence);

    let args = [
        "-b",
        "4096",
        "-I",
        "256",
        "-O",
        "none,extent,filetype,metadata_csum",
    ];
    let mut rig = Rig::mount(rw::mkfs(16 * MIB, &args));
    Held::new(&mut rig, 1);
    let before = rest(&mut rig);
    rig.create(ROOT, b"new", NodeKind::Regular).unwrap();
    assert_eq!(rig.fs.check_rest(), Err(Error::Invalid));
    let after = rest(&mut rig);
    assert_ne!(after.superblock, before.superblock);
    assert_eq!((before.sequence, after.sequence), (0, 0));
    let (_, text) = fsck(&rig.dev.bytes());
    assert!(!text.contains("journal"), "{text}");
}
