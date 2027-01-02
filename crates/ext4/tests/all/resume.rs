//! A kernel goes on with the filesystem that the last one left at rest, and
//! with the files without a name that programs still have open.

use crate::rw;

use std::cell::RefCell;

use ext4::{Error, Filesystem, NoResume, NodeKind, Options, Rest, Unlinked, XattrSet};
use rw::churn::{churn, Rng};
use rw::cut::cut_at;
use rw::{at, crashed, debugfs_script, ext4_image, Event, Mem, Rig};

const MIB: u64 = 1 << 20;
const ROOT: u32 = 2;

/// A file without a name that a program has open, with what is in it.
struct Held {
    file: Unlinked,
    content: Vec<u8>,
}

impl Held {
    /// One that is deleted, or that never had a name.
    fn new(rig: &mut Rig, tag: u32, had_name: bool) -> Self {
        let content = rw::pattern(tag, 9000 + 5000 * tag as usize);
        let now = rig.now();
        let ino = if had_name {
            let name = format!("held{tag}").into_bytes();
            let ino = rig.create(ROOT, &name, NodeKind::Regular).unwrap();
            rig.write(ino, 0, &content).unwrap();
            // The one of the rig frees a file with its last name.
            rig.fs.unlink(ROOT, &name, now).unwrap();
            rig.fs.orphan(ino).unwrap();
            match rig.model.nodes.get_mut(&ROOT) {
                Some(rw::Node::Dir(entries)) => entries.remove(&name),
                _ => panic!("no root in the model"),
            };
            rig.model.nodes.remove(&ino);
            ino
        } else {
            let node = Rig::new_node(NodeKind::Regular);
            let ino = rig.fs.create_unnamed(ROOT, node, now).unwrap().ino;
            rig.model.nodes.insert(ino, rw::Node::File(Vec::new()));
            rig.write(ino, 0, &content).unwrap();
            rig.model.nodes.remove(&ino);
            ino
        };
        let generation = rig.fs.unlinked_inode(ino).unwrap().generation;
        Self {
            file: Unlinked { ino, generation },
            content,
        }
    }

    fn check(&self, rig: &Rig) {
        let inode = rig.fs.unlinked_inode(self.file.ino).unwrap();
        let mut read = vec![0; self.content.len()];
        assert_eq!(rig.fs.read(&inode, 0, &mut read), Ok(read.len()));
        assert!(read == self.content, "{:?} has other bytes", self.file);
    }

    fn close(self, rig: &mut Rig) {
        let now = rig.now();
        rig.fs.release(self.file.ino, now).unwrap();
    }
}

fn files(held: &[Held]) -> Vec<Unlinked> {
    held.iter().map(|held| held.file).collect()
}

/// Brings the filesystem to rest and has another kernel go on with its disk.
fn change_kernel(rig: &mut Rig, held: &[Held]) -> Rest {
    rig.fs.unmount().unwrap();
    let events = rig.dev.events.borrow().len();
    rig.commits.push((events, rig.model.clone()));
    let rest = rig.fs.check_rest().unwrap();
    let now = rig.now();
    let next = Filesystem::resume(rig.dev.clone(), now, rest, &files(held));
    rig.fs = next.unwrap();
    assert_eq!(rig.dev.events.borrow().len(), events, "a resume wrote");
    assert_eq!(rig.fs.check_rest(), Ok(rest));
    rest
}

#[test]
fn a_cut_after_a_resume() {
    let base = ext4_image(32 * MIB, &[]);
    let mut rig = Rig::mount(base.clone());
    churn(&mut rig, 41, 150, 30_000);
    let mut held: Vec<Held> = (0..4)
        .map(|tag| Held::new(&mut rig, tag, tag % 2 == 0))
        .collect();
    let from = rig.dev.events.borrow().len();
    change_kernel(&mut rig, &held);
    rig.check_live();
    held.iter().for_each(|held| held.check(&rig));

    held.remove(1).close(&mut rig);
    churn(&mut rig, 42, 12, 30_000);
    rig.commit();
    held.iter().for_each(|held| held.check(&rig));
    let mut rng = Rng(5);
    for upto in from..=rig.dev.events.borrow().len() {
        cut_at(&base, &rig, upto, &mut rng);
    }
    for held in held {
        held.close(&mut rig);
    }
    rig.finish();
}

#[test]
fn ten_kernels_in_a_row() {
    let features = format!("none,{}", rw::EXT4);
    let args = ["-b", "1024", "-I", "256", "-J", "size=1", "-O", &features];
    let base = rw::mkfs(24 * MIB, &args);
    let mut rig = Rig::mount(base.clone());
    let mut held: Vec<Held> = Vec::new();
    let mut rng = Rng(29);
    for round in 0..10 {
        churn(&mut rig, 200 + u64::from(round), 60, 20_000);
        held.push(Held::new(&mut rig, round, round % 3 != 0));
        if held.len() > 3 {
            held.remove(rng.below(3) as usize).close(&mut rig);
        }
        let from = rig.dev.events.borrow().len();
        change_kernel(&mut rig, &held);
        rig.check_live();
        held.iter().for_each(|held| held.check(&rig));
        rig.create(ROOT, format!("kernel{round}").as_bytes(), NodeKind::Fifo)
            .unwrap();
        rig.commit();
        let events = rig.dev.events.borrow().len();
        for _ in 0..4 {
            let upto = from + rng.below((events - from) as u64 + 1) as usize;
            cut_at(&base, &rig, upto, &mut rng);
        }
    }
    for held in held {
        held.close(&mut rig);
    }
    rig.finish();
}

/// A file from `O_TMPFILE` gets its name under the next kernel, a file that
/// nobody holds is on the list to be freed.
#[test]
fn a_name_after_a_resume() {
    let mut rig = Rig::mount(ext4_image(16 * MIB, &[]));
    let unnamed = Held::new(&mut rig, 1, false);
    let forgotten = Held::new(&mut rig, 2, true);
    change_kernel(&mut rig, std::slice::from_ref(&unnamed));
    let mut listed = rig.fs.orphans();
    listed.sort();
    let mut both = vec![unnamed.file.ino, forgotten.file.ino];
    both.sort();
    assert_eq!(listed, both);
    forgotten.close(&mut rig);
    let now = rig.now();
    let ino = unnamed.file.ino;
    rig.fs.link(ROOT, b"named", ino, now).unwrap();
    rig.model
        .nodes
        .insert(ino, rw::Node::File(unnamed.content.clone()));
    match rig.model.nodes.get_mut(&ROOT) {
        Some(rw::Node::Dir(entries)) => entries.insert(b"named".to_vec(), ino),
        _ => panic!("no root in the model"),
    };
    assert_eq!(rig.fs.orphans(), []);
    rig.finish();
}

/// The next kernel has each inode as it is in the table from what the last one
/// had in memory, those of files without a name among them.
#[test]
fn inodes_from_memory_are_those_on_the_disk() {
    let small = format!("none,{}", rw::EXT4).replace(",metadata_csum,metadata_csum_seed", "");
    let images = [
        (ext4_image(16 * MIB, &[]), true),
        (rw::mkfs(16 * MIB, &["-I", "128", "-O", &small]), false),
    ];
    for (image, has_checksums) in images {
        let mut rig = Rig::mount(image);
        churn(&mut rig, 71, 60, 20_000);
        let marked = rig.create(ROOT, b"marked", NodeKind::Regular).unwrap();
        let now = rig.now();
        let mark = rig
            .fs
            .set_xattr(marked, b"user.mark", b"some", XattrSet::Any, now);
        mark.unwrap();
        let held = [Held::new(&mut rig, 1, true)];
        rig.fs.unmount().unwrap();
        let last = |ino| rig.fs.unlinked_inode(ino);
        let rest = rig.fs.check_rest().unwrap();
        let next = Filesystem::resume_to_read(Mem::new(rig.dev.bytes()), rest);
        let next = next.unwrap();
        let all = 1..=next.stats().inodes;
        let all: Vec<_> = all.filter_map(|ino| last(ino).ok()).collect();
        assert!(all.len() > 15, "{} files", all.len());
        assert!(all.iter().any(|inode| inode.ino == held[0].file.ino));
        assert!(all.iter().any(ext4::Inode::may_have_xattrs));
        for inode in all {
            let ino = inode.ino;
            let mut bytes = rig.fs.bytes_of(&inode).unwrap();
            assert_eq!(next.inode_from(ino, &bytes), Ok(inode));
            assert_eq!(next.inode_from(ino, &bytes), next.unlinked_inode(ino));
            assert!(next.inode_from(ino, &bytes[1..]).is_err());
            // The size.
            bytes[4] ^= 1;
            assert_eq!(next.inode_from(ino, &bytes).is_err(), has_checksums);
        }
        assert!(next.inode_from(0, &[0; 256]).is_err());
    }
}

/// A filesystem that is only read is known by the same numbers as one that is
/// written, and may have what only a reader can do without.
#[test]
fn a_filesystem_to_read() {
    let mut rig = Rig::mount(ext4_image(16 * MIB, &[]));
    churn(&mut rig, 61, 40, 20_000);
    let held = [Held::new(&mut rig, 1, true)];
    let rest = change_kernel(&mut rig, &held);
    let image = rig.dev.bytes();
    let read = |image: &[u8], rest: Rest| {
        let dev = Mem::new(image.to_vec());
        let result = Filesystem::resume_to_read(dev.clone(), rest);
        assert_eq!(dev.events.borrow().len(), 0, "a reader wrote");
        result
    };
    let fs = read(&image, rest).unwrap();
    assert_eq!(fs.check_rest(), Ok(rest));
    assert!(rw::Model::read(&fs).nodes == rig.model.nodes);

    let quota = debugfs_script(&image, "feature quota", &[]);
    let before = Filesystem::open(Mem::new(quota.clone()), Options { read_only: true });
    let rest_of_quota = before.unwrap().check_rest().unwrap();
    assert_ne!(rest_of_quota, rest);
    assert!(read(&quota, rest_of_quota).is_ok());
    assert_eq!(read(&quota, rest).err(), Some(NoResume::Changed));

    rig.create(ROOT, b"more", NodeKind::Regular).unwrap();
    rig.commit();
    assert_eq!(read(&rig.dev.bytes(), rest).err(), Some(NoResume::Changed));
}

/// What is not as it was left is refused, and the disk stays as it is.
#[test]
fn what_is_not_resumed() {
    let mut rig = Rig::mount(ext4_image(16 * MIB, &[]));
    let named = rig.create(ROOT, b"named", NodeKind::Regular).unwrap();
    let held = [Held::new(&mut rig, 1, true), Held::new(&mut rig, 2, false)];
    let gone = Held::new(&mut rig, 3, true);
    let freed = gone.file;
    gone.close(&mut rig);
    let old = change_kernel(&mut rig, &held);
    rig.create(ROOT, b"more", NodeKind::Regular).unwrap();
    let rest = change_kernel(&mut rig, &held);
    let (good, image) = (files(&held), rig.dev.bytes());

    let refused = |image: &[u8], rest: Rest, held: &[Unlinked]| {
        let dev = Mem::new(image.to_vec());
        let result = Filesystem::resume(dev.clone(), at(1_800_000_000), rest, held);
        assert_eq!(dev.events.borrow().len(), 0, "a refusal wrote");
        result.err()
    };
    assert_eq!(refused(&image, rest, &good), None);
    assert_eq!(refused(&image, old, &good), Some(NoResume::Changed));
    let other = Rest {
        superblock: rest.superblock ^ 1,
        ..rest
    };
    assert_eq!(refused(&image, other, &good), Some(NoResume::Changed));

    // Another file has the number, there is none, or it has a name.
    let mut younger = good.clone();
    younger[1].generation += 1;
    let ino = younger[1].ino;
    assert_eq!(refused(&image, rest, &younger), Some(NoResume::Held(ino)));
    let with = |file: Unlinked| [good[0], file];
    assert_eq!(
        refused(&image, rest, &with(freed)),
        Some(NoResume::Held(freed.ino))
    );
    let generation = rig.fs.inode(named).unwrap().generation;
    let named = Unlinked {
        ino: named,
        generation,
    };
    assert_eq!(
        refused(&image, rest, &with(named)),
        Some(NoResume::Held(named.ino))
    );
    for ino in [0, 1, u32::MAX] {
        let wild = Unlinked { ino, generation: 0 };
        assert_eq!(
            refused(&image, rest, &with(wild)),
            Some(NoResume::Held(ino))
        );
    }

    // Somebody mounted the disk meanwhile, or did and lost power.
    let dev = Mem::new(image.clone());
    let mut fs = Filesystem::mount(dev.clone(), at(1_800_000_000)).unwrap();
    assert_eq!(
        refused(&dev.bytes(), rest, &good),
        Some(NoResume::Changed),
        "in use"
    );
    fs.unmount().unwrap();
    assert_eq!(refused(&dev.bytes(), rest, &good), Some(NoResume::Changed));
    let events = dev.events.borrow();
    // Its superblock comes before anything else that a mount changes.
    let is_superblock = |event: &Event| matches!(event, Event::Write(0, _));
    let first = events.iter().position(is_superblock).unwrap();
    let files_before = crashed(&image, &events, first, &mut || true);
    let fs = Filesystem::open(Mem::new(files_before), Options { read_only: true });
    assert!(rw::Model::read(&fs.unwrap()).nodes == rig.model.nodes);
    for upto in first + 1..=events.len() {
        let cut = crashed(&image, &events, upto, &mut || true);
        assert_eq!(refused(&cut, rest, &good), Some(NoResume::Changed));
    }

    // The list leads to an inode that is not on it, or to one with a name.
    // The first that lost its name is the last there.
    let last = good[0].ino;
    for (next, why) in [(1, "orphan list"), (named.ino, "orphan with a name")] {
        let script = format!("set_inode_field <{last}> dtime @{next}");
        let damaged = debugfs_script(&image, &script, &[]);
        assert_eq!(
            refused(&damaged, rest, &good),
            Some(NoResume::Unusable(Error::Corrupt(why)))
        );
    }
}

/// The disk fails at any write of the first commit after a resume: what was
/// at rest is still there.
#[test]
fn a_disk_that_fails_at_first() {
    let base = ext4_image(16 * MIB, &[]);
    let wrote = RefCell::new(0..0);
    let run = |fail_at: Option<usize>| {
        let mut rig = Rig::mount(base.clone());
        churn(&mut rig, 9, 40, 20_000);
        let held = [Held::new(&mut rig, 1, true)];
        change_kernel(&mut rig, &held);
        let from = rig.dev.events.borrow().len();
        *rig.dev.fail_at.borrow_mut() = fail_at;
        let known = rig.model.clone();
        rig.create(ROOT, b"after", NodeKind::Fifo).unwrap();
        let committed = rig.fs.commit();
        *wrote.borrow_mut() = from..rig.dev.events.borrow().len();
        (rig, known, committed)
    };
    assert_eq!(run(None).2, Ok(()));
    let writes = wrote.borrow().clone();
    for fail_at in writes {
        let (rig, known, committed) = run(Some(fail_at));
        assert_eq!(committed, Err(Error::Io), "at event {fail_at}");
        let written = rig.dev.events.borrow();
        let image = crashed(&base, &written, written.len(), &mut || true);
        let mut fs = Filesystem::mount(Mem::new(image), at(1_800_000_000)).unwrap();
        let seen = rw::Model::read(&fs);
        assert!(rw::cut::matches(&seen, &known, Some(&rig.model)));
        fs.unmount().unwrap();
        rw::assert_clean(&fs.source().bytes());
    }
}
