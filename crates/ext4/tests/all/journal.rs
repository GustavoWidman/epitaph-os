//! Journals this writer did not write: transactions e2fsprogs' journal
//! writer (debugfs) puts in the log, replayed here and compared with
//! e2fsck's replay, and logs damaged on purpose.

use crate::common;
use crate::rw;

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::rc::Rc;

use ext4::{BlockDevice, BlockSource, Error, Filesystem, Options};
use rw::{assert_clean, debugfs_script, e2fsck_replay, ext4_image, pattern, Mem, Model};

const MIB: u64 = 1 << 20;
const BS: usize = 4096;

/// Free blocks of the 16 MiB test image the transactions write.
const TARGETS: [u64; 4] = [3000, 3001, 3002, 3003];

fn block(image: &[u8], n: u64) -> &[u8] {
    &image[n as usize * BS..(n as usize + 1) * BS]
}

/// Replays `image` with this writer and returns the image after unmount.
fn replay_here(image: &[u8]) -> Vec<u8> {
    let dev = Mem::new(image.to_vec());
    let mut fs = Filesystem::mount(dev.clone(), rw::at(1_800_000_000)).expect("mount replays");
    fs.unmount().unwrap();
    dev.bytes()
}

/// Logs written by debugfs, with `open` its `journal_open` flags: three
/// transactions, the second revoking a block the first wrote, the third
/// writing a block that starts with the journal magic, which the log
/// must escape.
fn crafted(image: Vec<u8>, open: &str) -> Vec<u8> {
    let a = pattern(1, 2 * BS);
    let mut b = pattern(2, BS);
    b[..4].copy_from_slice(&0xC03B_3998u32.to_be_bytes());
    let c = pattern(3, BS);
    let script = format!(
        "jo {open}\n\
         jw -b {},{} {{dir}}/a\n\
         jw -r {}\n\
         jw -b {} {{dir}}/b\n\
         jw -b {} {{dir}}/c\n\
         jc\n",
        TARGETS[0], TARGETS[1], TARGETS[1], TARGETS[2], TARGETS[3]
    );
    debugfs_script(&image, &script, &[("a", &a), ("b", &b), ("c", &c)])
}

fn check_crafted(logged: &[u8]) {
    let here = replay_here(logged);
    let there = e2fsck_replay(logged);
    assert_clean(&here);
    assert_clean(&there);
    let a = pattern(1, 2 * BS);
    assert_eq!(
        block(&here, TARGETS[0]),
        &a[..BS],
        "the first transaction's block"
    );
    assert_eq!(
        block(&here, TARGETS[1]),
        block(logged, TARGETS[1]),
        "a revoked block was replayed"
    );
    let mut b = pattern(2, BS);
    b[..4].copy_from_slice(&0xC03B_3998u32.to_be_bytes());
    assert_eq!(block(&here, TARGETS[2]), &b[..], "an escaped block");
    assert_eq!(block(&here, TARGETS[3]), &pattern(3, BS)[..]);
    for &n in &TARGETS {
        assert_eq!(
            block(&here, n),
            block(&there, n),
            "block {n} differs from e2fsck's replay"
        );
    }
    let fs = Filesystem::open(Mem::new(here), Options { read_only: true }).unwrap();
    assert!(!fs.needs_recovery());
    let theirs = Filesystem::open(Mem::new(there), Options { read_only: true }).unwrap();
    assert_eq!(Model::read(&fs).nodes, Model::read(&theirs).nodes);
}

#[test]
fn replays_a_checksum_v3_log() {
    check_crafted(&crafted(ext4_image(16 * MIB, &[]), "-c"));
}

#[test]
fn replays_a_log_without_checksums() {
    let image = rw::mkfs(
        16 * MIB,
        &["-b", "4096", "-O", "none,has_journal,ext_attr,dir_index,filetype,extent,flex_bg,sparse_super,large_file,huge_file"],
    );
    check_crafted(&crafted(image, ""));
}

#[test]
fn replays_a_log_on_a_64bit_filesystem_without_csum() {
    let image = rw::mkfs(
        16 * MIB,
        &[
            "-b",
            "4096",
            "-O",
            "none,has_journal,ext_attr,dir_index,filetype,extent,64bit,flex_bg,sparse_super",
        ],
    );
    check_crafted(&crafted(image, ""));
}

/// The blocks of the log that [`crafted`] writes, by place in the journal.
/// The second transaction only revokes.
const FIRST_COPY: usize = 2;
const REVOKE: usize = 5;
const SECOND_COMMIT: usize = 6;
const LAST_DESCRIPTOR: usize = 10;
const LAST_COPY: usize = 11;
const LAST_COMMIT: usize = 12;
/// Where a commit block keeps its time.
const COMMIT_SEC: usize = 48;

/// A checksummed log of [`crafted`] and the image offsets of its blocks.
fn checksummed() -> (Vec<u8>, Vec<usize>) {
    let logged = crafted(ext4_image(16 * MIB, &[]), "-c");
    let log: Vec<usize> = rw::journal_blocks(&logged)
        .into_iter()
        .map(|block| block as usize * BS)
        .collect();
    let kind = |at: usize| common::le32(&logged, log[at] + 4).swap_bytes();
    let kinds = [1, REVOKE, SECOND_COMMIT, LAST_DESCRIPTOR, LAST_COMMIT].map(kind);
    assert_eq!(kinds, [1, 5, 2, 1, 2], "another log than expected");
    (logged, log)
}

/// `image` does not mount for the damage in block `block` of the journal,
/// and stays as it is. A commit block is `Corrupt`, as for jbd2.
#[track_caller]
fn assert_refused(image: Vec<u8>, block: usize) {
    let err = match block {
        LAST_COMMIT => Error::Corrupt("journal commit block"),
        _ => Error::Checksum("journal block"),
    };
    let dev = Mem::new(image.clone());
    let mounted = Filesystem::mount(dev.clone(), rw::at(1_800_000_000)).map(drop);
    assert_eq!(mounted, Err(err));
    assert!(dev.bytes() == image, "the mount changed the image");
    let fs = Filesystem::open(dev, Options { read_only: true }).unwrap();
    assert_eq!(fs.damaged_journal_block(), Ok(Some(block as u32)));
}

/// `image` mounts, with the blocks that e2fsck replays from its log. They
/// are those of the transactions but the last if `without_last`.
#[track_caller]
fn assert_replayed(image: &[u8], without_last: bool) {
    let here = replay_here(image);
    let there = e2fsck_replay(image);
    assert_clean(&here);
    for &n in &TARGETS {
        assert!(block(&here, n) == block(&there, n), "block {n} differs");
    }
    assert_eq!(block(&here, TARGETS[0]), &pattern(1, BS)[..]);
    let last = match without_last {
        true => block(image, TARGETS[3]).to_vec(),
        false => pattern(3, BS),
    };
    assert_eq!(block(&here, TARGETS[3]), &last[..]);
}

#[test]
fn a_damaged_copy_of_a_committed_transaction_fails_the_mount() {
    let (logged, log) = checksummed();
    for copy in [FIRST_COPY, LAST_COPY] {
        let mut damaged = logged.clone();
        damaged[log[copy] + 100] ^= 0xFF;
        assert_refused(damaged, copy);
    }
}

/// A copy that a later transaction revokes is not written, so it does not
/// matter.
#[test]
fn a_damaged_copy_that_is_revoked_is_skipped() {
    let (mut logged, log) = checksummed();
    logged[log[FIRST_COPY + 1] + 100] ^= 0xFF;
    assert_replayed(&logged, false);
}

#[test]
fn a_damaged_descriptor_or_revoke_block_fails_the_mount() {
    let (logged, log) = checksummed();
    for block in [REVOKE, LAST_DESCRIPTOR] {
        let mut damaged = logged.clone();
        damaged[log[block] + 3000] ^= 0xFF;
        assert_refused(damaged, block);
    }
}

/// What a power cut leaves: the last commit block is not there, and the
/// blocks before it are, or are torn.
#[test]
fn a_transaction_without_a_commit_block_ends_the_log() {
    let (mut logged, log) = checksummed();
    logged[log[LAST_COMMIT]..][..BS].fill(0);
    assert_replayed(&logged, true);
    for block in [LAST_COPY, LAST_DESCRIPTOR] {
        let mut torn = logged.clone();
        torn[log[block] + 2048..][..2048].fill(0xEE);
        assert_replayed(&torn, true);
    }

    // The same with a revoke block.
    let (mut torn, log) = checksummed();
    torn[log[REVOKE] + 2048..][..2048].fill(0xEE);
    torn[log[SECOND_COMMIT]..][..BS].fill(0);
    let here = replay_here(&torn);
    let there = e2fsck_replay(&torn);
    for &n in &TARGETS {
        assert!(block(&here, n) == block(&there, n), "block {n} differs");
    }
    assert_eq!(block(&here, TARGETS[1]), &pattern(1, 2 * BS)[BS..]);
}

/// A wrong checksum in a transaction older than the one before it is left
/// from an earlier use of the log.
#[test]
fn a_stale_transaction_ends_the_log() {
    let (mut logged, log) = checksummed();
    logged[log[LAST_COMMIT] + COMMIT_SEC..][..8].fill(0);
    assert_replayed(&logged, true);
    logged[log[LAST_DESCRIPTOR] + 3000] ^= 0xFF;
    assert_replayed(&logged, true);
}

#[test]
fn a_damaged_commit_block_fails_the_mount() {
    let (mut logged, log) = checksummed();
    logged[log[LAST_COMMIT] + COMMIT_SEC + 11] ^= 0xFF;
    assert_refused(logged.clone(), LAST_COMMIT);

    // One that may be on the disk before what it commits says nothing.
    let sb = log[0];
    logged[sb + 0x2B] |= 4;
    logged[sb + 0xFC..][..4].fill(0);
    let sum = common::crc32c(!0, &logged[sb..sb + 1024]);
    logged[sb + 0xFC..][..4].copy_from_slice(&sum.to_be_bytes());
    assert_replayed(&logged, true);
}

/// Only the first sector of the commit block reached the disk, which holds
/// all of it. Linux takes such a block; e2fsck 1.47.4 does not.
#[test]
fn a_commit_block_with_its_end_missing_counts() {
    let (mut logged, log) = checksummed();
    logged[log[LAST_COMMIT] + 512..][..BS - 512].fill(0xEE);
    let here = replay_here(&logged);
    assert_clean(&here);
    assert_eq!(block(&here, TARGETS[3]), &pattern(3, BS)[..]);
}

#[test]
fn hostile_logs_never_crash_the_mount() {
    let plain = rw::mkfs(
        16 * MIB,
        &[
            "-b",
            "4096",
            "-O",
            "none,has_journal,ext_attr,dir_index,filetype,extent,flex_bg,sparse_super",
        ],
    );
    hostile(crafted(ext4_image(16 * MIB, &[]), "-c"));
    hostile(crafted(plain, ""));
}

fn hostile(logged: Vec<u8>) {
    let log = rw::journal_blocks(&logged);
    let mut rng = rw::churn::Rng(5);
    for _ in 0..300 {
        let mut image = logged.clone();
        for _ in 0..1 + rng.below(8) {
            let at = log[rng.below(8) as usize] as usize * BS + rng.below(BS as u64) as usize;
            image[at] = rng.next() as u8;
        }
        match Filesystem::mount(Mem::new(image), rw::at(1_800_000_000)) {
            Ok(mut fs) => {
                let _ = fs.unmount();
            }
            Err(Error::Corrupt(_) | Error::Checksum(_) | Error::Unsupported(_)) => {}
            Err(e) => panic!("unexpected {e}"),
        }
    }
}

/// The inode number `debugfs` shows for `path`.
fn ino_of(image: &[u8], path: &str) -> u32 {
    let text = rw::debugfs(image, &format!("stat {path}"));
    let at = text.find("Inode: ").expect("debugfs shows the inode") + 7;
    text[at..]
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap()
}

/// Inodes Linux left in its orphan file when it crashed are released at
/// mount: one without links is freed, one with links loses the blocks
/// past its size. The emptied orphan file block keeps a valid checksum
/// and `orphan_present` goes, so e2fsck finds the image clean.
#[test]
fn releases_the_orphan_file() {
    let features = format!("none,{}", rw::EXT4);
    let image = rw::mkfs_tree(
        32 * MIB,
        &["-b", "4096", "-I", "256", "-O", &features],
        &[
            ("gone", &rw::pattern(1, 50_000)),
            ("cut", &rw::pattern(2, 50_000)),
        ],
    );
    let (gone, cut) = (ino_of(&image, "/gone"), ino_of(&image, "/cut"));
    let mut image = rw::debugfs_script(
        &image,
        &format!("unlink /gone\nsif <{gone}> links_count 0\nsif /cut size 5000\nfeature orphan_present\n"),
        &[],
    );
    let orphan_file = u32::from_le_bytes(image[1024 + 0x280..1024 + 0x284].try_into().unwrap());
    assert_ne!(orphan_file, 0, "mke2fs made no orphan file");
    let text = rw::debugfs(&image, &format!("bmap <{orphan_file}> 0"));
    let block: usize = text.trim().parse().expect("debugfs maps the orphan file");
    image[block * 4096..block * 4096 + 4].copy_from_slice(&gone.to_le_bytes());
    image[block * 4096 + 4..block * 4096 + 8].copy_from_slice(&cut.to_le_bytes());
    assert!(
        !rw::fsck(&image).0,
        "e2fsck finds nothing to do in the orphan file"
    );

    let dev = Mem::new(image);
    let mut fs = Filesystem::mount(dev.clone(), rw::at(1_800_000_000)).expect("mount");
    fs.unmount().unwrap();
    drop(fs);
    let image = dev.bytes();
    rw::assert_clean(&image);
    let fs = Filesystem::open(Mem::new(image), Options { read_only: true }).unwrap();
    assert_eq!(fs.inode(cut).unwrap().size, 5000);
    assert!(
        fs.inode(gone).is_err(),
        "the orphan without links is still in use"
    );
}

/// A device in memory that records which blocks were read, and the bytes of
/// the largest write.
#[derive(Clone)]
struct Reads {
    mem: Mem,
    blocks: Rc<RefCell<BTreeSet<u64>>>,
    largest: Rc<Cell<usize>>,
}

impl Reads {
    fn new(image: Vec<u8>) -> Self {
        Self {
            mem: Mem::new(image),
            blocks: Rc::default(),
            largest: Rc::default(),
        }
    }
}

impl BlockSource for Reads {
    type Bytes = Vec<u8>;

    fn read(&self, offset: u64, len: usize) -> Result<Vec<u8>, Error> {
        self.blocks.borrow_mut().insert(offset / BS as u64);
        self.mem.read(offset, len)
    }
}

impl BlockDevice for Reads {
    fn write(&self, blocks: &[(u64, &[u8])]) -> Result<(), Error> {
        let bytes = blocks.iter().map(|(_, bytes)| bytes.len()).sum();
        self.largest.set(self.largest.get().max(bytes));
        self.mem.write(blocks)
    }

    fn flush(&self) -> Result<(), Error> {
        self.mem.flush()
    }
}

/// Without `orphan_present` the orphan file holds no entries, and the
/// mount reads none of its blocks.
#[test]
fn skips_an_orphan_file_without_entries() {
    let image = ext4_image(32 * MIB, &[]);
    let ro_compat = u32::from_le_bytes(image[1024 + 0x64..1024 + 0x68].try_into().unwrap());
    assert_eq!(ro_compat & 0x10000, 0, "mke2fs set orphan_present");
    let orphan_file = u32::from_le_bytes(image[1024 + 0x280..1024 + 0x284].try_into().unwrap());
    assert_ne!(orphan_file, 0, "mke2fs made no orphan file");
    let blocks: Vec<u64> = rw::debugfs(&image, &format!("blocks <{orphan_file}>"))
        .split_whitespace()
        .map(|block| block.parse().expect("debugfs lists block numbers"))
        .collect();
    assert!(!blocks.is_empty(), "the orphan file has no blocks");

    let dev = Reads::new(image);
    let mut fs = Filesystem::mount(dev.clone(), rw::at(1_800_000_000)).expect("mount");
    fs.unmount().unwrap();
    drop(fs);
    let read: Vec<u64> = blocks
        .iter()
        .copied()
        .filter(|block| dev.blocks.borrow().contains(block))
        .collect();
    assert!(
        read.is_empty(),
        "the mount read orphan file blocks {read:?}"
    );
    assert_clean(&dev.mem.bytes());
}

/// The journal that `craft` makes takes transactions, and e2fsck knows it.
#[test]
fn a_crafted_journal_works() {
    use ext4::craft::{Builder, Options};
    for block_size in [1024, 4096] {
        let mut builder = Builder::new(Options {
            block_size,
            blocks: 4096,
            ..Options::default()
        });
        builder.journal(1024);
        let image = builder.finish();
        rw::assert_clean(&image);
        let mut rig = rw::Rig::mount(image);
        let running = rig.fs.running_sequence();
        assert!(running.is_some());
        rig.create(2, b"new", ext4::NodeKind::Regular).unwrap();
        rig.commit();
        assert_eq!(rig.fs.committed_sequence(), running);
        rw::assert_clean(&rw::e2fsck_replay(&rig.dev.bytes()));
    }
}

/// `image` with a log in which `blocks` have the bytes that `contents` gives,
/// 40 of them in each transaction. `open` are the flags of debugfs's
/// `journal_open`.
fn with_log<'a>(
    image: &[u8],
    open: &str,
    blocks: &[usize],
    contents: impl Fn(usize) -> &'a [u8],
) -> Vec<u8> {
    let mut script = format!("jo {open}\n");
    let mut files = Vec::new();
    for (at, blocks) in blocks.chunks(40).enumerate() {
        let list: Vec<String> = blocks.iter().map(usize::to_string).collect();
        script += &format!("jw -b {} {{dir}}/t{at}\n", list.join(","));
        let bytes: Vec<u8> = blocks.iter().flat_map(|&n| contents(n)).copied().collect();
        files.push((format!("t{at}"), bytes));
    }
    script += "jc\n";
    let files: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(name, bytes)| (name.as_str(), &bytes[..]))
        .collect();
    debugfs_script(image, &script, &files)
}

/// Linux makes a filesystem larger while it is mounted by way of the log, so
/// after a power cut the log has blocks of groups that the superblock in place
/// does not have yet.
#[test]
fn replays_a_filesystem_that_grew() {
    const BS: usize = 1024;
    let features = "none,has_journal,ext_attr,resize_inode,dir_index,filetype,extent,64bit,\
                    sparse_super";
    let args = ["-b", "1024", "-g", "8192", "-O", features];
    let mut small = rw::mkfs(16 * MIB, &args);
    let grown = rw::grow(&small, 48 * MIB);
    small.resize(grown.len(), 0);

    let log = rw::journal_blocks(&grown);
    assert_eq!(log, rw::journal_blocks(&small));
    let changed: Vec<usize> = (0..grown.len() / BS)
        .filter(|&n| grown[n * BS..][..BS] != small[n * BS..][..BS])
        .collect();
    assert!(changed.iter().all(|&n| !log.contains(&(n as u64))));
    let past = changed.iter().filter(|&&n| n > (16 * MIB) as usize / BS);
    assert!(past.count() > 0);
    // Not all at once: the superblock is in the last transaction.
    let mut order = changed.clone();
    order.rotate_left(1);
    let logged = with_log(&grown, "", &order, |n| &grown[n * BS..][..BS]);
    let mut image = small;
    for n in log {
        let at = n as usize * BS;
        image[at..at + BS].copy_from_slice(&logged[at..at + BS]);
    }
    common::patch_superblock(&mut image, |sb| {
        common::set32(sb, 0x60, common::le32(sb, 0x60) | 4)
    });

    let here = replay_here(&image);
    for n in changed.into_iter().filter(|&n| n != 1) {
        let is_there = here[n * BS..][..BS] == grown[n * BS..][..BS];
        assert!(is_there, "block {n} is not what the log has");
    }
    assert_clean(&here);
    let fs = Filesystem::open(Mem::new(here), Options { read_only: true }).unwrap();
    assert_eq!(fs.stats().blocks, 48 * MIB / BS as u64);
}

/// Descriptors that go round the log, each naming hundreds of blocks and none
/// of them followed by a commit block, end it as soon as they name more blocks
/// than it has.
#[test]
fn descriptors_that_go_round_end_the_log() {
    const TAGS: usize = 507;
    let args = ["-b", "4096", "-J", "size=4", "-O"];
    let features = "none,has_journal,ext_attr,filetype,extent,sparse_super";
    let mut image = rw::mkfs(16 * MIB, &[&args[..], &[features]].concat());
    let log = rw::journal_blocks(&image);
    assert_eq!(log.len(), 1024);
    let word = |value: u32| value.to_be_bytes();
    let mut descriptor = [word(0xC03B_3998), word(1), word(1)].concat();
    for tag in 0..TAGS {
        // The first is followed by a UUID.
        let same_uuid = if tag == 0 { 0 } else { 2 };
        descriptor.extend([word(3000 + tag as u32), word(same_uuid)].concat());
        if tag == 0 {
            descriptor.extend([0; 16]);
        }
    }
    for &n in &log[1..] {
        image[n as usize * BS..][..descriptor.len()].copy_from_slice(&descriptor);
    }
    let sb = log[0] as usize * BS;
    image[sb + 0x18..][..8].copy_from_slice(&[word(1), word(1)].concat());

    let dev = Reads::new(image);
    let fs = Filesystem::open(dev.clone(), Options { read_only: true }).unwrap();
    dev.blocks.borrow_mut().clear();
    assert_eq!(fs.damaged_journal_block(), Ok(None));
    let read = dev.blocks.borrow().len();
    assert!(read < 10, "{read} blocks of the log were read");
}

/// A log may be a gigabyte long, more than a machine has memory for. Its blocks
/// go to their places a few at a time.
#[test]
fn a_replay_holds_a_part_of_the_log() {
    let blocks: Vec<usize> = (2000..2600).collect();
    let data = pattern(7, blocks.len() * BS);
    let image = ext4_image(32 * MIB, &[]);
    let logged = with_log(&image, "-c", &blocks, |n| &data[(n - 2000) * BS..][..BS]);

    let dev = Reads::new(logged);
    let mut fs = Filesystem::mount(dev.clone(), rw::at(1_800_000_000)).unwrap();
    fs.unmount().unwrap();
    assert!(dev.mem.bytes()[2000 * BS..][..data.len()] == data);
    let largest = dev.largest.get();
    assert!(largest <= 1 << 20, "{largest} bytes at once");
}
