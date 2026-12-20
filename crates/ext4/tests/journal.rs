//! Journals this writer did not write: transactions e2fsprogs' journal
//! writer (debugfs) puts in the log, replayed here and compared with
//! e2fsck's replay, and logs damaged on purpose.

mod rw;

use std::cell::RefCell;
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

#[test]
fn a_damaged_transaction_ends_the_replay() {
    let logged = crafted(ext4_image(16 * MIB, &[]), "-c");
    let log = rw::journal_blocks(&logged);
    // Log block 1 is the first descriptor; damage the copy it tags, so
    // the checksum of the tag fails, and with it the first transaction.
    let mut damaged = logged.clone();
    let copy = log[2] as usize * BS;
    damaged[copy + 100] ^= 0xFF;
    let here = replay_here(&damaged);
    let there = e2fsck_replay(&damaged);
    assert_clean(&here);
    for &n in &TARGETS {
        assert_eq!(
            block(&here, n),
            block(&there, n),
            "block {n} differs from e2fsck's replay"
        );
    }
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

/// A device in memory that records which blocks were read.
#[derive(Clone)]
struct Reads {
    mem: Mem,
    blocks: Rc<RefCell<BTreeSet<u64>>>,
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

    let dev = Reads {
        mem: Mem::new(image),
        blocks: Rc::default(),
    };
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
