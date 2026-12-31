//! What comes of damage that ext4 finds, as `errors=` or the superblock says.

use alloc::{string::String, sync::Arc, vec::Vec};
use core::{
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};

use abi::Errno;
use vfs::{FileSystem, NodeKind, WriteAt, PAGE_SIZE};

use super::{data_offset, new_node, ram_device, writable_image, Holding};
use crate::{
    fs::ext4::{self as ext4fs, faults::PANICS, Ext4Fs, MountOptions},
    namespace::Net,
    sched,
    sysfs::SysFs,
    test::{check, sched::Join, TestResult},
    time,
};

/// Where the superblock has the number of faults, and the inode, the block and
/// the kind of the last.
const COUNT: usize = 1024 + 0x194;
const INODE: usize = 1024 + 0x1D0;
const BLOCK: usize = 1024 + 0x1D8;
const FLAGS: usize = 1024 + 0x3A;

fn word(image: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(image[at..at + 4].try_into().expect("four bytes"))
}

/// An image, of blocks as large as a page, whose directory `many` has a block
/// with a wrong checksum, and that block.
fn damaged() -> Result<(Vec<u8>, u32), &'static str> {
    let mut image = writable_image();
    // One with names. The checksum of a block of the index leaves out what no
    // entry takes.
    let mut at = 0;
    for block in 1.. {
        at = data_offset(&image, b"many", block)?;
        if image[at..at + PAGE_SIZE]
            .windows(5)
            .any(|part| part == b"name-")
        {
            break;
        }
    }
    image[at + 40] ^= 0xff;
    Ok((image, (at / PAGE_SIZE) as u32))
}

/// Has the filesystem come across the damage.
fn find(fs: &Ext4Fs) -> TestResult {
    let many = fs.root().lookup(b"many").map_err(|_| "no directory")?;
    let mut found = (0..200).map(|i| many.lookup(alloc::format!("name-{i}").as_bytes()));
    check(
        found.any(|found| found.err() == Some(Errno::EBADMSG)),
        "nothing found the damage",
    )
}

fn soon(is_so: impl Fn() -> bool) -> bool {
    let give_up = time::now() + Duration::from_secs(20);
    while !is_so() {
        if time::now() >= give_up {
            return false;
        }
        sched::sleep(Duration::from_millis(1));
    }
    true
}

fn mount(
    device: Arc<crate::block::BlockDevice>,
    read_only: bool,
    options: &[u8],
) -> Result<Arc<Ext4Fs>, &'static str> {
    let options = MountOptions::parse(options).map_err(|_| "the options are none")?;
    let fs = ext4fs::mount_with(device, b"ram".to_vec(), read_only, options);
    fs.map_err(|_| "the image did not mount")
}

/// What the file `name` in `/sys/fs/ext4/ram` says.
fn shown(name: &[u8]) -> Result<String, &'static str> {
    let mut node = SysFs::new(&Net::INITIAL).root();
    for part in [&b"fs"[..], b"ext4", b"ram", name] {
        node = node.lookup(part).map_err(|_| "sysfs has no such file")?;
    }
    let mut text = [0; 64];
    let len = node.read_at(0, &mut text).map_err(|_| "it was not read")?;
    let text = str::from_utf8(&text[..len]).map_err(|_| "it is no text")?;
    Ok(text.trim_end().into())
}

fn says(fs: &Ext4Fs, option: &str) -> bool {
    fs.options().split(',').any(|one| one == option)
}

/// `errors=remount-ro`: nothing more is written but the superblock, which
/// tells of the damage, and the next mount finds the last commit.
pub(super) fn ends_changes() -> TestResult {
    let (image, block) = damaged()?;
    let (device, ram) = ram_device(image, 128);
    let fs = mount(device, false, b"errors=remount-ro")?;
    check(
        says(&fs, "errors=remount-ro"),
        "/proc/mounts has no errors=",
    )?;
    let root = fs.root();
    let made = root.create(b"before", new_node(NodeKind::Regular));
    let before = made.map_err(|_| "a file was not made")?;
    fs.sync().map_err(|_| "a sync failed")?;
    let made = root.create(b"late", new_node(NodeKind::Regular));
    made.map_err(|_| "a second file was not made")?;

    find(&fs)?;
    check(
        root.create(b"after", new_node(NodeKind::Regular)).err() == Some(Errno::EROFS)
            && before.write_at(WriteAt::Offset(0), b"x").err() == Some(Errno::EROFS)
            && root.unlink(b"before") == Err(Errno::EROFS)
            && before.fsync(false) == Err(Errno::EROFS)
            && fs.sync() == Err(Errno::EROFS),
        "a change went through after the damage",
    )?;
    check(
        says(&fs, "emergency_ro") && !fs.read_only(),
        "/proc/mounts does not say it as Linux does",
    )?;
    check(root.lookup(b"before").is_ok(), "a read failed")?;
    check(
        fs.remount(true) == Err(Errno::EROFS),
        "a remount went through",
    )?;
    check(
        soon(|| word(&ram.bytes.lock(), COUNT) != 0),
        "the superblock does not tell of the damage",
    )?;
    find(&fs)?;
    let told = [
        shown(b"errors_count")?,
        shown(b"first_error_block")?,
        shown(b"last_error_func")?,
        shown(b"last_error_errcode")?,
    ];
    fs.unmounted();
    check(
        told == ["1", &alloc::format!("{block}"), "directory block", "4"],
        "sysfs tells something else",
    )?;
    check(shown(b"errors_count").is_err(), "sysfs has it still")?;

    let image = ram.bytes.lock().clone();
    let many = {
        let source = super::ImageSource(&image);
        let options = ext4::Options { read_only: true };
        let fs = ext4::Filesystem::open(source, options).map_err(|_| "the image did not open")?;
        let root = fs.root().map_err(|_| "no root")?;
        let entry = fs.lookup(&root, b"many").ok().flatten();
        entry.ok_or("no directory")?.ino
    };
    check(image[FLAGS] & 2 != 0, "e2fsck does not hear of the damage")?;
    check(
        (
            word(&image, COUNT),
            word(&image, INODE),
            word(&image, BLOCK),
        ) == (1, many, block),
        "the superblock tells something else",
    )?;
    let (device, ram) = ram_device(image, 128);
    let fs = mount(device, false, b"")?;
    let root = fs.root();
    check(
        root.lookup(b"before").is_ok() && root.lookup(b"late").err() == Some(Errno::ENOENT),
        "the next mount has not what was committed",
    )?;
    fs.unmounted();
    let told = word(&ram.bytes.lock(), COUNT);
    check(told == 1, "a replay lost what the superblock told")
}

/// `errors=continue`, as the superblock has it: changes go on, and the next
/// commit tells of the damage. A remount can have others.
pub(super) fn goes_on() -> TestResult {
    let (image, _) = damaged()?;
    let (device, ram) = ram_device(image, 128);
    let fs = mount(device, false, b"errors=continue")?;
    check(
        !says(&fs, "errors=continue"),
        "/proc/mounts has the default",
    )?;
    find(&fs)?;
    let root = fs.root();
    let made = root.create(b"after", new_node(NodeKind::Regular));
    check(made.is_ok(), "the damage ended the changes")?;
    fs.sync().map_err(|_| "a sync failed")?;
    check(
        !says(&fs, "emergency_ro"),
        "/proc/mounts says that it ended",
    )?;
    let changed = fs.reconfigure(b"errors=remount-ro", &vfs::Cred::root());
    check(
        changed.is_ok() && says(&fs, "errors=remount-ro"),
        "a remount did not change it",
    )?;
    find(&fs)?;
    let made = root.create(b"last", new_node(NodeKind::Regular));
    check(made.err() == Some(Errno::EROFS), "the changes went on")?;
    fs.unmounted();
    let told = word(&ram.bytes.lock(), COUNT);
    check(told > 1, "the superblock does not tell of all")
}

/// A read-only mount leaves the disk as it is, whatever it finds, and cannot
/// become writable.
pub(super) fn reads_only() -> TestResult {
    let (image, _) = damaged()?;
    let (device, ram) = ram_device(image.clone(), 128);
    let fs = mount(device, true, b"errors=remount-ro")?;
    find(&fs)?;
    check(
        soon(|| says(&fs, "emergency_ro")) && fs.remount(false) == Err(Errno::EROFS),
        "it became writable after the damage",
    )?;
    fs.unmounted();
    let is_same = *ram.bytes.lock() == image;
    check(is_same, "a read-only mount wrote")
}

/// A commit that the disk fails ends the changes under `errors=continue` too.
pub(super) fn journal_fails() -> TestResult {
    let image = writable_image();
    let size = image.len() as u64;
    let driver = Holding::before(image);
    let fs = mount(driver.device(size), false, b"")?;
    let root = fs.root();
    let made = root.create(b"one", new_node(NodeKind::Regular));
    made.map_err(|_| "a file was not made")?;
    driver.fails.store(true, Ordering::Relaxed);
    check(fs.sync() == Err(Errno::EIO), "a commit did not fail")?;
    check(
        root.create(b"two", new_node(NodeKind::Regular)).err() == Some(Errno::EROFS)
            && says(&fs, "emergency_ro"),
        "the changes went on without the journal",
    )?;
    fs.unmounted();
    Ok(())
}

/// `errors=panic` panics once the superblock tells of the damage, and also
/// while the disk answers nothing.
pub(super) fn panics() -> TestResult {
    let panics = || PANICS.load(Ordering::Relaxed);
    let before = panics();
    let (image, _) = damaged()?;
    let (device, ram) = ram_device(image.clone(), 128);
    let fs = mount(device, false, b"errors=panic")?;
    sched::sleep(Duration::from_millis(5));
    check(panics() == before, "it panicked for nothing")?;
    find(&fs)?;
    check(soon(|| panics() == before + 1), "damage caused no panic")?;
    check(
        word(&ram.bytes.lock(), COUNT) == 1,
        "the panic came before the superblock",
    )?;
    fs.unmounted();

    let size = image.len() as u64;
    let driver = Holding::before(image);
    let fs = mount(driver.device(size), false, b"errors=panic")?;
    let made = fs.root().create(b"one", new_node(NodeKind::Regular));
    made.map_err(|_| "a file was not made")?;
    driver.holds.store(true, Ordering::Relaxed);
    let syncs = Join::new();
    let synced = Arc::new(AtomicUsize::new(0));
    syncs.spawn({
        let (fs, synced) = (fs.clone(), synced.clone());
        move || {
            let _ = fs.sync();
            synced.store(1, Ordering::Relaxed);
            Ok(())
        }
    })?;
    driver.wait(1);
    find(&fs)?;
    check(
        soon(|| panics() == before + 2) && synced.load(Ordering::Relaxed) == 0,
        "a disk that does not answer held up the panic",
    )?;
    driver.end();
    syncs.wait(1)?;
    fs.unmounted();
    Ok(())
}
