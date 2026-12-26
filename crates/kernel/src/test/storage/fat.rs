//! A FAT volume at rest, and going on with it on a copy of its disk.

use alloc::{format, string::String, sync::Arc, vec, vec::Vec};

use abi::Errno;
use handover::parts::DiskFilesystem;
use vfs::{flags::DIRSYNC, Cred, FileSystem, Inode, NodeKind, WriteAt, PAGE_SIZE};

use super::{
    new_node, pattern, ram_device,
    rest::{begin, holds, write},
    resume::{leave, Left},
    RamDisk,
};
use crate::{
    block::BlockDevice,
    fs::{
        rest,
        vfat::{
            self,
            resume::{self, Resumed},
            Options,
        },
    },
    test::{check, TestResult},
};

/// Each of them, as the record has them.
const OPTIONS: &[u8] = b"uid=7,gid=9,fmask=133,dmask=22,allow_utime=20,\
    shortname=winnt,codepage=850,quiet,noatime,flush";

/// A name that is on the disk in that code page alone. The usual one has another
/// letter there.
const IN_CODE_PAGE: &[u8] = "\u{c1}".as_bytes();

const SECTOR: usize = 512;
/// In sectors.
const VOLUME: u16 = 1200;
const TABLE: u16 = 4;
const COPIES: u8 = 2;

/// An empty volume with two tables of 12 bits.
fn volume() -> Vec<u8> {
    let mut image = vec![0u8; usize::from(VOLUME) * SECTOR];
    let mut put = |at: usize, bytes: &[u8]| image[at..at + bytes.len()].copy_from_slice(bytes);
    put(11, &(SECTOR as u16).to_le_bytes());
    // A cluster of one sector, after one that is reserved.
    put(13, &[1, 1, 0, COPIES]);
    put(17, &512u16.to_le_bytes());
    put(19, &VOLUME.to_le_bytes());
    put(21, &[0xf8]);
    put(22, &TABLE.to_le_bytes());
    put(510, &[0x55, 0xaa]);
    for copy in 0..usize::from(COPIES) {
        let table = 1 + copy * usize::from(TABLE);
        put(table * SECTOR, &[0xf8, 0xff, 0xff]);
    }
    image
}

type Mounted = (Arc<dyn FileSystem>, Arc<RamDisk>);

fn mounted(image: Vec<u8>, read_only: bool, options: &[u8]) -> Result<Mounted, &'static str> {
    let (device, ram) = ram_device(image, 128);
    let options =
        Options::parse_for(options, &Cred::root(), 0).map_err(|_| "the options are none")?;
    let fs = vfat::mount(device, b"/dev/some".to_vec(), read_only, options);
    Ok((fs.map_err(|_| "the volume did not mount")?, ram))
}

type Arrived = (Resumed, Arc<dyn FileSystem>, Arc<RamDisk>);

/// Goes on with `left` as the next kernel, which writes nothing for that.
fn arrive(left: &Left) -> Result<Arrived, &'static str> {
    let (device, ram) = ram_device(left.image.clone(), 128);
    let resumed = resume::one(device, &left.part);
    let resumed = resumed.map_err(|_| "a volume at rest does not go on")?;
    let fs = resumed.mount().ok_or("a volume has no mount")?;
    check(
        *ram.bytes.lock() == left.image,
        "going on wrote to the disk",
    )?;
    Ok((resumed, fs, ram))
}

/// What programs see of a mount.
fn shown(fs: &dyn FileSystem) -> impl PartialEq {
    let synchrony = fs.synchrony().map(|own| own.get());
    (fs.options(), fs.source(), fs.read_only(), synchrony)
}

fn find(root: &Arc<dyn Inode>, path: &[&[u8]]) -> Result<Arc<dyn Inode>, &'static str> {
    let found = path
        .iter()
        .try_fold(root.clone(), |directory, name| directory.lookup(name));
    found.map_err(|_| "a file is gone")
}

/// Files in memory keep their numbers and all else that programs see of them,
/// and a new one gets none that somebody knows. The mount is as it was, and
/// reads names by the same code page.
pub(super) fn with_files_in_memory() -> TestResult {
    let data = pattern(1, 9 * PAGE_SIZE + 5);
    let later = pattern(2, 5 * PAGE_SIZE);
    let (left, stats, last, was_shown) = {
        let (fs, ram) = mounted(volume(), false, OPTIONS)?;
        fs.synchrony().ok_or("no synchrony")?.mounted(DIRSYNC);
        let root = fs.root();
        let made = root.create(b"a directory", new_node(NodeKind::Directory));
        let directory = made.map_err(|_| "creating a directory failed")?;
        write(&directory, b"gone", &data)?;
        let file = write(&directory, b"a file", &data)?;
        let removed = directory.unlink(b"gone");
        removed.map_err(|_| "removing a file failed")?;
        let moved = write(&root, b"before", &later)?;
        let renamed = root.rename(b"before", &directory, b"after", vfs::RenameMode::Replace);
        renamed.map_err(|_| "renaming a file failed")?;
        // Nobody has it, so that it may get another number.
        write(&root, b"others", b"x").map(drop)?;
        write(&root, IN_CODE_PAGE, b"x").map(drop)?;
        let left = leave(&ram)?;
        let stats = [&root, &directory, &file, &moved].map(|file| file.metadata());
        let last = left.part.fat.as_ref().ok_or("it is no volume")?.last_inode;
        let was_shown = shown(&*fs);
        drop((root, directory, file, moved));
        fs.unmounted();
        (left, stats, last, was_shown)
    };
    check(left.part.options.0 == OPTIONS, "other options")?;

    let (resumed, fs, ram) = arrive(&left)?;
    check(shown(&*fs) == was_shown, "another line in /proc/mounts")?;
    let root = fs.root();
    let paths: [&[&[u8]]; 4] = [
        &[],
        &[b"a directory"],
        &[b"a directory", b"a file"],
        &[b"a directory", b"after"],
    ];
    for (path, stat) in paths.iter().zip(&stats) {
        let by_number = resumed.inode(stat.ino).ok_or("a file is missing")?;
        let by_name = find(&root, path)?;
        check(Arc::ptr_eq(&by_number, &by_name), "a number has two files")?;
        check(by_name.metadata() == *stat, "a file has another inode")?;
    }
    check(resumed.inode(last + 1).is_none(), "a file nobody had")?;
    let new = write(&root, b"new", b"y")?.metadata().ino;
    let others = find(&root, &[b"others"])?.metadata().ino;
    check(new > last && others > last, "a number is used twice")?;
    find(&root, &[IN_CODE_PAGE]).map_err(|_| "names have another code page")?;
    holds(&find(&root, paths[2])?, &data)?;
    holds(&find(&root, paths[3])?, &later)?;

    // The next one takes the volume as any after an unmount.
    let last = leave(&ram)?;
    drop((root, resumed));
    fs.unmounted();
    let (after, _) = mounted(last.image, false, b"")?;
    holds(&find(&after.root(), paths[2])?, &data)?;
    holds(&find(&after.root(), &[b"new"])?, b"y")?;
    after.unmounted();
    Ok(())
}

/// One kernel after another, each of which writes to a file that stays open
/// and leaves what nobody synced.
pub(super) fn ten_times_in_a_row() -> TestResult {
    const KERNELS: usize = 10;
    const PIECE: usize = PAGE_SIZE + 77;
    let all = pattern(3, KERNELS * PIECE);
    let (mut left, number) = {
        let (fs, ram) = mounted(volume(), false, b"")?;
        let file = write(&fs.root(), b"open", b"")?;
        let left = leave(&ram)?;
        fs.unmounted();
        (left, file.metadata().ino)
    };
    for kernel in 0..KERNELS {
        let (resumed, fs, ram) = arrive(&left)?;
        let file = resumed.inode(number).ok_or("a file is missing")?;
        let (before, rest) = all.split_at(kernel * PIECE);
        holds(&file, before)?;
        let written = file.write_at(WriteAt::End, &rest[..PIECE]);
        written.map_err(|_| "writing a file failed")?;
        let name = format!("kernel-{kernel}").into_bytes();
        write(&fs.root(), &name, &name)?;
        left = leave(&ram)?;
        drop(resumed);
        fs.unmounted();
    }
    let (fs, _) = mounted(left.image, false, b"")?;
    holds(&find(&fs.root(), &[b"open"])?, &all)?;
    fs.unmounted();
    Ok(())
}

/// A removed file that is open is not on the disk, and has nobody go on until
/// it is closed. A volume that is mounted to read goes on as that, and a disk
/// that is not as it was left is not gone on with, and stays as it is.
pub(super) fn what_stands_in_the_way() -> TestResult {
    let (fs, ram) = mounted(volume(), false, b"")?;
    let root = fs.root();
    let file = write(&root, b"removed", b"x")?;
    root.unlink(b"removed").map_err(|_| "unlink failed")?;
    check(
        rest::begin().err() == Some(Errno::EBUSY),
        "a removed file that is open was left",
    )?;
    let lines = rest::in_the_way();
    check(
        lines == ["ram: a removed file is still open"],
        "another reason than expected",
    )?;
    holds(&file, b"x")?;
    drop(file);
    drop(begin()?);
    write(&root, b"later", b"y")?;
    let left = leave(&ram)?;
    drop(root);
    fs.unmounted();

    type Change = fn(&mut DiskFilesystem);
    let changes: [(Change, &str); 4] = [
        (|part| part.len += 512, "bytes, not"),
        (|part| part.superblock ^= 1, "not as it was left"),
        (|part| part.sequence ^= 1, "not as it was left"),
        (|part| part.options.0.push(b'x'), "options are not known"),
    ];
    for (change, why) in changes {
        let mut part = left.part.clone();
        change(&mut part);
        let (device, ram) = ram_device(left.image.clone(), 128);
        let error = refused(device, &part)?;
        check(error.contains(why), "another reason than expected")?;
        check(*ram.bytes.lock() == left.image, "a refusal wrote")?;
    }

    let (fs, ram) = mounted(left.image, true, b"")?;
    let left = leave(&ram)?;
    fs.unmounted();
    check(left.part.is_read_only, "a volume to read is one to write")?;
    let (_resumed, fs, _) = arrive(&left)?;
    let new = fs.root().create(b"new", new_node(NodeKind::Regular));
    check(new.err() == Some(Errno::EROFS), "it takes changes")?;
    fs.remount(false).map_err(|_| "a remount failed")?;
    write(&fs.root(), b"new", b"z")?;
    fs.unmounted();
    Ok(())
}

fn refused(device: Arc<BlockDevice>, part: &DiskFilesystem) -> Result<String, &'static str> {
    let resumed = resume::one(device, part);
    resumed.err().ok_or("another disk was gone on with")
}
