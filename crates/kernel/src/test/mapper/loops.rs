//! Loop disks on their way to the next kernel.

use alloc::{sync::Arc, vec, vec::Vec};

use abi::{
    loop_device::{LOOP_CTL_REMOVE, LO_FLAGS_AUTOCLEAR, LO_FLAGS_PARTSCAN, LO_FLAGS_READ_ONLY},
    AtFlags, Errno, OpenFlags, AT_FDCWD,
};
use cred::Cred;
use handover::{
    parts::{LoopDevice, LoopDisk, LoopFile, LoopOn, LoopPartition, Place},
    Bytes, Why,
};
use vfs::{Caller, Dev, FdTable, FileOps, FsContext, OpenFile, Path, Vfs, PAGE_SIZE};

use super::{below, below_dev, pattern, read, write, Below, CACHED, SECTOR};
use crate::{
    block::{
        self,
        loop_device::{
            record::{self, FileOn},
            Control, MAJOR,
        },
        BlockDevice, BlockFile,
    },
    kprintln,
    namespace::UtsNs,
    process::leave::machine_only,
    test::{check, file_map, TestResult},
};

/// The minor numbers of a disk on a file, of one on a device and of one without
/// any. No other test takes these.
const ON_FILE: u32 = 40;
const ON_DEVICE: u32 = 41;
const EMPTY: u32 = 300;
/// The number of the file in the record.
const FILE: u32 = 7;

/// Takes the disks away once nobody has them open.
struct Cleared;

impl Drop for Cleared {
    fn drop(&mut self) {
        let Ok(file) = OpenFile::anonymous(Arc::new(Control), OpenFlags::O_RDWR) else {
            return;
        };
        for minor in [ON_FILE, ON_DEVICE, EMPTY] {
            let _ = Control.ioctl(&file, LOOP_CTL_REMOVE, minor.into());
        }
    }
}

fn number(minor: u32) -> u64 {
    Dev::new(MAJOR, minor).encode()
}

fn device(minor: u32) -> Result<Arc<BlockDevice>, &'static str> {
    block::device(Dev::new(MAJOR, minor)).ok_or("no such disk")
}

fn disk(minor: u32, file: Option<LoopFile>) -> LoopDisk {
    LoopDisk {
        device: number(minor),
        sequence: u64::from(minor) + 1000,
        read_ahead: 256,
        is_protected: false,
        file,
    }
}

/// That of a disk that goes with its last close, on `on` from the byte `offset`
/// on.
fn file(on: LoopOn, offset: u64, sectors: u64) -> LoopFile {
    let mut name = [0; 64];
    name[..5].copy_from_slice(b"image");
    LoopFile {
        on,
        offset,
        size_limit: 0,
        sectors,
        block: SECTOR as u32,
        flags: LO_FLAGS_AUTOCLEAR,
        name,
        partitions: Vec::new(),
    }
}

/// The disk [`ON_DEVICE`] on all of `below`, which nobody else may claim.
fn on_device(below: &Below) -> LoopDisk {
    let flags = OpenFlags::O_RDWR | OpenFlags::O_EXCL;
    let on = LoopOn::Device(LoopDevice {
        device: below_dev(below).encode(),
        place: Place { mount: 1, file: 1 },
        flags: flags.0,
    });
    let sectors = below.ram.bytes.lock().len() / SECTOR;
    disk(ON_DEVICE, Some(file(on, 0, sectors as u64)))
}

fn arrive(disk: &LoopDisk, on: Option<FileOn>) -> Result<Option<BlockFile>, &'static str> {
    record::arrive(disk, on).map_err(|why| {
        kprintln!("a loop disk: {why}");
        "a loop disk is not made again"
    })
}

/// The file `/disk` in `vfs` for the device `dev`.
fn node(vfs: &Vfs, dev: Dev) -> Result<Path, Errno> {
    let (fs, files, cred) = (
        FsContext::new(vfs.root()),
        FdTable::new(0),
        Arc::new(Cred::root()),
    );
    let caller = Caller {
        fs: &fs,
        files: &files,
        cred: &cred,
    };
    const BLOCK: u32 = 0o060000;
    vfs.mknodat(&caller, AT_FDCWD, b"/disk", BLOCK | 0o600, dev)?;
    vfs.lookup(&caller, AT_FDCWD, b"/disk", AtFlags::empty())
}

/// A disk is what it was: its file, where that starts, its names and numbers,
/// its partitions and what programs set. One that goes with its last close stays
/// for as long as others may want it.
pub(super) fn loop_disks_are_made_again() -> TestResult {
    const PARTITION: Dev = Dev::new(259, 5002);
    const OTHER: Dev = Dev::new(259, 5001);
    let below = below(256, CACHED);
    let vfs = file_map::tree();
    let image = file_map::create_in(&vfs, b"")?;
    let data = pattern(9, 2 * PAGE_SIZE);
    image
        .pwrite(&data, 0)
        .map_err(|_| "writing the file failed")?;
    let at = image.path().ok_or("a file without a place")?;
    let on = FileOn {
        inode: at.inode().clone(),
        filesystem: at.filesystem().clone(),
    };
    let node = node(&vfs, below_dev(&below)).map_err(|_| "there is no node")?;

    let partition = |number, device: Dev, start, sectors| LoopPartition {
        number,
        device: device.encode(),
        start,
        sectors,
        label: Bytes(b"a \"root\"".into()),
        uuid: Bytes(b"0badcafe-02".into()),
        is_protected: number == 2,
    };
    let disks = vec![
        disk(
            ON_FILE,
            Some(LoopFile {
                size_limit: 6 * 1024,
                flags: LO_FLAGS_AUTOCLEAR | LO_FLAGS_PARTSCAN,
                partitions: vec![partition(2, PARTITION, 3, 4), partition(5, OTHER, 8, 1)],
                ..file(LoopOn::File(FILE), SECTOR as u64, 12)
            }),
        ),
        LoopDisk {
            read_ahead: 2048,
            file: on_device(&below).file.map(|file| LoopFile {
                offset: 4096,
                sectors: 248,
                block: 4096,
                flags: LO_FLAGS_AUTOCLEAR | LO_FLAGS_READ_ONLY,
                ..file
            }),
            ..on_device(&below)
        },
        LoopDisk {
            is_protected: true,
            ..disk(EMPTY, None)
        },
    ];
    let _cleared = Cleared;
    let held = [
        arrive(&disks[0], Some(on))?,
        arrive(&disks[1], None)?,
        arrive(&disks[2], None)?,
    ];

    // Filesystems have it before any program has the file open.
    let whole = device(ON_FILE)?;
    check(
        read(&whole, 0, 12 * SECTOR)? == data[SECTOR..13 * SECTOR] && whole.sectors() == 12,
        "a disk shows another part of its file",
    )?;
    let part = block::device(PARTITION).ok_or("a partition has another number")?;
    check(
        part.name == "loop40p2" && part.is_protected() && !whole.is_protected(),
        "a partition is another one",
    )?;
    check(
        read(&part, 0, 4 * SECTOR)? == data[4 * SECTOR..8 * SECTOR],
        "a partition starts elsewhere",
    )?;
    write(&whole, 11, &[3; SECTOR], SECTOR)?;
    let mut last = [0; SECTOR];
    let read_back = image.pread(&mut last, 12 * SECTOR as i64);
    check(
        read_back == Ok(SECTOR) && last == [3; SECTOR],
        "what the disk writes is not in its file",
    )?;
    let whole = device(ON_DEVICE)?;
    check(
        whole.read_only() && whole.disk.logical() == 4096 && whole.sectors() == 248,
        "a disk on a device has another geometry",
    )?;
    check(
        whole.disk.diskseq() == 1000 + u64::from(ON_DEVICE),
        "a disk is taken for another one",
    )?;
    let is_claimed = || {
        let ram = block::device(below_dev(&below)).ok_or("no disk")?;
        let open = BlockFile::open(ram, true);
        check(
            open.err() == Some(Errno::EBUSY),
            "the device below is anybody's",
        )
    };
    is_claimed()?;

    let mut record = machine_only(&UtsNs::initial());
    record.loop_disks = disks.clone();
    let file = |number| match number {
        FILE => Ok(image.clone()),
        _ => Err(Why::Value("no such file")),
    };
    let opened = record::open(&record, file, |_| Ok(node.clone()));
    opened.map_err(|_| "the disks do not get their open files")?;
    is_claimed()?;

    drop(held);
    check(
        block::device(PARTITION).is_none() && device(ON_FILE)?.sectors() == 0,
        "a disk keeps its file after the last close",
    )
}
