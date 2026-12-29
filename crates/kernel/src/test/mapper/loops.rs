//! Loop disks on their way to the next kernel, alone and with others on them.

use alloc::{format, string::String, sync::Arc, vec, vec::Vec};
use core::{iter, sync::atomic::Ordering};

use abi::{
    loop_device::{LOOP_CTL_REMOVE, LO_FLAGS_AUTOCLEAR, LO_FLAGS_PARTSCAN, LO_FLAGS_READ_ONLY},
    AtFlags, Errno, OpenFlags, AT_FDCWD,
};
use cred::Cred;
use handover::{
    parts::{LoopDevice, LoopDisk, LoopFile, LoopOn, LoopPartition, Place},
    Bytes, Why,
};
use vfs::{Caller, Dev, FdTable, FileOps, FileSystem, FsContext, OpenFile, Path, Vfs, PAGE_SIZE};

use super::{below, below_dev, pattern, read, upper, write, Below, CACHED, SECTOR};
use crate::{
    block::{
        self,
        loop_device::{
            record::{self, FileOn},
            Control, MAJOR,
        },
        lower::Looked,
        BlockDevice, BlockFile, Op,
    },
    fs::rest,
    ipc::record::Segments,
    kexec::memory::scarce,
    kprintln,
    namespace::UtsNs,
    process::leave::{machine_only, shared::Shared, with_files},
    test::{check, file_map, storage::rest::Stack, TestResult},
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
/// for as long as others may want it. What the kernel after that gets is the
/// same again.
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
    let mut disks = vec![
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

    let left = leave(&vfs, &image)?;
    // The place of the device has a number of that record.
    let place = |disk: &LoopDisk| match &disk.file.as_ref()?.on {
        LoopOn::Device(on) => Some(on.place.clone()),
        LoopOn::File(_) => None,
    };
    if let (Some(left), Some(file)) = (place(&left[1]), &mut disks[1].file) {
        if let LoopOn::Device(on) = &mut file.on {
            on.place = left;
        }
    }
    check(left == disks, "the disks are not as they were")?;

    drop(held);
    check(
        block::device(PARTITION).is_none() && device(ON_FILE)?.sectors() == 0,
        "a disk keeps its file after the last close",
    )
}

/// The disks of this test in a record that has `image` as an open file. Each
/// request for memory on the way fails once.
fn leave(vfs: &Vfs, image: &Arc<OpenFile>) -> Result<Vec<LoopDisk>, &'static str> {
    let number_of = |file: &Arc<OpenFile>| match Arc::ptr_eq(file, image) {
        true => Ok(FILE),
        false => Err(Errno::ENXIO),
    };
    let mut disks = Vec::new();
    let mut granted = 0;
    let record = machine_only(&UtsNs::initial());
    let holding = with_files(record, vfs.mounts(), |places, _, record| {
        loop {
            record.loop_disks.clear();
            scarce::after(granted);
            let files = record::files().map(|files| files.iter().any(|it| Arc::ptr_eq(it, image)));
            let result = files.and_then(|_| record::leave(record, places, number_of));
            scarce::after(usize::MAX);
            match result {
                Err(Errno::ENOMEM) => granted += 1,
                result => break result?,
            }
        }
        disks = core::mem::take(&mut record.loop_disks);
        let files = Shared::of(iter::empty())?;
        Ok((Vec::new(), files, Segments::default()))
    });
    holding.map_err(|_| "the disks are not recorded")?;
    check(granted > 4, "a disk is recorded without memory for it")?;
    disks.retain(|disk| {
        [ON_FILE, ON_DEVICE, EMPTY]
            .map(number)
            .contains(&disk.device)
    });
    check(disks.len() == 3, "a disk is not in the record")?;
    Ok(disks)
}

/// A request that a mapped disk sends to a loop disk below it keeps the next
/// kernel from starting for as long as it is on its way. What the loop disk is
/// on is found by what it starts with.
pub(super) fn loop_disks_come_to_rest() -> TestResult {
    let ram = below(256, CACHED);
    ram.ram
        .bytes
        .lock()
        .copy_from_slice(&pattern(6, 256 * SECTOR));
    let _cleared = Cleared;
    let _held = arrive(&on_device(&ram), None)?;
    let one = upper(&[(0, 64, "linear", &format!("{MAJOR}:{ON_DEVICE} 0"))])?;
    let pages = super::paged(&pattern(1, SECTOR))?;
    let look = Looked::ahead().map_err(|_| "the disks cannot be read")?;
    ram.ram.holds.store(true, Ordering::Relaxed);
    let done = super::batch(&one.device, Op::Read, 0, &pages, SECTOR, SECTOR)?.submit();
    check(
        rest::begin_after(look).err() == Some(Errno::EBUSY),
        "a disk with a request on its way is at rest",
    )?;
    ram.ram.holds.store(false, Ordering::Relaxed);
    ram.ram.release();
    done.wait().map_err(|_| "a read failed")?;
    let mut rest = rest::begin().map_err(|_| "a disk does not come to rest")?;
    let lowers = rest.take_lowers();
    check(
        matches!(&lowers[..], [lower] if lower.part.device == below_dev(&ram).encode()),
        "what a loop disk is on is not in the record",
    )
}

fn is_told(why: &str) -> TestResult {
    let lines = record::in_the_way().map_err(|_| "no memory for a line")?;
    match &lines[..] {
        [line] if line.contains(why) => Ok(()),
        lines => {
            kprintln!("{lines:?}, and not {why}");
            Err("another line says why loop disks do not go on")
        }
    }
}

/// What the next kernel would not find again is told with the name of the disk.
pub(super) fn some_loop_disks_cannot_go_on() -> TestResult {
    let none = || {
        let lines = record::in_the_way();
        check(
            lines.is_ok_and(|lines| lines.is_empty()),
            "a loop disk cannot go on",
        )
    };
    {
        let stack = Stack::new()?;
        none()?;
        let file = stack.lower.root().lookup(b"file");
        let file = file.map_err(|_| "the file of the loop disk is gone")?;
        let lost = file.lost().ok_or("nobody counts what a file lost")?;
        lost.record(Errno::EIO);
        is_told("is made of a file that lost data")?;
        let whole = block::device(stack.upper.dev()).ok_or("no loop disk")?;
        check(
            whole.flush() == Err(Errno::EIO),
            "a flush does not tell what the file lost",
        )?;
        none()?;
    }
    let ram = below(256, CACHED);
    let _cleared = Cleared;
    let Some(LoopFile {
        on: LoopOn::Device(on),
        ..
    }) = on_device(&ram).file
    else {
        return Err("no device");
    };
    let vfs = file_map::tree();
    let node = node(&vfs, below_dev(&ram)).map_err(|_| "there is no node")?;
    let _held = arrive(&on_device(&ram), None)?;
    let mut record = machine_only(&UtsNs::initial());
    record.loop_disks = vec![on_device(&ram)];
    let opened = record::open(&record, |_| Err(Why::NoMemory), |_| Ok(node.clone()));
    opened.map_err(|_| "the disk does not get its open file")?;
    none()?;
    block::withdraw(&ram.entry);
    let name = block::device(Dev::decode(on.device)).map(|device| device.name.clone());
    check(name.is_none(), "the disk is there still")?;
    let line: String = format!("loop{ON_DEVICE} is made of ram");
    is_told(&line)?;
    is_told("which is gone")
}
