//! Loop disks on their way to the next kernel, with their files and what
//! programs set of them.
//!
//! Filesystems on a loop disk go on before any program has a file open. So the
//! disk works from the data of its file at first, and gets the open description
//! with those of the programs.

use alloc::{collections::BTreeMap, format, string::String, sync::Arc};
use core::sync::atomic::Ordering;

use abi::{
    loop_device::{LoopInfo64, LO_FLAGS_READ_ONLY},
    OpenFlags, Pod,
};
use handover::{
    parts::{LoopDevice, LoopDisk, LoopFile, LoopOn, Node, Place},
    Bytes, Record, Why,
};
use vfs::{Dev, FileSystem, Inode, OpenFile, Path};

use super::{add, block, io, Backing, Binding, Data, Loop, On, DISKS, MAJOR, MINORS};
use crate::{
    block::{
        self,
        names::Numbers,
        partition::{self, Extent},
        BlockFile, Media, Partition, PAGE_SECTORS,
    },
    exec::HOST_PERSONALITY,
    sync::Mutex,
};

/// The numbers of the partitions that the last kernel's loop disks have, by the
/// minor numbers of those. `None` if it left none.
static EXPECTED: Mutex<Option<BTreeMap<u32, Numbers>>> = Mutex::new(None);

/// Has no other disk get a number that a partition of a loop disk in `record`
/// has. Called before the drivers look for any. A record without a loop disk is
/// of a kernel that said nothing of them, and then there are those of any start.
#[cfg(not(feature = "ktest"))]
pub(crate) fn expect(record: &Record) -> Result<(), String> {
    if record.loop_disks.is_empty() {
        return Ok(());
    }
    let mut all = BTreeMap::new();
    for disk in &record.loop_disks {
        all.insert(Dev::decode(disk.device).minor, numbers_of(disk)?);
    }
    *EXPECTED.lock() = Some(all);
    Ok(())
}

/// Whether the last kernel left loop disks, which are all that there are.
pub(super) fn are_expected() -> bool {
    EXPECTED.lock().is_some()
}

fn numbers_of(disk: &LoopDisk) -> Result<Numbers, String> {
    let mut numbers = Numbers::starting_at(Dev::decode(disk.device));
    for left in disk.file.iter().flat_map(|file| &file.partitions) {
        let dev = Dev::decode(left.device);
        if !numbers.keep(left.number, dev) {
            let (number, Dev { major, minor }) = (left.number, dev);
            return Err(format!("partition {number} cannot be {major}:{minor}"));
        }
    }
    Ok(numbers)
}

/// A file that a disk is on, and the filesystem that has it.
pub(crate) struct FileOn {
    pub(crate) inode: Arc<dyn Inode>,
    pub(crate) filesystem: Arc<dyn FileSystem>,
}

/// Goes on with `disk`, and returns it open if it has a file: so its last close
/// cannot come before that of whoever used it. What it is on is there. That is
/// the file `on` of a filesystem unless it is a device.
pub(crate) fn arrive(disk: &LoopDisk, on: Option<FileOn>) -> Result<Option<BlockFile>, String> {
    // Without `..`, as whoever adds a field has to see to it here.
    let LoopDisk {
        device,
        sequence,
        read_ahead,
        is_protected,
        file,
    } = disk;
    let Dev { major, minor } = Dev::decode(*device);
    if major != MAJOR || minor >= MINORS {
        return Err("its number is not one of a loop disk".into());
    }
    let expected = EXPECTED.lock().as_mut().and_then(|all| all.remove(&minor));
    let mut numbers = expected.map_or_else(|| numbers_of(disk), Ok)?;
    let entry = add(&mut DISKS.lock(), minor, Media::again(*sequence));
    let entry = entry.map_err(|why| format!("it cannot be made: {why:?}"))?;
    let whole = block(&entry);
    whole.disk.set_read_ahead(read_ahead / PAGE_SECTORS);
    whole.protect(*is_protected);
    let Some(file) = file else {
        return Ok(None);
    };
    let driver = whole.disk.loop_device().ok_or("it is no loop disk")?;
    driver.bind_again(file, on)?;
    for left in &file.partitions {
        let text = |bytes: &Bytes| {
            let text = String::from_utf8(bytes.0.clone());
            text.map_err(|_| "the name of a partition is no text")
        };
        let extent = Extent {
            entry: Partition {
                number: left.number,
                label: text(&left.label)?,
                uuid: text(&left.uuid)?,
            },
            start: left.start,
            sectors: left.sectors,
        };
        let partition = partition::partition(whole, &mut numbers, extent);
        partition.protect(left.is_protected);
        block::publish(Some(&entry), partition);
    }
    let open = BlockFile::open(whole.clone(), false);
    Ok(Some(
        open.map_err(|why| format!("it does not open: {why:?}"))?,
    ))
}

impl Loop {
    /// Has the disk be on what it was `left` on, which is the file `on` or a
    /// device.
    fn bind_again(&self, left: &LoopFile, on: Option<FileOn>) -> Result<(), String> {
        // Without `..`, as whoever adds a field has to see to it here.
        let LoopFile {
            on: left_on,
            offset,
            size_limit,
            sectors,
            block,
            flags,
            name,
            partitions: _,
        } = left;
        let (file, on, below) = match left_on {
            LoopOn::File(_) => {
                let FileOn { inode, filesystem } = on.ok_or("its file is gone")?;
                let below = block::device(filesystem.dev());
                (None, On::File(Data::of(inode, &*filesystem)), below)
            }
            LoopOn::Device(left) => {
                let (file, open) = open_again(left)?;
                let below = open.device.clone();
                (Some(file), On::Device(open), Some(below))
            }
        };
        let below_all = below.iter().cloned().collect();
        let backing = Backing {
            file,
            on,
            below,
            info: LoopInfo64 {
                lo_offset: *offset,
                lo_sizelimit: *size_limit,
                lo_flags: *flags,
                lo_file_name: *name,
                ..LoopInfo64::zeroed()
            },
        };
        let queue = io::Queue::start().map_err(|_| "there is no memory for its thread")?;
        let is_read_only = flags & LO_FLAGS_READ_ONLY != 0;
        self.media.set(*sectors, *block, is_read_only);
        let granularity = &self.media.discard_granularity;
        granularity.store(backing.discard_granularity(), Ordering::Release);
        *self.state.lock() = Some(Binding {
            backing: Arc::new(backing),
            queue,
        });
        *self.below.lock() = Some(below_all);
        Ok(())
    }
}

/// Opens the device that a disk was `left` on. The description has no place yet.
fn open_again(left: &LoopDevice) -> Result<(Arc<OpenFile>, Arc<BlockFile>), String> {
    let device = block::device(Dev::decode(left.device)).ok_or("what it is on is gone")?;
    let flags = OpenFlags::decode(HOST_PERSONALITY, left.flags);
    let open = BlockFile::open(device, flags.contains(OpenFlags::O_EXCL));
    let open = Arc::new(open.map_err(|why| format!("what it is on does not open: {why:?}"))?);
    let file = OpenFile::anonymous(open.clone(), flags & !OpenFlags::O_EXCL);
    let file = file.map_err(|why| format!("what it is on does not open: {why:?}"))?;
    Ok((file, open))
}

/// Gives the disks of `record` their open files, now that those of programs are
/// there: `file` has them by their numbers, and `path` finds a place.
pub(crate) fn open(
    record: &Record,
    file: impl Fn(u32) -> Result<Arc<OpenFile>, Why>,
    mut path: impl FnMut(&Place) -> Result<Path, Why>,
) -> Result<(), Why> {
    const GONE: Why = Why::Value("a loop disk that lost its file");
    for disk in &record.loop_disks {
        let Some(left) = &disk.file else {
            continue;
        };
        let minor = Dev::decode(disk.device).minor;
        let entry = DISKS.lock().get(&minor).cloned().ok_or(GONE)?;
        let driver = block(&entry).disk.loop_device().ok_or(GONE)?;
        let mut on = driver.snapshot().map_err(|_| GONE)?.on.clone();
        // Finding a place may read from this very disk.
        let file = match (&left.on, &mut on) {
            (LoopOn::File(number), On::File(data)) => {
                // What others have yet to hear of is not news to the disk.
                data.told = Arc::new(data.inode.told());
                file(*number)?
            }
            (LoopOn::Device(left), On::Device(open)) => {
                let flags = OpenFlags::decode(HOST_PERSONALITY, left.flags);
                let node = Node {
                    place: left.place.clone(),
                    position: 0,
                    listed: Bytes::default(),
                    opener: 0,
                    rights: 0,
                    is_writer: false,
                    created: false,
                    is_unheard: false,
                    is_from_below: false,
                    errors: [0; 2],
                };
                let file =
                    OpenFile::go_on(path(&left.place)?, Some(open.clone()), flags, None, &node);
                Arc::new(file.map_err(|_| Why::Value("a device that does not open"))?)
            }
            _ => return Err(Why::Value("a loop disk on something else")),
        };
        let mut state = driver.state.lock();
        let backing = Arc::make_mut(&mut state.as_mut().ok_or(GONE)?.backing);
        (backing.file, backing.on) = (Some(file), on);
    }
    Ok(())
}
