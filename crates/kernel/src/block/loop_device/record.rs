//! Loop disks on their way to the next kernel, with their files and what
//! programs set of them.
//!
//! Filesystems on a loop disk go on before any program has a file open. So the
//! disk works from the data of its file at first, and gets the open description
//! with those of the programs.

use alloc::{collections::BTreeMap, format, string::String, sync::Arc, vec::Vec};
use core::{ptr, sync::atomic::Ordering};

use abi::{
    loop_device::{LoopInfo64, LO_FLAGS_READ_ONLY},
    Errno, OpenFlags, Pod,
};
use handover::{
    parts::{LoopDevice, LoopDisk, LoopFile, LoopOn, LoopPartition, Node, Place},
    sort_by_key, Bytes, Record, Why,
};
use vfs::{Dev, FileSystem, Inode, OpenFile, Path, WriteErrors};

use super::{add, block, io, Backing, Binding, Data, Loop, On, DISKS, MAJOR, MINORS};
use crate::{
    block::{
        self,
        names::Numbers,
        partition::{self, Extent},
        BlockDevice, BlockFile, Media, Partition, PAGE_SECTORS,
    },
    device::Device,
    exec::HOST_PERSONALITY,
    fs::{
        overlays,
        places::{self, Places},
    },
    kexec::{
        memory::{bytes_of, list_of, push},
        programs::refused,
    },
    sync::Mutex,
};

/// The numbers of the partitions that the last kernel's loop disks have, by the
/// minor numbers of those. `None` if it left none.
static EXPECTED: Mutex<Option<BTreeMap<u32, Numbers>>> = Mutex::new(None);

/// All disks with their minor numbers, in the order of these.
fn all() -> Result<Vec<(u32, Arc<Device>)>, Errno> {
    let disks = DISKS.lock();
    let mut all = list_of(disks.len())?;
    all.extend(disks.iter().map(|(&minor, entry)| (minor, entry.clone())));
    Ok(all)
}

/// Why the next kernel cannot go on with the disks that are made of something, a
/// line for each such one.
pub(crate) fn in_the_way() -> Result<Vec<String>, Errno> {
    let mut lines = Vec::new();
    for (_, entry) in all()? {
        let whole = block(&entry);
        let backing = whole.disk.loop_device().map(|driver| driver.snapshot());
        // One without a file has nothing that could be in the way.
        let Some(Ok(backing)) = backing else {
            continue;
        };
        if let Some(why) = backing.in_the_way() {
            // Whoever reads a line that says what a disk is made of stops the
            // program that made it, by this name.
            push(&mut lines, format!("{} is made of {why}", whole.name))?;
        }
    }
    Ok(lines)
}

/// The open files that disks are on, for the list of those that go on.
pub(crate) fn files() -> Result<Vec<Arc<OpenFile>>, Errno> {
    let mut files = Vec::new();
    for (_, entry) in all()? {
        let driver = block(&entry).disk.loop_device();
        let Some(Ok(backing)) = driver.map(|driver| driver.snapshot()) else {
            continue;
        };
        if let On::File(_) = &backing.on {
            push(&mut files, backing.file()?.clone())?;
        }
    }
    Ok(files)
}

/// Whether a disk is on the very description `open` of a device.
pub(crate) fn is_on(open: &BlockFile) -> bool {
    let disks = DISKS.lock();
    disks.values().any(|entry| {
        let driver = block(entry).disk.loop_device();
        let backing = driver.map(|driver| driver.snapshot());
        matches!(backing, Some(Ok(backing)) if matches!(&backing.on, On::Device(own) if ptr::eq(&**own, open)))
    })
}

/// Adds the disks to `record`. `places` has room for the devices that some are
/// on, and `number_of` knows the [`files`]. No request is on its way, and nobody
/// changes them.
pub(crate) fn leave(
    record: &mut Record,
    places: &mut Places<'_>,
    number_of: impl Fn(&Arc<OpenFile>) -> Result<u32, Errno>,
) -> Result<(), Errno> {
    for (minor, entry) in all()? {
        let whole = block(&entry);
        let driver = whole.disk.loop_device().ok_or(Errno::ENODEV)?;
        // Without `..`, as whoever adds a field has to see to it here.
        let Loop {
            media,
            entry: _,
            state,
            // It follows from the file.
            below: _,
            rundown,
        } = &**driver;
        if rundown.load(Ordering::Acquire) {
            let name = &whole.name;
            return Err(refused(&format_args!("disks: {name} loses its file")));
        }
        // Finding a place may read from this very disk.
        let backing = state.lock().as_ref().map(|binding| {
            let Binding { backing, queue: _ } = binding;
            backing.clone()
        });
        let file = backing.map(|backing| leave_file(whole, media, &backing, places, &number_of));
        let left = LoopDisk {
            device: Dev::new(MAJOR, minor).encode(),
            // The rest of it follows from the file.
            sequence: media.sequence.load(Ordering::Acquire),
            read_ahead: whole.disk.read_ahead() * PAGE_SECTORS,
            is_protected: whole.is_protected(),
            file: file.transpose()?,
        };
        push(&mut record.loop_disks, left)?;
    }
    Ok(())
}

/// The `backing` of the disk `whole`, which has the geometry in `media`.
fn leave_file(
    whole: &BlockDevice,
    media: &Media,
    backing: &Backing,
    places: &mut Places<'_>,
    number_of: impl Fn(&Arc<OpenFile>) -> Result<u32, Errno>,
) -> Result<LoopFile, Errno> {
    if let Some(why) = backing.in_the_way() {
        let name = &whole.name;
        return Err(refused(&format_args!("disks: {name} is made of {why}")));
    }
    // Without `..`, as whoever adds a field has to see to it here.
    let Backing {
        file: _,
        on,
        below: _,
        info,
    } = backing;
    let file = backing.file()?;
    let on = match on {
        On::File(_) => LoopOn::File(number_of(file)?),
        On::Device(open) => {
            let path = file.path().ok_or(Errno::ENXIO)?;
            let exclusive = match open.exclusive {
                true => OpenFlags::O_EXCL,
                false => OpenFlags::empty(),
            };
            LoopOn::Device(LoopDevice {
                device: open.device.dev.encode(),
                place: places.place(path)?,
                flags: (file.flags() | exclusive).encode(HOST_PERSONALITY),
            })
        }
    };
    Ok(LoopFile {
        on,
        offset: info.lo_offset,
        size_limit: info.lo_sizelimit,
        sectors: media.sectors.load(Ordering::Acquire),
        block: media.block.load(Ordering::Acquire),
        flags: info.lo_flags,
        name: info.lo_file_name,
        partitions: partitions_of(whole)?,
    })
}

/// The partitions of the disk `whole`, in the order of their numbers.
fn partitions_of(whole: &BlockDevice) -> Result<Vec<LoopPartition>, Errno> {
    let mut all = Vec::new();
    for device in block::devices() {
        let Some(partition) = &device.partition else {
            continue;
        };
        if !Arc::ptr_eq(&device.disk, &whole.disk) {
            continue;
        }
        let Partition {
            number,
            label,
            uuid,
        } = partition;
        let left = LoopPartition {
            number: *number,
            device: device.dev.encode(),
            start: device.start,
            sectors: device.sectors(),
            label: bytes_of(label.as_bytes())?,
            uuid: bytes_of(uuid.as_bytes())?,
            is_protected: device.is_protected(),
        };
        push(&mut all, left)?;
    }
    sort_by_key(&mut all, |partition| partition.number);
    Ok(all)
}

impl Backing {
    /// What the disk is made of that the next kernel would not find again, if it
    /// is something like that.
    fn in_the_way(&self) -> Option<String> {
        let file = self.file.as_ref()?;
        let Some(path) = file.path() else {
            return Some("a file without a place".into());
        };
        if let Some(why) = file.why_not_left() {
            return Some(why.into());
        }
        if let On::Device(open) = &self.on {
            let (device, name) = (&open.device, &open.device.name);
            let same = block::device(device.dev).filter(|same| Arc::ptr_eq(same, device));
            if same.is_none() {
                return Some(format!("{name}, which is gone"));
            }
            let why = places::in_the_way(path);
            return why.map(|why| format!("{name}, whose file is on {why}"));
        }
        if let Some(why) = places::in_the_way(path) {
            return Some(format!("a file on {why}"));
        }
        let On::File(data) = &self.on else {
            return None;
        };
        let filesystem = overlays::filesystem_with(path, &data.inode);
        if !places::has_files(&filesystem) {
            let name = filesystem.name();
            return Some(format!(
                "a file on {name}, which is neither on a disk nor in memory"
            ));
        }
        data.has_news()
            .then(|| "a file that lost data, which no flush of the disk has told of yet".into())
    }
}

impl Data {
    /// Whether the next flush fails for data that the file lost.
    fn has_news(&self) -> bool {
        let lost: Option<&WriteErrors> = self.inode.lost();
        lost.is_some_and(|lost| lost.unheard(&self.told).is_some())
    }
}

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

/// Whether this kernel can have a loop disk with the number of `disk`, and
/// partitions with the names of its own. This takes no memory.
pub(crate) fn check(disk: &LoopDisk) -> Result<(), Why> {
    let Dev { major, minor } = Dev::decode(disk.device);
    if major != MAJOR || minor >= MINORS {
        return Err(Why::Value("a number that is not one of a loop disk"));
    }
    let is_text = |bytes: &Bytes| str::from_utf8(&bytes.0).is_ok();
    let mut partitions = disk.file.iter().flat_map(|file| &file.partitions);
    match partitions.all(|own| is_text(&own.label) && is_text(&own.uuid)) {
        true => Ok(()),
        false => Err(Why::Value("the name of a partition that is no text")),
    }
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
