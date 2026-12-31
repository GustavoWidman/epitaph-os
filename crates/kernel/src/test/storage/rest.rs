//! Every filesystem at rest before another kernel takes the machine, and going
//! on when nothing comes of that.

use alloc::{format, string::String, sync::Arc, vec, vec::Vec};
use core::{
    ops::Range,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    time::Duration,
};

use abi::{
    loop_device::{LoopInfo64, LO_FLAGS_AUTOCLEAR},
    Errno, FallocFlags, Pod,
};
use epitaph_boot::UEFI_MEMORY_TYPE_CONVENTIONAL;
use ext4::craft::{Builder, Options};
use vfs::{FileSystem, Inode, NodeKind, OpenFile, Vfs, WriteAt, PAGE_SIZE};

use super::{
    new_node, pattern, ram_device, ram_device_with, short_of_memory, writable_image, RamDisk, PAGE,
};
use crate::{
    block::{self, Backend, BlockDevice, BlockFile, Driver, Op, Request, SECTOR_SIZE},
    cgroup::memory::Choice,
    device::Device,
    fs::{
        ext4::{self as ext4fs, Ext4Fs},
        rest,
    },
    kexec::memory::{Memory, Supply},
    log,
    mm::frame,
    sched,
    sync::IrqSpinLock,
    test::{check, file_map, sched::Join, MostMemory, TestResult},
    time::{self, skip},
};

/// Where the superblock says that the journal is needed, and where its list of
/// deleted files that are open starts.
const INCOMPAT: usize = 1024 + 0x60;
const RECOVER: u32 = 4;
pub(super) const ORPHANS: usize = 1024 + 0xE8;

pub(super) type Mounted = (Arc<Ext4Fs>, Arc<RamDisk>);

pub(super) fn mounted(image: Vec<u8>) -> Result<Mounted, &'static str> {
    let (device, ram) = ram_device(image, 128);
    Ok((mount(device)?, ram))
}

pub(super) fn mount(device: Arc<BlockDevice>) -> Result<Arc<Ext4Fs>, &'static str> {
    ext4fs::mount(device, b"ram".to_vec(), false).map_err(|_| "the image did not mount read-write")
}

pub(in crate::test) fn begin() -> Result<rest::Rest, &'static str> {
    rest::begin().map_err(|_| "the filesystems did not come to rest")
}

pub(super) fn write(
    root: &Arc<dyn Inode>,
    name: &[u8],
    data: &[u8],
) -> Result<Arc<dyn Inode>, &'static str> {
    let file = root.create(name, new_node(NodeKind::Regular));
    let file = file.map_err(|_| "creating a file failed")?;
    let written = file.write_at(WriteAt::Offset(0), data);
    written.map_err(|_| "writing a file failed")?;
    Ok(file)
}

pub(super) fn word(image: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(image[at..at + 4].try_into().unwrap())
}

/// What a kernel that starts anew finds in `image`: a disk that nobody can
/// write to, so that its journal must not be needed.
fn found(image: Vec<u8>) -> Result<Arc<Ext4Fs>, &'static str> {
    check(
        word(&image, INCOMPAT) & RECOVER == 0,
        "the journal of a disk at rest is needed",
    )?;
    let size = image.len() as u64;
    let (device, _) = ram_device_with(image, size, |disk| disk.features.read_only = true);
    ext4fs::mount(device, b"ram".to_vec(), true).map_err(|_| "a disk at rest does not mount")
}

fn has(fs: &Ext4Fs, name: &[u8], data: &[u8]) -> TestResult {
    let file = fs.root().lookup(name);
    let file = file.map_err(|_| "a file is not on the disk")?;
    holds(&file, data)
}

pub(in crate::test) fn holds(file: &Arc<dyn Inode>, data: &[u8]) -> TestResult {
    let mut back = vec![0u8; data.len() + 1];
    let read = file.read_at(0, &mut back);
    check(
        read == Ok(data.len()) && back[..data.len()] == *data,
        "a file differs from what was written",
    )
}

/// What `mount` makes of a loop disk whose file is on `lower` and has what
/// `fill` writes. The disk lets go of the file with its last user.
pub(in crate::test) fn on_a_loop<T>(
    lower: Arc<dyn FileSystem>,
    fill: impl FnOnce(&OpenFile) -> TestResult,
    mount: impl FnOnce(Arc<BlockDevice>) -> Result<T, &'static str>,
) -> Result<T, &'static str> {
    let vfs = Vfs::new(lower, Arc::new(crate::dev::Devices));
    let file: Arc<OpenFile> = file_map::create_in(&vfs, b"")?;
    fill(&file)?;
    let is_free =
        |device: &Arc<BlockDevice>| device.disk.loop_device().is_some_and(|it| !it.bound());
    let device = block::devices().into_iter().find(is_free);
    let device = device.ok_or("no loop disk is free")?;
    let open = BlockFile::open(device.clone(), false);
    let open = open.map_err(|_| "the loop disk did not open")?;
    let info = LoopInfo64 {
        lo_flags: LO_FLAGS_AUTOCLEAR,
        ..LoopInfo64::zeroed()
    };
    let driver = device.disk.loop_device().ok_or("no loop disk")?;
    let bound = driver.bind(&open, true, file, info, 0);
    bound.map_err(|_| "the loop disk did not take its file")?;
    mount(device)
}

type Lower = (Arc<Ext4Fs>, Arc<RamDisk>, Arc<Device>);

/// An ext4 filesystem on a disk that has `image`, and a name.
fn lower_on(image: Vec<u8>) -> Result<Lower, &'static str> {
    let (device, disk) = ram_device(image, 128);
    let entry = block::publish(None, device.clone());
    Ok((mount(device)?, disk, entry))
}

/// The same with room for the file of a loop disk.
pub(in crate::test) fn lower() -> Result<Lower, &'static str> {
    let image = Builder::new(Options {
        blocks: 1536,
        ..Options::default()
    });
    lower_on(image.finish())
}

/// An ext4 filesystem on a loop disk whose file is on another ext4 filesystem.
pub(in crate::test) struct Stack {
    pub(in crate::test) upper: Arc<Ext4Fs>,
    pub(in crate::test) lower: Arc<Ext4Fs>,
    pub(in crate::test) disk: Arc<RamDisk>,
    entry: Arc<Device>,
}

impl Stack {
    pub(in crate::test) fn new() -> Result<Self, &'static str> {
        Self::above(lower()?)
    }

    /// With `image` for the disk of the lower one.
    pub(in crate::test) fn on(image: Vec<u8>) -> Result<Self, &'static str> {
        Self::above(lower_on(image)?)
    }

    fn above((lower, disk, entry): Lower) -> Result<Self, &'static str> {
        let upper = Self::upper_on(lower.clone())?;
        Ok(Self {
            upper,
            lower,
            disk,
            entry,
        })
    }

    /// An ext4 filesystem on a loop disk whose file is on `lower`.
    pub(in crate::test) fn upper_on(
        lower: Arc<dyn FileSystem>,
    ) -> Result<Arc<Ext4Fs>, &'static str> {
        let written = |file: &OpenFile| match file.pwrite(&writable_image(), 0) {
            Ok(_) => Ok(()),
            Err(_) => Err("writing the image failed"),
        };
        on_a_loop(lower, written, mount)
    }

    /// The disk of the upper filesystem, out of the one below.
    fn upper_disk(&self) -> Result<Vec<u8>, &'static str> {
        let below = found(self.disk.bytes.lock().clone())?;
        let file = below.root().lookup(b"file");
        let file = file.map_err(|_| "the file of the loop disk is gone")?;
        let size = file.metadata().size;
        let mut image = vec![0u8; size as usize];
        let read = file.read_at(0, &mut image);
        check(
            read == Ok(image.len()),
            "the file of the loop disk ends early",
        )?;
        Ok(image)
    }
}

impl Drop for Stack {
    fn drop(&mut self) {
        self.upper.unmounted();
        self.lower.unmounted();
        block::withdraw(&self.entry);
    }
}

/// A filesystem on a loop disk and the one that its file is on are both on the
/// disk with all that was written, and take changes again after that.
pub(super) fn a_loop_disk_and_what_is_below() -> TestResult {
    let stack = Stack::new()?;
    let data = pattern(1, 20 * PAGE_SIZE + 5);
    write(&stack.upper.root(), b"above", &data)?;
    write(&stack.lower.root(), b"below", &data)?;
    let at_rest = begin()?;
    let disk = stack.disk.bytes.lock().clone();
    has(&*found(disk.clone())?, b"below", &data)?;
    has(&*found(stack.upper_disk()?)?, b"above", &data)?;
    check(*stack.disk.bytes.lock() == disk, "a disk at rest changed")?;
    drop(at_rest);

    let more = pattern(2, 9 * PAGE_SIZE);
    write(&stack.upper.root(), b"later", &more)?;
    write(&stack.lower.root(), b"later", &more)?;
    let at_rest = begin()?;
    has(&*found(stack.disk.bytes.lock().clone())?, b"later", &more)?;
    let above = found(stack.upper_disk()?)?;
    has(&above, b"above", &data)?;
    has(&above, b"later", &more)?;
    drop(at_rest);

    // Unmounted, its loop disk has no file any more.
    let _upper = stack.upper.clone();
    drop(stack);
    let written = rest::write_ahead();
    written.map_err(|_| "a filesystem without a disk is in the way")
}

/// A filesystem that a program froze stays frozen. One on it that is not
/// frozen would wait for it, which is told at once.
pub(super) fn beside_the_freeze_of_a_program() -> TestResult {
    let stack = Stack::new()?;
    let thawed = |fs: &Ext4Fs| fs.thaw().map_err(|_| "a filesystem was not frozen");
    write(&stack.upper.root(), b"above", b"x")?;
    stack.upper.freeze().map_err(|_| "FIFREEZE failed")?;
    drop(begin()?);
    thawed(&stack.upper)?;
    check(
        stack.lower.thaw() == Err(Errno::EINVAL),
        "the lower filesystem stayed frozen",
    )?;

    stack.lower.freeze().map_err(|_| "FIFREEZE failed")?;
    check(
        rest::begin().err() == Some(Errno::EBUSY),
        "a filesystem on a frozen one came to rest",
    )?;
    check(
        rest::write_ahead() == Err(Errno::EBUSY),
        "a filesystem on a frozen one was written",
    )?;
    check(
        stack.upper.thaw() == Err(Errno::EINVAL),
        "the upper filesystem stayed frozen",
    )?;
    thawed(&stack.lower)?;
    write(&stack.upper.root(), b"later", b"y")?;
    drop(begin()?);
    Ok(())
}

/// What programs changed before is in its place by the time they stand still, so
/// that few blocks are written meanwhile.
pub(super) fn little_is_left_to_write() -> TestResult {
    const FILES: usize = 40;
    /// The superblocks of the filesystem and of its journal, and more.
    const FEW: usize = 8;
    let mut image = Builder::new(Options::default());
    image.journal(1024);
    let (fs, ram) = mounted(image.finish())?;
    for file in 0..FILES {
        let node = new_node(NodeKind::Directory);
        let made = fs.root().create(format!("in-{file}").as_bytes(), node);
        let made = made.map_err(|_| "making a directory failed")?;
        write(&made, b"file", &pattern(file as u32, 70))?;
    }
    rest::write_ahead().map_err(|_| "writing ahead failed")?;
    let ahead = ram.bytes.lock().clone();
    let at_rest = begin()?;
    let left = {
        let disk = ram.bytes.lock();
        let blocks = disk.chunks(PAGE_SIZE).zip(ahead.chunks(PAGE_SIZE));
        blocks.filter(|(now, before)| now != before).count()
    };
    drop(at_rest);
    fs.unmounted();
    match left <= FEW {
        true => Ok(()),
        false => {
            log!(Error, "{left} blocks were left to write");
            Err("much was left to write")
        }
    }
}

/// Threads that write, write past the cache and give blocks back, with no
/// pause, are held off at rest and go on after it, ten times in a row. The
/// disk has whole writes.
pub(super) fn under_writes_that_do_not_end() -> TestResult {
    const LEN: usize = 8 * PAGE_SIZE;
    const TIMES: usize = 10;
    let (fs, ram) = mounted(writable_image())?;
    let over = Arc::new(AtomicBool::new(false));
    let rounds = Arc::new([const { AtomicUsize::new(0) }; 3]);
    let join = Join::new();
    for kind in 0..3 {
        let file = write(&fs.root(), format!("file-{kind}").as_bytes(), &vec![0; LEN])?;
        file.fsync(false).map_err(|_| "fsync failed")?;
        let (over, rounds) = (over.clone(), rounds.clone());
        join.spawn(move || {
            while !over.load(Ordering::Relaxed) {
                let round = rounds[kind].fetch_add(1, Ordering::Relaxed) + 1;
                let data = vec![round as u8; LEN];
                let changed = match kind {
                    0 => file.write_at(WriteAt::Offset(0), &data).map(drop),
                    1 => file.write_direct(WriteAt::Offset(0), &data).map(drop),
                    _ => {
                        let punch =
                            FallocFlags::FALLOC_FL_PUNCH_HOLE | FallocFlags::FALLOC_FL_KEEP_SIZE;
                        let written = file.write_at(WriteAt::Offset(0), &data);
                        written.and_then(|_| file.fallocate(punch, 0, LEN as u64))
                    }
                };
                changed.map_err(|_| "a change failed")?;
                sched::reschedule_if_needed();
            }
            Ok(())
        })?;
    }
    let looked = (0..TIMES).try_for_each(|_| {
        rest::write_ahead().map_err(|_| "writing ahead failed")?;
        let at_rest = begin()?;
        let disk = ram.bytes.lock().clone();
        let reached = rounds.each_ref().map(|it| it.load(Ordering::Relaxed));
        sched::sleep(Duration::from_millis(20));
        check(*ram.bytes.lock() == disk, "a disk at rest changed")?;
        let on_disk = found(disk)?;
        for kind in 0..2 {
            let file = on_disk.root().lookup(format!("file-{kind}").as_bytes());
            let file = file.map_err(|_| "a file is not on the disk")?;
            let mut back = vec![0u8; LEN];
            check(file.read_at(0, &mut back) == Ok(LEN), "a file is short")?;
            check(
                back.iter().all(|byte| *byte == back[0]),
                "half of a write is on the disk",
            )?;
        }
        drop(at_rest);
        let is_on = || {
            let mut all = rounds.iter().zip(reached);
            all.all(|(it, before)| it.load(Ordering::Relaxed) > before)
        };
        for _ in 0..1000 {
            if is_on() {
                return Ok(());
            }
            sched::sleep(Duration::from_millis(5));
        }
        Err("a thread did not go on")
    });
    over.store(true, Ordering::Relaxed);
    let ended = join.wait(3);
    fs.unmounted();
    looked.and(ended)
}

/// A deleted file that is open keeps its data at rest and after it. The disk
/// has it on the list of what the next ordinary mount frees.
pub(super) fn with_a_deleted_file_that_is_open() -> TestResult {
    let (fs, ram) = mounted(writable_image())?;
    let data = pattern(3, 7 * PAGE_SIZE);
    let root = fs.root();
    let file = write(&root, b"doomed", &data)?;
    root.unlink(b"doomed").map_err(|_| "unlink failed")?;
    let at_rest = begin()?;
    let disk = ram.bytes.lock().clone();
    check(
        word(&disk, ORPHANS) == file.metadata().ino as u32,
        "a deleted file that is open is not on the list",
    )?;
    found(disk)?;
    holds(&file, &data)?;
    drop(at_rest);
    ext4fs::reclaim(&Choice::all(), usize::MAX);
    holds(&file, &data)?;
    drop(file);
    fs.unmounted();
    let disk = ram.bytes.lock().clone();
    check(word(&disk, ORPHANS) == 0, "a file that is closed was kept")
}

/// A disk in memory that fails the writes to some of its sectors, or does not
/// answer.
struct Failing {
    ram: Arc<RamDisk>,
    fails: IrqSpinLock<Range<u64>>,
    /// The requests that have no answer yet, while there is none.
    silent: IrqSpinLock<Option<Vec<Request>>>,
}

impl Failing {
    fn answer(&self) {
        let kept = self.silent.lock().take();
        self.submit(kept.unwrap_or_default());
    }
}

impl Driver for Failing {
    fn submit(&self, requests: Vec<Request>) {
        if let Some(kept) = &mut *self.silent.lock() {
            kept.extend(requests);
            return;
        }
        for request in requests {
            let fails = self.fails.lock().clone();
            let is_there =
                request.sector < fails.end && fails.start < request.sector + request.sectors;
            match request.op == Op::Write && is_there {
                true => request.done.complete(false),
                false => self.ram.submit(vec![request]),
            }
        }
    }
}

fn failing() -> Result<(Arc<Ext4Fs>, Arc<Failing>), &'static str> {
    let (device, driver) = failing_disk(writable_image());
    Ok((mount(device)?, driver))
}

fn failing_disk(image: Vec<u8>) -> (Arc<BlockDevice>, Arc<Failing>) {
    let size = image.len() as u64;
    let driver = Arc::new(Failing {
        ram: Arc::new(RamDisk {
            bytes: IrqSpinLock::new(image),
            limits: spin::Once::new(),
            served: IrqSpinLock::new(Vec::new()),
        }),
        fails: IrqSpinLock::new(0..0),
        silent: IrqSpinLock::new(None),
    });
    let (device, _) = ram_device_with(Vec::new(), size, |disk| {
        driver.ram.limits.call_once(|| disk.limits);
        disk.driver = Backend::Hardware(driver.clone());
    });
    (device, driver)
}

/// A direct write whose end a program asks for only once the filesystem is
/// frozen changes nothing there any more.
pub(super) fn with_a_direct_write_that_nobody_waits_for() -> TestResult {
    let (fs, ram) = mounted(writable_image())?;
    let old = pattern(1, 4 * PAGE_SIZE);
    let new = pattern(2, 2 * PAGE_SIZE);
    let file = write(&fs.root(), b"direct", &old)?;
    file.fsync(false).map_err(|_| "fsync failed")?;
    fs.drop_caches();
    let before = file.metadata().mtime;
    sched::sleep(Duration::from_millis(20));
    let started = file.start_direct_write(PAGE, new.len(), &mut |buffer| {
        buffer.copy_from_slice(&new);
        Ok(())
    });
    let started = started.map_err(|_| "a direct write failed")?;
    let started = started.ok_or("the write is no direct one")?;
    let sent = file.metadata().mtime;
    check(sent != before, "the write left the time as it was")?;
    fs.freeze().map_err(|_| "a freeze failed")?;
    let written = started.finish(&mut |_| Ok(0));
    check(written == Ok(new.len()), "a direct write failed")?;
    check(
        file.metadata().mtime == sent,
        "its time is not that of the call",
    )?;
    rest::write_ahead().map_err(|_| "writing ahead failed")?;
    let parts = begin()?.take_parts().filesystems;
    check(parts[0].is_frozen, "the freeze of a program is over")?;
    let after = found(ram.bytes.lock().clone())?;
    let content = [&old[..PAGE_SIZE], &new, &old[3 * PAGE_SIZE..]].concat();
    has(&after, b"direct", &content)?;
    after.unmounted();
    fs.thaw().map_err(|_| "a thaw failed")?;
    fs.unmounted();
    Ok(())
}

/// Lost data that no program has heard of keeps the files from being left,
/// with the name of the file, until an fsync tells of it.
pub(super) fn with_data_that_was_lost() -> TestResult {
    let (fs, disk) = failing()?;
    let many = fs.root().lookup(b"many").map_err(|_| "no directory")?;
    let data = pattern(5, PAGE_SIZE);
    let file = write(&many, b"lossy", &data)?;
    file.fsync(false).map_err(|_| "fsync failed")?;
    let at = {
        let bytes = disk.ram.bytes.lock();
        bytes.chunks(PAGE_SIZE).position(|block| *block == *data)
    };
    let sector = at.ok_or("the data is not on the disk")? as u64 * PAGE / SECTOR_SIZE;
    let told = file.told();
    *disk.fails.lock() = sector..sector + PAGE / SECTOR_SIZE;
    let written = file.write_at(WriteAt::Offset(0), b"lost");
    written.map_err(|_| "a write into the cache failed")?;
    check(
        rest::begin().err() == Some(Errno::EIO),
        "a rest did not tell of a write that failed",
    )?;
    *disk.fails.lock() = 0..0;
    check(
        rest::begin().err() == Some(Errno::EBUSY),
        "the files were left with one that lost data",
    )?;
    let lines = rest::in_the_way();
    check(
        lines.len() == 1 && lines[0].contains("many/lossy lost data"),
        "the log does not name the file that lost data",
    )?;
    write(&many, b"later", b"x")?;
    // Nobody has the file open, and its memory is wanted.
    drop(file);
    fs.drop_caches();
    let lines = rest::in_the_way();
    check(
        lines.len() == 1 && lines[0].contains("lost data"),
        "lost data is forgotten with its file",
    )?;
    let file = many.lookup(b"lossy").map_err(|_| "the file is gone")?;
    check(
        file.fsync_told(false, &told) == Err(Errno::EIO),
        "fsync does not tell of lost data",
    )?;
    check(rest::in_the_way().is_empty(), "what was told is in the way")?;
    drop(begin()?);
    fs.unmounted();
    Ok(())
}

/// A disk that takes no more writes fails the rest, and the filesystems that
/// were at rest by then go on.
pub(super) fn with_a_disk_that_fails() -> TestResult {
    let (before, _) = mounted(writable_image())?;
    let (bad, disk) = failing()?;
    let (after, _) = mounted(writable_image())?;
    write(&bad.root(), b"new", b"x")?;
    *disk.fails.lock() = 0..u64::MAX;
    for _ in 0..2 {
        check(
            rest::begin().is_err(),
            "a filesystem whose disk fails came to rest",
        )?;
        check(
            [&before, &after].map(|fs| fs.thaw()) == [Err(Errno::EINVAL); 2],
            "a filesystem stayed frozen for nothing",
        )?;
    }
    check(rest::in_the_way().len() == 1, "a failed filesystem is fine")?;
    write(&before.root(), b"later", b"x")?;
    bad.unmounted();
    drop(begin()?);
    before.unmounted();
    after.unmounted();
    Ok(())
}

/// Disks that do not answer end the rest in time, and none of them keeps
/// another filesystem from its own way there. The others go on at once, and
/// theirs do when they answer.
pub(super) fn with_a_disk_that_is_silent() -> TestResult {
    let _skips = skip::idle_time();
    let (before, _) = mounted(writable_image())?;
    let silent = [failing()?, failing()?];
    let (after, _) = mounted(writable_image())?;
    for (fs, disk) in &silent {
        write(&fs.root(), b"new", b"x")?;
        *disk.silent.lock() = Some(Vec::new());
    }
    let start = time::now();
    let result = rest::begin();
    let took = time::now().saturating_duration_since(start);
    let frozen = [&before, &after].map(|fs| fs.thaw());
    let was_asked = |(_, disk): &(_, Arc<Failing>)| {
        let silent = disk.silent.lock();
        silent.as_ref().is_some_and(|kept| !kept.is_empty())
    };
    let were_asked = silent.iter().all(was_asked);
    for (_, disk) in &silent {
        disk.answer();
    }
    check(were_asked, "a silent disk kept another one waiting")?;
    check(result.err() == Some(Errno::EIO), "a silent disk is at rest")?;
    check(took < Duration::from_secs(5), "a rest without an end")?;
    check(
        frozen == [Err(Errno::EINVAL); 2],
        "a filesystem stayed frozen with a silent disk",
    )?;
    // It waits for the thaw.
    for (fs, _) in &silent {
        write(&fs.root(), b"later", b"y")?;
    }
    drop(begin()?);
    for (fs, _) in silent {
        fs.unmounted();
    }
    before.unmounted();
    after.unmounted();
    Ok(())
}

/// A disk that nobody uses may have the same on it as one that is at rest. If
/// it does not answer, the rest ends in time, and the log says why.
pub(super) fn beside_a_disk_that_is_silent() -> TestResult {
    let _skips = skip::idle_time();
    let (fs, _) = mounted(writable_image())?;
    let (device, disk) = failing_disk(vec![0; writable_image().len()]);
    let entry = block::publish(None, device);
    *disk.silent.lock() = Some(Vec::new());
    let mut cursor = log::end();
    let result = rest::begin();
    let mut text = [0; 256];
    let mut is_told = false;
    while let Some(len) = log::next(&mut cursor, &mut text) {
        let line = String::from_utf8_lossy(&text[..len.min(text.len())]);
        is_told |= line.contains("ram does not answer");
    }
    disk.answer();
    let went_on = fs.thaw() == Err(Errno::EINVAL);
    let after = rest::begin().map(drop);
    block::withdraw(&entry);
    fs.unmounted();
    check(
        result.err() == Some(Errno::EIO),
        "nobody asked a silent disk what is on it",
    )?;
    check(is_told, "the log does not say which disk is silent")?;
    check(went_on, "a filesystem stayed frozen for a silent disk")?;
    check(
        after == Ok(()),
        "a disk with something else on it is in the way",
    )
}

/// Writing ahead, for which programs go on, ends with such a disk as well.
pub(super) fn after_a_disk_that_is_silent() -> TestResult {
    let _skips = skip::idle_time();
    let (fs, disk) = failing()?;
    let (other, _) = mounted(writable_image())?;
    write(&fs.root(), b"new", b"x")?;
    *disk.silent.lock() = Some(Vec::new());
    let start = time::now();
    let result = rest::write_ahead();
    let took = time::now().saturating_duration_since(start);
    disk.answer();
    check(
        result == Err(Errno::EIO),
        "files are written to a silent disk",
    )?;
    check(took < Duration::from_secs(9), "a wait without an end")?;
    let ahead = rest::write_ahead();
    ahead.map_err(|_| "writing ahead failed once the disk answered")?;
    drop(begin()?);
    fs.unmounted();
    other.unmounted();
    Ok(())
}

/// With every filesystem at rest, memory for the record comes out of the clean
/// pages of files, and does not wait for a filesystem. When there is none, that
/// is told, and all goes on.
pub(super) fn with_little_memory() -> TestResult {
    let _skips = skip::idle_time();
    const PAGES: usize = 256;
    let (fs, ram) = mounted(writable_image())?;
    let data = pattern(4, PAGES * PAGE_SIZE);
    let file = write(&fs.root(), b"data", &data)?;
    let doomed = write(&fs.root(), b"doomed", &data[..5 * PAGE_SIZE])?;
    let unlinked = fs.root().unlink(b"doomed");
    unlinked.map_err(|_| "unlink failed")?;
    let at_rest = begin()?;
    holds(&file, &data)?;
    ram.served.lock().clear();
    // All that is there, which takes the pages of the file as well.
    let mut held = Vec::with_capacity(crate::mm::stats().total_bytes as usize / PAGE_SIZE);
    let most = MostMemory::take();
    while let Some(frame) = frame::alloc_frame(frame::Purpose::Program) {
        held.push(frame);
    }
    let mut supply = Supply::new(0..0);
    let record = Memory::new(UEFI_MEMORY_TYPE_CONVENTIONAL, 64 * PAGE, &mut supply);
    let is_none = record.is_none();
    drop((record, supply));
    for frame in held.drain(..) {
        frame::free_frames(frame, 0);
    }
    drop(most);
    check(is_none, "there was memory for the record")?;
    check(ram.served.lock().is_empty(), "a disk at rest was used")?;
    holds(&file, &data)?;
    let read = |&(op, ..): &(Op, u64, u64, usize)| op == Op::Read;
    check(
        ram.served.lock().iter().any(read),
        "the pages of the file stayed in memory",
    )?;
    drop(at_rest);
    holds(&doomed, &data[..5 * PAGE_SIZE])?;

    // The rest itself, and what comes after it.
    let gone_on = short_of_memory(|| {
        drop(rest::begin()?);
        file.write_at(WriteAt::Offset(0), &data[1..PAGE_SIZE])?;
        file.fsync(false)
    })?;
    gone_on.map_err(|_| "a rest without memory failed")?;
    fs.unmounted();
    Ok(())
}
