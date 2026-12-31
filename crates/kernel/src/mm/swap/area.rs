//! Swap areas: a partition or a file that `swapon` gave pages to, and
//! `swapoff` takes back.

use alloc::{format, string::String, sync::Arc, vec::Vec};
use core::{
    slice,
    sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU8, Ordering},
    time::Duration,
};

use abi::Errno;
use handover::Why;
use swap::{Header, Slots, Worth, AREAS as MOST_AREAS, PAGE as HEADER_BYTES};
use vfs::{FileType, Path, Swapping};

use super::{frame_of, uncache, Gone, CACHED, IO, PAGES_OUT, SLOT_BYTES, TABLE};
use crate::{
    block::{
        self,
        zram::{Direct, Stock},
        Batch, BlockDevice, BlockFile, Op, Segment, SECTOR_SIZE,
    },
    cgroup::memory::{self, Reclaimer},
    fs, log,
    mm::{
        frame::{self, Purpose},
        PhysAddr, PAGE_SIZE,
    },
    process, sched,
    sync::{IrqSpinLock, Mutex},
    time,
};

/// Sectors in a page.
const SECTORS: u64 = PAGE_SIZE as u64 / SECTOR_SIZE;

/// Pages in swap, and where they are.
pub struct Area {
    pub(super) index: usize,
    /// What `swapon` was given.
    pub path: Path,
    pub is_file: bool,
    pub priority: i32,
    device: Arc<BlockDevice>,
    /// The device, if it is a disk in memory. A slot is a page of it then.
    memory: Option<Direct>,
    /// Whether it is worth something to send pages to that.
    worth: Worth,
    /// The page that starts each run of the area's pages on the device, by
    /// page, and the run's first sector.
    runs: Vec<(u32, u64)>,
    /// The slots that `mkswap` found bad, in rising order.
    bad: Vec<u32>,
    /// The CRC-32C of the first page, as `swapon` found it.
    pub(super) header: u32,
    pub(super) slots: IrqSpinLock<Slots>,
    /// Whether pages may go there: not while `swapoff` empties it.
    taking: AtomicBool,
    /// Whether the last kernel had it.
    is_left: bool,
    /// What keeps the device or the file the area's own.
    _hold: Hold,
}

enum Hold {
    /// No filesystem mounts the device, and no other area has it.
    Device { _claim: Claim },
    /// Nobody writes to the file or takes its blocks or its name away.
    File { _file: Swapping },
}

/// The claim of an area on its device, which also refuses writes through
/// the device's file while it lasts.
struct Claim(BlockFile);

impl Claim {
    fn new(file: BlockFile) -> Claim {
        file.device.swap.store(true, Ordering::Release);
        Claim(file)
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        self.0.device.swap.store(false, Ordering::Release);
    }
}

/// Serializes `swapon` and `swapoff`.
static CHANGING: Mutex<()> = Mutex::new(());
/// The priority an area gets that is given none: -2 for the first, and one
/// less for each after it.
static NEXT_PRIORITY: AtomicI32 = AtomicI32::new(-2);
/// What `swapoff` is at: [`IDLE`], [`EMPTYING`] or [`STOPPING`].
static LEAVING: AtomicU8 = AtomicU8::new(IDLE);
/// No area empties.
const IDLE: u8 = 0;
/// The pages of an area come back into memory.
const EMPTYING: u8 = 1;
/// They do, but someone needs the memory that they take.
const STOPPING: u8 = 2;
/// How many times an area began to take pages, or did again.
static OPENED: AtomicU32 = AtomicU32::new(0);

/// How many times an area began to take pages, for [`reopens`].
pub fn opened() -> u32 {
    OPENED.load(Ordering::Acquire)
}

/// Whether a machine out of memory gets room in swap again without the end
/// of a process: an area opened since [`opened`] returned `before`, or
/// `swapoff` empties one, which this has it give up.
pub fn reopens(before: u32) -> bool {
    let stops = LEAVING.compare_exchange(EMPTYING, STOPPING, Ordering::AcqRel, Ordering::Acquire);
    // In this order, as an area opens before its `swapoff` is over.
    stops != Err(IDLE) || opened() != before
}

impl Area {
    /// Whether pages may go there. Who gives out a slot or names one again
    /// looks under the area's lock, which `swapoff` changes it under.
    pub fn is_taking(&self) -> bool {
        self.taking.load(Ordering::Acquire)
    }

    fn set_taking(&self, taking: bool) {
        let _slots = self.slots.lock();
        self.taking.store(taking, Ordering::Release);
    }

    pub(super) fn is_in_memory(&self) -> bool {
        self.memory.is_some()
    }

    /// Whether it has slots, but pages that go there free next to no memory.
    pub(super) fn is_spent(&self) -> bool {
        self.is_in_memory() && self.worth.is_spent(time::now().as_nanos())
    }

    /// Has the next pages say anew whether it is spent.
    pub(super) fn look_again(&self) {
        self.worth.look_again();
    }

    /// Writes the page in `frame` to `slot` of an area in memory, for which the
    /// write of that has started, and ends it. Returns how many more frames the
    /// area has for it, or `None` if it did not take the page.
    pub(super) fn write_one(&self, slot: u32, frame: PhysAddr, stock: &mut Stock) -> Option<i64> {
        let memory = self.memory.as_ref()?;
        let written = memory.write(slot, segment_of(frame), stock);
        let now = time::now().as_nanos();
        let mut slots = self.slots.lock();
        match written {
            Ok(_) => slots.end_write(slot, true),
            Err(_) => slots.declined(slot),
        }
        drop(slots);
        IO.wake_all();
        match written {
            Ok(more) => {
                PAGES_OUT.fetch_add(1, Ordering::Relaxed);
                self.worth.note(more.max(0) as u32, now);
            }
            Err(_) => self.worth.rest(now),
        }
        written.ok()
    }

    /// What goes with `slot`, of which the lock is held, once that let go of
    /// `frame`. If it returned an `owner` the slot is free, and a disk in memory
    /// has nothing there before anybody gets the slot again.
    pub(super) fn gone(&self, slot: u32, owner: Option<u32>, frame: Option<PhysAddr>) -> Gone {
        let memory = self.memory.as_ref().filter(|_| owner.is_some());
        let kept = memory.and_then(|memory| memory.forget(slot));
        Gone { owner, frame, kept }
    }

    /// Has a disk in memory that the last kernel had forget what is there for
    /// slots that are free. A page that was in a frame, too, went on in that one
    /// alone.
    pub(super) fn forget_free(&self) {
        let Some(memory) = self.memory.as_ref().filter(|_| self.is_left) else {
            return;
        };
        let len = self.slots.lock().len();
        // The first one is the header.
        for slot in 1..len {
            let kept = {
                let slots = self.slots.lock();
                slots.get(slot).is_free().then(|| memory.clean(slot))
            };
            drop(kept);
            sched::reschedule_if_needed();
        }
    }

    /// The pages it holds, and how many of them are in use.
    pub fn size(&self) -> (u64, u64) {
        let slots = self.slots.lock();
        (u64::from(slots.good()), u64::from(slots.used()))
    }

    /// The name of the disk or partition that has it, or that its file is on.
    pub fn disk(&self) -> &str {
        &self.device.name
    }

    pub fn device(&self) -> &Arc<BlockDevice> {
        &self.device
    }

    /// In how many pieces it is on the device.
    pub(super) fn pieces(&self) -> u32 {
        self.runs.len() as u32
    }

    /// What the header on the disk is known by right now.
    pub(super) fn header_again(&self) -> Result<u32, Errno> {
        header_on(&self.device, self.sector(0))
    }

    /// Calls `f` on each slot that could not be written, in rising order.
    pub(super) fn each_lost(&self, mut f: impl FnMut(u32)) {
        let len = self.slots.lock().len();
        for first in (0..len).step_by(LOOK_AT as usize) {
            let slots = self.slots.lock();
            let range = first..first.saturating_add(LOOK_AT);
            slots.lost(range, &self.bad).for_each(&mut f);
        }
    }

    /// The sector of the device where `slot` is.
    fn sector(&self, slot: u32) -> u64 {
        let run = self.runs.partition_point(|&(page, _)| page <= slot) - 1;
        let (page, sector) = self.runs[run];
        sector + u64::from(slot - page) * SECTORS
    }

    /// Reads the pages of `slots` into their frames; whether all went well.
    pub(super) fn read(&self, mut slots: impl Iterator<Item = (u32, PhysAddr)>) -> bool {
        match &self.memory {
            Some(memory) => slots.all(|(slot, frame)| memory.read(slot, segment_of(frame)).is_ok()),
            None => self.transfer(slots, Op::Read),
        }
    }

    /// Writes the frames of `slots` there; whether all went well.
    pub(super) fn write(&self, slots: impl Iterator<Item = (u32, PhysAddr)>) -> bool {
        self.transfer(slots, Op::Write)
    }

    fn transfer(&self, slots: impl Iterator<Item = (u32, PhysAddr)>, op: Op) -> bool {
        // A page comes back for whoever asks for it, and goes for whoever it is
        // charged to.
        let mut batch = match op {
            Op::Read => Batch::new(&self.device),
            _ => Batch::new(&self.device).paid_by_pages(),
        };
        for (slot, frame) in slots {
            let segment = segment_of(frame);
            let sector = self.sector(slot);
            let added = match op {
                Op::Read => batch.read(sector, segment),
                _ => batch.write(sector, segment),
            };
            if added.is_err() {
                return false;
            }
        }
        batch.submit().wait().is_ok()
    }
}

/// The memory of the page in `frame`.
fn segment_of(frame: PhysAddr) -> Segment {
    Segment {
        phys: frame.as_u64(),
        len: SLOT_BYTES,
    }
}

/// `swapon`: gives the pages of the partition or file at `path` to swap,
/// with the priority in `flags` if they say so. Discards are not sent, so
/// their flags change nothing.
pub fn swapon(path: Path, flags: u32) -> Result<(), Errno> {
    if flags & !swap::SWAP_FLAGS_VALID != 0 {
        return Err(Errno::EINVAL);
    }
    let _changing = CHANGING.lock();
    let in_use = |area: &Arc<Area>| same(area, &path);
    let mut taken = false;
    super::for_each_area(|area| taken |= in_use(area));
    if taken {
        return Err(Errno::EBUSY);
    }
    let meta = path.metadata();
    let opened = match meta.file_type {
        FileType::BlockDevice => {
            let device = block::device(meta.rdev).ok_or(Errno::ENXIO)?;
            Opened::on(path, device, false)?
        }
        FileType::Regular => Opened::file(path, false)?,
        FileType::Directory => return Err(Errno::EISDIR),
        _ => return Err(Errno::EINVAL),
    };
    let priority = match flags & swap::SWAP_FLAG_PREFER {
        0 => NEXT_PRIORITY.fetch_sub(1, Ordering::Relaxed),
        _ => (flags & swap::SWAP_FLAG_PRIO_MASK) as i32,
    };
    // The place stays free while `CHANGING` is held.
    let index = {
        let table = TABLE.lock();
        (0..MOST_AREAS).find(|&index| table.areas[index].is_none())
    };
    let area = opened.enter(index.ok_or(Errno::EPERM)?, priority, true);
    super::writer::start_over();
    OPENED.fetch_add(1, Ordering::Release);
    log!(
        Info,
        "Epitaph swap: {} pages on {}, priority {priority}",
        area.size().0,
        area.device.name
    );
    super::writer::start();
    Ok(())
}

/// Has all areas take pages, after [`Opened::enter_again`].
pub(super) fn open_all() {
    if TABLE.lock().len == 0 {
        return;
    }
    super::for_each_area(|area| area.set_taking(true));
    super::writer::start_over();
    OPENED.fetch_add(1, Ordering::Release);
    super::writer::start();
}

/// A device or a file that is an area's own, and what that has.
pub(super) struct Opened {
    path: Path,
    is_file: bool,
    device: Arc<BlockDevice>,
    memory: Option<Direct>,
    runs: Vec<(u32, u64)>,
    bad: Vec<u32>,
    pub(super) slots: Slots,
    pub(super) header: u32,
    hold: Hold,
}

impl Opened {
    /// What the last kernel had at `path`, on `device` unless it is a file.
    pub(super) fn again(path: Path, device: Option<Arc<BlockDevice>>) -> Result<Self, Errno> {
        match device {
            Some(device) => Self::on(path, device, true),
            None if path.metadata().file_type == FileType::Regular => Self::file(path, true),
            None => Err(Errno::EINVAL),
        }
    }

    fn on(path: Path, device: Arc<BlockDevice>, is_known: bool) -> Result<Self, Errno> {
        let claim = BlockFile::open(device.clone(), true)?;
        // It has a size for as long as the claim lasts.
        let memory = device.disk.in_memory().and_then(|disk| disk.direct());
        check(&device, memory.is_some(), is_known)?;
        let mut first = page()?;
        device.cache.read(&device, 0, &mut first)?;
        let header = Header::parse(&first, device.bytes() / PAGE_SIZE as u64, false)?;
        let mut runs = Vec::new();
        runs.try_reserve(1).map_err(|_| Errno::ENOMEM)?;
        runs.push((0, 0));
        let hold = Hold::Device {
            _claim: Claim::new(claim),
        };
        let opened = Self::new((path, hold), device, runs, header, &first)?;
        Ok(Self { memory, ..opened })
    }

    fn file(path: Path, is_known: bool) -> Result<Self, Errno> {
        let file = path.swap()?;
        let mut first = page()?;
        let mut header = None;
        let (device, found) = fs::ext4::start_swap(&**path.inode(), &mut first, |first, size| {
            let found = Header::parse(first, size / PAGE_SIZE as u64, true)?;
            Ok(header.insert(found).pages)
        })?;
        check(&device, false, is_known)?;
        let mut header = header.expect("it gave the slots");
        let runs;
        (runs, header.pages) = found.finish()?;
        let hold = Hold::File { _file: file };
        Self::new((path, hold), device, runs, header, &first)
    }

    fn new(
        (path, hold): (Path, Hold),
        device: Arc<BlockDevice>,
        runs: Vec<(u32, u64)>,
        header: Header,
        first: &[u8],
    ) -> Result<Self, Errno> {
        // What the area writes goes past the device's cache, which must not
        // keep anything older.
        device.cache.forget(0..u64::MAX);
        Ok(Self {
            path,
            is_file: matches!(hold, Hold::File { .. }),
            device,
            memory: None,
            runs,
            slots: Slots::new(header.pages, &header.bad).map_err(|_| Errno::ENOMEM)?,
            bad: header.bad,
            header: sum_of(first),
            hold,
        })
    }

    pub(super) fn pieces(&self) -> u32 {
        self.runs.len() as u32
    }

    /// Enters it as the last kernel had it, without the slots that are `lost`.
    /// It takes no page yet.
    pub(super) fn enter_again(
        mut self,
        index: usize,
        priority: i32,
        lost: &[u32],
    ) -> Result<Arc<Area>, Why> {
        if !lost.iter().all(|&slot| self.slots.lose(slot)) {
            return Err(Why::Value("a slot that cannot be lost"));
        }
        // One that is given no priority later comes after all of these.
        NEXT_PRIORITY.fetch_min(priority.min(-1) - 1, Ordering::Relaxed);
        Ok(self.enter(index, priority, false))
    }

    /// Enters it at `index`, which is free, after all of its priority. `taking`
    /// says whether pages may go there, which is only later if the last kernel
    /// had it.
    fn enter(self, index: usize, priority: i32, taking: bool) -> Arc<Area> {
        // It is made before the table's lock is taken, which allocates nothing.
        let area = Arc::new(Area {
            index,
            path: self.path,
            is_file: self.is_file,
            priority,
            device: self.device,
            memory: self.memory,
            worth: Worth::default(),
            runs: self.runs,
            bad: self.bad,
            header: self.header,
            slots: IrqSpinLock::new(self.slots),
            taking: AtomicBool::new(taking),
            is_left: !taking,
            _hold: self.hold,
        });
        let mut table = TABLE.lock();
        table.areas[index] = Some(area.clone());
        let len = table.len;
        let at = table.order[..len]
            .iter()
            .position(|&other| {
                let other = table.areas[usize::from(other)].as_ref();
                other.is_some_and(|other| other.priority < priority)
            })
            .unwrap_or(len);
        table.order.copy_within(at..len, at + 1);
        table.order[at] = index as u8;
        table.len += 1;
        drop(table);
        super::CHANGES.fetch_add(1, Ordering::Relaxed);
        area
    }
}

/// Room for the first page of an area, not on the stack.
fn page() -> Result<Vec<u8>, Errno> {
    let mut page = Vec::new();
    page.try_reserve_exact(HEADER_BYTES)
        .map_err(|_| Errno::ENOMEM)?;
    page.resize(HEADER_BYTES, 0);
    Ok(page)
}

/// What the header in `first` is known by.
fn sum_of(first: &[u8]) -> u32 {
    !checksum::crc32c(!0, first)
}

/// What the header at `sector` of `device` is known by, read from the disk
/// itself.
fn header_on(device: &BlockDevice, sector: u64) -> Result<u32, Errno> {
    let frame = frame::alloc_frame(Purpose::Kernel).ok_or(Errno::ENOMEM)?;
    let mut batch = Batch::new(device);
    let read = batch.read(sector, segment_of(frame));
    let read = read.and_then(|()| batch.submit().wait());
    // SAFETY: the frame is this function's alone, and the read of it is over.
    let first = unsafe { slice::from_raw_parts(frame.to_virt().as_ptr::<u8>(), PAGE_SIZE) };
    let sum = sum_of(first);
    frame::put_frames(frame);
    read.map(|()| sum)
}

/// Fails, with the reason, unless `device` starts with a header that is known
/// by `header`.
pub fn is_left_on(device: &BlockDevice, header: u32) -> Result<(), String> {
    match header_on(device, 0) {
        Ok(own) if own == header => Ok(()),
        Ok(_) => Err("the disk has no such swap area".into()),
        Err(why) => Err(format!("the disk cannot be read: {why:?}")),
    }
}

/// `EPERM` for a device that takes no writes, and `EINVAL` for one whose
/// blocks are larger than a page, or for one that is a loop device or made
/// of one, whether the area is the device or a file on it: the driver of a
/// loop device reads and writes a file through pages it allocates, which
/// memory that runs short cannot wait for. A disk in memory is one if it is the
/// area itself, which `is_memory` says, as the area knows then what a page takes
/// there and may keep it. `BLKROSET` does not stop one that is on, and so
/// `is_known`.
fn check(device: &BlockDevice, is_memory: bool, is_known: bool) -> Result<(), Errno> {
    let takes_writes = match is_known {
        true => device.takes_writes(),
        false => !device.read_only(),
    };
    if !takes_writes {
        return Err(Errno::EPERM);
    }
    device.disk.visit(&mut |disk| {
        let is_other = disk.in_memory().is_some() && !is_memory;
        match disk.loop_device().is_some() || is_other {
            true => Err(Errno::EINVAL),
            false => Ok(()),
        }
    })?;
    if u64::from(device.disk.logical()) > PAGE_SIZE as u64 {
        return Err(Errno::EINVAL);
    }
    Ok(())
}

/// Whether `path` names what `area` has: the same device or file.
fn same(area: &Area, path: &Path) -> bool {
    let meta = path.metadata();
    match meta.file_type {
        FileType::BlockDevice => !area.is_file && area.device.dev == meta.rdev,
        _ => area.is_file && Arc::ptr_eq(area.path.inode(), path.inode()),
    }
}

/// `swapoff`: brings every page of the area at `path` back into memory and
/// takes the area away. `ENOMEM` if memory cannot hold them, or someone
/// else needs what they take of it, and the area stays.
pub fn swapoff(path: Path) -> Result<(), Errno> {
    let _changing = CHANGING.lock();
    let mut found = None;
    super::for_each_area(|area| {
        if same(area, &path) {
            found = Some(area.clone());
        }
    });
    let area = found.ok_or(Errno::EINVAL)?;
    area.set_taking(false);
    LEAVING.store(EMPTYING, Ordering::Release);
    let emptied = empty(&area);
    if emptied.is_err() {
        area.set_taking(true);
        super::writer::start_over();
        OPENED.fetch_add(1, Ordering::Release);
    }
    LEAVING.store(IDLE, Ordering::Release);
    emptied?;
    let mut table = TABLE.lock();
    table.areas[area.index] = None;
    let len = table.len;
    if let Some(at) = table.order[..len]
        .iter()
        .position(|&index| usize::from(index) == area.index)
    {
        table.order.copy_within(at + 1..len, at);
        table.len -= 1;
    }
    drop(table);
    // Whoever found the area before it left the table, such as a write of
    // pages to it, lets go of it soon. Its device is free for another
    // `swapon` once `swapoff` returns, as on Linux.
    while Arc::strong_count(&area) > 1 {
        sched::sleep(UNREACHED_WAIT);
    }
    super::CHANGES.fetch_add(1, Ordering::Relaxed);
    if area.priority < 0 && area.priority == NEXT_PRIORITY.load(Ordering::Relaxed) + 1 {
        let _ = NEXT_PRIORITY.compare_exchange(
            area.priority - 1,
            area.priority,
            Ordering::Relaxed,
            Ordering::Relaxed,
        );
    }
    Ok(())
}

/// How many slots are read at a time while an area empties.
const READ_AT_ONCE: usize = 64;
/// The slots one look at an area goes through with its lock held, while
/// it empties.
const LOOK_AT: u32 = 4096;
/// How long `swapoff` waits when a walk of every address space mapped no
/// page back, for those that are made or taken down meanwhile.
const UNREACHED_WAIT: Duration = Duration::from_millis(1);
/// The rounds in a row that map no page back before `swapoff` says what
/// it still waits for, about ten seconds of them.
const UNREACHED_ROUNDS: u32 = 10_000;

/// Brings every page of `area`, which takes no more, back into the address
/// spaces that have it, and takes them out of the swap cache. Every address
/// space is reachable, so it ends once the pages that address spaces that
/// are made or taken down meanwhile name are done with.
fn empty(area: &Area) -> Result<(), Errno> {
    let mut idle = 0u32;
    loop {
        let task = sched::current();
        if task
            .user()
            .is_some_and(|thread| process::signal::is_ending(thread.process()))
        {
            return Err(Errno::EINTR);
        }
        read_all(area)?;
        let mut mapped = 0;
        process::for_each_mm(|mm| mapped += mm.with(|space| space.unuse(area.index)));
        let named = area.slots.lock().named();
        if named == 0 {
            break;
        }
        // An entry that a fork copies meanwhile comes the next time.
        match mapped {
            0 => {
                // No address space names what is left: say so once, as
                // something has kept a slot that it should have freed.
                idle += 1;
                if idle == UNREACHED_ROUNDS {
                    crate::log!(
                        Warning,
                        "swapoff: {named} slots of swap area {} named by no address space",
                        area.index
                    );
                }
                sched::sleep(UNREACHED_WAIT)
            }
            _ => {
                idle = 0;
                sched::reschedule_if_needed()
            }
        }
    }
    // What is left are frames that only mappings have now, and the slots of
    // writes that an older list of pages still makes.
    let len = area.slots.lock().len();
    let mut from = 0;
    while from < len {
        let end = from.saturating_add(LOOK_AT).min(len);
        let mut gone = [const { None }; READ_AT_ONCE];
        let mut count = 0;
        let mut busy = None;
        {
            let mut slots = area.slots.lock();
            let mut wanted = [0u32; READ_AT_ONCE];
            let mut found = 0;
            for (slot, state) in slots.in_use(from..end) {
                if state.is_busy() {
                    busy = Some(slot);
                    break;
                }
                if found == wanted.len() {
                    break;
                }
                wanted[found] = slot;
                found += 1;
            }
            for &slot in &wanted[..found] {
                let frame = slots.get(slot).frame().map(frame_of);
                let owner = slots.forget(slot);
                if let Some(frame) = frame {
                    uncache(frame);
                }
                gone[count] = Some(area.gone(slot, owner, frame));
                count += 1;
            }
            from = match (busy, found) {
                (Some(slot), _) => slot,
                (None, READ_AT_ONCE) => wanted[found - 1] + 1,
                (None, _) => end,
            };
        }
        Gone::finish_all(&mut gone);
        if let Some(slot) = busy {
            let idle = || (!area.slots.lock().get(slot).is_busy()).then_some(());
            IO.wait_until(idle);
        }
        sched::reschedule_if_needed();
    }
    Ok(())
}

/// A frame for a page that `swapoff` reads back, from memory that the
/// machine has to spare, or that files or other areas give back for it.
/// `None` once nothing more goes: `swapoff` then fails rather than end a
/// process for its pages.
fn frame_to_read_into() -> Option<PhysAddr> {
    const AT_ONCE: u64 = 64;
    while frame::shortage() > 0 {
        let taken = memory::in_depth(None, Reclaimer::Direct, |choice| {
            let files = memory::reclaim_files(choice, AT_ONCE);
            if files > 0 {
                return files;
            }
            match super::reclaim(choice, AT_ONCE) {
                0 => fs::caches::drop_all_unused(choice, AT_ONCE as usize) as u64,
                some => some,
            }
        });
        if taken == 0 {
            return None;
        }
    }
    frame::alloc_frame(Purpose::Program)
}

/// Reads every page of `area` that is named and not in memory into the
/// swap cache. `ENOMEM` once the machine has no memory left for them, or for
/// someone else.
fn read_all(area: &Area) -> Result<(), Errno> {
    let len = area.slots.lock().len();
    let mut from = 0;
    while from < len {
        if LEAVING.load(Ordering::Acquire) == STOPPING {
            return Err(Errno::ENOMEM);
        }
        let mut wanted = [0u32; READ_AT_ONCE];
        let mut count = 0;
        {
            let end = from.saturating_add(LOOK_AT).min(len);
            let slots = area.slots.lock();
            let absent = slots.in_use(from..end).filter(|(_, state)| {
                state.count() > 0 && state.frame().is_none() && !state.is_busy()
            });
            for (slot, _) in absent.take(READ_AT_ONCE) {
                wanted[count] = slot;
                count += 1;
            }
            from = match count {
                READ_AT_ONCE => wanted[count - 1] + 1,
                _ => end,
            };
        }
        if count == 0 {
            continue;
        }
        let mut frames = [PhysAddr::new(0); READ_AT_ONCE];
        for frame in &mut frames[..count] {
            *frame = match frame_to_read_into() {
                Some(frame) => frame,
                None => {
                    let taken = &frames[..count];
                    taken
                        .iter()
                        .filter(|f| f.as_u64() != 0)
                        .for_each(|&f| frame::put_frames(f));
                    return Err(Errno::ENOMEM);
                }
            };
        }
        let mut reading = [(0u32, PhysAddr::new(0)); READ_AT_ONCE];
        let mut taken = 0;
        {
            let mut slots = area.slots.lock();
            for &slot in &wanted[..count] {
                let state = slots.get(slot);
                if state.count() == 0 || state.frame().is_some() || state.is_busy() {
                    continue;
                }
                let frame = frames[taken];
                slots.start_read(slot, frame.pfn() as u32);
                let note = swap::Entry::new(area.index, slot).note();
                frame::page_info(frame).set_swap_note(note);
                crate::cgroup::memory::charge_back(frame, slots.owner(slot));
                reading[taken] = (slot, frame);
                taken += 1;
            }
        }
        frames[taken..count]
            .iter()
            .for_each(|&f| frame::put_frames(f));
        CACHED.fetch_add(taken as u64, Ordering::Relaxed);
        let ok = area.read(reading[..taken].iter().copied());
        let mut gone = [const { None }; READ_AT_ONCE];
        {
            let mut slots = area.slots.lock();
            for (at, &(slot, frame)) in reading[..taken].iter().enumerate() {
                let (failed, owner) = slots.end_read(slot, ok);
                if failed.is_some() {
                    uncache(frame);
                }
                let mut left = area.gone(slot, owner, failed.map(|_| frame));
                if let Some(memory) = area.memory.as_ref().filter(|_| ok) {
                    // Memory would have all pages twice before the first is back
                    // in its address space.
                    slots.is_only_in_frame(slot);
                    left.kept = memory.forget(slot);
                }
                gone[at] = Some(left);
            }
        }
        Gone::finish_all(&mut gone);
        IO.wake_all();
        if !ok {
            log!(Error, "Epitaph swap: {} failed a read", area.device.name);
            return Err(Errno::EIO);
        }
        super::PAGES_IN.fetch_add(taken as u64, Ordering::Relaxed);
        sched::reschedule_if_needed();
    }
    Ok(())
}
