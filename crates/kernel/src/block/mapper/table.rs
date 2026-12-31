//! Which target serves which sectors, and what each does with a request.

use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};
use core::fmt::Write;

use ::mapper::{Extent, Faults, Layout, Linear, Reply, SECTOR};
use abi::{AtFlags, Errno};
use vfs::Dev;

use super::{
    crypt::Crypt,
    log_writes::{Flushing, LogWrites},
    Parent,
};
use crate::{
    block::{self, stats::Ticket, Batch, BlockDevice, BlockFile, Features, Op, Request, Segment},
    sync::Mutex,
    time,
};

/// A device that tables are on. All of them together have it open once, for
/// themselves alone.
struct Held {
    file: BlockFile,
    tables: usize,
}

static HELD: Mutex<BTreeMap<Dev, Held>> = Mutex::new(BTreeMap::new());

/// A target's share in a device.
pub(super) struct Lower(Arc<BlockDevice>);

impl Lower {
    /// The device numbered `dev`. `EBUSY` if anyone but another table has it
    /// for itself.
    fn open(dev: Dev) -> Result<Lower, Errno> {
        let device = block::device(dev).ok_or(Errno::ENODEV)?;
        let mut held = HELD.lock();
        if let Some(held) = held.get_mut(&device.dev) {
            // One that was unplugged keeps its number until it is closed.
            if !Arc::ptr_eq(&held.file.device, &device) {
                return Err(Errno::EBUSY);
            }
            held.tables += 1;
            return Ok(Lower(device));
        }
        let file = BlockFile::open(device.clone(), true)?;
        held.insert(device.dev, Held { file, tables: 1 });
        Ok(Lower(device))
    }
}

impl Drop for Lower {
    fn drop(&mut self) {
        let mut all = HELD.lock();
        let last = all.get_mut(&self.0.dev).is_some_and(|held| {
            held.tables -= 1;
            held.tables == 0
        });
        if last {
            all.remove(&self.0.dev);
        }
    }
}

/// The number that a table gives for a device, as a path or
/// `<major>:<minor>`.
fn number(name: &str) -> Result<Dev, Errno> {
    if let Some((major, minor)) = name.split_once(':') {
        if let (Ok(major), Ok(minor)) = (major.parse(), minor.parse()) {
            return Ok(Dev::new(major, minor));
        }
    }
    let path = crate::syscall::mount::named(abi::AT_FDCWD, name.as_bytes(), AtFlags::empty())?;
    let meta = path.metadata();
    match meta.file_type {
        vfs::FileType::BlockDevice => Ok(meta.rdev),
        _ => Err(Errno::ENOTBLK),
    }
}

/// The sectors of a device from `start` on.
pub(super) struct Part {
    device: Lower,
    start: u64,
}

impl Part {
    /// `sectors` of the device that a table calls `name`, as [`Part::on`] has
    /// them.
    pub(super) fn open(name: &str, start: u64, sectors: u64) -> Result<Part, Errno> {
        Part::on(number(name)?, start, sectors)
    }

    /// `sectors` of the device numbered `dev`. `EINVAL` if it has fewer, or
    /// `start` is inside one of its blocks.
    pub(super) fn on(dev: Dev, start: u64, sectors: u64) -> Result<Part, Errno> {
        let device = Lower::open(dev)?;
        let end = start.checked_add(sectors).ok_or(Errno::EINVAL)?;
        let block = u64::from(device.0.disk.logical()) / SECTOR;
        if end > device.0.sectors() || !start.is_multiple_of(block) {
            return Err(Errno::EINVAL);
        }
        Ok(Part { device, start })
    }

    pub(super) fn device(&self) -> &Arc<BlockDevice> {
        &self.device.0
    }

    /// Requests that read into or write from `segments` at the part's sector
    /// `at`, and do `then` with whether they went well, where they end or
    /// where they are dropped.
    pub(super) fn transfer(
        &self,
        op: Op,
        at: u64,
        segments: impl Iterator<Item = Segment>,
        fua: bool,
        then: impl FnOnce(bool) + Send + 'static,
    ) -> Option<Batch<'_>> {
        let device = self.device();
        let mut batch = Batch::below(device);
        batch.completion().then(then);
        if fua && device.disk.features().fua {
            batch = batch.write_through();
        }
        let mut sector = self.start + at;
        for segment in segments {
            batch.raw(op, sector, segment).ok()?;
            sector += u64::from(segment.len) / SECTOR;
        }
        Some(batch)
    }

    /// Requests that discard `sectors` from the part's sector `at` on, and do
    /// `then` as [`Part::transfer`] does.
    pub(super) fn discard(
        &self,
        at: u64,
        sectors: u64,
        then: impl FnOnce(bool) + Send + 'static,
    ) -> Option<Batch<'_>> {
        let device = self.device();
        let most = device.disk.limits.max_discard_sectors.min(1 << 31);
        let block = u64::from(device.disk.logical()) / SECTOR;
        let most = (most / block * block).max(block);
        let mut batch = Batch::below(device);
        batch.completion().then(then);
        let (mut from, end) = (self.start + at, self.start + at + sectors);
        while from < end {
            let len = device.erased_at_once(Op::Discard, from, end, most);
            batch.push(Op::Discard, from, len, None).ok()?;
            from += len;
        }
        Some(batch)
    }

    pub(super) fn start(&self) -> u64 {
        self.start
    }

    fn write(&self, out: &mut Reply) {
        let dev = self.device().dev;
        let _ = write!(out, "{}:{} {}", dev.major, dev.minor, self.start);
    }
}

/// A part whose requests go wrong at times.
pub(super) struct Flakey {
    pub(super) part: Part,
    pub(super) faults: Faults,
    /// When the table was made.
    pub(super) since: time::Instant,
}

impl Flakey {
    fn new(line: &str, sectors: u64) -> Result<Flakey, Errno> {
        let flakey = ::mapper::Flakey::parse(line)?;
        Ok(Flakey {
            part: Part::open(flakey.device, flakey.start, sectors)?,
            faults: flakey.faults,
            since: time::now(),
        })
    }

    /// How a request ends now that the device does not get, or `None` if it
    /// does.
    fn end(&self, op: Op) -> Option<bool> {
        let elapsed = time::now().saturating_duration_since(self.since);
        self.faults.end(elapsed.as_secs(), op == Op::Read)
    }
}

/// What serves some of the sectors.
pub(super) enum Target {
    Linear(Part),
    Flakey(Flakey),
    LogWrites(LogWrites),
    Crypt(Arc<Crypt>),
    /// Reads zeroes and forgets what is written.
    Zero,
    Error,
}

impl Target {
    fn new(kind: &str, line: &str, sectors: u64) -> Result<Target, Errno> {
        Ok(match kind {
            "linear" => {
                let linear = Linear::parse(line)?;
                Target::Linear(Part::open(linear.device, linear.start, sectors)?)
            }
            "flakey" => Target::Flakey(Flakey::new(line, sectors)?),
            "log-writes" => Target::LogWrites(LogWrites::new(line, sectors)?),
            "crypt" => Target::Crypt(Arc::new(Crypt::new(line, sectors)?)),
            "zero" if line.trim().is_empty() => Target::Zero,
            "error" => Target::Error,
            _ => return Err(Errno::EINVAL),
        })
    }

    fn kind(&self) -> &'static str {
        match self {
            Target::Linear(_) => "linear",
            Target::Flakey(_) => "flakey",
            Target::LogWrites(_) => "log-writes",
            Target::Crypt(_) => "crypt",
            Target::Zero => "zero",
            Target::Error => "error",
        }
    }

    /// Where its sectors are.
    pub(super) fn part(&self) -> Option<&Part> {
        match self {
            Target::Linear(part) => Some(part),
            Target::Flakey(flakey) => Some(&flakey.part),
            Target::LogWrites(target) => Some(&target.part),
            Target::Crypt(crypt) => Some(&crypt.part),
            Target::Zero | Target::Error => None,
        }
    }

    /// The device that it has beside that of [`Target::part`].
    fn log(&self) -> Option<&Part> {
        match self {
            Target::LogWrites(target) => Some(&target.log),
            _ => None,
        }
    }

    /// Whether its writes can get lost before a flush, and whether one can be
    /// durable without.
    fn caches(&self) -> (bool, bool) {
        match (self, self.part()) {
            // Each flush and each durable write is to be in the log.
            (Target::LogWrites(_), _) => (true, true),
            (_, Some(part)) => {
                let features = part.device().disk.features();
                (features.flush, features.fua)
            }
            (_, None) => (false, false),
        }
    }

    /// The smallest transfer it takes, in bytes.
    fn logical(&self) -> u32 {
        let below = self
            .part()
            .map_or(SECTOR as u32, |part| part.device().disk.logical());
        match self {
            Target::Crypt(crypt) => below.max(crypt.options.unit),
            _ => below,
        }
    }

    /// The smallest range it can discard, in bytes, 0 if it discards nothing.
    fn discards(&self) -> u32 {
        let below = |part: &Part| match part.device().disk.discard_granularity() {
            0 => 0,
            unit => unit.max(self.logical()),
        };
        match self {
            Target::Linear(part) | Target::Flakey(Flakey { part, .. }) => below(part),
            // Discards are logged even if the device takes none.
            Target::LogWrites(target) => below(&target.part).max(self.logical()),
            Target::Crypt(crypt) if !crypt.options.allow_discards => 0,
            Target::Crypt(crypt) => below(&crypt.part),
            Target::Zero | Target::Error => self.logical(),
        }
    }
}

/// The lines of a disk.
pub(super) struct Table {
    pub(super) layout: Layout<Target>,
    /// Each device of the targets once.
    pub(super) lowers: Vec<Arc<BlockDevice>>,
    /// Those that have the disk's sectors.
    pub(super) parts: Vec<Arc<BlockDevice>>,
    pub(super) features: Features,
    pub(super) read_only: bool,
    pub(super) logical: u32,
    pub(super) physical: u32,
    /// The smallest range the disk can discard, in bytes, 0 if it cannot.
    pub(super) discard_granularity: u32,
}

/// What the targets of a table are on.
pub(super) struct Devices {
    /// Each device once.
    all: Vec<Arc<BlockDevice>>,
    /// Those that have the disk's sectors.
    parts: Vec<Arc<BlockDevice>>,
}

impl Devices {
    pub(super) fn of(layout: &Layout<Target>) -> Self {
        let targets = || layout.iter().map(|(_, target)| target);
        let add = |mut devices: Vec<Arc<BlockDevice>>, part: &Part| {
            if !devices.iter().any(|device| device.dev == part.device().dev) {
                devices.push(part.device().clone());
            }
            devices
        };
        let parts = targets().filter_map(Target::part).fold(Vec::new(), add);
        let logs = targets().filter_map(Target::log);
        let all = logs.fold(parts.clone(), add);
        Self { all, parts }
    }
}

impl Table {
    /// The table of `lines`. Opens its devices: `EACCES` for one that cannot
    /// be written to, unless the table is `read_only`.
    pub(super) fn new<'a>(
        lines: impl Iterator<Item = Result<::mapper::Table<'a>, Errno>>,
        read_only: bool,
    ) -> Result<Table, Errno> {
        let mut layout = Layout::default();
        for line in lines {
            let line = line?;
            layout.check(line.extent)?;
            let target = Target::new(line.kind, line.line, line.extent.sectors)?;
            layout.push(line.extent, target)?;
        }
        if layout.is_empty() {
            return Err(Errno::EINVAL);
        }
        let devices = Devices::of(&layout);
        if !read_only && devices.all.iter().any(|lower| lower.read_only()) {
            return Err(Errno::EACCES);
        }
        Table::of(layout, devices, read_only)
    }

    /// The table of the targets in `layout`, which are on `devices`. `EINVAL`
    /// for one that starts or ends inside a block of its device.
    pub(super) fn of(
        layout: Layout<Target>,
        devices: Devices,
        read_only: bool,
    ) -> Result<Table, Errno> {
        let targets = || layout.iter().map(|(_, target)| target);
        let Devices { all, parts } = devices;
        let logical = targets().map(Target::logical).fold(SECTOR as u32, u32::max);
        let physical = parts
            .iter()
            .map(|lower| lower.disk.physical())
            .fold(logical, u32::max);
        let block = u64::from(logical) / SECTOR;
        if layout
            .iter()
            .any(|(extent, _)| !(extent.start | extent.sectors).is_multiple_of(block))
        {
            return Err(Errno::EINVAL);
        }
        let discard_granularity = match targets().map(Target::discards).min() {
            None | Some(0) => 0,
            _ => targets().map(Target::discards).fold(logical, u32::max),
        };
        let caches = || targets().map(Target::caches).filter(|(flush, _)| *flush);
        let flush = caches().next().is_some();
        let features = Features {
            read_only,
            flush,
            fua: flush && caches().all(|(_, fua)| fua),
            discard: discard_granularity != 0,
            write_zeroes: false,
            rotational: parts.iter().any(|part| part.disk.features().rotational),
        };
        Ok(Table {
            features,
            lowers: all,
            parts,
            layout,
            read_only,
            logical,
            physical,
            discard_granularity,
        })
    }

    pub(super) fn sectors(&self) -> u64 {
        self.layout.sectors()
    }

    pub(super) fn len(&self) -> usize {
        self.layout.len()
    }

    pub(super) fn lowers(&self) -> &[Arc<BlockDevice>] {
        &self.lowers
    }

    fn crypts(&self) -> impl Iterator<Item = &Arc<Crypt>> {
        self.layout.iter().filter_map(|(_, target)| match target {
            Target::Crypt(crypt) => Some(crypt),
            _ => None,
        })
    }

    /// Whether no `crypt` target had its key wiped.
    pub(super) fn has_keys(&self) -> bool {
        self.crypts().all(|crypt| crypt.has_key())
    }

    /// See [`super::forget`].
    pub(super) fn forget(&self) -> Result<(), &'static str> {
        self.crypts().try_for_each(|crypt| crypt.forget())
    }

    /// Hands `words` to the target of `sector`.
    pub(super) fn message(&self, sector: u64, words: &str, suspended: bool) -> Result<(), Errno> {
        match self.layout.find(sector) {
            Some((_, Target::Crypt(crypt))) if suspended => crypt.message(words),
            Some((_, Target::LogWrites(target))) => target.message(words),
            _ => Err(Errno::EINVAL),
        }
    }

    /// Writes the targets to `reply`, with the lines that make them if
    /// `lines`, or else with what they say of themselves.
    pub(super) fn write(&self, reply: &mut Reply, lines: bool) {
        for (extent, target) in self.layout.iter() {
            reply.table(extent, target.kind(), |out| match target {
                Target::Linear(part) if lines => part.write(out),
                Target::Flakey(flakey) if lines => {
                    flakey.part.write(out);
                    let _ = write!(out, " {}", flakey.faults);
                }
                Target::LogWrites(target) if lines => target.write(out),
                Target::LogWrites(target) => target.write_status(out),
                Target::Crypt(crypt) if lines => crypt.write(out),
                _ => {}
            });
        }
    }

    /// The targets whose sectors are on `lower`.
    fn on<'a>(&'a self, lower: &'a BlockDevice) -> impl Iterator<Item = &'a Target> {
        let targets = self.layout.iter().map(|(_, target)| target);
        targets.filter(|target| {
            target
                .part()
                .is_some_and(|part| part.device().dev == lower.dev)
        })
    }

    /// How a flush of `lower` ends now without the device: badly if it does
    /// for one of the targets on it, and well if it does for all of them.
    /// `None` if the device is to be flushed.
    fn flush_end(&self, lower: &BlockDevice) -> Option<bool> {
        let mut ends = self.on(lower).map(|target| match target {
            Target::Flakey(flakey) => flakey.end(Op::Flush),
            _ => None,
        });
        let first = ends.next()?;
        ends.fold(first, |all, end| match (all, end) {
            (Some(false), _) | (_, Some(false)) => Some(false),
            (Some(true), Some(true)) => Some(true),
            _ => None,
        })
    }

    /// How many steps `work` takes: a flush one for each device, everything
    /// else at most one for each sector.
    pub(super) fn steps(&self, work: &Work) -> u64 {
        match work.op {
            Op::Flush => self.parts.len() as u64,
            _ => work.sectors,
        }
    }

    /// What the flush of `parent` asks of `lower`.
    #[inline(never)]
    fn flush_of<'a>(&self, lower: &'a BlockDevice, parent: &Arc<Parent>) -> Option<Batch<'a>> {
        let logs = self.on(lower).filter_map(|target| match target {
            Target::LogWrites(target) => target.flush(),
            _ => None,
        });
        let logs: Vec<Flushing> = logs.collect();
        if !lower.disk.features().flush {
            logs.into_iter().for_each(Flushing::end);
            return None;
        }
        parent.expect();
        if let Some(ok) = self.flush_end(lower) {
            logs.into_iter().for_each(Flushing::end);
            parent.end(ok);
            return None;
        }
        flush(lower, parent, logs)
    }

    /// Makes the next requests to a device below of the request of `parent`,
    /// which waits for them, and moves `done` past the steps they are. The
    /// caller sends them: that may lead to another table, and what it takes
    /// to make them is off the stack by then.
    #[inline(never)]
    pub(super) fn step(&self, done: &mut u64, parent: &Arc<Parent>) -> Option<Batch<'_>> {
        let work = &parent.work;
        if work.op == Op::Flush {
            let lower = &self.parts[*done as usize];
            *done += 1;
            return self.flush_of(lower, parent);
        }
        let at = work.sector + *done;
        parent.expect();
        let Some((extent, target)) = self.layout.find(at) else {
            *done = work.sectors;
            parent.end(false);
            return None;
        };
        let end = (work.sector + work.sectors).min(extent.start + extent.sectors);
        let piece = Extent {
            start: at - extent.start,
            sectors: end - at,
        };
        let memory = Memory {
            segments: &work.segments,
            from: (*done * SECTOR) as usize,
            len: (piece.sectors * SECTOR) as usize,
        };
        let (sectors, batch) = target.step(work, piece, memory, parent);
        *done += sectors;
        batch
    }
}

/// A flush of `lower`, which ends `logs` and `parent` once.
fn flush<'a>(
    lower: &'a BlockDevice,
    parent: &Arc<Parent>,
    logs: Vec<Flushing>,
) -> Option<Batch<'a>> {
    let parent = parent.clone();
    let mut batch = Batch::below(lower);
    batch.completion().then(move |ok| {
        logs.into_iter().for_each(Flushing::end);
        parent.end(ok);
    });
    batch.push(Op::Flush, 0, 0, None).ok()?;
    Some(batch)
}

impl Target {
    /// Serves the sectors `piece` of the target, or the first of them, with
    /// what `memory` has for them, and ends `parent` once. Returns how many
    /// it serves and what is to be sent for them.
    fn step(
        &self,
        work: &Work,
        piece: Extent,
        memory: Memory<'_>,
        parent: &Arc<Parent>,
    ) -> (u64, Option<Batch<'_>>) {
        if let Target::Flakey(flakey) = self {
            if let Some(ok) = flakey.end(work.op) {
                parent.end(ok);
                return (piece.sectors, None);
            }
        }
        let batch = match (self, work.op) {
            (Target::Error, _) | (_, Op::Flush | Op::WriteZeroes) => {
                parent.end(false);
                None
            }
            (Target::Zero, op) => {
                if op == Op::Read {
                    memory.pieces().for_each(|segment| segment.zero());
                }
                parent.end(true);
                None
            }
            (Target::Linear(part) | Target::Flakey(Flakey { part, .. }), Op::Discard) => {
                let parent = parent.clone();
                part.discard(piece.start, piece.sectors, move |ok| parent.end(ok))
            }
            (Target::Crypt(crypt), Op::Discard) => {
                let parent = parent.clone();
                let end = move |ok| parent.end(ok);
                crypt.part.discard(piece.start, piece.sectors, end)
            }
            (Target::Linear(part) | Target::Flakey(Flakey { part, .. }), op) => {
                let parent = parent.clone();
                let end = move |ok| parent.end(ok);
                part.transfer(op, piece.start, memory.pieces(), work.fua, end)
            }
            (Target::LogWrites(target), Op::Discard) => {
                target.discard(piece.start, piece.sectors, parent)
            }
            (Target::LogWrites(target), Op::Write) => {
                return target.write_to(piece.start, memory, work.fua, parent);
            }
            (Target::LogWrites(LogWrites { part, .. }), Op::Read) => {
                let parent = parent.clone();
                let end = move |ok| parent.end(ok);
                part.transfer(Op::Read, piece.start, memory.pieces(), false, end)
            }
            (Target::Crypt(crypt), Op::Read) => crypt.read(piece.start, memory, parent),
            (Target::Crypt(crypt), Op::Write) => {
                return crypt.write_to(piece.start, memory, work.fua, parent);
            }
        };
        (piece.sectors, batch)
    }
}

/// What a request asks for.
pub(super) struct Work {
    op: Op,
    sector: u64,
    sectors: u64,
    segments: Vec<Segment>,
    fua: bool,
}

impl Request {
    /// What it asks for, and what ends it.
    pub(super) fn split(self) -> (Work, Ticket) {
        let work = Work {
            op: self.op,
            sector: self.sector,
            sectors: self.sectors,
            segments: self.segments,
            fua: self.fua,
        };
        (work, self.done)
    }
}

/// `len` bytes of `segments`, those from `from` on.
#[derive(Clone, Copy)]
pub(super) struct Memory<'a> {
    pub(super) segments: &'a [Segment],
    pub(super) from: usize,
    pub(super) len: usize,
}

impl<'a> Memory<'a> {
    pub(super) fn pieces(self) -> impl Iterator<Item = Segment> + 'a {
        let (mut skip, mut left) = (self.from, self.len);
        self.segments.iter().filter_map(move |segment| {
            let len = segment.len as usize;
            let start = skip.min(len);
            skip -= start;
            let len = (len - start).min(left);
            left -= len;
            (len != 0).then(|| Segment {
                phys: segment.phys + start as u64,
                len: len as u32,
            })
        })
    }
}
