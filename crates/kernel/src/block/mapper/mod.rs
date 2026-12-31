//! Disks made of other disks: the device mapper.
//!
//! A program gives each a [`Table`] whose lines say which target serves which
//! sectors. `linear` passes requests on to a range of a device, `crypt` does
//! so with AES-XTS in between, `flakey` does so but when it is to fail them,
//! `log-writes` also logs writes to another device, `zero` and `error` need
//! none. The programs talk to
//! `/dev/mapper/control` ([`control`]).
//!
//! A request goes to the disks below on the CPU that submits it, without a
//! queue in between, and ends where the last of those disks' requests does,
//! which may be an interrupt handler. A suspended disk keeps what is sent to
//! it until it is resumed, and only then does its table change, so a request
//! in flight has one table from its start to its end.

mod control;
mod crypt;
mod log_writes;
mod pool;
pub(crate) mod record;
mod table;
pub mod workers;

use alloc::{
    collections::BTreeMap,
    format,
    string::String,
    sync::Arc,
    vec::{self, Vec},
};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

use abi::Errno;
use uevent::Action;
use vfs::Dev;

pub use control::Control;
use table::{Table, Work};

use super::{
    loop_device::ATTACH, stack, stats::Ticket, Backend, Batch, BlockDevice, Disk, Features, Limits,
    Media, Request, SECTOR_SIZE,
};
use crate::{
    device::{self, Device, What},
    log,
    process::signal::{self, Restart},
    sched::{self, WaitQueue},
    sync::{IrqSpinLock, Mutex},
};

/// The device that programs set disks up through.
pub const CONTROL: Dev = Dev::new(10, 236);
/// The major number of the disks, the second dynamic one.
pub const MAJOR: u32 = 253;
const MINORS: u32 = 1 << 20;
/// The largest request: 1 MiB, which a page each can hold.
const MAX_SECTORS: u64 = 2048;
const MAX_SEGMENTS: usize = 256;
const MAX_DISCARD: u64 = 1 << 22;

/// The names of a disk, which only the registry has.
struct Slot {
    disk: Arc<Mapped>,
    name: String,
    uuid: String,
}

/// Every disk by its minor number. Held for no longer than a look or a
/// change takes, with nothing locked inside.
static DISKS: Mutex<BTreeMap<u32, Slot>> = Mutex::new(BTreeMap::new());

/// One disk of the device mapper.
pub struct Mapped {
    minor: u32,
    media: Media,
    flow: IrqSpinLock<Flow>,
    /// Requests that were sent on and have yet to end.
    inflight: AtomicUsize,
    /// Where a suspend waits for the last of them.
    idle: WaitQueue,
    setup: Mutex<Setup>,
    /// Counts what programs may wait for with `DM_DEV_WAIT`.
    events: AtomicU32,
    event: WaitQueue,
    /// Whether the last close removes the disk.
    remove_on_close: AtomicBool,
}

/// Where requests go.
#[derive(Default)]
struct Flow {
    table: Option<Arc<Table>>,
    /// The table that the next resume puts in place.
    next: Option<Arc<Table>>,
    suspended: bool,
    waiting: Vec<Request>,
}

/// What only programs that set the disk up change, one at a time.
#[derive(Default)]
struct Setup {
    /// The device, from the first table on.
    entry: Option<Arc<Device>>,
    removed: bool,
}

impl Setup {
    fn block(&self) -> Option<&Arc<BlockDevice>> {
        match &self.entry.as_ref()?.what {
            What::Block(block) => Some(block),
            _ => None,
        }
    }
}

/// Counts requests in flight, one for each time that some are sent on.
struct Count(Arc<Mapped>);

impl Drop for Count {
    fn drop(&mut self) {
        if self.0.inflight.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.0.idle.wake_all();
        }
    }
}

/// What requests in flight hold.
struct Flight {
    // Dropped in this order: once nothing is counted, the table is the
    // disk's alone, so its devices are closed and its keys wiped by whoever
    // takes it from there and never in an interrupt handler.
    table: Arc<Table>,
    _count: Count,
}

/// One request in flight. It ends once all that was made of it did.
struct Parent {
    left: AtomicUsize,
    failed: AtomicBool,
    work: Work,
    done: Ticket,
    _flight: Arc<Flight>,
}

/// Requests on their way to the devices below.
struct Sending {
    requests: vec::IntoIter<Request>,
    flight: Arc<Flight>,
    /// The request that is being made into others, and how many of its steps
    /// are done.
    parent: Option<Arc<Parent>>,
    done: u64,
}

impl Sending {
    /// The next requests to a device below, which the caller sends.
    #[inline(never)]
    fn next(&mut self) -> Option<Batch<'_>> {
        loop {
            let parent = match self.parent.take() {
                Some(parent) => parent,
                None => {
                    self.done = 0;
                    Parent::new(self.requests.next()?, &self.flight)
                }
            };
            if self.done >= self.flight.table.steps(&parent.work) {
                parent.end(true);
                continue;
            }
            let parent = self.parent.insert(parent);
            let payer = parent.done.payer;
            if let Some(batch) = self.flight.table.step(&mut self.done, parent) {
                return Some(batch.paid_by(payer));
            }
        }
    }
}

impl Parent {
    /// `request`, which the caller ends once, after it has made all of it.
    #[inline(never)]
    fn new(request: Request, flight: &Arc<Flight>) -> Arc<Parent> {
        let (work, done) = request.split();
        Arc::new(Parent {
            left: AtomicUsize::new(1),
            failed: AtomicBool::new(false),
            work,
            done,
            _flight: flight.clone(),
        })
    }

    /// Has the request wait for one more [`Parent::end`].
    fn expect(&self) {
        self.left.fetch_add(1, Ordering::Relaxed);
    }

    /// Has the request end with an error, whatever comes of the rest of it.
    fn fail(&self) {
        self.failed.store(true, Ordering::Relaxed);
    }

    fn has_failed(&self) -> bool {
        self.failed.load(Ordering::Relaxed)
    }

    fn end(&self, ok: bool) {
        if !ok {
            self.fail();
        }
        if self.left.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.done.complete(!self.has_failed());
        }
    }
}

impl Mapped {
    fn new(minor: u32) -> Arc<Mapped> {
        let media = Media::empty();
        media.replace(0, SECTOR_SIZE as u32, false);
        Mapped::with(minor, media)
    }

    fn with(minor: u32, media: Media) -> Arc<Mapped> {
        Arc::new(Mapped {
            minor,
            media,
            flow: Default::default(),
            inflight: AtomicUsize::new(0),
            idle: WaitQueue::new(),
            setup: Default::default(),
            events: AtomicU32::new(0),
            event: WaitQueue::new(),
            remove_on_close: AtomicBool::new(false),
        })
    }

    pub(super) fn media(&self) -> &Media {
        &self.media
    }

    pub(super) fn features(&self) -> Features {
        let flow = self.flow.lock();
        flow.table
            .as_ref()
            .map_or(Features::default(), |table| table.features)
    }

    /// The devices of its table and of the one that is to follow.
    pub(super) fn below(&self) -> Vec<Arc<BlockDevice>> {
        let tables = [self.table(), self.next()];
        let lowers = tables.iter().flatten().flat_map(|table| table.lowers());
        lowers.cloned().collect()
    }

    /// The devices that the disk is made of now, for sysfs.
    pub fn slaves(&self) -> Vec<Arc<BlockDevice>> {
        let table = self.table();
        table
            .iter()
            .flat_map(|table| table.lowers())
            .cloned()
            .collect()
    }

    /// The device that has all of the disk's sectors, or one of them if these
    /// are parts of the same disk. `None` if several disks have them.
    pub(super) fn only_below(&self) -> Option<Arc<BlockDevice>> {
        let table = self.table()?;
        let (first, others) = table.parts.split_first()?;
        let mut others = others.iter();
        let is_only = others.all(|other| Arc::ptr_eq(&other.disk, &first.disk));
        is_only.then(|| first.clone())
    }

    /// Its name and UUID; empty for what it does not have.
    pub fn names(&self) -> (String, String) {
        let disks = DISKS.lock();
        let slot = disks.get(&self.minor);
        slot.map_or_else(Default::default, |slot| {
            (slot.name.clone(), slot.uuid.clone())
        })
    }

    pub fn is_suspended(&self) -> bool {
        self.flow.lock().suspended
    }

    fn table(&self) -> Option<Arc<Table>> {
        self.flow.lock().table.clone()
    }

    fn next(&self) -> Option<Arc<Table>> {
        self.flow.lock().next.clone()
    }

    /// Sends `requests` on, or keeps them while the disk is suspended.
    ///
    /// Sending a batch may come back here for the disk below. So this only
    /// calls what makes the next batch, which is off the stack by then.
    pub(super) fn submit(self: &Arc<Self>, requests: Vec<Request>) {
        let Some(mut sending) = self.begin(requests) else {
            return;
        };
        while let Some(batch) = &mut sending.next() {
            batch.send(None);
        }
    }

    /// Counts `requests` as in flight, unless the disk keeps them for later or
    /// has no table to serve them with.
    #[inline(never)]
    fn begin(self: &Arc<Self>, requests: Vec<Request>) -> Option<Sending> {
        let table = {
            let mut flow = self.flow.lock();
            if flow.suspended {
                flow.waiting.extend(requests);
                return None;
            }
            if flow.table.is_some() {
                self.inflight.fetch_add(1, Ordering::Relaxed);
            }
            flow.table.clone()
        };
        let Some(table) = table else {
            fail(requests);
            return None;
        };
        let flight = Arc::new(Flight {
            table,
            _count: Count(self.clone()),
        });
        Some(Sending {
            requests: requests.into_iter(),
            flight,
            parent: None,
            done: 0,
        })
    }

    /// Keeps requests back from here on and waits for those in flight. A
    /// signal ends the wait if `interruptible`, and then nothing changed.
    fn suspend(self: &Arc<Self>, interruptible: bool) -> Result<(), Errno> {
        self.flow.lock().suspended = true;
        let idle = || (self.inflight.load(Ordering::Acquire) == 0).then_some(());
        if !interruptible {
            self.idle.wait_until(idle);
            return Ok(());
        }
        // To make room in memory may take a write to this very disk.
        let waited = signal::wait_holding(&self.idle, None, Restart::Sys, idle);
        waited.map(|_| ()).inspect_err(|_| self.release())
    }

    /// Lets requests through again, those that waited first.
    fn release(self: &Arc<Self>) {
        let waiting = {
            let mut flow = self.flow.lock();
            flow.suspended = false;
            core::mem::take(&mut flow.waiting)
        };
        if !waiting.is_empty() {
            self.submit(waiting);
        }
    }

    /// See [`forget`].
    fn forget(&self) -> Result<(), &'static str> {
        let tables = [self.table(), self.next()];
        tables
            .iter()
            .flatten()
            .try_for_each(|table| table.forget())?;
        // The devices below may have no room for those that wait for a resume,
        // as they take no more.
        let waiting = core::mem::take(&mut self.flow.lock().waiting);
        fail(waiting);
        Ok(())
    }

    /// Puts the next table in place, if there is one, and lets requests
    /// through. Tells programs with the keys `first`, and reports whether
    /// it did. `EINVAL` without any table, `EAGAIN` while a key is missing.
    fn resume(self: &Arc<Self>, setup: &mut Setup, first: &[String]) -> Result<bool, Errno> {
        if self.next().is_some() {
            if !self.is_suspended() {
                self.suspend(true)?;
            }
            self.replace(setup);
        }
        if !self.is_suspended() {
            return Ok(false);
        }
        let table = self.table().ok_or(Errno::EINVAL)?;
        if !table.has_keys() {
            return Err(Errno::EAGAIN);
        }
        drop(table);
        self.release();
        let Some(entry) = &setup.entry else {
            return Ok(false);
        };
        if let Some(block) = setup.block() {
            super::refresh_links(block);
        }
        Ok(entry.announce(Action::Change, first).is_ok())
    }

    /// Has `table` follow the one that is there. `EINVAL` if the disk would
    /// be made of itself, `EMLINK` if too many were on top of each other.
    fn load(self: &Arc<Self>, table: Table) -> Result<(), Errno> {
        // Nobody else may make a circle of disks out of this meanwhile.
        let _attach = ATTACH.lock();
        for lower in table.lowers() {
            lower.disk.visit(&mut |below| match below.mapped() {
                Some(below) if Arc::ptr_eq(below, self) => Err(Errno::EINVAL),
                _ => Ok(()),
            })?;
        }
        // The table that is there may stay if this one is cleared.
        let mut below = self.slaves();
        below.extend_from_slice(table.lowers());
        stack::check(Arc::as_ptr(self).addr(), &below)?;
        let mut setup = self.setup.lock();
        if setup.removed {
            return Err(Errno::ENXIO);
        }
        let old = self.flow.lock().next.replace(Arc::new(table));
        self.publish(&mut setup);
        drop(setup);
        drop(old);
        Ok(())
    }

    /// Hands `words` to the target of `sector`: `EINVAL` if the disk is not
    /// suspended and requests may use what they change.
    fn message(&self, sector: u64, words: &str) -> Result<(), Errno> {
        let _setup = self.setup.lock();
        let table = self.table().ok_or(Errno::ENXIO)?;
        table.message(sector, words, self.is_suspended())
    }

    /// Puts the next table of the suspended disk in place, and the old one
    /// goes.
    fn replace(&self, setup: &Setup) {
        let old_sectors = self.media.sectors.load(Ordering::Acquire);
        let old = {
            let mut flow = self.flow.lock();
            let Some(next) = flow.next.take() else {
                return;
            };
            self.media.block.store(next.logical, Ordering::Release);
            self.media.physical.store(next.physical, Ordering::Release);
            self.media
                .read_only
                .store(next.read_only, Ordering::Release);
            self.media
                .discard_granularity
                .store(next.discard_granularity, Ordering::Release);
            self.media.sectors.store(next.sectors(), Ordering::Release);
            flow.table.replace(next)
        };
        if let Some(block) = setup.block() {
            // The new table may have other data. A page that someone holds
            // stays, as on Linux.
            if old.is_some() || old_sectors != 0 {
                block.cache.drop_unused();
            }
        }
        drop(old);
    }

    /// Shows the disk to programs, which its first table does.
    fn publish(self: &Arc<Self>, setup: &mut Setup) {
        if setup.entry.is_some() {
            return;
        }
        let disk = Disk {
            name: format!("dm-{}", self.minor),
            sectors: 0,
            sector_size: SECTOR_SIZE as u32,
            physical_sector_size: SECTOR_SIZE as u32,
            driver: Backend::Mapped(self.clone()),
            limits: Limits {
                max_segments: MAX_SEGMENTS,
                max_segment_bytes: u32::MAX,
                max_sectors: MAX_SECTORS,
                whole_pages: false,
                max_discard_sectors: MAX_DISCARD,
                // Its table says.
                discard_granularity: 0,
                max_write_zeroes_sectors: 0,
            },
            features: Features::default(),
            stats: Default::default(),
            sequence: 0,
            index: None,
            origin: None,
            users: Default::default(),
            ahead: Default::default(),
            wwid: None,
            namespace: None,
        };
        let whole = super::whole_disk(disk, Dev::new(MAJOR, self.minor));
        setup.entry = Some(super::publish(None, whole));
    }

    /// How many have the disk open.
    fn users(setup: &Setup) -> usize {
        setup
            .block()
            .map_or(0, |block| block.disk.users.lock().count)
    }

    /// Takes the disk away, with the keys `first` in the event, and reports
    /// whether that was sent. `EBUSY` while someone has it open, `ENXIO` if
    /// it is gone. With `only_marked`, it stays unless its removal waits for
    /// the last close.
    fn remove(self: &Arc<Self>, first: &[String], only_marked: bool) -> Result<bool, Errno> {
        let mut setup = self.setup.lock();
        if setup.removed || only_marked && !self.remove_on_close.load(Ordering::Acquire) {
            return Err(Errno::ENXIO);
        }
        let mut told = false;
        if let (Some(entry), Some(block)) = (&setup.entry, setup.block()) {
            // Whoever opens it takes this lock and sees that it went.
            let users = block.disk.users.lock();
            if users.count != 0 {
                return Err(Errno::EBUSY);
            }
            told = super::withdraw_with(entry, first).is_ok();
            block.cache.invalidate();
        }
        setup.removed = true;
        drop(setup);
        DISKS.lock().remove(&self.minor);
        // Nobody has it open, so nothing new comes.
        let _ = self.suspend(false);
        let left = core::mem::take(&mut *self.flow.lock());
        fail(left.waiting);
        drop((left.table, left.next));
        self.happened();
        Ok(told)
    }

    /// Has the last close remove the disk, which someone had open, and removes
    /// it here if that close came before it could know. Fails as
    /// [`Mapped::remove`] does while the disk stays.
    fn remove_once_closed(self: &Arc<Self>) -> Result<bool, Errno> {
        self.remove_on_close.store(true, Ordering::Release);
        self.remove(&[], true)
    }

    /// Removes the disk once its last user is gone, if that was asked for.
    /// The caller has the disk's opens locked.
    pub(super) fn last_close(self: &Arc<Self>) {
        if !self.remove_on_close.load(Ordering::Acquire) {
            return;
        }
        let disk = self.clone();
        let removal = move || {
            // Someone who opened it meanwhile closes it again.
            let _ = disk.remove(&[], true);
        };
        if sched::spawn("dm-remove", removal).is_err() {
            log!(
                Warning,
                "Epitaph disk dm-{}: no thread to remove it",
                self.minor
            );
        }
    }

    /// Counts an event and wakes those who wait for one.
    fn happened(&self) {
        self.events.fetch_add(1, Ordering::AcqRel);
        self.event.wake_all();
    }
}

/// Wipes the keys of all disks, at the end of the kernel. A request that needs
/// one from here on ends with an error, so nothing is written that is not
/// encrypted with it, and so does one that waits at a suspended disk. Fails if
/// a key stays in use.
pub fn forget() -> Result<(), &'static str> {
    let disks: Vec<Arc<Mapped>> = {
        let disks = DISKS.lock();
        disks.values().map(|slot| slot.disk.clone()).collect()
    };
    disks.iter().try_for_each(|disk| disk.forget())
}

/// Ends requests that nothing is there for, such as a table.
fn fail(requests: Vec<Request>) {
    for request in requests {
        request.done.complete(false);
    }
}

/// The devices that `device` is a part of, for sysfs.
pub fn holders(device: &BlockDevice) -> Vec<Arc<BlockDevice>> {
    let of_mapper = |entry: &Arc<Device>| match &entry.what {
        What::Block(block) if block.disk.mapped().is_some() => Some(block.clone()),
        _ => None,
    };
    let mut holders: Vec<_> = device::all().iter().filter_map(of_mapper).collect();
    holders.retain(|holder| {
        let slaves = holder.disk.mapped().map(|disk| disk.slaves());
        slaves.is_some_and(|slaves| slaves.iter().any(|slave| slave.dev == device.dev))
    });
    holders
}

/// What the tests in the kernel do without a program and its ioctls.
#[cfg(feature = "ktest")]
impl Mapped {
    /// A disk with a table of `lines`: start, sectors, kind and parameters.
    pub fn test_new(
        lines: &[(u64, u64, &str, &str)],
    ) -> Result<(Arc<Mapped>, Arc<BlockDevice>), Errno> {
        let minor = {
            let mut disks = DISKS.lock();
            let minor = (0..MINORS).find(|minor| !disks.contains_key(minor));
            let minor = minor.ok_or(Errno::EBUSY)?;
            let slot = Slot {
                disk: Mapped::new(minor),
                name: format!("test-{minor}"),
                uuid: String::new(),
            };
            disks.insert(minor, slot);
            minor
        };
        let disk = DISKS.lock()[&minor].disk.clone();
        let made = disk.test_load(lines).and_then(|()| disk.test_resume());
        if let Err(err) = made {
            disk.test_remove();
            return Err(err);
        }
        let device = super::device(Dev::new(MAJOR, minor)).ok_or(Errno::ENXIO)?;
        Ok((disk, device))
    }

    pub fn test_load(self: &Arc<Self>, lines: &[(u64, u64, &str, &str)]) -> Result<(), Errno> {
        let lines = lines.iter().map(|&(start, sectors, kind, line)| {
            Ok(::mapper::Table {
                extent: ::mapper::Extent { start, sectors },
                kind,
                line,
            })
        });
        self.load(Table::new(lines, false)?)
    }

    pub fn test_suspend(self: &Arc<Self>) {
        let _ = self.suspend(false);
    }

    pub fn test_resume(self: &Arc<Self>) -> Result<(), Errno> {
        self.resume(&mut self.setup.lock(), &[]).map(|_| ())
    }

    pub fn test_forget(&self) -> Result<(), &'static str> {
        self.forget()
    }

    pub fn test_message(&self, words: &str) -> Result<(), Errno> {
        self.message(0, words)
    }

    /// Removes every disk, those that are open with their last close.
    pub fn test_remove_all() {
        control::remove_all(true);
    }

    /// Whether there is any disk of the device mapper.
    pub fn test_any() -> bool {
        !DISKS.lock().is_empty()
    }

    /// The number of its last event.
    pub fn test_events(&self) -> u32 {
        self.events.load(Ordering::Acquire)
    }

    /// The table as programs see it.
    pub fn test_line(&self) -> String {
        self.test_reply(true)
    }

    /// What its targets say of themselves.
    pub fn test_status(&self) -> String {
        self.test_reply(false)
    }

    fn test_reply(&self, lines: bool) -> String {
        let mut reply = ::mapper::Reply::new(Vec::with_capacity(4096));
        if let Some(table) = self.table() {
            table.write(&mut reply, lines);
        }
        String::from_utf8_lossy(reply.bytes()).into_owned()
    }

    pub fn test_remove(self: &Arc<Self>) {
        let removed = self.remove(&[], false);
        assert!(removed.is_ok(), "a test's disk stays: {removed:?}");
    }
}
