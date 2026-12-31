//! Disks in memory. What is written to `/dev/zram0` stays in memory, in as few
//! bytes as it comes to.
//!
//! Somebody who reads `/sys/class/zram-control/hot_add` gets a disk of size 0
//! that way. It has a size, and a [`Store`] for that many pages, once one is
//! written to its `disksize`, and loses both with a write to `reset`.
//!
//! A request is done on the CPU of whoever submits it, as there is nothing to
//! wait for: it is over when [`Zram::submit`] returns.

pub(crate) mod record;
mod store;

use alloc::{
    collections::BTreeMap,
    format,
    string::{String, ToString},
    sync::{Arc, Weak},
    vec::Vec,
};
use core::sync::atomic::{AtomicU64, Ordering};

use abi::Errno;
use spin::Once;
use vfs::Dev;
use zram::Algorithm;

use self::store::Store;
pub use self::store::{Frame, Stock};
use super::{
    Backend, BlockDevice, Disk, Features, Limits, Media, Request, Segment, PAGE_SECTORS,
    SECTOR_SIZE,
};
use crate::{
    device::{Device, What},
    mm::PAGE_SIZE,
    sync::{IrqSpinLock, Mutex},
};

/// The first of those that Linux gives to drivers without one of their own that
/// no other disk here has.
pub const MAJOR: u32 = 252;
const MINORS: u32 = 1 << 20;
/// The largest request, but for one that carries no data.
const MAX_SECTORS: u64 = 2560;
const MAX_SEGMENTS: usize = 128;
const MAX_ERASE: u64 = u32::MAX as u64 / SECTOR_SIZE / PAGE_SECTORS * PAGE_SECTORS;

/// All disks by their numbers.
static DISKS: Mutex<BTreeMap<u32, Arc<Device>>> = Mutex::new(BTreeMap::new());

pub struct Zram {
    pub(super) media: Media,
    /// Weak, as the entry holds the disk itself.
    entry: Once<Weak<Device>>,
    /// How the disk makes pages smaller once it has a size. Held by whoever gives
    /// it one or takes that away.
    setup: Mutex<Algorithm>,
    store: IrqSpinLock<Option<Arc<Store>>>,
    /// The most bytes that what is written may take, or 0 for as many as there
    /// are.
    limit: AtomicU64,
}

/// A disk with a size that somebody has open, for swap, which writes and reads
/// its pages without a request.
pub struct Direct {
    driver: Arc<Zram>,
    store: Arc<Store>,
}

impl Direct {
    /// Writes the page at `from` to `page`, and returns how many more frames
    /// the disk has for that. `ENOMEM` if there is no room for it.
    pub fn write(&self, page: u32, from: Segment, stock: &mut Stock) -> Result<i64, Errno> {
        let limit = self.driver.limit();
        self.store.write_page(page.into(), from, stock, limit)
    }

    /// Reads `page` to the one at `to`.
    pub fn read(&self, page: u32, to: Segment) -> Result<(), Errno> {
        self.store.read_page(page.into(), to)
    }

    /// Has `page` be empty. What this returns is dropped with nothing locked.
    pub fn forget(&self, page: u32) -> Option<Frame> {
        self.store.forget(page.into())
    }

    /// The same for a page that nobody may have written.
    pub fn clean(&self, page: u32) -> Option<Frame> {
        self.store.clean(page.into())
    }
}

fn block(entry: &Device) -> &Arc<BlockDevice> {
    let What::Block(device) = &entry.what else {
        unreachable!("a disk in memory is a block device")
    };
    device
}

/// Adds a disk without a size and returns its number.
pub fn add_new() -> Result<u32, Errno> {
    let mut disks = DISKS.lock();
    let mut numbers = 0..MINORS;
    let number = numbers.find(|number| !disks.contains_key(number));
    let number = number.ok_or(Errno::ENOSPC)?;
    let media = Media::empty();
    media.replace(0, PAGE_SIZE as u32, false);
    add(&mut disks, number, media);
    Ok(number)
}

/// Adds a disk with this number, which no other one has.
fn add(disks: &mut BTreeMap<u32, Arc<Device>>, number: u32, media: Media) -> Arc<Device> {
    let driver = Arc::new(Zram {
        media,
        entry: Once::new(),
        setup: Mutex::new(Algorithm::default()),
        store: IrqSpinLock::new(None),
        limit: AtomicU64::new(0),
    });
    let disk = Disk {
        name: format!("zram{number}"),
        sectors: 0,
        sector_size: PAGE_SIZE as u32,
        physical_sector_size: PAGE_SIZE as u32,
        driver: Backend::Memory(driver.clone()),
        limits: Limits {
            max_segments: MAX_SEGMENTS,
            max_segment_bytes: u32::MAX,
            max_sectors: MAX_SECTORS,
            whole_pages: false,
            max_discard_sectors: MAX_ERASE,
            max_write_zeroes_sectors: MAX_ERASE,
            discard_granularity: PAGE_SIZE as u32,
        },
        features: Features {
            discard: true,
            write_zeroes: true,
            ..Features::default()
        },
        stats: Default::default(),
        sequence: 0,
        index: None,
        origin: None,
        users: Default::default(),
        ahead: Default::default(),
        wwid: None,
        namespace: None,
    };
    let whole = super::whole_disk(disk, Dev::new(MAJOR, number));
    let _users = whole.disk.users.lock();
    let entry = super::publish(None, whole.clone());
    driver.entry.call_once(|| Arc::downgrade(&entry));
    disks.insert(number, entry.clone());
    entry
}

/// Takes the disk with this number away, with what is on it. `EBUSY` while
/// somebody has it open.
pub fn remove(number: u32) -> Result<(), Errno> {
    let mut disks = DISKS.lock();
    let entry = disks.get(&number).ok_or(Errno::ENODEV)?.clone();
    let device = block(&entry);
    let driver = device.disk.in_memory().ok_or(Errno::ENODEV)?;
    let left = {
        let users = device.disk.users.lock();
        if users.count != 0 {
            return Err(Errno::EBUSY);
        }
        super::withdraw(&entry);
        driver.empty()
    };
    disks.remove(&number);
    drop(disks);
    drop(left);
    Ok(())
}

impl Zram {
    fn store(&self) -> Option<Arc<Store>> {
        self.store.lock().clone()
    }

    /// The disk for swap, which has it open. `None` without a size.
    pub fn direct(self: &Arc<Self>) -> Option<Direct> {
        let store = self.store()?;
        let driver = self.clone();
        Some(Direct { driver, store })
    }

    /// Serves `requests`. Not inlined, for the same reason as that of a loop
    /// disk.
    #[inline(never)]
    pub(super) fn submit(&self, requests: Vec<Request>) {
        let store = self.store();
        let limit = self.limit();
        for request in requests {
            let done = store.as_ref().map(|store| store.serve(&request, limit));
            request.done.complete(done == Some(Ok(())));
        }
    }

    /// The most frames for what is written.
    fn limit(&self) -> u64 {
        match self.limit.load(Ordering::Relaxed) {
            0 => u64::MAX,
            bytes => bytes / PAGE_SIZE as u64,
        }
    }

    /// `disksize`.
    pub fn size(&self) -> u64 {
        self.media.sectors.load(Ordering::Acquire) * SECTOR_SIZE
    }

    /// Gives the disk a size, which has to be set back before it can have
    /// another one.
    pub fn set_size(&self, bytes: u64) -> Result<(), Errno> {
        if bytes == 0 {
            return Err(Errno::EINVAL);
        }
        let algorithm = self.setup.lock();
        if self.is_set_up() {
            return Err(Errno::EBUSY);
        }
        let pages = bytes.div_ceil(PAGE_SIZE as u64);
        let store = Arc::new(Store::new(pages, *algorithm)?);
        *self.store.lock() = Some(store);
        self.media
            .set(pages * PAGE_SECTORS, PAGE_SIZE as u32, false);
        Ok(())
    }

    /// `initstate`: whether the disk has a size.
    pub fn is_set_up(&self) -> bool {
        self.store.lock().is_some()
    }

    /// Takes the size, the limit, the algorithm and all that is on the disk away.
    /// Nobody has it open, nor opens it meanwhile. What this returns takes a while to drop.
    fn empty(&self) -> Option<Arc<Store>> {
        let mut algorithm = self.setup.lock();
        *algorithm = Algorithm::default();
        self.media.set(0, PAGE_SIZE as u32, false);
        self.limit.store(0, Ordering::Relaxed);
        self.store.lock().take()
    }

    /// `reset`.
    pub fn reset(&self) -> Result<(), Errno> {
        let entry = self.entry.get().and_then(Weak::upgrade);
        let entry = entry.ok_or(Errno::ENODEV)?;
        let left = {
            let users = block(&entry).disk.users.lock();
            if users.count != 0 {
                return Err(Errno::EBUSY);
            }
            self.empty()
        };
        drop(left);
        Ok(())
    }

    /// `mem_limit`, in bytes, which counts for what is written from here on.
    pub fn set_limit(&self, bytes: u64) {
        let whole = bytes.checked_next_multiple_of(PAGE_SIZE as u64);
        self.limit.store(whole.unwrap_or(0), Ordering::Relaxed);
    }

    /// `comp_algorithm`: the ways to make a page smaller, with the disk's own in
    /// brackets.
    pub fn algorithms(&self) -> String {
        let own = *self.setup.lock();
        let mut names = String::new();
        for algorithm in Algorithm::ALL {
            let name = algorithm.name();
            names += &match algorithm == own {
                true => format!("[{name}] "),
                false => format!("{name} "),
            };
        }
        names + "\n"
    }

    /// Fails with `ENOMEM` if there is no memory for what each CPU needs for it, so
    /// that nobody lacks that who writes.
    pub fn set_algorithm(&self, name: &str) -> Result<(), Errno> {
        /// The length of a name that no way has, for Linux.
        const TOO_LONG: usize = 128;
        if name.len() >= TOO_LONG {
            return Err(Errno::E2BIG);
        }
        let name = name.strip_suffix('\n').unwrap_or(name);
        let chosen = Algorithm::from_name(name.as_bytes()).ok_or(Errno::EINVAL)?;
        let mut algorithm = self.setup.lock();
        if self.is_set_up() {
            return Err(Errno::EBUSY);
        }
        if chosen != Algorithm::default() {
            store::make_ready(chosen)?;
        }
        *algorithm = chosen;
        Ok(())
    }

    /// `mem_used_max`: has the most that was in use be what is in use.
    pub fn forget_most(&self) {
        if let Some(store) = self.store() {
            store.forget_most();
        }
    }

    pub fn mm_stat(&self) -> String {
        let store = self.store();
        let (stored, most) = store.map_or(Default::default(), |store| store.stored());
        let bytes = |pages: u64| pages * PAGE_SIZE as u64;
        // No page is ever given back by moving others closer together, as they
        // are always as close as they get.
        format!(
            "{:8} {:8} {:8} {:8} {:8} {:8} {:8} {:8} {:8}\n",
            bytes(stored.pages),
            stored.bytes,
            bytes(stored.frames),
            self.limit.load(Ordering::Relaxed),
            bytes(most),
            stored.filled,
            0,
            stored.whole,
            stored.whole_ever,
        )
    }

    /// Requests that failed, none that were not of whole pages, and the pages
    /// that somebody said are of no use any more.
    pub fn io_stat(&self) -> String {
        let store = self.store();
        let [reads, writes, erased] = store.map_or([0; 3], |store| store.counts());
        format!("{reads:8} {writes:8} {:8} {erased:8}\n", 0)
    }
}

/// `hot_add`: reading it makes a disk, and says which.
pub fn hot_add() -> Result<String, Errno> {
    Ok(add_new()?.to_string() + "\n")
}
