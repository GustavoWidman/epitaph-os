//! Disks in memory on their way to the next kernel, which goes on with the
//! frames that they have, where those are.
//!
//! The record names each frame, which takes some nanoseconds for a page that is
//! on a disk while programs stand still, and none of the bytes in there is
//! copied.

use alloc::{format, string::String, sync::Arc, vec::Vec};
use core::sync::atomic::Ordering;

use abi::Errno;
use handover::{
    note,
    parts::{MemoryDisk, MemoryFrames, MemoryStore},
    section::Section,
    Record, Why,
};
use vfs::Dev;
use zram::Algorithm;

use super::{
    add, block,
    store::{self, Store},
    Zram, DISKS, MAJOR, MINORS,
};
use crate::{
    block::{Media, PAGE_SECTORS},
    device::Device,
    kexec::memory::{bytes_of, list_of, push},
    mm::PAGE_SIZE,
};

/// What is on the disks stays as it is while this is there: they fail writes.
pub(crate) struct Held(Vec<Arc<Store>>);

impl Held {
    pub(crate) fn begin() -> Result<Self, Errno> {
        let all = all()?;
        let mut stores = list_of(all.len())?;
        stores.extend(all.iter().filter_map(|(_, entry)| driver(entry).store()));
        stores.iter().for_each(|store| store.hold(true));
        Ok(Self(stores))
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.0.iter().for_each(|store| store.hold(false));
    }
}

fn driver(entry: &Device) -> &Arc<Zram> {
    let driver = block(entry).disk.in_memory();
    driver.expect("it is a disk in memory")
}

/// All disks with their minor numbers, in the order of these.
fn all() -> Result<Vec<(u32, Arc<Device>)>, Errno> {
    let disks = DISKS.lock();
    let mut all = list_of(disks.len())?;
    all.extend(disks.iter().map(|(&minor, entry)| (minor, entry.clone())));
    Ok(all)
}

/// A line for each disk that a kernel with this `note` on programs cannot go on
/// with, which is one that knows only the first algorithm.
pub(crate) fn in_the_way(note: &[u8]) -> Result<String, Errno> {
    let mut lines = String::new();
    if note::reads(note, MemoryDisk::KIND, MemoryDisk::VERSION) {
        return Ok(lines);
    }
    for (minor, entry) in all()? {
        let algorithm = *driver(&entry).setup.lock();
        if algorithm != Algorithm::default() {
            let name = algorithm.name();
            lines += &format!("the next kernel knows no {name}, which zram{minor} has\n");
        }
    }
    Ok(lines)
}

/// What the record has of a disk without a size, if it is to have another
/// `algorithm` than others.
fn chosen(algorithm: Algorithm) -> Result<Option<MemoryStore>, Errno> {
    if algorithm == Algorithm::default() {
        return Ok(None);
    }
    Ok(Some(MemoryStore {
        pages: 0,
        algorithm: bytes_of(algorithm.name().as_bytes())?,
        most_frames: 0,
        failed_reads: 0,
        failed_writes: 0,
        erased: 0,
        parts: Vec::new(),
    }))
}

/// Adds the disks to `record`, which are [`Held`].
pub(crate) fn leave(record: &mut Record) -> Result<(), Errno> {
    for (minor, entry) in all()? {
        let whole = block(&entry);
        let device = Dev::new(MAJOR, minor).encode();
        // Without `..`, as whoever adds a field has to see to it here.
        let Zram {
            media,
            entry: _,
            setup,
            store: _,
            limit,
        } = &**driver(&entry);
        let store = driver(&entry).store();
        let frames = &mut record.memory_frames;
        let store = match store {
            Some(store) => {
                let pages = media.sectors.load(Ordering::Acquire) / PAGE_SECTORS;
                Some(store.leave(pages, device, frames)?)
            }
            None => chosen(*setup.lock())?,
        };
        let left = MemoryDisk {
            device,
            sequence: media.sequence.load(Ordering::Acquire),
            read_ahead: whole.disk.read_ahead() * PAGE_SECTORS,
            is_protected: whole.is_protected(),
            limit: limit.load(Ordering::Relaxed),
            store,
        };
        push(&mut record.memory_disks, left)?;
    }
    Ok(())
}

/// Whether this kernel can go on with `disk`.
pub(crate) fn check(disk: &MemoryDisk) -> Result<(), Why> {
    let Dev { major, minor } = Dev::decode(disk.device);
    if major != MAJOR || minor >= MINORS {
        return Err(Why::Value("a number that is not one of a disk in memory"));
    }
    let Some(store) = &disk.store else {
        return Ok(());
    };
    if Algorithm::from_name(&store.algorithm.0).is_none() {
        return Err(Why::Value("pages that this kernel cannot make long again"));
    }
    match store
        .parts
        .iter()
        .all(|part| part.objects.len() == zram::SIZES)
    {
        true => Ok(()),
        false => Err(Why::Value("other sizes of objects")),
    }
}

/// Goes on with the disks of `record`, whose frames are nobody else's. Called
/// once, before the drivers look for any disk.
#[cfg(not(feature = "ktest"))]
pub(crate) fn go_on(record: &Record) -> Result<(), String> {
    for left in &record.memory_disks {
        let frames = record.memory_frames.iter();
        let own = frames.filter(|own| own.disk == left.device);
        arrive(left, own).map_err(|why| {
            let minor = Dev::decode(left.device).minor;
            format!("zram{minor}: {why}")
        })?;
    }
    Ok(())
}

#[cfg_attr(
    feature = "ktest",
    expect(dead_code, reason = "a test has no kernel before it")
)]
fn arrive<'a>(
    disk: &MemoryDisk,
    frames: impl Iterator<Item = &'a MemoryFrames>,
) -> Result<(), String> {
    // Without `..`, as whoever adds a field has to see to it here.
    let MemoryDisk {
        device,
        sequence,
        read_ahead,
        is_protected,
        limit,
        store,
    } = disk;
    let Dev { major, minor } = Dev::decode(*device);
    if major != MAJOR || minor >= MINORS {
        return Err("its number is not one of a disk in memory".into());
    }
    let mut algorithm = Algorithm::default();
    let mut again = None;
    if let Some(left) = store {
        algorithm = Algorithm::from_name(&left.algorithm.0).ok_or("no such algorithm")?;
        if left.pages == 0 {
            store::make_ready(algorithm).map_err(|_| "there is no memory for its algorithm")?;
        } else {
            // SAFETY: the record has a reference to each of them, for this disk.
            let store = unsafe { Store::again(left, frames) }?;
            again = Some((left.pages, Arc::new(store)));
        }
    }
    let entry = add(&mut DISKS.lock(), minor, Media::again(*sequence));
    let whole = block(&entry);
    whole.disk.set_read_ahead(read_ahead / PAGE_SECTORS);
    whole.protect(*is_protected);
    let driver = driver(&entry);
    driver.limit.store(*limit, Ordering::Relaxed);
    *driver.setup.lock() = algorithm;
    if let Some((pages, store)) = again {
        *driver.store.lock() = Some(store);
        let sectors = pages * PAGE_SECTORS;
        driver.media.set(sectors, PAGE_SIZE as u32, false);
    }
    Ok(())
}
