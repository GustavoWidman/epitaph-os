//! What the disks start with that others are made of or that a program has open.
//! Such a disk may have nothing on it that anybody could read, as if it is
//! encrypted. So the next kernel knows it by its first bytes, where LUKS and LVM
//! have a random number.
//!
//! They are read past the cache of the disk, as a mapped disk writes past it.
//!
//! The kernel that leaves reads them while programs still run, and once more
//! what somebody may have written meanwhile. It refuses if another disk starts
//! with the same, as nobody could tell the two from each other.

use alloc::{format, string::String, sync::Arc, vec::Vec};
use core::mem;

use abi::Errno;
use handover::{parts::LowerDisk, sort_by_key};
use vfs::Page;

use super::{known, Batch, BlockDevice, Completion, Op};
use crate::{
    fs::rest::LIMIT,
    kexec::{
        memory::{join, list_of, push},
        programs::refused,
    },
    time::{self, Instant},
};

/// The first bytes of a disk or a partition on their way into memory.
struct Reading {
    page: Arc<Page>,
    len: usize,
    done: Arc<Completion>,
}

/// How many bytes one that is `len` bytes long is known by.
fn known_by(len: u64) -> usize {
    len.min(LowerDisk::KNOWN_BY as u64) as usize
}

impl Reading {
    /// Begins with the first `len` bytes of `device`.
    fn begin(device: &BlockDevice, len: usize) -> Result<Self, Errno> {
        let page = Arc::new(Page::uninit()?);
        let mut batch = Batch::new(device);
        batch.page(Op::Read, 0, &page, 0, len)?;
        let done = batch.submit();
        Ok(Self { page, len, done })
    }

    /// Their CRC-32C once they are there, or `None` if that is after `deadline`.
    fn end(self, deadline: Option<Instant>) -> Option<Result<u32, Errno>> {
        let done = match deadline {
            Some(deadline) => self.done.wait_until(deadline)?,
            None => self.done.wait(),
        };
        Some(done.map(|()| self.sum()))
    }

    fn sum(&self) -> u32 {
        // SAFETY: the disk is done with the page, which nobody else has, and
        // wrote that much of it.
        let bytes = unsafe { core::slice::from_raw_parts(self.page.as_ptr(), self.len) };
        !checksum::crc32c(!0, bytes)
    }
}

impl Drop for Reading {
    fn drop(&mut self) {
        // The disk may still write to it.
        self.done.keep(self.page.clone());
    }
}

/// What tells whether the first bytes of a device may have changed: how often
/// they were written, and how often somebody opened the whole disk of a
/// partition.
type Stamp = (u64, u64);

/// `None` while somebody may be at it.
fn stamp(device: &BlockDevice) -> Option<Stamp> {
    let starts = device.stats().starts()?;
    let opens = match device.is_whole() {
        true => 0,
        false => device.disk.users.lock().opens()?,
    };
    Some((starts, opens))
}

/// What a device was found to start with.
struct Seen {
    device: Arc<BlockDevice>,
    len: usize,
    stamp: Option<Stamp>,
    /// The CRC-32C, or why there is none.
    first: Result<u32, Errno>,
}

/// A look at a device.
struct Look {
    device: Arc<BlockDevice>,
    /// The disk that others are made of and that this is, or could be taken for.
    of: Arc<BlockDevice>,
    len: usize,
    stamp: Option<Stamp>,
    first: First,
}

enum First {
    Known(Result<u32, Errno>),
    Asked(Reading),
}

impl First {
    /// Begins to read the first `len` bytes of `device`.
    fn ask(device: &BlockDevice, len: usize) -> Self {
        match Reading::begin(device, len) {
            Ok(reading) => Self::Asked(reading),
            Err(why) => Self::Known(Err(why)),
        }
    }
}

impl Look {
    /// Begins with what `device` starts with, unless that is `known` still.
    fn begin(device: Arc<BlockDevice>, of: &Arc<BlockDevice>, len: usize, known: &[Seen]) -> Self {
        let stamp = stamp(&device);
        let is_this = |seen: &&Seen| {
            Arc::ptr_eq(&seen.device, &device) && seen.len == len && seen.stamp == stamp
        };
        let known = known.iter().find(is_this).filter(|_| stamp.is_some());
        let first = match known {
            Some(seen) => First::Known(seen.first),
            None => First::ask(&device, len),
        };
        Self {
            device,
            of: of.clone(),
            len,
            stamp,
            first,
        }
    }

    /// Waits for the answer, for as long as [`Looked::again`] does.
    fn end(
        self,
        deadline: Option<Instant>,
        asks: &impl Fn(&Arc<BlockDevice>, Option<&str>),
    ) -> Result<Seen, Errno> {
        let is_other = !Arc::ptr_eq(&self.device, &self.of);
        let other = is_other.then_some(&self.device.name[..]);
        let first = match self.first {
            First::Known(first) => first,
            First::Asked(reading) => {
                asks(&self.of, other);
                reading.end(deadline).ok_or_else(|| {
                    let (name, why) = (&self.of.name, why_silent(other));
                    refused(&format_args!("disks: {name}: {why}"))
                })?
            }
        };
        Ok(Seen {
            device: self.device,
            len: self.len,
            stamp: self.stamp,
            first,
        })
    }
}

/// What a message says of a disk that others are made of when that, or the
/// `other` one that it could be, is silent.
pub(crate) fn why_silent(other: Option<&str>) -> String {
    match other {
        Some(other) => format!("{other} does not answer, and may have the same on it"),
        None => format!("does not answer in {} s", LIMIT.as_secs()),
    }
}

/// What the disks start with that others are made of, and those that could be
/// taken for them.
#[derive(Default)]
pub(crate) struct Looked(Vec<Seen>);

impl Looked {
    /// Looks at them while programs go on.
    pub(crate) fn ahead() -> Result<Self, Errno> {
        let deadline = time::now() + LIMIT;
        Self::default().again(Some(deadline), |_, _| {})
    }

    /// Looks again at each that somebody may have changed since. Fails, and says
    /// why, unless all that others are made of can be read, and no other disk
    /// starts with the same as one of them. `asks` hears whose answer is waited
    /// for: that of a disk that others are made of or, if there is a name, that
    /// of the other one that it could be. No disk may take longer than up to
    /// `deadline`, if there is one.
    pub(crate) fn again(
        &self,
        deadline: Option<Instant>,
        asks: impl Fn(&Arc<BlockDevice>, Option<&str>),
    ) -> Result<Self, Errno> {
        let used = used()?;
        let mut looks: Vec<Look> = list_of(used.len())?;
        // All disks are at it at the same time.
        for own in &used {
            let len = known_by(own.bytes());
            looks.push(Look::begin(own.clone(), own, len, &self.0));
        }
        let all = super::devices();
        for own in &used {
            let len = known_by(own.bytes());
            for other in all.iter().filter(|other| could_be(own, other)) {
                let is_this = |look: &Look| Arc::ptr_eq(&look.device, other) && look.len == len;
                if !looks.iter().any(is_this) {
                    push(&mut looks, Look::begin(other.clone(), own, len, &self.0))?;
                }
            }
        }
        let mut looked = Self(list_of(looks.len())?);
        for look in looks {
            looked.0.push(look.end(deadline, &asks)?);
        }
        for own in &used {
            looked.check(own)?;
            if !looked.has_table_of(self, own) {
                asks(own, None);
                let is_there = known::is_in_table(own, own.bytes());
                is_there.map_err(|why| {
                    refused(&format_args!("disks: {}: {why}", own.name));
                    Errno::EBUSY
                })?;
            }
        }
        Ok(looked)
    }

    /// Whether nobody can have written another partition table to the disk of
    /// `own` since the look `before`.
    fn has_table_of(&self, before: &Self, own: &BlockDevice) -> bool {
        let opens = |looked: &Self| Some(looked.seen(own)?.stamp?.1);
        opens(before).is_some_and(|before| opens(self) == Some(before))
    }

    /// Whether the next kernel could tell `own` from all others.
    fn check(&self, own: &BlockDevice) -> Result<(), Errno> {
        let name = &own.name;
        let (len, first) = self.first(own);
        if let Err(why) = first {
            refused(&format_args!("disks: {name} cannot be read: {why:?}"));
            return Err(Errno::EIO);
        }
        // One that cannot be read is none that the next kernel takes.
        let is_twin =
            |seen: &&Seen| (seen.len, seen.first) == (len, first) && could_be(own, &seen.device);
        let Some(twin) = self.0.iter().find(is_twin) else {
            return Ok(());
        };
        let twin = &twin.device.name;
        refused(&format_args!(
            "disks: {twin} starts with the same as {name}, which is in use"
        ));
        Err(Errno::EBUSY)
    }

    /// By how many bytes `own` is known, and their CRC-32C.
    fn first(&self, own: &BlockDevice) -> (usize, Result<u32, Errno>) {
        let first = self.seen(own).map_or(Err(Errno::ENXIO), |seen| seen.first);
        (known_by(own.bytes()), first)
    }

    fn seen(&self, own: &BlockDevice) -> Option<&Seen> {
        let len = known_by(own.bytes());
        let mut all = self.0.iter();
        all.find(|seen| core::ptr::eq(&*seen.device, own) && seen.len == len)
    }

    /// The disks that others are made of, for the record.
    pub(crate) fn recorded(&self) -> Result<Vec<LowerDisk>, Errno> {
        let used = used()?;
        let mut all = list_of(used.len())?;
        for own in &used {
            let part = known::recorded(own)?;
            let first = self.first(own).1?;
            all.push(LowerDisk { part, first });
        }
        Ok(all)
    }
}

/// Whether the next kernel could take `other`, which may be longer, for `own` if
/// both start with the same.
fn could_be(own: &BlockDevice, other: &BlockDevice) -> bool {
    known::is_beside(own, other) && other.bytes() >= own.bytes()
}

/// The devices that a driver found and that others are made of or a program has
/// open, in the order of their numbers.
fn used() -> Result<Vec<Arc<BlockDevice>>, Errno> {
    let mut all = Vec::new();
    for device in super::devices() {
        if let Some(disk) = device.disk.mapped() {
            join(&mut all, disk.below())?;
        }
        let of_loop = device.disk.loop_device();
        if let Some(below) = of_loop.and_then(|disk| disk.device_below()) {
            push(&mut all, below)?;
        }
        if device.disk.users.lock().has_program(&device) {
            push(&mut all, device)?;
        }
    }
    all.retain(|device| device.hardware().is_some());
    sort_by_key(&mut all, |device| device.dev.encode());
    all.dedup_by_key(|device| device.dev);
    Ok(all)
}

/// What a device starts with, as far as a disk of some length is known by it.
pub(crate) struct Start {
    device: Arc<BlockDevice>,
    len: usize,
    first: First,
}

impl Start {
    /// Begins to read it for a disk with `len` bytes.
    pub(crate) fn ask(device: Arc<BlockDevice>, len: u64) -> Self {
        let len = known_by(len);
        let first = First::ask(&device, len);
        Self { device, len, first }
    }

    /// Whether it is what `device`, which is on the same disk, starts with, as
    /// far as one with `len` bytes is known by it.
    pub(crate) fn is_of(&self, device: &BlockDevice, len: u64) -> bool {
        (self.device.start, self.len) == (device.start, known_by(len))
    }

    /// Waits until it is there, and returns its CRC-32C.
    pub(crate) fn wait(&mut self) -> Result<u32, Errno> {
        let first = match mem::replace(&mut self.first, First::Known(Err(Errno::EIO))) {
            First::Known(first) => first,
            First::Asked(reading) => reading.end(None).unwrap_or(Err(Errno::EIO)),
        };
        self.first = First::Known(first);
        first
    }
}

/// Fails, with the reason, unless what a device starts with, of which the
/// CRC-32C was `found`, is what the last kernel left there, whose is `first`.
pub(crate) fn is_left(found: Result<u32, Errno>, first: u32) -> Result<(), String> {
    match found {
        Ok(found) if found == first => Ok(()),
        Ok(_) => Err("the disk starts with something else".into()),
        Err(why) => Err(format!("the disk cannot be read: {why:?}")),
    }
}
