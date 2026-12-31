//! Block device files: `/dev/vda` and its partitions, read and written by
//! position through the device's page cache.

use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    vec::Vec,
};

use abi::Errno;
use cred::Capability;
use vfs::{
    ahead::SharedReads, Dev, DirectIo, FileOps, OpenFile, PollEvents, Told, Watcher, PAGE_SIZE,
};

use super::{
    loop_device, partition::Edit, Batch, BlockDevice, Bounce, Completion, Op, Submitted,
    PAGE_SECTORS, SECTOR_SIZE,
};
use crate::{process, sched, uaccess};

const BLKPG: u32 = 0x1269;
const BLKPG_ADD_PARTITION: i32 = 1;
const BLKPG_DEL_PARTITION: i32 = 2;
const BLKPG_RESIZE_PARTITION: i32 = 3;
const BLKROSET: u32 = 0x125d;
const BLKRASET: u32 = 0x1262;
const BLKFRASET: u32 = 0x1264;
/// No protection information or other metadata accompanies a sector.
const FS_IOC_GETLBMD_CAP: u32 = 0xc010_1502;
const METADATA_CAP_BYTES: usize = 16;
const BLKRRPART: u32 = 0x125f;
const BLKROGET: u32 = 0x125e;
const BLKGETSIZE: u32 = 0x1260;
const BLKFLSBUF: u32 = 0x1261;
const BLKRAGET: u32 = 0x1263;
const BLKFRAGET: u32 = 0x1265;
const BLKSECTGET: u32 = 0x1267;
const BLKSSZGET: u32 = 0x1268;
const BLKDISCARD: u32 = 0x1277;
const BLKIOMIN: u32 = 0x1278;
const BLKIOOPT: u32 = 0x1279;
const BLKALIGNOFF: u32 = 0x127a;
const BLKPBSZGET: u32 = 0x127b;
const BLKDISCARDZEROES: u32 = 0x127c;
const BLKROTATIONAL: u32 = 0x127e;
const BLKZEROOUT: u32 = 0x127f;
const BLKGETZONESZ: u32 = 0x8004_1284;
const BLKGETNRZONES: u32 = 0x8004_1285;
const BLKBSZGET: u32 = 0x8008_1270;
const BLKGETSIZE64: u32 = 0x8008_1272;
const BLKGETDISKSEQ: u32 = 0x8008_1280;

/// Open descriptions and mounted filesystems on one disk. An exclusive
/// open excludes other claims, but ordinary opens still succeed.
#[derive(Default)]
pub struct Users {
    pub(super) count: usize,
    /// Number of open descriptions of each partition.
    pub(super) partitions: BTreeMap<Dev, usize>,
    /// How often somebody opened the whole disk.
    opens: u64,
    /// A claim on the disk excludes claims on any partition and vice versa.
    whole_claimed: bool,
    claims: BTreeSet<Dev>,
    /// How many of the descriptions of each device programs have.
    of_programs: BTreeMap<Dev, usize>,
}

impl Users {
    /// Whether a program has `device` open.
    pub(super) fn has_program(&self, device: &BlockDevice) -> bool {
        self.of_programs.contains_key(&device.dev)
    }

    /// Whether another exclusive claim would conflict.
    pub(super) fn claimed(&self, device: &BlockDevice) -> bool {
        self.claims.contains(&device.dev)
            || (device.is_whole() && !self.claims.is_empty())
            || self.whole_claimed
    }

    /// How often somebody opened the whole disk, who can write to all of its
    /// partitions. `None` while somebody has it open.
    pub(super) fn opens(&self) -> Option<u64> {
        let of_partitions: usize = self.partitions.values().sum();
        (self.count == of_partitions).then_some(self.opens)
    }
}

/// One open block device, also used for a filesystem's exclusive claim.
pub struct BlockFile {
    pub device: Arc<BlockDevice>,
    pub(super) exclusive: bool,
    /// A program opened it or serves a filesystem on it, and no part of the
    /// kernel has it for itself.
    is_of_program: bool,
    /// The last of the disk's lost writes that `fsync` told of.
    told: Told,
    /// Where its reader is.
    reads: SharedReads,
}

impl Drop for BlockFile {
    fn drop(&mut self) {
        let mut users = self.device.disk.users.lock();
        users.count -= 1;
        if self.is_of_program {
            let own = users.of_programs.get_mut(&self.device.dev);
            if own.is_some_and(|count| {
                *count -= 1;
                *count == 0
            }) {
                users.of_programs.remove(&self.device.dev);
            }
        }
        if let Some(count) = users.partitions.get_mut(&self.device.dev) {
            *count -= 1;
            if *count == 0 {
                users.partitions.remove(&self.device.dev);
                self.device.cache.invalidate();
            }
        }
        if self.exclusive {
            users.whole_claimed = false;
            users.claims.remove(&self.device.dev);
        }
        if users.count == 0 {
            // Until the next open the data may change where the cache does
            // not see it: in the file of a loop disk, in a mapped disk's
            // target, or through a mapped disk on top.
            super::forget_pages(&self.device.disk);
            if let Some(driver) = self.device.disk.loop_device() {
                let backing = driver.last_close(&users);
                drop(users);
                sched::current().close_all(backing.into_iter().collect());
            } else if let Some(disk) = self.device.disk.mapped() {
                disk.last_close();
            }
        }
    }
}

impl BlockFile {
    /// Counts an open against removal and takes a claim for a mount or
    /// an open with `O_EXCL`.
    pub fn open(device: Arc<BlockDevice>, exclusive: bool) -> Result<Self, Errno> {
        device.disk.refresh(&device);
        let mut users = device.disk.users.lock();
        if device
            .disk
            .loop_device()
            .is_some_and(|driver| driver.rundown.load(core::sync::atomic::Ordering::Acquire))
        {
            return Err(Errno::ENXIO);
        }
        if device.removed.load(core::sync::atomic::Ordering::Acquire) {
            return Err(Errno::ENXIO);
        }
        if exclusive {
            if users.claimed(&device) {
                return Err(Errno::EBUSY);
            }
            users.claims.insert(device.dev);
            users.whole_claimed = device.is_whole();
        }
        users.count += 1;
        if device.is_whole() {
            users.opens += 1;
        } else {
            *users.partitions.entry(device.dev).or_default() += 1;
        }
        drop(users);
        let told = device.lost.told();
        Ok(Self {
            device,
            exclusive,
            is_of_program: false,
            told,
            reads: SharedReads::default(),
        })
    }

    /// [`BlockFile::open`] for a program, or for a filesystem that one serves. The
    /// next kernel looks for the disk as long as that has it open.
    pub fn open_for_program(device: Arc<BlockDevice>, exclusive: bool) -> Result<Self, Errno> {
        let mut open = Self::open(device, exclusive)?;
        open.is_of_program = true;
        let mut users = open.device.disk.users.lock();
        *users.of_programs.entry(open.device.dev).or_default() += 1;
        drop(users);
        Ok(open)
    }

    /// Whether no other description may have the claim that this one has.
    pub fn is_exclusive(&self) -> bool {
        self.exclusive
    }

    /// Whether the device is there no more, or another one has its number.
    pub fn is_gone(&self) -> bool {
        let now = super::device(self.device.dev);
        !now.is_some_and(|now| Arc::ptr_eq(&now, &self.device))
    }

    /// Why the next kernel cannot open the device again for whoever has this, if
    /// it cannot.
    pub fn why_not_left(&self) -> Option<&'static str> {
        if self.is_gone() {
            return Some("a disk that is gone");
        }
        if self.exclusive && loop_device::record::is_on(self) {
            return Some("a disk that a loop disk keeps others from as well");
        }
        let error = self.device.lost.unheard(&self.told);
        error.map(|_| "a disk that lost data of which no `fsync` has told yet")
    }

    /// `EPERM` for a read-only device, `ETXTBSY` for a swap area.
    fn writable(&self) -> Result<(), Errno> {
        if self.device.read_only() {
            return Err(Errno::EPERM);
        }
        if self.device.swap.load(core::sync::atomic::Ordering::Acquire) {
            return Err(Errno::ETXTBSY);
        }
        Ok(())
    }

    /// The unit Linux would cache the device in: the largest block, up to a
    /// page, that its length is a multiple of.
    fn buffer_size(&self) -> i32 {
        let mut size = u64::from(self.device.disk.logical());
        while size < PAGE_SIZE as u64 && self.device.bytes().is_multiple_of(size * 2) {
            size *= 2;
        }
        size as i32
    }

    /// Discards or zeroes the byte range `arg` points at, a `u64` start and
    /// length, which must be whole logical blocks.
    /// Takes a descriptor open for writing.
    fn erase(&self, file: &OpenFile, op: Op, arg: u64) -> Result<(), Errno> {
        // Linux rejects unsupported discard before checking access or
        // touching the caller's range and the device cache.
        if op == Op::Discard && !self.device.disk.discards() {
            return Err(Errno::EOPNOTSUPP);
        }
        if !file.access().is_some_and(|access| access.writable()) {
            return Err(Errno::EBADF);
        }
        let [start, len]: [u64; 2] = uaccess::read(arg)?;
        let block = u64::from(self.device.disk.logical());
        if start % block != 0 || len % block != 0 {
            return Err(Errno::EINVAL);
        }
        let end = start.checked_add(len).ok_or(Errno::EINVAL)?;
        if end > self.device.bytes() {
            return Err(Errno::EINVAL);
        }
        self.writable()?;
        let pages = start / PAGE_SIZE as u64..end.div_ceil(PAGE_SIZE as u64);
        self.device.cache.forget(pages.clone());
        let result = self
            .device
            .erase(op, [(start / SECTOR_SIZE, len / SECTOR_SIZE)]);
        self.device.cache.forget(pages);
        result
    }
}

/// A direct transfer keeps its DMA buffer until the last request ends,
/// even if the process exits before collecting the result.
struct Direct {
    done: Arc<Completion>,
    buffer: Submitted,
    len: usize,
    /// A write evicts any cached copies read while it was in flight.
    written: Option<(Arc<BlockDevice>, core::ops::Range<u64>)>,
}

impl Drop for Direct {
    fn drop(&mut self) {
        let _ = self.done.wait();
        if let Some((device, pages)) = &self.written {
            device.cache.forget(pages.clone());
        }
        self.done.settle();
    }
}

impl DirectIo for Direct {
    fn watch(&self, watcher: Arc<dyn Watcher>) -> bool {
        self.done.watch(watcher)
    }
    fn finish(
        self: Box<Self>,
        sink: &mut dyn FnMut(&[u8]) -> vfs::Result<usize>,
    ) -> vfs::Result<usize> {
        self.done.wait()?;
        if self.written.is_some() || self.len == 0 {
            Ok(self.len)
        } else {
            self.buffer.read(self.len, sink)
        }
    }
}

impl BlockFile {
    fn direct(
        &self,
        op: Op,
        offset: u64,
        len: usize,
        fill: &mut dyn FnMut(&mut [u8]) -> vfs::Result<()>,
    ) -> vfs::Result<Box<dyn DirectIo>> {
        let size = self.device.bytes();
        if op == Op::Write {
            self.writable()?;
            if offset >= size && len != 0 {
                return Err(Errno::ENOSPC);
            }
        }
        let len = len.min(size.saturating_sub(offset) as usize);
        let block = u64::from(self.device.disk.logical());
        if len != 0 && !(offset | len as u64).is_multiple_of(block) {
            return Err(Errno::EINVAL);
        }
        let mut buffer = Bounce::new(len)?;
        let written = if op == Op::Write && len != 0 {
            fill(buffer.bytes_mut())?;
            let pages = offset / PAGE_SIZE as u64..(offset + len as u64).div_ceil(PAGE_SIZE as u64);
            self.device.cache.forget(pages.clone());
            Some((self.device.clone(), pages))
        } else {
            None
        };
        let mut batch = Batch::new(&self.device);
        buffer.push(&mut batch, op, offset / SECTOR_SIZE, 0, len)?;
        if op == Op::Write {
            crate::process::count_disk_write(len as u64, false);
        }
        let (done, buffer) = batch.submit_buffer(buffer);
        Ok(Box::new(Direct {
            done,
            buffer,
            len,
            written,
        }))
    }
}

impl FileOps for BlockFile {
    fn direct_alignment(&self) -> Option<u64> {
        Some(SECTOR_SIZE)
    }
    fn start_direct_read(&self, offset: u64, len: usize) -> vfs::Result<Box<dyn DirectIo>> {
        self.direct(Op::Read, offset, len, &mut |_| Ok(()))
    }
    fn start_direct_write(
        &self,
        offset: u64,
        len: usize,
        fill: &mut dyn FnMut(&mut [u8]) -> vfs::Result<()>,
    ) -> vfs::Result<Box<dyn DirectIo>> {
        self.direct(Op::Write, offset, len, fill)
    }

    fn read(&self, _file: &OpenFile, _buf: &mut [u8]) -> vfs::Result<usize> {
        Err(Errno::ESPIPE)
    }

    fn write(&self, _file: &OpenFile, _buf: &[u8]) -> vfs::Result<usize> {
        Err(Errno::ESPIPE)
    }

    fn size(&self) -> Option<u64> {
        Some(self.device.bytes())
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> vfs::Result<usize> {
        let size = self.device.bytes();
        if offset >= size {
            return Ok(0);
        }
        let len = buf.len().min((size - offset) as usize);
        self.device
            .cache
            .read_on(&self.device, offset, &mut buf[..len], &self.reads)?;
        Ok(len)
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> vfs::Result<usize> {
        self.writable()?;
        let size = self.device.bytes();
        if offset >= size && !buf.is_empty() {
            return Err(Errno::ENOSPC);
        }
        let len = buf.len().min((size - offset.min(size)) as usize);
        self.device.cache.write(&self.device, offset, &buf[..len])?;
        crate::process::count_disk_write(len as u64, false);
        Ok(len)
    }

    /// Empties the disk's own cache. A write that the disk did not take
    /// failed when it was made, and fails this once more for each open file.
    fn sync(&self) -> vfs::Result<()> {
        let flushed = self.device.flush();
        self.device.lost.tell(&self.told).and(flushed)
    }

    fn ioctl(&self, file: &OpenFile, cmd: u32, arg: u64) -> vfs::Result<u64> {
        let device = &self.device;
        let disk = &device.disk;
        match cmd {
            BLKGETSIZE64 => uaccess::write(arg, &device.bytes())?,
            BLKGETSIZE => uaccess::write(arg, &device.sectors())?,
            BLKSSZGET => uaccess::write(arg, &(disk.logical() as i32))?,
            BLKPBSZGET | BLKIOMIN => uaccess::write(arg, &disk.physical())?,
            BLKBSZGET => uaccess::write(arg, &self.buffer_size())?,
            BLKROGET => uaccess::write(arg, &i32::from(device.read_only()))?,
            BLKROTATIONAL => uaccess::write(arg, &u16::from(disk.features().rotational))?,
            BLKSECTGET => {
                let most = disk.limits.max_sectors.min(u16::MAX.into());
                uaccess::write(arg, &(most as u16))?;
            }
            BLKRAGET | BLKFRAGET => {
                let ahead = disk.read_ahead() * PAGE_SECTORS;
                uaccess::write(arg, &ahead)?;
            }
            BLKGETDISKSEQ => uaccess::write(arg, &disk.diskseq())?,
            BLKALIGNOFF => uaccess::write(arg, &device.alignment())?,
            BLKIOOPT | BLKDISCARDZEROES | BLKGETZONESZ | BLKGETNRZONES => {
                uaccess::write(arg, &0u32)?;
            }
            FS_IOC_GETLBMD_CAP => uaccess::write(arg, &[0u8; METADATA_CAP_BYTES])?,
            BLKRASET | BLKFRASET => {
                process::require(Capability::SysAdmin).map_err(|_| Errno::EACCES)?;
                disk.set_read_ahead(arg / PAGE_SECTORS);
            }
            BLKROSET => {
                if !process::capable(Capability::SysAdmin) {
                    return Err(Errno::EACCES);
                }
                let read_only: i32 = uaccess::read(arg)?;
                device.protect(read_only != 0);
            }
            BLKPG => {
                let command: abi::BlkpgArg = uaccess::read(arg)?;
                if !process::capable(Capability::SysAdmin) {
                    return Err(Errno::EACCES);
                }
                let part: abi::BlkpgPartition = uaccess::read(command.data)?;
                let edit = match command.op {
                    BLKPG_ADD_PARTITION => Edit::Add,
                    BLKPG_DEL_PARTITION => Edit::Remove,
                    BLKPG_RESIZE_PARTITION => Edit::Resize,
                    _ => return Err(Errno::EINVAL),
                };
                device.edit_partition(&part, edit)?;
            }
            BLKRRPART => {
                process::require(Capability::SysAdmin)?;
                device.rescan(&disk.users.lock())?;
            }
            BLKFLSBUF => {
                if !process::capable(Capability::SysAdmin) {
                    return Err(Errno::EACCES);
                }
                device.flush()?;
                device.cache.drop_unused();
            }
            BLKDISCARD => self.erase(file, Op::Discard, arg)?,
            BLKZEROOUT => self.erase(file, Op::WriteZeroes, arg)?,
            _ => {
                if let super::Backend::Hardware(driver) = &disk.driver {
                    return driver.ioctl(device, cmd, arg);
                }
                return disk
                    .loop_device()
                    .ok_or(Errno::ENOTTY)?
                    .ioctl(self, file, cmd, arg);
            }
        }
        Ok(0)
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        PollEvents::IN | PollEvents::RDNORM | PollEvents::OUT | PollEvents::WRNORM
    }

    fn name(&self) -> Vec<u8> {
        let mut name = b"/dev/".to_vec();
        name.extend_from_slice(self.device.name.as_bytes());
        name
    }
}
