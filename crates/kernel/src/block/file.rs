//! Block device files: `/dev/vda` and its partitions, read and written by
//! position through the device's page cache.

use alloc::{collections::BTreeSet, sync::Arc, vec::Vec};

use abi::Errno;
use cred::Capability;
use vfs::{Dev, FileOps, OpenFile, PollEvents, PAGE_SIZE};

use super::{cache::READAHEAD, BlockDevice, Op, SECTOR_SIZE};
use crate::{process, uaccess};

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
    pub(super) partitions: usize,
    /// A claim on the disk excludes claims on any partition and vice versa.
    whole_claimed: bool,
    claims: BTreeSet<Dev>,
}

impl Users {
    /// Whether another exclusive claim would conflict.
    pub(super) fn claimed(&self, device: &BlockDevice) -> bool {
        self.claims.contains(&device.dev)
            || (device.is_whole() && !self.claims.is_empty())
            || self.whole_claimed
    }
}

/// One open block device, also used for a filesystem's exclusive claim.
pub struct BlockFile {
    pub device: Arc<BlockDevice>,
    pub(super) exclusive: bool,
}

impl Drop for BlockFile {
    fn drop(&mut self) {
        let mut users = self.device.disk.users.lock();
        users.count -= 1;
        users.partitions -= usize::from(!self.device.is_whole());
        if self.exclusive {
            users.whole_claimed = false;
            users.claims.remove(&self.device.dev);
        }
        if users.count == 0 {
            if let Some(driver) = self.device.disk.loop_device() {
                let backing = driver.last_close(&users);
                drop(users);
                drop(backing);
            }
        }
    }
}

impl BlockFile {
    /// Counts an open against removal and takes a claim for a mount or
    /// an open with `O_EXCL`.
    pub fn open(device: Arc<BlockDevice>, exclusive: bool) -> Result<Self, Errno> {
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
        users.partitions += usize::from(!device.is_whole());
        drop(users);
        Ok(Self { device, exclusive })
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
        if self.device.read_only() {
            return Err(Errno::EPERM);
        }
        let pages = start / PAGE_SIZE as u64..end.div_ceil(PAGE_SIZE as u64);
        self.device.cache.forget(pages.clone());
        let result = self
            .device
            .erase(op, [(start / SECTOR_SIZE, len / SECTOR_SIZE)]);
        self.device.cache.forget(pages);
        result
    }
}

impl FileOps for BlockFile {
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
            .read(&self.device, offset, &mut buf[..len])?;
        Ok(len)
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> vfs::Result<usize> {
        if self.device.read_only() {
            return Err(Errno::EPERM);
        }
        let size = self.device.bytes();
        if offset >= size && !buf.is_empty() {
            return Err(Errno::ENOSPC);
        }
        let len = buf.len().min((size - offset.min(size)) as usize);
        self.device.cache.write(&self.device, offset, &buf[..len])?;
        Ok(len)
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
            BLKROTATIONAL => uaccess::write(arg, &u16::from(disk.features.rotational))?,
            BLKSECTGET => {
                let most = disk.limits.max_sectors.min(u16::MAX.into());
                uaccess::write(arg, &(most as u16))?;
            }
            BLKRAGET | BLKFRAGET => {
                let ahead = READAHEAD * PAGE_SIZE as u64 / SECTOR_SIZE;
                uaccess::write(arg, &ahead)?;
            }
            BLKGETDISKSEQ => uaccess::write(arg, &disk.diskseq())?,
            // The kernel takes no disk to have a best request size, blocks
            // that start elsewhere than at 0, or zones, or to promise zeros
            // after a discard.
            BLKIOOPT | BLKALIGNOFF | BLKDISCARDZEROES | BLKGETZONESZ | BLKGETNRZONES => {
                uaccess::write(arg, &0u32)?;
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
                return disk
                    .loop_device()
                    .ok_or(Errno::ENOTTY)?
                    .ioctl(self, file, cmd, arg)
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
