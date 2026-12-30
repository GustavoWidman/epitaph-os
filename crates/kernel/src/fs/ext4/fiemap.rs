//! `FS_IOC_FIEMAP` and `FIBMAP`: where on the disk the parts of a file are.

use abi::Errno;
use vfs::{Inode, Result};

use super::{Changes, Node};
use crate::{process, sched, uaccess};

/// The flags of a request: `FIEMAP_FLAG_*`.
const SYNC: u32 = 1;
const XATTR: u32 = 2;
const CACHE: u32 = 4;

/// The flags of an extent: `FIEMAP_EXTENT_*`.
const LAST: u64 = 1;
const UNKNOWN: u64 = 2;
const DELALLOC: u64 = 4;
const NOT_ALIGNED: u64 = 0x100;
const DATA_INLINE: u64 = 0x200;
const UNWRITTEN: u64 = 0x800;

/// The bytes of `struct fiemap` and of each `struct fiemap_extent` after it.
const HEADER_BYTES: u64 = 32;
const EXTENT_BYTES: u64 = 56;

/// A run of the file's bytes and where it is.
struct Extent {
    logical: u64,
    physical: u64,
    length: u64,
    flags: u64,
}

impl Node {
    /// The first extent that has bytes of `start..end`, or where the
    /// extended attributes are.
    fn next_extent(&self, start: u64, end: u64, xattrs: bool) -> Result<Option<Extent>> {
        let fs = self.shared.fs.read();
        let raw = self.raw();
        if xattrs || raw.is_inline() {
            let Some((physical, length, inline)) = fs
                .resident_extent(&raw, xattrs)
                .map_err(|err| self.report(err))?
            else {
                return Ok(None);
            };
            return Ok((start < length).then_some(Extent {
                logical: 0,
                physical,
                length,
                flags: match inline {
                    true => DATA_INLINE | NOT_ALIGNED,
                    false => 0,
                },
            }));
        }
        let bs = self.shared.block_size;
        let mut block = start / bs;
        let limit = end.div_ceil(bs).min(1 << 32);
        while block < limit {
            let (mapping, unwritten) =
                fs.allocation(&raw, block).map_err(|err| self.report(err))?;
            let next = block + mapping.len.clamp(1, limit - block);
            if let Some(physical) = mapping.physical {
                return Ok(Some(Extent {
                    logical: block * bs,
                    physical: physical * bs,
                    length: (next - block) * bs,
                    flags: if unwritten { UNWRITTEN } else { 0 },
                }));
            }
            let promised = |changes: &Changes| changes.delayed.lock().runs(block..next).next();
            if let Some(run) = self.changes().and_then(promised) {
                return Ok(Some(Extent {
                    logical: run.start * bs,
                    physical: 0,
                    length: (run.end - run.start) * bs,
                    flags: UNKNOWN | DELALLOC,
                }));
            }
            block = next;
        }
        Ok(None)
    }
}

/// Answers the request at `arg`: a header with the range asked for, the
/// request's flags, how many extents there are and how many fit, then those
/// that do. With room for none it only counts them.
pub fn fiemap(inode: &dyn Inode, arg: u64) -> Result<()> {
    let any: &dyn core::any::Any = inode;
    let node = any.downcast_ref::<Node>().ok_or(Errno::EOPNOTSUPP)?;
    let mut header = uaccess::read::<[u64; 4]>(arg)?;
    let [start, length, options, capacity] = header;
    let capacity = capacity as u32;
    if u64::from(capacity) > u64::from(u32::MAX) / EXTENT_BYTES || length == 0 {
        return Err(Errno::EINVAL);
    }
    if start >= node.max_file() {
        return Err(Errno::EFBIG);
    }
    let flags = options as u32;
    let unknown = flags & !(SYNC | XATTR | CACHE);
    if unknown != 0 {
        header[2] = u64::from(unknown);
        uaccess::write(arg, &header)?;
        return Err(Errno::EBADR);
    }
    if flags & SYNC != 0 {
        node.write_back()?;
    }
    let end = start.saturating_add(length);
    let next = |at| {
        // A file may have millions of them.
        sched::reschedule_if_needed();
        if process::signal::is_ending(process::current().process()) {
            return Err(Errno::EINTR);
        }
        node.next_extent(at, end, flags & XATTR != 0)
    };
    let mut extent = next(start)?;
    let mut count = 0u32;
    while let Some(mut run) = extent {
        extent = next(run.logical + run.length)?;
        if extent.is_none() {
            run.flags |= LAST;
        }
        if capacity != 0 {
            let address = arg
                .checked_add(HEADER_BYTES + EXTENT_BYTES * u64::from(count))
                .ok_or(Errno::EFAULT)?;
            uaccess::write(
                address,
                &[run.logical, run.physical, run.length, 0, 0, run.flags, 0],
            )?;
        }
        count += 1;
        if count == capacity {
            break;
        }
    }
    header[2] = u64::from(flags & SYNC) | (u64::from(count) << 32);
    uaccess::write(arg, &header)
}

/// Which block of the disk has block `block` of the file, once its data is
/// there: 0 for a hole, for a block without data yet and for what the inode
/// has itself. `EINVAL` for a file that is not of ext4.
pub fn physical_block(inode: &dyn Inode, block: u32) -> Result<u64> {
    let any: &dyn core::any::Any = inode;
    let node = any.downcast_ref::<Node>().ok_or(Errno::EINVAL)?;
    node.write_back()?;
    let bs = node.shared.block_size;
    let start = u64::from(block) * bs;
    let extent = node.next_extent(start, start + bs, false)?;
    let is_there = |extent: &Extent| extent.flags == 0;
    Ok(extent.filter(is_there).map_or(0, |run| run.physical / bs))
}

/// Makes the file a swap file: gives its first bytes and its size to
/// `slots_of`, which says how many slots swap wants, and finds them on the
/// device of the filesystem. Nobody changes the file meanwhile. `EINVAL` for
/// one that is not of ext4 or has holes or data in its inode.
pub fn start_swap(
    inode: &dyn Inode,
    first: &mut [u8],
    slots_of: impl FnOnce(&[u8], u64) -> Result<u32>,
) -> Result<(alloc::sync::Arc<crate::block::BlockDevice>, swap::Runs)> {
    const PAGE: u64 = crate::mm::PAGE_SIZE as u64;
    let any: &dyn core::any::Any = inode;
    let node = any.downcast_ref::<Node>().ok_or(Errno::EINVAL)?;
    let _io = node.alone();
    if node.read_at(0, first)? < first.len() {
        return Err(Errno::EINVAL);
    }
    let mut runs = swap::Runs::new(slots_of(first, node.size())?);
    node.write_back()?;
    let end = node.size() / PAGE * PAGE;
    let mut at = 0;
    while at < end {
        let run = node.next_extent(at, end, false)?.ok_or(Errno::EINVAL)?;
        if run.flags & (DELALLOC | DATA_INLINE | UNKNOWN) != 0 || run.logical != at {
            return Err(Errno::EINVAL);
        }
        runs.add(run.physical, run.length)?;
        at += run.length;
        sched::reschedule_if_needed();
    }
    node.usage.start_swap();
    Ok((node.shared.device.clone(), runs))
}
