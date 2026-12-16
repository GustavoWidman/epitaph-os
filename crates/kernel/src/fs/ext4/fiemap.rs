//! Logical and physical byte ranges reported by FS_IOC_FIEMAP.

use super::{report, Node, PAGE};
use crate::uaccess;
use abi::Errno;
use vfs::{Inode, Result};

const SYNC: u32 = 1;
const XATTR: u32 = 2;
const CACHE: u32 = 4;
const LAST: u64 = 1;
const DELAYED: u64 = 2 | 4; // UNKNOWN | DELALLOC
const INLINE: u64 = 0x200 | 0x100; // DATA_INLINE | NOT_ALIGNED
const UNWRITTEN: u64 = 0x800;

struct Extent {
    logical: u64,
    physical: u64,
    length: u64,
    flags: u64,
}

impl Node {
    /// Finds one extent at a time so no filesystem lock spans a user copy.
    fn next_extent(&self, start: u64, end: u64, xattrs: bool) -> Result<Option<Extent>> {
        let fs = self.shared.fs.read();
        let raw = self.raw();
        if xattrs || raw.is_inline() {
            let Some((physical, length, inline)) =
                fs.resident_extent(&raw, xattrs).map_err(report)?
            else {
                return Ok(None);
            };
            return Ok((start < length).then_some(Extent {
                logical: 0,
                physical,
                length,
                flags: if inline { INLINE } else { 0 },
            }));
        }
        let bs = u64::from(fs.block_size());
        let mut block = start / bs;
        let limit = end.div_ceil(bs).min(1 << 32);
        while block < limit {
            let (mapping, unwritten) = fs.allocation(&raw, block).map_err(report)?;
            let next = block + mapping.len.min(limit - block);
            if let Some(physical) = mapping.physical {
                return Ok(Some(Extent {
                    logical: block * bs,
                    physical: physical * bs,
                    length: (next - block) * bs,
                    flags: if unwritten { UNWRITTEN } else { 0 },
                }));
            }
            let first = block * bs;
            let last = next * bs;
            if let Some(pages) = self
                .delayed
                .lock()
                .runs(first / PAGE..last.div_ceil(PAGE))
                .next()
            {
                let logical = first.max(pages.start * PAGE);
                return Ok(Some(Extent {
                    logical,
                    physical: 0,
                    length: last.min(pages.end * PAGE) - logical,
                    flags: DELAYED,
                }));
            }
            block = next;
        }
        Ok(None)
    }
}

/// The header holds the range, flags, result count, capacity and a reserved word.
pub fn fiemap(inode: &dyn Inode, arg: u64) -> Result<()> {
    let any: &dyn core::any::Any = inode;
    let node = any.downcast_ref::<Node>().ok_or(Errno::EOPNOTSUPP)?;
    let mut header = uaccess::read::<[u64; 4]>(arg)?;
    let [start, length, options, capacity] = header;
    let capacity = capacity as u32;
    if capacity > u32::MAX / 56 || length == 0 {
        return Err(Errno::EINVAL);
    }
    if start >= super::MAX_FILE {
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
    let next = |at| node.next_extent(at, end, flags & XATTR != 0);
    let mut extent = next(start)?;
    let mut count = 0u32;
    while let Some(mut run) = extent {
        extent = next(run.logical + run.length)?;
        if extent.is_none() {
            run.flags |= LAST;
        }
        if capacity != 0 {
            let address = arg
                .checked_add(32 + 56 * u64::from(count))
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
