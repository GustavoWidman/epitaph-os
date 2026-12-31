//! Writing inodes back into the inode table.

use alloc::vec::Vec;

use crate::inode::{
    checksum, csum_seed, has_checksum_hi, Inode, BLOCK_AT, BLOCK_LEN, CHECKSUM_HI_AT,
    CHECKSUM_LO_AT, EXTENTS_FL, GOOD_OLD_SIZE, HUGE_FILE_FL,
};
use crate::superblock::Superblock;
use crate::{le16, set16, set32, BlockSource, Error, FileType, Filesystem, Time};

/// The largest `i_blocks` in 512-byte units without `HUGE_FILE_FL`.
const BLOCKS_MAX: u64 = (1 << 48) - 1;
pub(crate) const EXTENT_MAGIC: u16 = 0xF30A;

/// A timestamp's low 32 bits of seconds and its extra word: nanoseconds
/// and the two epoch bits past 2038.
fn encode_time(time: Time) -> (u32, u32) {
    let low = time.sec as i32;
    let epoch = ((time.sec - low as i64) >> 32) as u32 & 3;
    (low as u32, (time.nsec << 2) | epoch)
}

/// The last second of a time with two epoch bits, in the year 2446.
const LAST_SECOND: i64 = 0x3_7FFF_FFFF;
/// Where the extra words of the times that programs set end.
const TIMES_EXTRA_END: usize = 0x90;

/// `i_block` of a file with an empty extent tree.
pub(crate) fn empty_extent_root() -> [u8; BLOCK_LEN] {
    let mut block = [0u8; BLOCK_LEN];
    set16(&mut block, 0, EXTENT_MAGIC);
    set16(&mut block, 4, 4);
    block
}

/// Whether `inode` has a count of blocks that a slot has room for.
fn may_store(sb: &Superblock, inode: &Inode) -> Result<(), Error> {
    if inode.blocks > BLOCKS_MAX || (!sb.huge_file && inode.blocks > u32::MAX as u64) {
        return Err(Error::FileTooBig);
    }
    Ok(())
}

/// Writes every field of `inode` over the bytes of its slot `raw`, then the
/// checksum if there is one.
fn store(inode: &Inode, raw: &mut [u8], is_64bit: bool, csum: bool) -> Result<(), Error> {
    let size = raw.len();
    set16(raw, 0x00, inode.mode);
    set16(raw, 0x02, inode.uid as u16);
    set32(raw, 0x04, inode.size as u32);
    let (atime, atime_extra) = encode_time(inode.atime);
    let (ctime, ctime_extra) = encode_time(inode.ctime);
    let (mtime, mtime_extra) = encode_time(inode.mtime);
    set32(raw, 0x08, atime);
    set32(raw, 0x0C, ctime);
    set32(raw, 0x10, mtime);
    set32(raw, 0x14, inode.dtime);
    set16(raw, 0x18, inode.gid as u16);
    set16(raw, 0x1A, inode.links);
    set32(raw, 0x1C, inode.blocks as u32);
    set32(raw, 0x20, inode.flags & !HUGE_FILE_FL);
    raw[BLOCK_AT..BLOCK_AT + BLOCK_LEN].copy_from_slice(&inode.block);
    set32(raw, 0x64, inode.generation);
    set32(raw, 0x68, inode.file_acl as u32);
    set32(raw, 0x6C, (inode.size >> 32) as u32);
    set16(raw, 0x74, (inode.blocks >> 32) as u16);
    if is_64bit {
        set16(raw, 0x76, (inode.file_acl >> 32) as u16);
    }
    set16(raw, 0x78, (inode.uid >> 16) as u16);
    set16(raw, 0x7A, (inode.gid >> 16) as u16);
    let extra = if size > GOOD_OLD_SIZE {
        le16(raw, 0x80) as usize
    } else {
        0
    };
    let fits = |end: usize| end <= GOOD_OLD_SIZE + extra;
    if fits(0x88) {
        set32(raw, 0x84, ctime_extra);
    }
    if fits(0x8C) {
        set32(raw, 0x88, mtime_extra);
    }
    if fits(0x90) {
        set32(raw, 0x8C, atime_extra);
    }
    if fits(0x98) {
        let (crtime, crtime_extra) = encode_time(inode.crtime.unwrap_or_default());
        set32(raw, 0x90, crtime);
        set32(raw, 0x94, crtime_extra);
    }
    let area = &mut raw[GOOD_OLD_SIZE + extra..];
    if inode.ibody.is_empty() {
        area.fill(0);
    } else if inode.ibody.len() == area.len() {
        area.copy_from_slice(&inode.ibody);
    } else {
        return Err(Error::Corrupt("inode attribute area"));
    }
    if csum {
        let sum = checksum(inode.csum_seed, raw, extra);
        set16(raw, CHECKSUM_LO_AT, sum as u16);
        if size > GOOD_OLD_SIZE && has_checksum_hi(extra) {
            set16(raw, CHECKSUM_HI_AT, (sum >> 16) as u16);
        }
    }
    Ok(())
}

impl<S: BlockSource> Filesystem<S> {
    /// Whether inodes have room for more than the seconds of their times.
    pub fn has_nanoseconds(&self) -> bool {
        self.sb.inode_size as usize >= TIMES_EXTRA_END
    }

    /// The time nearest to `time` that an inode here can hold. Those of 128
    /// bytes have whole seconds up to 2038. As on Linux, the first and the last
    /// second of the range have no nanoseconds either.
    pub(crate) fn storable(&self, time: Time) -> Time {
        let is_large = self.has_nanoseconds();
        let first = i64::from(i32::MIN);
        let last = match is_large {
            true => LAST_SECOND,
            false => i64::from(i32::MAX),
        };
        let sec = time.sec.clamp(first, last);
        let is_exact = is_large && sec != first && sec != last;
        Time {
            sec,
            nsec: if is_exact { time.nsec } else { 0 },
        }
    }

    /// The block holding inode `ino` and its byte offset there.
    pub(crate) fn inode_location(&self, ino: u32) -> Result<(u64, usize), Error> {
        let (place, _) = self.inode_slot(ino)?;
        let block_size = u64::from(self.sb.block_size);
        Ok((place / block_size, (place % block_size) as usize))
    }

    /// Brings the block of inode `ino` into the transaction, so that
    /// [`Filesystem::write_inode`] cannot fail after other changes.
    pub(crate) fn ready_inode(&mut self, ino: u32) -> Result<(), Error> {
        let (block, _) = self.inode_location(ino)?;
        self.block_mut(block).map(drop)
    }

    /// Writes `inode` into its slot: every field `Inode` carries, over the
    /// bytes there, so fields it does not carry keep their values; then the
    /// checksum.
    pub(crate) fn write_inode(&mut self, inode: &Inode) -> Result<(), Error> {
        let (block, at) = self.inode_location(inode.ino)?;
        may_store(&self.sb, inode)?;
        let size = self.sb.inode_size as usize;
        let csum = self.sb.csum_seed.is_some();
        let is_64bit = self.sb.is_64bit;
        let raw = &mut self.block_mut(block)?[at..at + size];
        store(inode, raw, is_64bit, csum)
    }

    /// The bytes that [`Filesystem::inode_from`] makes `inode` of again, on this
    /// filesystem as it is or resumed. They are those in the inode table, but
    /// for what an [`Inode`] does not carry, which is zero.
    pub fn bytes_of(&self, inode: &Inode) -> Result<Vec<u8>, Error> {
        may_store(&self.sb, inode)?;
        let size = self.sb.inode_size as usize;
        let mut raw = Vec::new();
        raw.try_reserve_exact(size).map_err(|_| Error::NoMemory)?;
        raw.resize(size, 0);
        if size > GOOD_OLD_SIZE {
            set16(&mut raw, 0x80, inode.extra_isize);
        }
        let csum = self.sb.csum_seed.is_some();
        store(inode, &mut raw, self.sb.is_64bit, csum)?;
        Ok(raw)
    }

    /// A new inode `ino` of `file_type` with `perm`, `uid` and `gid`,
    /// stamped `now`, its slot cleared and written: no links, no blocks, an
    /// empty extent tree for a regular file or directory.
    pub(crate) fn fresh_inode(
        &mut self,
        ino: u32,
        file_type: FileType,
        perm: u16,
        uid: u32,
        gid: u32,
        now: Time,
    ) -> Result<Inode, Error> {
        let (block, at) = self.inode_location(ino)?;
        let size = self.sb.inode_size as usize;
        let extra = if size > GOOD_OLD_SIZE {
            let want = match self.sb.want_extra_isize {
                0 => 32,
                want => want as usize,
            };
            want.min(size - GOOD_OLD_SIZE) & !3
        } else {
            0
        };
        let raw = &mut self.block_mut(block)?[at..at + size];
        raw.fill(0);
        if size > GOOD_OLD_SIZE {
            set16(raw, 0x80, extra as u16);
        }
        let state = self.state()?;
        let generation = state.generation;
        state.generation = generation.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        let seed = self
            .sb
            .csum_seed
            .map_or(0, |fs_seed| csum_seed(fs_seed, ino, generation));
        let (flags, block) = match file_type {
            FileType::Regular | FileType::Directory => (EXTENTS_FL, empty_extent_root()),
            _ => (0, [0; BLOCK_LEN]),
        };
        let inode = Inode {
            ino,
            mode: file_type.mode_bits() | (perm & 0o7777),
            uid,
            gid,
            size: 0,
            links: 0,
            blocks: 0,
            atime: now,
            mtime: now,
            ctime: now,
            crtime: (extra >= 0x98 - GOOD_OLD_SIZE).then_some(now),
            flags,
            generation,
            rdev: (0, 0),
            file_type,
            block,
            file_acl: 0,
            ibody: Vec::new(),
            csum_seed: seed,
            dtime: 0,
            extra_isize: extra as u16,
        };
        self.write_inode(&inode)?;
        Ok(inode)
    }

    /// The bytes of `inode`'s in-inode attribute area, whether it holds
    /// attributes or not.
    pub(crate) fn ibody_len(&self, inode: &Inode) -> usize {
        (self.sb.inode_size as usize).saturating_sub(GOOD_OLD_SIZE + inode.extra_isize as usize)
    }

    /// 512-byte sectors per filesystem block, for `i_blocks`.
    pub(crate) fn sectors_per_block(&self) -> u64 {
        self.sb.block_size as u64 / 512
    }
}
