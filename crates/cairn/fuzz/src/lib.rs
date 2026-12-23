//! Shared sparse device, encoding and validation helpers for Cairn fuzz targets.
#![forbid(unsafe_code)]

use cairn::{Device, Error, Format, Inode, Kind, Result, Volume, BLOCK, ROOT, SECTOR};
use crc32c::crc32c;
use std::collections::{BTreeMap, BTreeSet};

pub const SECTORS: u32 = (BLOCK / SECTOR) as u32;
pub const LOG_START: u64 = 16;
pub const LOG: u32 = 65536 * SECTORS;
pub const BASE: u32 = 65538;
pub const GROUP: u32 = 1 << 18;
pub const NODE: usize = 4 * BLOCK;
pub const MAGIC: &[u8; 8] = b"CAIRN006";
/// Bytes of a superblock before its checksum.
pub const SUPER: usize = 508;

#[derive(Clone)]
pub struct SparseDisk {
    pub capacity: u32,
    pub sectors: BTreeMap<u64, [u8; SECTOR]>,
    pub read_only: bool,
}

impl SparseDisk {
    pub fn new(capacity: u32) -> Self {
        Self {
            capacity,
            sectors: BTreeMap::new(),
            read_only: false,
        }
    }

    pub fn read_only_clone(&self) -> Self {
        Self {
            capacity: self.capacity,
            sectors: self.sectors.clone(),
            read_only: true,
        }
    }

    pub fn set_sector(&mut self, sector: u64, data: &[u8]) {
        let limit = u64::from(self.capacity) * u64::from(SECTORS);
        if sector >= limit {
            return;
        }
        let mut buf = [0u8; SECTOR];
        let n = data.len().min(SECTOR);
        buf[..n].copy_from_slice(&data[..n]);
        if buf == [0u8; SECTOR] {
            self.sectors.remove(&sector);
        } else {
            self.sectors.insert(sector, buf);
        }
    }

    pub fn set_bytes_at_sector(&mut self, start_sector: u64, data: &[u8]) {
        for (i, chunk) in data.chunks(SECTOR).enumerate() {
            if let Some(s) = start_sector.checked_add(i as u64) {
                self.set_sector(s, chunk);
            }
        }
    }

    pub fn set_block(&mut self, block: u32, data: &[u8]) {
        self.set_bytes_at_sector(u64::from(block) * u64::from(SECTORS), data);
    }

    pub fn get_block(&self, block: u32) -> [u8; BLOCK] {
        let mut out = [0u8; BLOCK];
        let start = u64::from(block) * u64::from(SECTORS);
        for s in 0..SECTORS {
            if let Some(buf) = self.sectors.get(&(start + u64::from(s))) {
                let at = s as usize * SECTOR;
                out[at..at + SECTOR].copy_from_slice(buf);
            }
        }
        out
    }

    pub fn seal_superblock(&mut self, slot: u32) {
        let mut b = self.get_block(slot);
        if b == [0u8; BLOCK] {
            return;
        }
        let sum = crc32c(&b[..SUPER]);
        b[SUPER..SUPER + 4].copy_from_slice(&sum.to_le_bytes());
        b[SUPER + 4..].fill(0);
        self.set_block(slot, &b);
    }

    /// Encode non-zero sectors into the compact image format used by `cairn_check`.
    pub fn encode_compact(&self, flags: u8) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(flags);
        out.extend_from_slice(&self.capacity.to_le_bytes());
        for (&sector, buf) in &self.sectors {
            let Ok(sec) = u32::try_from(sector) else {
                continue;
            };
            // Trim trailing zero bytes to keep seed files compact.
            let len = buf.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
            if len == 0 {
                continue;
            }
            out.extend_from_slice(&sec.to_le_bytes());
            out.extend_from_slice(&(len as u16).to_le_bytes());
            out.extend_from_slice(&buf[..len]);
        }
        out
    }

    /// Decode compact image format into `(flags, disk)`.
    pub fn decode_compact(mut data: &[u8], max_capacity: Option<u32>) -> Option<(u8, Self)> {
        if data.len() < 5 {
            return None;
        }
        let flags = data[0];
        let raw_cap = u32::from_le_bytes(data[1..5].try_into().unwrap());
        data = &data[5..];
        let capacity = match max_capacity {
            Some(max) if flags & 0x04 == 0 => raw_cap.min(max),
            _ => raw_cap,
        };
        let mut disk = Self::new(capacity);
        // Bound total sector entries parsed from one fuzz input.
        let mut count = 0usize;
        while data.len() >= 6 && count < 4096 {
            let sec = u32::from_le_bytes(data[0..4].try_into().unwrap());
            let len = u16::from_le_bytes(data[4..6].try_into().unwrap()) as usize;
            data = &data[6..];
            let take = len.min(data.len()).min(NODE);
            let payload = &data[..take];
            data = &data[take..];
            if take > 0 {
                disk.set_bytes_at_sector(u64::from(sec), payload);
                count += take.div_ceil(SECTOR);
            }
        }
        Some((flags, disk))
    }
}

impl Device for SparseDisk {
    type Block = cairn::HeapBlock;

    fn blocks(&self) -> u32 {
        self.capacity
    }

    fn read_sectors(&mut self, sector: u64, data: &mut [u8]) -> Result<()> {
        assert!(data.len().is_multiple_of(SECTOR), "unaligned sector read");
        let count = (data.len() / SECTOR) as u64;
        let end = sector.checked_add(count).expect("sector read overflow");
        let limit = u64::from(self.capacity) * u64::from(SECTORS);
        assert!(
            end <= limit,
            "out-of-bounds read: sector {sector} count {count} limit {limit}"
        );
        data.fill(0);
        for (&s, src) in self.sectors.range(sector..end) {
            let at = (s - sector) as usize * SECTOR;
            data[at..at + SECTOR].copy_from_slice(src);
        }
        Ok(())
    }

    fn write_sectors(&mut self, sector: u64, data: &[u8]) -> Result<()> {
        assert!(!self.read_only, "unexpected write on read-only device");
        assert!(data.len().is_multiple_of(SECTOR), "unaligned sector write");
        let count = (data.len() / SECTOR) as u64;
        let end = sector.checked_add(count).expect("sector write overflow");
        let limit = u64::from(self.capacity) * u64::from(SECTORS);
        assert!(end <= limit, "out-of-bounds write");
        for (i, buf) in data.chunks(SECTOR).enumerate() {
            self.set_sector(sector + i as u64, buf);
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<()> {
        assert!(!self.read_only, "unexpected flush on read-only device");
        Ok(())
    }
}

pub fn format(disk: SparseDisk) -> Result<Volume<SparseDisk>> {
    Volume::format(
        disk,
        &Format {
            uuid: [7; 16],
            label: b"fuzz",
            secret: [3; 16],
            now: 1,
        },
    )
}

/// Walk and read every entry of a mounted volume, bounding work against hostile metadata.
pub fn walk_and_read(fs: &mut Volume<SparseDisk>) -> Result<()> {
    let mut visited = BTreeSet::new();
    let mut stack = vec![ROOT];
    let mut buf = [0u8; 64 * 1024];
    let mut steps = 0usize;
    visited.insert(ROOT);
    while let Some(dir) = stack.pop() {
        let entries: Vec<_> = fs.look(|fs| {
            fs.list(dir, 0)?
                .map(|e| e.map(|e| (e.name.to_vec(), e.id, e.kind)))
                .collect()
        })?;
        for (name, id, listed) in entries {
            steps += 1;
            if steps > 16_384 {
                return Err(Error::Corrupt);
            }
            if fs.look(|fs| fs.lookup(dir, &name))? != id {
                return Err(Error::Corrupt);
            }
            let Inode { kind, size, .. } = fs.look(|fs| fs.inode(id))?;
            if kind != listed {
                return Err(Error::Corrupt);
            }
            fs.look(|fs| {
                fs.names(id).try_for_each(|name| name.map(drop))?;
                fs.attributes(id).try_for_each(|item| item.map(drop))
            })?;
            match kind {
                Kind::Directory => {
                    if size != 0 || !visited.insert(id) {
                        return Err(Error::Corrupt);
                    }
                    stack.push(id);
                }
                Kind::File => {
                    if size > 16 * 1024 * 1024 {
                        return Err(Error::Corrupt);
                    }
                    let mut off = 0;
                    while off < size {
                        let want = (size - off).min(buf.len());
                        let got = fs.read(id, off, &mut buf[..want])?;
                        if got == 0 {
                            return Err(Error::Corrupt);
                        }
                        off += got;
                    }
                }
                Kind::Symlink => {
                    if size >= BLOCK {
                        return Err(Error::Corrupt);
                    }
                    let got = fs.read(id, 0, &mut buf[..size])?;
                    if got != size {
                        return Err(Error::Corrupt);
                    }
                }
                Kind::CharDevice | Kind::BlockDevice | Kind::Fifo | Kind::Socket => {
                    if size != 0 {
                        return Err(Error::Corrupt);
                    }
                }
            }
        }
    }
    Ok(())
}
