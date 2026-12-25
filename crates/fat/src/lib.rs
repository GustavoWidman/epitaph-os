//! FAT12/16/32 volumes. One owner serializes changes, including updates to
//! cached file handles. Device offsets are relative to the partition.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::{collections::BTreeSet, vec, vec::Vec};

mod dir;
mod file;
mod names;
mod rest;
mod time;
mod trim;

pub use dir::{Entry, File};
pub use names::{CodePage, ShortName};
pub use rest::{NoResume, Rest};
pub use trim::Trimming;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Io,
    Corrupt,
    ReadOnly,
    NoSpace,
    TooBig,
    Exists,
    Missing,
    NotDir,
    IsDir,
    NotEmpty,
    NameTooLong,
    NoMemory,
}
pub type Result<T> = core::result::Result<T, Error>;

pub trait BlockDevice {
    fn bytes(&self) -> u64;
    fn logical(&self) -> u32 {
        512
    }
    fn read(&self, offset: u64, data: &mut [u8]) -> Result<()>;
    fn write(&self, offset: u64, data: &[u8]) -> Result<()>;
    fn flush(&self) -> Result<()>;
    /// Tells the device that nothing needs these bytes any more.
    fn discard(&self, _offset: u64, _len: u64) -> Result<()> {
        Ok(())
    }
}

fn word(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes([b[i], b[i + 1]])
}
fn long(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(b[i..i + 4].try_into().unwrap())
}
fn put(b: &mut [u8], i: usize, n: u16) {
    b[i..i + 2].copy_from_slice(&n.to_le_bytes());
}
fn put_long(b: &mut [u8], i: usize, n: u32) {
    b[i..i + 4].copy_from_slice(&n.to_le_bytes());
}

#[derive(Debug, Clone, Copy)]
pub struct Stats {
    pub cluster_bytes: u32,
    pub clusters: u32,
    pub free: u32,
    pub serial: u32,
}

pub struct Filesystem<D> {
    device: D,
    stats: Stats,
    sector: usize,
    bits: usize,
    fat_start: u64,
    fat_bytes: u64,
    copies: u8,
    table: Vec<u8>,
    dirty: BTreeSet<usize>,
    /// The table was written since the last flush.
    unflushed: bool,
    info: Option<u64>,
    next: u32,
    root: u32,
    fixed_root: usize,
    data: u64,
    writable: bool,
    /// The boot sector said the volume was in use or damaged before this
    /// mount. Leave it marked for fsck, as Linux does.
    unclean: bool,
    /// The disk may be as after an unmount, which the next change has to end.
    is_at_rest: bool,
    short: ShortName,
    page: CodePage,
}

struct Layout {
    sector: usize,
    per: u32,
    reserved: u32,
    copies: u8,
    fixed_root: usize,
    fat32: bool,
    data_sector: u32,
    clusters: u32,
    bits: usize,
    root: u32,
    fat_bytes: u64,
}

impl Layout {
    fn parse(b: &[u8], bytes: u64, logical: u32) -> Result<Self> {
        let sector = word(b, 11) as usize;
        let per = b[13] as u32;
        let reserved = word(b, 14) as u32;
        let copies = b[16];
        let fixed_root = word(b, 17) as usize * 32;
        let small_fat = word(b, 22) as u32;
        let fat32 = small_fat == 0;
        let fat = if fat32 { long(b, 36) } else { small_fat };
        let total = match word(b, 19) {
            0 => long(b, 32),
            n => n as u32,
        };
        if !matches!(sector, 512 | 1024 | 2048 | 4096)
            || sector < logical as usize
            || !per.is_power_of_two()
            || reserved == 0
            || copies == 0
            || fat == 0
            || !(b[21] == 0xf0 || b[21] >= 0xf8)
            || !fixed_root.is_multiple_of(sector)
            || fat32 != (fixed_root == 0)
            || u64::from(total) * sector as u64 > bytes
        {
            return Err(Error::Invalid);
        }
        let data_sector = fat
            .checked_mul(copies as u32)
            .and_then(|n| n.checked_add(reserved + (fixed_root / sector) as u32))
            .ok_or(Error::Invalid)?;
        let clusters = total.checked_sub(data_sector).ok_or(Error::Invalid)? / per;
        let bits = if fat32 {
            32
        } else if clusters < 4085 {
            12
        } else {
            16
        };
        let root = if fat32 { long(b, 44) } else { 0 };
        let fat_bytes = u64::from(fat) * sector as u64;
        if clusters == 0
            || clusters > 0x0fff_fff5
            || (!fat32 && clusters >= 65525)
            || (fat32 && !(2..clusters + 2).contains(&root))
            || u64::from(clusters + 2) * bits as u64 > fat_bytes * 8
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            sector,
            per,
            reserved,
            copies,
            fixed_root,
            fat32,
            data_sector,
            clusters,
            bits,
            root,
            fat_bytes,
        })
    }
}

/// Read the serial and volume entry without mounting or loading the FAT.
/// The boot sector's label can be stale after a rename.
pub fn identity(
    boot: &[u8; 512],
    bytes: u64,
    logical: u32,
    mut read: impl FnMut(u64, &mut [u8]) -> Result<()>,
) -> Result<(u32, [u8; 11])> {
    let layout = Layout::parse(boot, bytes, logical)?;
    let serial = if layout.fat32 {
        long(boot, 67)
    } else if matches!(boot[38], 0x28 | 0x29) {
        long(boot, 39)
    } else {
        0
    };
    let sector = layout.sector as u64;
    let cluster = sector * u64::from(layout.per);
    let data = sector * u64::from(layout.data_sector);
    let mut next = layout.root;
    let mut buf = [0; 512];
    // Bound I/O even if a corrupt FAT sends us around a cycle.
    for _ in 0..99 {
        let (start, size) = if layout.fat32 {
            if !(2..layout.clusters + 2).contains(&next) {
                break;
            }
            (data + u64::from(next - 2) * cluster, cluster)
        } else {
            let size = layout.fixed_root as u64;
            (data - size, size)
        };
        for at in (start..start + size).step_by(512) {
            read(at, &mut buf)?;
            for entry in buf.as_chunks::<32>().0 {
                if entry[0] == 0 {
                    return Ok((serial, [0; 11]));
                }
                if entry[0] != 0xe5
                    && entry[11] & 0x18 == 8
                    && entry[11] & 0x3f != 0x0f
                    && word(entry, 20) == 0
                    && word(entry, 26) == 0
                {
                    let mut name: [u8; 11] = entry[..11].try_into().unwrap();
                    if name[0] == 5 {
                        name[0] = 0xe5;
                    }
                    return Ok((serial, name));
                }
            }
        }
        if !layout.fat32 {
            break;
        }
        let at = sector * u64::from(layout.reserved) + u64::from(next) * 4;
        read(at, &mut buf[..4])?;
        next = long(&buf, 0) & 0x0fff_ffff;
    }
    Ok((serial, [0; 11]))
}

impl<D: BlockDevice> Filesystem<D> {
    pub fn mount(device: D, writable: bool, short: ShortName) -> Result<Self> {
        let (mut fs, _) = Self::read_from(device, short)?;
        if writable {
            fs.writable = true;
            fs.mark_clean(false)?;
        }
        Ok(fs)
    }

    /// The volume on `device`, to read only, and its boot sector.
    fn read_from(device: D, short: ShortName) -> Result<(Self, Vec<u8>)> {
        if device.bytes() < 512 {
            return Err(Error::Invalid);
        }
        let mut b = vec![0; 512];
        device.read(0, &mut b)?;
        let Layout {
            sector,
            per,
            reserved,
            copies,
            fixed_root,
            fat32,
            data_sector,
            clusters,
            bits,
            root,
            fat_bytes,
        } = Layout::parse(&b, device.bytes(), device.logical())?;
        // Only keep sectors that can address data. An oversized BPB must
        // not make a mount consume all the kernel's memory.
        let len = ((clusters as usize + 2) * bits).div_ceil(8 * sector) * sector;
        if len > 32 << 20 {
            return Err(Error::NoMemory);
        }
        let fat_start = u64::from(reserved) * sector as u64;
        let mut table = vec![0; len];
        device.read(fat_start, &mut table)?;
        let mut next = 2;
        let mut info = None;
        if fat32 {
            let s = word(&b, 48).max(1) as u32;
            if s < reserved {
                let at = u64::from(s) * sector as u64;
                let mut buf = vec![0; 512];
                device.read(at, &mut buf)?;
                if long(&buf, 0) == 0x4161_5252 && long(&buf, 484) == 0x6141_7272 {
                    info = Some(at);
                    let hint = long(&buf, 492);
                    if (2..clusters + 2).contains(&hint) {
                        next = hint;
                    }
                }
            }
        }
        let mut fs = Self {
            device,
            sector,
            bits,
            fat_start,
            fat_bytes,
            copies,
            table,
            dirty: BTreeSet::new(),
            unflushed: false,
            info,
            next,
            root,
            fixed_root,
            data: u64::from(data_sector) * sector as u64,
            writable: false,
            unclean: b[if fat32 { 65 } else { 37 }] & 1 != 0,
            is_at_rest: false,
            short,
            page: CodePage::default(),
            stats: Stats {
                cluster_bytes: per * sector as u32,
                clusters,
                free: 0,
                serial: long(&b, if fat32 { 67 } else { 39 }),
            },
        };
        fs.stats.free = (2..clusters + 2).filter(|&n| fs.get(n) == 0).count() as u32;
        fs.directory(root)?;
        Ok((fs, b))
    }

    pub fn set_code_page(&mut self, page: CodePage) {
        self.page = page;
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }
    pub fn root(&self) -> u32 {
        self.root
    }
    pub fn writable(&self) -> bool {
        self.writable
    }
    /// Every change comes by here first.
    fn check_write(&mut self) -> Result<()> {
        if !self.writable {
            return Err(Error::ReadOnly);
        }
        if self.is_at_rest {
            self.mark_clean(false)?;
            self.is_at_rest = false;
        }
        Ok(())
    }
    /// Where the boot sector says whether the volume is in use, which Linux and
    /// dosfstools look at as well as at the table.
    fn mark_at(&self) -> u64 {
        match self.bits {
            32 => 65,
            _ => 37,
        }
    }
    fn mark_clean(&mut self, clean: bool) -> Result<()> {
        if clean && self.unclean {
            return Ok(());
        }
        let mask = match self.bits {
            16 => 0x8000,
            32 => 0x0800_0000,
            _ => 0,
        };
        if mask != 0 {
            self.set(
                1,
                if clean {
                    self.get(1) | mask
                } else {
                    self.get(1) & !mask
                },
            );
        }
        let at = self.mark_at();
        let mut state = [0];
        self.device.read(at, &mut state)?;
        state[0] = state[0] & !1 | u8::from(!clean);
        self.device.write(at, &state)?;
        self.sync()
    }
    pub fn sync(&mut self) -> Result<()> {
        self.persist()?;
        self.device.flush()?;
        self.unflushed = false;
        Ok(())
    }
    pub fn remount(&mut self, writable: bool) -> Result<()> {
        if writable == self.writable {
            return Ok(());
        }
        if !writable {
            self.sync()?;
        }
        if let Err(error) = self.mark_clean(!writable) {
            // A failed flush may have left only some of the markers changed.
            let _ = self.mark_clean(!self.writable);
            return Err(error);
        }
        self.writable = writable;
        self.is_at_rest = false;
        Ok(())
    }
    pub fn unmount(&mut self) -> Result<()> {
        self.remount(false)
    }

    fn persist(&mut self) -> Result<()> {
        if self.dirty.is_empty() {
            return Ok(());
        }
        self.unflushed = true;
        for &index in &self.dirty {
            let start = index * self.sector;
            for copy in 0..self.copies {
                let at = self.fat_start + u64::from(copy) * self.fat_bytes + start as u64;
                self.device
                    .write(at, &self.table[start..start + self.sector])?;
            }
        }
        if let Some(at) = self.info {
            let mut bytes = [0; 8];
            put_long(&mut bytes, 0, self.stats.free);
            put_long(&mut bytes, 4, self.next_free().unwrap_or(u32::MAX));
            self.device.write(at + 488, &bytes)?;
        }
        self.dirty.clear();
        Ok(())
    }

    fn get(&self, n: u32) -> u32 {
        let i = n as usize * self.bits / 8;
        match self.bits {
            12 => (word(&self.table, i) as u32 >> (4 * (n & 1))) & 0xfff,
            16 => word(&self.table, i) as u32,
            _ => long(&self.table, i) & 0x0fff_ffff,
        }
    }
    fn set(&mut self, n: u32, value: u32) {
        let i = n as usize * self.bits / 8;
        self.dirty.insert(i / self.sector);
        match self.bits {
            12 => {
                self.dirty.insert((i + 1) / self.sector);
                let shift = 4 * (n & 1);
                let old = word(&self.table, i) & !(0xfff << shift);
                put(&mut self.table, i, old | ((value as u16 & 0xfff) << shift));
            }
            16 => put(&mut self.table, i, value as u16),
            _ => {
                let top = long(&self.table, i) & 0xf000_0000;
                put_long(&mut self.table, i, top | (value & 0x0fff_ffff));
            }
        }
    }

    fn next_free(&mut self) -> Option<u32> {
        if self.stats.free == 0 {
            return None;
        }
        self.next = (self.next..self.stats.clusters + 2)
            .chain(2..self.next)
            .find(|&n| self.get(n) == 0)?;
        Some(self.next)
    }
    fn cluster(&self, n: u32) -> u64 {
        self.data + u64::from(n - 2) * u64::from(self.stats.cluster_bytes)
    }
    fn chain(&self, mut n: u32, limit: usize) -> Result<Vec<u32>> {
        let mut chain = Vec::new();
        if n == 0 {
            return Ok(chain);
        }
        let end = match self.bits {
            12 => 0xff8,
            16 => 0xfff8,
            _ => 0x0fff_fff8,
        };
        // Brent's cycle check keeps a corrupt loop from growing the vector.
        let mut anchor = n;
        loop {
            if !(2..self.stats.clusters + 2).contains(&n) || chain.len() >= limit {
                return Err(Error::Corrupt);
            }
            chain.push(n);
            if chain.len().is_power_of_two() {
                anchor = n;
            }
            n = self.get(n);
            if n >= end {
                return Ok(chain);
            }
            if n == anchor {
                return Err(Error::Corrupt);
            }
        }
    }
    fn resize(&mut self, chain: &mut Vec<u32>, count: usize) -> Result<()> {
        self.check_write()?;
        if count > chain.len() + self.stats.free as usize {
            return Err(Error::NoSpace);
        }
        if count < chain.len() {
            for n in chain.drain(count..) {
                self.set(n, 0);
                self.next = self.next.min(n);
                self.stats.free += 1;
            }
            if let Some(&last) = chain.last() {
                self.set(last, u32::MAX);
            }
        }
        while chain.len() < count {
            let adjacent = chain
                .last()
                .map(|n| n + 1)
                .filter(|&n| n < self.stats.clusters + 2 && self.get(n) == 0);
            let n = adjacent
                .or_else(|| self.next_free())
                .ok_or(Error::Corrupt)?;
            if let Some(&last) = chain.last() {
                self.set(last, n);
            }
            self.set(n, u32::MAX);
            self.next = n + 1;
            chain.push(n);
            self.stats.free -= 1;
        }
        Ok(())
    }
}
