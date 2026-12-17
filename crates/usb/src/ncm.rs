//! CDC NCM transfer blocks. Offsets are from the NTH. Sending aligns the
//! payload after each Ethernet header as the function asks, as Linux does;
//! receiving takes tables and datagrams wherever the device puts them.
use alloc::{vec, vec::Vec};
use core::ops::Range;

const MAX_BLOCK: usize = 32 * 1024;
const MAX_FRAMES: usize = 64;

fn word(b: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?) as usize)
}
fn long(b: &[u8], at: usize) -> Option<usize> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?) as usize)
}

#[derive(Clone, Copy, Debug)]
pub struct Format {
    width: usize,
    limit: usize,
    divisor: usize,
    remainder: usize,
    alignment: usize,
    count: usize,
}

#[derive(Clone, Copy, Debug)]
pub struct Parameters {
    pub input: Format,
    pub output: Format,
}

impl Parameters {
    /// GET_NTB_PARAMETERS. Bound even the 32-bit format to the driver's
    /// receive allocation and the amount of work in a single block.
    pub fn parse(b: &[u8]) -> Option<Self> {
        if !(28..=b.len()).contains(&word(b, 0)?) {
            return None;
        }
        let width = match word(b, 2)? & 3 {
            1 | 3 => 2,
            2 => 4,
            _ => return None,
        };
        let side = |at, count| {
            let limit = long(b, at)?.min(MAX_BLOCK);
            let divisor = word(b, at + 4)?;
            let remainder = word(b, at + 6)?;
            let alignment = word(b, at + 8)?;
            if limit < 2048
                || ![divisor, alignment]
                    .iter()
                    .all(|n| n.is_power_of_two() && (4..limit).contains(n))
                || remainder >= divisor
            {
                return None;
            }
            Some(Format {
                width,
                limit,
                divisor,
                remainder,
                alignment,
                count,
            })
        };
        let count = match word(b, 26)? {
            0 => MAX_FRAMES,
            n => n.min(MAX_FRAMES),
        };
        Some(Self {
            input: side(4, MAX_FRAMES)?,
            output: side(16, count)?,
        })
    }
}

impl Format {
    pub fn size(self) -> usize {
        self.limit
    }
    /// The most datagrams one block may carry.
    pub fn count(self) -> usize {
        self.count
    }
    pub fn wide(self) -> bool {
        self.width == 4
    }
    fn nth(self) -> usize {
        8 + 2 * self.width
    }
    fn ndp(self) -> usize {
        4 * self.width
    }
    fn signature(self) -> &'static [u8; 4] {
        if self.wide() {
            b"ncmh"
        } else {
            b"NCMH"
        }
    }
    fn table(self) -> &'static [u8; 4] {
        if self.wide() {
            b"ncm0"
        } else {
            b"NCM0"
        }
    }
    fn read(self, b: &[u8], at: usize) -> Option<usize> {
        if self.wide() {
            long(b, at)
        } else {
            word(b, at)
        }
    }
    fn put(self, b: &mut [u8], at: usize, n: usize) {
        b[at..at + self.width].copy_from_slice(&(n as u32).to_le_bytes()[..self.width])
    }
    fn aligned(self, at: usize) -> usize {
        at + (self.remainder.wrapping_sub(at + 14) & (self.divisor - 1))
    }

    /// Append as many whole frames as fit. The caller retains the first
    /// one left over for the next block.
    pub fn build<'a>(
        self,
        seq: u16,
        frames: impl Iterator<Item = &'a [u8]>,
    ) -> Option<(Vec<u8>, usize)> {
        let mut block = vec![0; self.nth()];
        let mut entries = Vec::new();
        for frame in frames.take(self.count) {
            let start = self.aligned(block.len());
            let end = start.checked_add(frame.len())?;
            let size = self.ndp() + 2 * self.width * (entries.len() + 2);
            if frame.len() < 14
                || end > self.limit
                || end.next_multiple_of(self.alignment) + size > self.limit
            {
                break;
            }
            block.resize(start, 0);
            block.extend_from_slice(frame);
            entries.push((start, frame.len()));
        }
        if entries.is_empty() {
            return None;
        }
        let table = block.len().next_multiple_of(self.alignment);
        let size = self.ndp() + 2 * self.width * (entries.len() + 1);
        block.resize(table + size, 0);
        block[..4].copy_from_slice(self.signature());
        block[4..6].copy_from_slice(&(self.nth() as u16).to_le_bytes());
        block[6..8].copy_from_slice(&seq.to_le_bytes());
        self.put(&mut block, 8, table + size);
        self.put(&mut block, 8 + self.width, table);
        block[table..table + 4].copy_from_slice(self.table());
        block[table + 4..table + 6].copy_from_slice(&(size as u16).to_le_bytes());
        let mut pos = table + self.ndp();
        for &(start, len) in &entries {
            self.put(&mut block, pos, start);
            self.put(&mut block, pos + self.width, len);
            pos += 2 * self.width;
        }
        Some((block, entries.len()))
    }

    /// Validate the entire chain before lending any part of the buffer.
    /// Each header, table and datagram must occupy disjoint bytes.
    pub fn frames(self, b: &[u8]) -> Option<Vec<Range<usize>>> {
        if b.get(..4)? != self.signature() || word(b, 4)? != self.nth() {
            return None;
        }
        let length = self.read(b, 8)?;
        if length > self.limit {
            return None;
        }
        let b = b.get(..length)?;
        let mut next = self.read(b, 8 + self.width)?;
        let mut frames = Vec::new();
        let mut occupied = Vec::new();
        let mut claim = |range: Range<usize>| {
            if range.start < self.nth()
                || range.end > length
                || occupied.len() >= 2 * MAX_FRAMES
                || occupied
                    .iter()
                    .any(|r: &Range<usize>| r.start < range.end && range.start < r.end)
            {
                return None;
            }
            occupied.push(range);
            Some(())
        };
        while next != 0 {
            let table = b.get(next..)?;
            let size = word(table, 4)?;
            claim(next..next.checked_add(size)?)?;
            let table = table.get(..size)?;
            if table.get(..4)? != self.table()
                || !size.is_multiple_of(2 * self.width)
                || size < self.ndp() + 4 * self.width
            {
                return None;
            }
            next = self.read(table, if self.wide() { 8 } else { 6 })?;
            let mut pos = self.ndp();
            loop {
                let at = self.read(table, pos)?;
                let len = self.read(table, pos + self.width)?;
                if at == 0 && len == 0 {
                    break;
                }
                if len < 14 || at > length || frames.len() >= self.count {
                    return None;
                }
                let range = at..at.checked_add(len)?;
                claim(range.clone())?;
                frames.push(range);
                pos += 2 * self.width;
            }
        }
        (!frames.is_empty()).then_some(frames)
    }
}
