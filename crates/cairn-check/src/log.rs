use super::*;
use items::{extent, last_byte};

impl Prefix {
    pub(super) fn log(&mut self, scan: &mut Scan<'_, impl Device>) {
        let mut buf = vec![0; 512];
        while self.sectors < RING {
            let offset = (self.head + self.sectors) % RING;
            let sector = u64::from(offset) + 16;
            if !scan.read(sector, &mut buf[..512]) {
                return;
            }
            let len = word(&buf) as usize;
            let generation = long(&buf[4..]);
            let at = format!("log sector {sector}");
            let next = self.generation.checked_add(1) == Some(generation);
            let linked = word(&buf[12..]) == self.chain;
            let fits = (21..=(RING - self.sectors) as usize * 512).contains(&len);
            if !next || !linked {
                // The ring has been round before, so what follows the last
                // record can be any part of an old one. Only a whole record
                // that is newer has lost its predecessor. One part of the
                // header that is right tells a damaged record.
                if generation > self.generation && fits && self.is_record(scan, offset, len) {
                    scan.report.errors.push(format!(
                        "{at}: broken record chain at generation {generation}"
                    ));
                } else if next || (linked && self.chain != 0) {
                    scan.report
                        .interrupted
                        .push(format!("{at}: damaged record header"));
                }
                return;
            }
            if !fits {
                scan.report
                    .errors
                    .push(format!("{at}: invalid record length {len}"));
                return;
            }
            let sectors = len.div_ceil(512) as u32;
            if !scan.record(offset, len, &mut buf) {
                return;
            }
            let sum = checksum(&buf[..len - 4]);
            if sum != word(&buf[len - 4..]) {
                scan.report
                    .interrupted
                    .push(format!("{at}: record checksum mismatch"));
                return;
            }
            let mut changes = Vec::new();
            let mut pos = 16;
            while pos < len - 4 {
                let b = &buf[pos..len - 4];
                if b.len() < 21 {
                    scan.report
                        .errors
                        .push(format!("{at} byte {pos}: truncated change"));
                    return;
                }
                let k = key(b);
                let size = word(&b[17..]);
                let value = if size == u32::MAX {
                    None
                } else {
                    let Some(value) = b[21..].get(..size as usize) else {
                        scan.report
                            .errors
                            .push(format!("{at} byte {pos}: change outside record"));
                        return;
                    };
                    Some(value)
                };
                // Validate direct writes before changing any part of the
                // recovered state. They can arrive after the record.
                if k.1 == 8 {
                    if let Some(v) = value {
                        if !self.state.direct(scan, v, &at) {
                            return;
                        }
                    }
                }
                changes.push((pos, k, value));
                pos += 21 + value.map_or(0, <[u8]>::len);
            }
            for (pos, k, value) in changes {
                self.state.change(
                    k,
                    value,
                    generation,
                    &format!("{at} byte {pos}"),
                    scan.report,
                );
            }
            self.state.validate(&at, scan.report);
            self.chain = sum;
            self.generation = generation;
            self.sectors += sectors;
        }
    }
}

impl Prefix {
    /// Whether the checksum of the `len` bytes at an offset of the ring is
    /// that of a record.
    fn is_record(&self, scan: &mut Scan<'_, impl Device>, offset: u32, len: usize) -> bool {
        let mut buf = Vec::new();
        scan.record(offset, len, &mut buf) && checksum(&buf[..len - 4]) == word(&buf[len - 4..])
    }
}

impl<D: Device> Scan<'_, D> {
    /// Reads the sectors with the `len` bytes of a record.
    fn record(&mut self, offset: u32, len: usize, buf: &mut Vec<u8>) -> bool {
        let sectors = len.div_ceil(512) as u32;
        buf.resize(sectors as usize * 512, 0);
        let split = sectors.min(RING - offset) as usize * 512;
        self.read(u64::from(offset) + 16, &mut buf[..split])
            && (split == buf.len() || self.read(16, &mut buf[split..]))
    }
}

impl State {
    fn direct(&self, scan: &mut Scan<'_, impl Device>, v: &[u8], at: &str) -> bool {
        let Some((start, n)) = extent(v) else {
            return true;
        };
        if !self.fits(start, n) {
            return true;
        }
        let mut page = [0; BLOCK];
        for i in 0..n {
            let block = start + i;
            if !scan.read(u64::from(block) * 8, &mut page) {
                return false;
            }
            if checksum(&page) != word(&v[12 + i as usize * 4..]) {
                scan.report
                    .interrupted
                    .push(format!("{at}: direct block {block} checksum mismatch"));
                return false;
            }
        }
        true
    }

    fn change(
        &mut self,
        k: Key,
        value: Option<&[u8]>,
        generation: u64,
        at: &str,
        report: &mut Report,
    ) {
        let (id, tag, arg) = k;
        if tag <= ORPHAN {
            self.item(k, value, generation, false, at, report);
            return;
        }
        let v = value.unwrap_or_default();
        match tag {
            8 if extent(v).is_some() => {
                let (start, n) = extent(v).unwrap();
                if self.fits(start, n) {
                    for i in 0..n {
                        self.claim(
                            start + i,
                            generation,
                            word(&v[12 + i as usize * 4..]),
                            None,
                            at,
                            report,
                        );
                    }
                }
                self.item((id, EXTENT, arg), Some(v), generation, false, at, report);
            }
            9 if id == 0 && v.len() == 4 && arg <= u64::from(u32::MAX) => {
                let start = arg as u32;
                let count = word(v);
                if !self.fits(start, count) {
                    report
                        .errors
                        .push(format!("{at}: FREE {start}+{count} outside data area"));
                    return;
                }
                for block in start..start + count {
                    self.touched.insert(block);
                    if let Some(a) = self.blocks.get_mut(&block) {
                        if !a.retired {
                            a.retired = true;
                            continue;
                        }
                    }
                    report
                        .errors
                        .push(format!("{at}: FREE of unallocated block {block}"));
                }
            }
            10 if !v.is_empty() && v.len().is_multiple_of(BLOCK) => {
                if !self.overlay(id, arg, v) {
                    report
                        .errors
                        .push(format!("{at}: PAGE outside extent {k:?}"));
                }
            }
            11 if (5..=1048580).contains(&v.len()) => {
                let start = word(v);
                let count = (v.len() - 4).div_ceil(BLOCK) as u32;
                if !self.fits(start, count) {
                    report
                        .errors
                        .push(format!("{at}: LOGGED {start}+{count} outside data area"));
                    return;
                }
                let mut desc = v[..4].to_vec();
                desc.extend(generation.to_le_bytes());
                for (i, chunk) in v[4..].chunks(BLOCK).enumerate() {
                    let mut page = [0; BLOCK];
                    page[..chunk.len()].copy_from_slice(chunk);
                    let sum = checksum(&page);
                    self.claim(
                        start + i as u32,
                        generation,
                        sum,
                        Some(last_byte(chunk)),
                        at,
                        report,
                    );
                    desc.extend(sum.to_le_bytes());
                }
                self.item(
                    (id, EXTENT, arg),
                    Some(&desc),
                    generation,
                    false,
                    at,
                    report,
                );
            }
            _ => report
                .errors
                .push(format!("{at}: invalid log operation {k:?}")),
        }
    }

    fn overlay(&mut self, id: u64, arg: u64, v: &[u8]) -> bool {
        let Some((k, desc)) = self
            .items
            .range_mut((id, EXTENT, 0)..=(id, EXTENT, arg))
            .next_back()
        else {
            return false;
        };
        let (start, n) = extent(desc).unwrap();
        let offset = arg - k.2;
        if offset >= u64::from(n) || v.len() / BLOCK > n as usize - offset as usize {
            return false;
        }
        self.changed.insert(id);
        for (i, page) in v.as_chunks::<BLOCK>().0.iter().enumerate() {
            let index = offset as usize + i;
            let Some(a) = self.blocks.get_mut(&(start + index as u32)) else {
                return false;
            };
            if a.retired {
                return false;
            }
            a.sum = checksum(page);
            a.last_byte = Some(last_byte(page));
            desc[12 + index * 4..16 + index * 4].copy_from_slice(&a.sum.to_le_bytes());
        }
        true
    }
}
