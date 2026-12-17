use super::*;

#[derive(PartialEq)]
pub(super) struct Link {
    parent: u64,
    kind: u8,
    name: Vec<u8>,
}

// Allocation and ownership change separately. A record can split an
// extent into slices, but it must neither lose nor duplicate a block.
pub(super) struct Allocation {
    pub birth: u64,
    pub sum: u32,
    pub owner: Option<(u64, u64)>,
    pub retired: bool,
    pub last_byte: Option<usize>,
}

fn valid_name(name: &[u8]) -> bool {
    (1..=255).contains(&name.len())
        && !matches!(name, b"." | b"..")
        && !name.contains(&0)
        && !name.contains(&b'/')
}

fn names(parent: u64, hash: u64, mut b: &[u8]) -> Option<Vec<Link>> {
    let mut names = Vec::new();
    while !b.is_empty() {
        if b.len() < 10 || b[8] > 2 {
            return None;
        }
        let end = 9 + b[9..].iter().position(|&v| v == 0).unwrap_or(b.len() - 9);
        let name = &b[9..end];
        let actual = name.iter().fold(0xcbf29ce484222325u64, |h, v| {
            (h ^ u64::from(*v)).wrapping_mul(0x100000001b3)
        });
        if !valid_name(name)
            || actual != hash
            || names.iter().any(|n: &Link| n.name == name)
            || end + 1 == b.len()
        {
            return None;
        }
        names.push(Link {
            parent,
            kind: b[8],
            name: name.to_vec(),
        });
        b = b.get(end + 1..).unwrap_or_default();
    }
    (!names.is_empty()).then_some(names)
}

pub(super) fn extent(b: &[u8]) -> Option<(u32, u32)> {
    if !(16..=1036).contains(&b.len()) || !b.len().is_multiple_of(4) {
        return None;
    }
    Some((word(b), (b.len() as u32 - 12) / 4))
}

pub(super) fn last_byte(bytes: &[u8]) -> usize {
    bytes.iter().rposition(|&v| v != 0).map_or(0, |i| i + 1)
}

impl State {
    fn update_names(&mut self, k: Key, value: &[u8], insert: bool) -> bool {
        let Some(entries) = names(k.0, k.2, value) else {
            return false;
        };
        let mut pos = 0;
        for entry in entries {
            let id = long(&value[pos..]);
            pos += 10 + entry.name.len();
            self.changed.insert(id);
            let links = self.incoming.entry(id).or_default();
            if insert {
                links.push(entry);
            } else {
                links.retain(|v| *v != entry);
            }
        }
        true
    }

    pub(super) fn claim(
        &mut self,
        block: u32,
        birth: u64,
        sum: u32,
        last: Option<usize>,
        at: &str,
        report: &mut Report,
    ) {
        if self.nodes.contains(&block) || self.blocks.contains_key(&block) {
            report
                .errors
                .push(format!("{at}: block {block} used twice"));
            return;
        }
        self.blocks.insert(
            block,
            Allocation {
                birth,
                sum,
                owner: None,
                retired: false,
                last_byte: last,
            },
        );
        if last.is_none() {
            self.unread.push(block);
        }
        self.touched.insert(block);
    }

    fn detach(&mut self, k: Key, old: &[u8]) {
        if k.1 == 2 {
            self.update_names(k, old, false);
        } else if k.1 == 4 {
            let (start, n) = extent(old).unwrap();
            *self.counts.entry(k.0).or_default() -= u64::from(n);
            for i in 0..n {
                let block = start + i;
                self.touched.insert(block);
                if let Some(a) = self.blocks.get_mut(&block) {
                    if a.owner == Some((k.0, k.2 + u64::from(i))) {
                        a.owner = None;
                    }
                }
            }
        }
    }

    pub(super) fn item(
        &mut self,
        k: Key,
        value: Option<&[u8]>,
        generation: u64,
        checkpoint: bool,
        at: &str,
        report: &mut Report,
    ) {
        let (id, tag, arg) = k;
        self.changed.insert(id);
        if id == 0
            || id == u64::MAX
            || (checkpoint && id >= self.next)
            || !(1..=5).contains(&tag)
            || (matches!(tag, 1 | 3) && arg != 0)
        {
            report.errors.push(format!("{at}: invalid item key {k:?}"));
            return;
        }
        if !checkpoint && tag == 1 {
            self.next = self.next.max(id + 1);
        }
        if let Some(old) = self.items.remove(&k) {
            if checkpoint {
                report.errors.push(format!("{at}: duplicate item {k:?}"));
            }
            self.detach(k, &old);
        } else if value.is_none() {
            report
                .errors
                .push(format!("{at}: delete absent item {k:?}"));
        }
        let Some(b) = value else { return };
        let valid = b.len() <= BLOCK
            && match tag {
                1 => {
                    b.len() == 18
                        && b[0] <= 2
                        && b[17] <= 1
                        && (b[0] == 1 || b[17] == 0)
                        && long(&b[9..]) <= generation
                        && (id == 1 || long(&b[9..]) > 0)
                }
                2 => self.update_names(k, b, true),
                3 => b.len() < BLOCK,
                4 => {
                    let Some((start, n)) = extent(b) else {
                        report.errors.push(format!("{at}: malformed extent {k:?}"));
                        return;
                    };
                    if !self.fits(start, n) || arg.checked_add(u64::from(n)).is_none() {
                        report.errors.push(format!(
                            "{at}: extent {k:?} block {start} count {n} outside data area"
                        ));
                        return;
                    }
                    let birth = long(&b[4..]);
                    if birth == 0 || birth > generation {
                        report
                            .errors
                            .push(format!("{at}: extent {k:?} invalid generation"));
                    }
                    if let Some((&(other, t, offset), prev)) = self.items.range(..k).next_back() {
                        if other == id
                            && t == 4
                            && offset + u64::from(extent(prev).unwrap().1) > arg
                        {
                            report
                                .errors
                                .push(format!("{at}: extent {k:?} overlaps preceding extent"));
                        }
                    }
                    if self
                        .items
                        .range(k..(id, 4, arg + u64::from(n)))
                        .next()
                        .is_some()
                    {
                        report
                            .errors
                            .push(format!("{at}: extent {k:?} overlaps next extent"));
                    }
                    *self.counts.entry(id).or_default() += u64::from(n);
                    for i in 0..n {
                        let block = start + i;
                        let sum = word(&b[12 + 4 * i as usize..]);
                        if checkpoint {
                            self.claim(block, birth, sum, None, at, report);
                        }
                        self.touched.insert(block);
                        let Some(a) = self.blocks.get_mut(&block) else {
                            report
                                .errors
                                .push(format!("{at}: extent {k:?} uses free block {block}"));
                            continue;
                        };
                        if a.retired || a.owner.is_some() {
                            report
                                .errors
                                .push(format!("{at}: block {block} used twice or retired"));
                        }
                        if a.birth != birth || a.sum != sum {
                            report.errors.push(format!(
                                "{at}: block {block} checksum or birth changed in extent slice"
                            ));
                        }
                        a.owner = Some((id, arg + u64::from(i)));
                    }
                    true
                }
                5 => valid_name(b),
                _ => false,
            };
        if valid {
            self.items.insert(k, b.to_vec());
        } else {
            report
                .errors
                .push(format!("{at}: invalid item {k:?} length or value"));
        }
    }

    fn inode(&self, id: u64) -> Option<(u8, u64)> {
        self.items.get(&(id, 1, 0)).map(|v| (v[0], long(&v[1..])))
    }

    fn reaches_root(&self, mut id: u64) -> bool {
        let mut seen = HashSet::new();
        while id != 1 {
            if !seen.insert(id) {
                return false;
            }
            let Some(link) = self.incoming.get(&id).and_then(|v| v.first()) else {
                return false;
            };
            id = link.parent;
            if !matches!(self.inode(id), Some((0, _))) {
                return false;
            }
        }
        true
    }

    // Only affected objects and blocks can change validity at a record
    // boundary. NAME edits also invalidate the children they mention.
    pub(super) fn validate(&mut self, at: &str, report: &mut Report) {
        for block in self.touched.drain() {
            if let Some(a) = self.blocks.get(&block) {
                if a.retired == a.owner.is_some() {
                    report.errors.push(format!(
                        "{at}: block {block} allocation disagrees with extent ownership"
                    ));
                }
            }
        }
        for id in std::mem::take(&mut self.changed) {
            let links = self.incoming.get(&id).map_or(&[][..], Vec::as_slice);
            let Some((kind, size)) = self.inode(id) else {
                if !links.is_empty() {
                    report
                        .errors
                        .push(format!("{at}: directory entry without inode {id}"));
                }
                if id == 1
                    || self
                        .items
                        .range((id, 0, 0)..=(id, 255, u64::MAX))
                        .next()
                        .is_some()
                {
                    report.errors.push(format!("{at}: missing inode {id}"));
                }
                continue;
            };
            let parents = self.items.range((id, 5, 0)..=(id, 5, u64::MAX)).count();
            if links.len() != usize::from(id != 1) {
                report.errors.push(format!(
                    "{at}: inode {id} wrong link count {}, expected {}",
                    links.len(),
                    usize::from(id != 1)
                ));
            }
            if parents != links.len()
                || links
                    .iter()
                    .any(|l| l.kind != kind || self.items.get(&(id, 5, l.parent)) != Some(&l.name))
            {
                report.errors.push(format!(
                    "{at}: inode {id} directory entry and parent disagree"
                ));
            }
            if (id == 1 && kind != 0) || !self.reaches_root(id) {
                report
                    .errors
                    .push(format!("{at}: inode {id} unreachable or directory cycle"));
            }
            if kind != 0
                && self
                    .items
                    .range((id, 2, 0)..=(id, 2, u64::MAX))
                    .next()
                    .is_some()
            {
                report
                    .errors
                    .push(format!("{at}: inode {id} has names outside a directory"));
            }
            if kind == 1 && size >= BLOCK as u64 && !size.is_multiple_of(BLOCK as u64) {
                self.tails.insert(id);
            }
            let inline = self.items.get(&(id, 3, 0));
            let count = self.counts.get(&id).copied().unwrap_or(0);
            let valid = if kind == 0 {
                size == 0 && inline.is_none() && count == 0
            } else if size < BLOCK as u64 {
                inline.is_some_and(|v| v.len() as u64 == size) && count == 0
            } else {
                let last = self.items.range((id, 4, 0)..=(id, 4, u64::MAX)).next_back();
                kind == 1
                    && inline.is_none()
                    && count == size.div_ceil(BLOCK as u64)
                    && last.is_some_and(|(k, v)| k.2 + u64::from(extent(v).unwrap().1) == count)
            };
            if !valid {
                report.errors.push(format!(
                    "{at}: inode {id} size {size} disagrees with content"
                ));
            }
        }
    }

    pub(super) fn verify_data(&mut self, scan: &mut Scan<impl Device>) {
        let mut data = [0; BLOCK];
        for block in self.unread.drain(..) {
            let a = self.blocks.get_mut(&block).unwrap();
            if a.last_byte.is_some() {
                continue;
            }
            if !scan.read(u64::from(block) * 8, &mut data) {
                continue;
            }
            if checksum(&data) != a.sum {
                scan.report
                    .errors
                    .push(format!("data block {block}: checksum mismatch"));
            }
            a.last_byte = Some(last_byte(&data));
        }
        for id in std::mem::take(&mut self.tails) {
            let Some((1, size)) = self.inode(id) else {
                continue;
            };
            let tail = (size % BLOCK as u64) as usize;
            if tail == 0 {
                continue;
            }
            if let Some((_, desc)) = self.items.range((id, 4, 0)..=(id, 4, u64::MAX)).next_back() {
                let (start, n) = extent(desc).unwrap();
                let block = start + n - 1;
                if self
                    .blocks
                    .get(&block)
                    .and_then(|a| a.last_byte)
                    .is_some_and(|last| last > tail)
                {
                    scan.report.errors.push(format!(
                        "inode {id} block {block}: nonzero data beyond size {size}"
                    ));
                }
            }
        }
    }
}
