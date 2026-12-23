use super::*;
#[allow(deprecated)]
use std::hash::{Hasher, SipHasher};

#[derive(PartialEq)]
pub(super) struct Link {
    child: u64,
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

// What has a hash in its key: 55 bits of it, then seven for a slot.
#[allow(deprecated)]
fn hashes_to(secret: [u64; 2], key: u64, bytes: &[u8]) -> bool {
    let mut hasher = SipHasher::new_with_keys(secret[0], secret[1]);
    hasher.write(bytes);
    key < 1 << 62 && key >> 7 == hasher.finish() >> 9
}

fn link(secret: [u64; 2], parent: u64, position: u64, b: &[u8]) -> Option<Link> {
    let name = b.get(9..)?;
    if b[8] > 6 || !valid_name(name) || !hashes_to(secret, position, name) {
        return None;
    }
    Some(Link {
        child: long(b),
        parent,
        kind: b[8],
        name: name.to_vec(),
    })
}

fn valid_parent(secret: [u64; 2], position: u64, b: &[u8]) -> bool {
    b.len() > 8 && valid_name(&b[8..]) && hashes_to(secret, position, b)
}

fn attribute_name(b: &[u8]) -> Option<&[u8]> {
    let name = b.get(1..1 + usize::from(*b.first()?))?;
    (!name.is_empty() && !name.contains(&0)).then_some(name)
}

/// The fields of an inode that the rest of the volume has to agree with.
struct Inode {
    kind: u8,
    links: u32,
    size: u64,
}

fn valid_inode(id: u64, generation: u64, b: &[u8]) -> bool {
    if b.len() != 71 {
        return false;
    }
    let perm = u16::from_le_bytes([b[1], b[2]]);
    let changed = long(&b[31..]);
    b[0] <= 6
        && perm <= 0o7777
        && (matches!(b[0], 3 | 4) || word(&b[15..]) == 0)
        && long(&b[23..]) < 1 << 63
        && changed <= generation
        && (id == 1 || changed > 0)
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
    fn update_name(&mut self, k: Key, value: &[u8], insert: bool) -> bool {
        let Some(link) = link(self.secret, k.0, k.2, value) else {
            return false;
        };
        self.changed.insert(link.child);
        let links = self.incoming.entry(link.child).or_default();
        if insert {
            links.push(link);
        } else {
            links.retain(|v| *v != link);
        }
        true
    }

    // Two items in the slots of one hash must not say the same.
    fn repeats(&self, k: Key, same: impl Fn(&[u8]) -> bool) -> bool {
        let first = k.2 & !127;
        self.items
            .range((k.0, k.1, first)..=(k.0, k.1, first | 127))
            .any(|(other, v)| *other != k && same(v))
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
        if k.1 == NAME {
            self.update_name(k, old, false);
        } else if k.1 == ORPHAN {
            self.changed.insert(k.2);
        } else if k.1 == EXTENT {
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
        let object = if tag == ORPHAN { arg } else { id };
        if (id == 0) != (tag == ORPHAN)
            || object == 0
            || object == u64::MAX
            || (checkpoint && object >= self.next)
            || !(INODE..=ORPHAN).contains(&tag)
            || (matches!(tag, INODE | INLINE) && arg != 0)
        {
            report.errors.push(format!("{at}: invalid item key {k:?}"));
            return;
        }
        if !checkpoint && tag == INODE {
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
                INODE => valid_inode(id, generation, b),
                NAME => {
                    !self.repeats(k, |v| v.get(9..) == b.get(9..)) && self.update_name(k, b, true)
                }
                INLINE => b.len() < BLOCK,
                EXTENT => {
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
                            && t == EXTENT
                            && offset + u64::from(extent(prev).unwrap().1) > arg
                        {
                            report
                                .errors
                                .push(format!("{at}: extent {k:?} overlaps preceding extent"));
                        }
                    }
                    if self
                        .items
                        .range(k..(id, EXTENT, arg + u64::from(n)))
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
                PARENT => valid_parent(self.secret, arg, b) && !self.repeats(k, |v| v == b),
                ATTRIBUTE => attribute_name(b).is_some_and(|name| {
                    hashes_to(self.secret, arg, name)
                        && !self.repeats(k, |v| attribute_name(v) == Some(name))
                }),
                _ => {
                    self.changed.insert(arg);
                    matches!(b.len(), 0 | 8)
                }
            };
        if valid {
            self.items.insert(k, b.to_vec());
        } else {
            report
                .errors
                .push(format!("{at}: invalid item {k:?} length or value"));
        }
    }

    fn inode(&self, id: u64) -> Option<Inode> {
        self.items.get(&(id, INODE, 0)).map(|v| Inode {
            kind: v[0],
            links: word(&v[19..]),
            size: long(&v[23..]),
        })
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
            if self.inode(id).is_none_or(|v| v.kind != 0) {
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
            // The object that orphans are listed under is none.
            if id == 0 {
                continue;
            }
            let links = self.incoming.get(&id).map_or(&[][..], Vec::as_slice);
            let orphan = self.items.get(&(0, ORPHAN, id));
            let Some(Inode {
                kind,
                links: count,
                size,
            }) = self.inode(id)
            else {
                if !links.is_empty() {
                    report
                        .errors
                        .push(format!("{at}: directory entry without inode {id}"));
                }
                if id == 1
                    || orphan.is_some()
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
            // The root has one link and no name.
            let names = count.checked_sub(u32::from(id == 1));
            if names != Some(links.len() as u32) || (kind == 0 && count != 1) {
                report.errors.push(format!(
                    "{at}: inode {id} wrong link count {count} with {} names",
                    links.len()
                ));
            }
            let agrees = match orphan.map(Vec::as_slice) {
                None => count != 0,
                Some([]) => count == 0,
                // A file on its way to a smaller size.
                Some(goal) => count != 0 && kind == 1 && long(goal) < size,
            };
            if !agrees {
                report.errors.push(format!(
                    "{at}: inode {id} with {count} links disagrees with the orphans"
                ));
            }
            let mut parents: Vec<_> = self
                .items
                .range((id, PARENT, 0)..=(id, PARENT, u64::MAX))
                .map(|(_, v)| (long(v), &v[8..]))
                .collect();
            let mut named: Vec<_> = links.iter().map(|l| (l.parent, &l.name[..])).collect();
            parents.sort_unstable();
            named.sort_unstable();
            if parents != named || links.iter().any(|l| l.kind != kind) {
                report.errors.push(format!(
                    "{at}: inode {id} directory entry and parent disagree"
                ));
            }
            // Of an object with several names, only one path is followed. The
            // others end in directories, which are checked on their own.
            if (id == 1 && kind != 0) || (count != 0 && !self.reaches_root(id)) {
                report
                    .errors
                    .push(format!("{at}: inode {id} unreachable or directory cycle"));
            }
            if kind != 0
                && self
                    .items
                    .range((id, NAME, 0)..=(id, NAME, u64::MAX))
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
            let inline = self.items.get(&(id, INLINE, 0));
            let count = self.counts.get(&id).copied().unwrap_or(0);
            let valid = if !matches!(kind, 1 | 2) {
                size == 0 && inline.is_none() && count == 0
            } else if size < BLOCK as u64 {
                inline.is_some_and(|v| v.len() as u64 == size) && count == 0
            } else {
                // What no extent covers is a hole.
                let last = self
                    .items
                    .range((id, EXTENT, 0)..=(id, EXTENT, u64::MAX))
                    .next_back();
                kind == 1
                    && inline.is_none()
                    && last.is_none_or(|(k, v)| {
                        k.2 + u64::from(extent(v).unwrap().1) <= size.div_ceil(BLOCK as u64)
                    })
            };
            if !valid {
                report.errors.push(format!(
                    "{at}: inode {id} size {size} disagrees with content"
                ));
            }
        }
    }

    pub(super) fn verify_data(&mut self, scan: &mut Scan<'_, impl Device>) {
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
            let Some(Inode { kind: 1, size, .. }) = self.inode(id) else {
                continue;
            };
            let tail = (size % BLOCK as u64) as usize;
            if tail == 0 {
                continue;
            }
            let end = size.div_ceil(BLOCK as u64);
            let extents = (id, EXTENT, 0)..(id, EXTENT, end);
            if let Some((k, desc)) = self.items.range(extents).next_back() {
                let (start, n) = extent(desc).unwrap();
                if k.2 + u64::from(n) != end {
                    continue;
                }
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
