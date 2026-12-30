use super::*;

#[derive(Clone, Copy)]
struct Pointer {
    block: u32,
    sum: u32,
    generation: u64,
}

impl Pointer {
    fn decode(b: &[u8]) -> Self {
        Self {
            block: word(b),
            sum: word(&b[4..]),
            generation: long(&b[8..]),
        }
    }
}

fn map_levels(blocks: u32) -> Vec<u32> {
    let groups = (blocks - FIRST - 19) / GROUP + 1;
    let mut levels = vec![groups * 8];
    while *levels.last().unwrap() > 1 {
        levels.push(levels.last().unwrap().div_ceil(512));
    }
    levels
}

impl Prefix {
    pub(super) fn checkpoint(&mut self, scan: &mut Scan<'_, impl Device>) -> bool {
        let most = scan.disk.blocks();
        if most < FIRST + 22 {
            scan.report.errors.push("block 0: volume too small".into());
            return false;
        }
        let mut best: Option<[u8; BLOCK]> = None;
        let mut bad = Vec::new();
        for slot in 0..2 {
            let mut b = [0; BLOCK];
            if scan.disk.read_sectors(slot * 8, &mut b).is_err() {
                bad.push(format!("superblock {slot}: read failed"));
                continue;
            }
            if b.starts_with(b"CAIRN") && &b[..8] != b"CAIRN006" {
                let version = String::from_utf8_lossy(&b[..8]);
                bad.push(format!(
                    "superblock {slot}: version {version} of the format, and only CAIRN006 is \
                     known: make the volume again"
                ));
                continue;
            }
            let is_whole = checksum(&b[..508]) == word(&b[508..]);
            let features = word(&b[152..]);
            if is_whole && features != 0 {
                scan.report.errors.push(format!(
                    "superblock {slot}: the volume uses features that are not known: {features:#x}"
                ));
                return false;
            }
            let blocks = word(&b[28..]);
            if !(FIRST + 22..=most).contains(&blocks) {
                bad.push(format!(
                    "superblock {slot}: invalid length of {blocks} blocks, and the device has {most}"
                ));
                continue;
            }
            let levels = map_levels(blocks);
            let root_home = FIRST + (levels[1..].iter().sum::<u32>() - 1) * GROUP + 16;
            let generation = long(&b[8..]);
            let root = Pointer::decode(&b[32..]);
            let before = bad.len();
            for (ok, reason) in [
                (&b[..8] == b"CAIRN006", "magic"),
                (is_whole, "checksum"),
                (
                    !b[72..136].iter().skip_while(|&&v| v != 0).any(|&v| v != 0),
                    "label",
                ),
                (
                    b[156..508].iter().chain(&b[512..]).all(|&v| v == 0),
                    "padding",
                ),
                (generation > 0, "generation"),
                (long(&b[16..]) >= 2, "object counter"),
                (word(&b[24..]) < RING, "log head"),
                (Self::root_valid(root, blocks, generation), "root pointer"),
                (
                    (root_home..=root_home + 1).contains(&word(&b[48..])),
                    "map root pointer",
                ),
            ] {
                if !ok {
                    bad.push(format!("superblock {slot}: invalid {reason}"));
                }
            }
            if bad.len() != before {
                continue;
            }
            if generation == self.generation && best != Some(b) {
                scan.report.errors.push(format!(
                    "superblock {slot}: another with the same generation"
                ));
            } else if generation > self.generation {
                self.generation = generation;
                best = Some(b);
            }
        }
        let Some(b) = best else {
            scan.report.errors.append(&mut bad);
            scan.report
                .errors
                .push("blocks 0 and 1: no valid checkpoint".into());
            return false;
        };
        scan.report.interrupted.append(&mut bad);
        self.head = word(&b[24..]);
        let state = &mut self.state;
        state.end = word(&b[28..]);
        state.next = long(&b[16..]);
        state.secret = [long(&b[136..]), long(&b[144..])];
        state.node(scan, Pointer::decode(&b[32..]), (0, 0, 0), None, None);
        state.changed.insert(1);
        state.validate("checkpoint", scan.report);
        state.maps(scan, &b[48..]);
        true
    }

    fn root_valid(root: Pointer, blocks: u32, generation: u64) -> bool {
        root.generation > 0
            && root.generation <= generation
            && root.block >= FIRST
            && root.block <= blocks - 4
            && (20..=GROUP - 4).contains(&((root.block - FIRST) % GROUP))
            && (root.block - FIRST).is_multiple_of(4)
    }
}

impl State {
    fn node(
        &mut self,
        scan: &mut Scan<'_, impl Device>,
        ptr: Pointer,
        low: Key,
        high: Option<Key>,
        expected: Option<u8>,
    ) {
        let block = ptr.block;
        if !self.fits(block, 4) {
            scan.report
                .errors
                .push(format!("node {block}: outside data area"));
            return;
        }
        if !(block - FIRST).is_multiple_of(4) {
            scan.report
                .errors
                .push(format!("node {block}: not at a multiple of four blocks"));
        }
        for n in block..block + 4 {
            if !self.nodes.insert(n) || self.blocks.contains_key(&n) {
                scan.report
                    .errors
                    .push(format!("node {block}: block {n} used twice"));
                return;
            }
        }
        let mut buf = vec![0; 4 * BLOCK];
        if !scan.read(u64::from(block) * 8, &mut buf) {
            return;
        }
        if checksum(&buf) != ptr.sum {
            scan.report
                .errors
                .push(format!("node {block}: checksum mismatch"));
        }
        let level = buf[0];
        let len = word(&buf[1..]) as usize;
        // The first leaf of several may be empty.
        let empty = level == 0 && low == (0, 0, 0) && high.is_some();
        let least = if empty { 5 } else { 6 };
        if level > 7 || expected.is_some_and(|v| level != v) || !(least..=buf.len()).contains(&len)
        {
            scan.report
                .errors
                .push(format!("node {block}: invalid level or length"));
            return;
        }
        if buf[len..].iter().any(|&v| v != 0) {
            scan.report
                .errors
                .push(format!("node {block}: nonzero padding"));
        }
        let mut children = Vec::new();
        let mut prev = None;
        let mut pos = 5;
        while pos < len {
            let at = format!("node {block} byte {pos}");
            let bytes = &buf[pos..len];
            if bytes.len() < if level == 0 { 21 } else { 33 } {
                scan.report.errors.push(format!("{at}: truncated entry"));
                break;
            }
            let k = key(bytes);
            if prev.is_some_and(|p| k <= p)
                || k < low
                || high.is_some_and(|h| k >= h)
                || (level > 0 && prev.is_none() && k != low)
            {
                scan.report
                    .errors
                    .push(format!("{at}: key {k:?} out of order or bounds"));
            }
            prev = Some(k);
            if level == 0 {
                let n = word(&bytes[17..]) as usize;
                if n > bytes.len() - 21 {
                    scan.report
                        .errors
                        .push(format!("{at}: item extends outside node"));
                    break;
                }
                self.item(
                    k,
                    Some(&bytes[21..21 + n]),
                    ptr.generation,
                    true,
                    &at,
                    scan.report,
                );
                pos += 21 + n;
            } else {
                let child = Pointer::decode(&bytes[17..]);
                if child.generation == 0 || child.generation > ptr.generation {
                    scan.report
                        .errors
                        .push(format!("{at}: invalid child generation"));
                }
                children.push((k, child));
                pos += 33;
            }
        }
        let mut upper = high;
        for (k, child) in children.into_iter().rev() {
            self.node(scan, child, k, upper, Some(level - 1));
            upper = Some(k);
        }
    }

    fn maps(&self, scan: &mut Scan<'_, impl Device>, root: &[u8]) {
        // Construct the expected bitmaps from the reachable blocks. Keep
        // only nonempty pages of allocation bits on sparse devices.
        let mut used = HashMap::new();
        for &block in self.nodes.iter().chain(self.blocks.keys()) {
            let n = block - FIRST;
            let page = used.entry(n / 32768).or_insert_with(|| vec![0u8; BLOCK]);
            page[(n as usize / 8) % BLOCK] |= 1 << (n % 8);
        }
        let levels = map_levels(self.end);
        let mut links = vec![(0, word(root), word(&root[4..]))];
        let mut buf = [0; BLOCK];
        for depth in (0..levels.len()).rev() {
            let mut next = Vec::new();
            for (i, block, sum) in links {
                let home = if depth == 0 {
                    FIRST + (i / 8) * GROUP + 2 * (i % 8)
                } else {
                    let ordinal = levels[1..depth].iter().sum::<u32>() + i;
                    FIRST + ordinal * GROUP + 16
                };
                if block != home && block != home + 1 {
                    scan.report.errors.push(format!(
                        "map level {depth} page {i}: invalid block {block}, expected {home} or {}",
                        home + 1
                    ));
                    continue;
                }
                if !scan.read(u64::from(block) * 8, &mut buf) {
                    continue;
                }
                if checksum(&buf) != sum {
                    scan.report
                        .errors
                        .push(format!("map block {block}: checksum mismatch"));
                }
                if depth > 0 {
                    let count = (levels[depth - 1] - i * 512).min(512) as usize;
                    for (j, b) in buf[..count * 8].as_chunks::<8>().0.iter().enumerate() {
                        next.push((i * 512 + j as u32, word(b), word(&b[4..])));
                    }
                    if buf[count * 8..].iter().any(|&b| b != 0) {
                        scan.report
                            .errors
                            .push(format!("map block {block}: nonzero index padding"));
                    }
                } else {
                    let mut expected = [0u8; BLOCK];
                    let first = u64::from(FIRST) + u64::from(i) * 32768;
                    let len = u64::from(self.end).saturating_sub(first).min(32768) as usize;
                    expected[..len / 8].fill(255);
                    if !len.is_multiple_of(8) {
                        expected[len / 8] = (1 << (len % 8)) - 1;
                    }
                    if i % 8 == 0 {
                        expected[..2].fill(0);
                        expected[2] &= !3;
                    }
                    if let Some(page) = used.get(&i) {
                        for (b, mask) in expected.iter_mut().zip(page) {
                            *b &= !mask;
                        }
                    }
                    if expected != buf {
                        for (j, (&want, &got)) in expected.iter().zip(&buf).enumerate() {
                            let mut diff = want ^ got;
                            while diff != 0 {
                                let bit = diff.trailing_zeros();
                                let n = first + (8 * j) as u64 + u64::from(bit);
                                let issue = if got & (1 << bit) != 0 {
                                    "used or reserved but marked free"
                                } else {
                                    "unused but marked allocated"
                                };
                                scan.report
                                    .errors
                                    .push(format!("map block {block}: block {n} {issue}"));
                                diff &= diff - 1;
                            }
                        }
                    }
                }
            }
            links = next;
        }
    }
}
