//! Damaged-volume tests across volume sizes, log states and corruption kinds.
extern crate std;

use super::*;
use alloc::collections::BTreeSet;
use alloc::string::String;
use cairn_loads::pattern;

#[derive(Clone, PartialEq, Eq, Debug)]
enum ModelNode {
    Dir,
    File { exec: bool, data: Vec<u8> },
    Symlink(Vec<u8>),
}

type Model = BTreeMap<Vec<u8>, ModelNode>;

#[derive(Clone)]
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        self.next() as usize % n
    }

    fn fill(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let v = self.next().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
}

#[derive(Clone)]
struct Image {
    capacity: u32,
    blocks: BTreeMap<u32, Arc<[u8; BLOCK]>>,
    read_only: bool,
}

impl Image {
    fn new(capacity: u32) -> Self {
        Self {
            capacity,
            blocks: BTreeMap::new(),
            read_only: false,
        }
    }

    fn block_mut(&mut self, block: u32) -> &mut [u8; BLOCK] {
        assert!(block < self.capacity);
        let entry = self
            .blocks
            .entry(block)
            .or_insert_with(|| Arc::new([0; BLOCK]));
        Arc::make_mut(entry)
    }

    fn block_copy(&self, block: u32) -> [u8; BLOCK] {
        self.blocks.get(&block).map_or([0; BLOCK], |b| **b)
    }

    fn set_block(&mut self, block: u32, data: [u8; BLOCK]) {
        assert!(block < self.capacity);
        if data == [0; BLOCK] {
            self.blocks.remove(&block);
        } else {
            self.blocks.insert(block, Arc::new(data));
        }
    }

    fn written_blocks(&self) -> Vec<u32> {
        self.blocks.keys().copied().collect()
    }

    fn written_sectors(&self) -> Vec<u64> {
        let mut out = Vec::new();
        for (&block, data) in &self.blocks {
            for s in 0..SECTORS {
                let at = s as usize * SECTOR;
                if data[at..at + SECTOR].iter().any(|&b| b != 0) {
                    out.push(u64::from(block) * u64::from(SECTORS) + u64::from(s));
                }
            }
        }
        out
    }

    fn read_only_clone(&self) -> Self {
        Self {
            capacity: self.capacity,
            blocks: self.blocks.clone(),
            read_only: true,
        }
    }
}

impl Device for Image {
    fn blocks(&self) -> u32 {
        self.capacity
    }

    fn read_sectors(&mut self, sector: u64, data: &mut [u8]) -> Result<()> {
        assert!(data.len().is_multiple_of(SECTOR), "unaligned sector read");
        let count = (data.len() / SECTOR) as u64;
        let end = sector
            .checked_add(count)
            .expect("sector read overflowed u64");
        let limit = u64::from(self.capacity) * u64::from(SECTORS);
        assert!(
            end <= limit,
            "out-of-bounds read: sector {sector} count {count} limit {limit}"
        );
        for (i, buf) in data.chunks_mut(SECTOR).enumerate() {
            let s = sector + i as u64;
            let block = (s / u64::from(SECTORS)) as u32;
            let at = (s % u64::from(SECTORS)) as usize * SECTOR;
            match self.blocks.get(&block) {
                Some(page) => buf.copy_from_slice(&page[at..at + SECTOR]),
                None => buf.fill(0),
            }
        }
        Ok(())
    }

    fn write_sectors(&mut self, sector: u64, data: &[u8]) -> Result<()> {
        assert!(!self.read_only, "unexpected write during read-only check");
        assert!(data.len().is_multiple_of(SECTOR), "unaligned sector write");
        let count = (data.len() / SECTOR) as u64;
        let end = sector
            .checked_add(count)
            .expect("sector write overflowed u64");
        let limit = u64::from(self.capacity) * u64::from(SECTORS);
        assert!(end <= limit, "out-of-bounds write");
        for (i, buf) in data.chunks(SECTOR).enumerate() {
            let s = sector + i as u64;
            let block = (s / u64::from(SECTORS)) as u32;
            let at = (s % u64::from(SECTORS)) as usize * SECTOR;
            self.block_mut(block)[at..at + SECTOR].copy_from_slice(buf);
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<()> {
        assert!(!self.read_only, "unexpected flush during read-only check");
        Ok(())
    }
}

fn read_volume(fs: &mut Volume<Image>, max_file_size: usize) -> Result<Model> {
    let mut model = Model::new();
    let mut visited = BTreeSet::new();
    let mut stack = vec![(ROOT, Vec::new())];
    let mut chunk = [0u8; 64 * 1024];
    visited.insert(ROOT);
    while let Some((dir, prefix)) = stack.pop() {
        for e in list(fs, dir)? {
            if fs.lookup(dir, &e.name)? != e.id {
                return Err(Error::Corrupt);
            }
            let Inode {
                kind, size, perm, ..
            } = fs.inode(e.id)?;
            if kind != e.kind {
                return Err(Error::Corrupt);
            }
            let mut path = prefix.clone();
            if !path.is_empty() {
                path.push(b'/');
            }
            path.extend_from_slice(&e.name);
            let node = match kind {
                Kind::Directory => {
                    if size != 0 || !visited.insert(e.id) {
                        return Err(Error::Corrupt);
                    }
                    stack.push((e.id, path.clone()));
                    ModelNode::Dir
                }
                Kind::File => {
                    if size > max_file_size {
                        return Err(Error::Corrupt);
                    }
                    let exec = perm & 0o111 != 0;
                    let mut data = Vec::with_capacity(size);
                    while data.len() < size {
                        let want = (size - data.len()).min(chunk.len());
                        let got = fs.read(e.id, data.len(), &mut chunk[..want])?;
                        if got == 0 {
                            return Err(Error::Corrupt);
                        }
                        data.extend_from_slice(&chunk[..got]);
                    }
                    ModelNode::File { exec, data }
                }
                Kind::Symlink => {
                    if size >= BLOCK {
                        return Err(Error::Corrupt);
                    }
                    let mut target = vec![0; size];
                    let got = fs.read(e.id, 0, &mut target)?;
                    if got != size {
                        return Err(Error::Corrupt);
                    }
                    ModelNode::Symlink(target)
                }
                _ => return Err(Error::Corrupt),
            };
            if model.insert(path, node).is_some() {
                return Err(Error::Corrupt);
            }
        }
    }
    Ok(model)
}

#[derive(Clone, Copy, Debug)]
enum LogState {
    Empty,
    PartlyFull,
    Wrapped,
}

struct Fixture {
    name: String,
    image: Image,
    barrier_states: Vec<Model>,
    post_checkpoint_states: Vec<Model>,
    pre_checkpoint_states: Vec<Model>,
    old_supers: [Vec<[u8; BLOCK]>; 2],
    active_slot: u32,
    log_head: u32,
    log_used: u32,
    direct_blocks: BTreeSet<u32>,
    written_blocks: Vec<u32>,
    written_sectors: Vec<u64>,
    max_file_size: usize,
}

impl Fixture {
    fn in_active_log(&self, sector: u64) -> bool {
        if self.log_used == 0 || sector < LOG_START || sector >= LOG_START + u64::from(LOG) {
            return false;
        }
        let rel = (sector - LOG_START) as u32;
        let dist = if rel >= self.log_head {
            rel - self.log_head
        } else {
            LOG - self.log_head + rel
        };
        dist < self.log_used
    }

    fn touches_active_super(&self, sectors: &[u64]) -> bool {
        sectors
            .iter()
            .any(|&s| (s / u64::from(SECTORS)) as u32 == self.active_slot)
    }

    fn touches_log_or_super(&self, sectors: &[u64]) -> bool {
        sectors.iter().any(|&s| {
            let block = (s / u64::from(SECTORS)) as u32;
            block == self.active_slot
                || self.in_active_log(s)
                || self.direct_blocks.contains(&block)
        })
    }
}

struct Builder {
    fs: Volume<Image>,
    model: Model,
    barrier_states: Vec<Model>,
    post_checkpoint_states: Vec<Model>,
    pre_checkpoint_states: Vec<Model>,
    old_supers: [Vec<[u8; BLOCK]>; 2],
    direct_blocks: BTreeSet<u32>,
}

impl Builder {
    fn new(capacity: u32) -> Result<Self> {
        let mut fs = format_disk(Image::new(capacity))?;
        let s0 = fs.disk.block_copy(0);
        let s1 = fs.disk.block_copy(1);
        let model = read_volume(&mut fs, 4 * 1024 * 1024)?;
        Ok(Self {
            fs,
            barrier_states: vec![model.clone()],
            post_checkpoint_states: Vec::new(),
            pre_checkpoint_states: Vec::new(),
            model,
            old_supers: [vec![s0], vec![s1]],
            direct_blocks: BTreeSet::new(),
        })
    }

    fn record_super(&mut self) {
        for slot in 0..2 {
            let block = self.fs.disk.block_copy(slot as u32);
            if self.old_supers[slot].last() != Some(&block) {
                self.old_supers[slot].push(block);
            }
        }
    }

    fn barrier_sync(&mut self, id: u64) -> Result<()> {
        self.fs.fsync(id)?;
        let cur = read_volume(&mut self.fs, 4 * 1024 * 1024)?;
        assert_eq!(cur, self.model);
        self.post_checkpoint_states.append(&mut self.barrier_states);
        self.barrier_states.push(cur);
        Ok(())
    }

    fn barrier_checkpoint(&mut self) -> Result<()> {
        self.fs.checkpoint()?;
        self.record_super();
        self.direct_blocks.clear();
        let cur = read_volume(&mut self.fs, 4 * 1024 * 1024)?;
        assert_eq!(cur, self.model);
        self.pre_checkpoint_states
            .append(&mut self.post_checkpoint_states);
        self.pre_checkpoint_states.append(&mut self.barrier_states);
        self.barrier_states.push(cur);
        Ok(())
    }

    fn note_extents(&mut self, id: u64) {
        for (_, v) in self
            .fs
            .tree
            .range(Key(id, EXTENT, 0), Key(id, EXTENT, u64::MAX))
        {
            let mut slice = v.as_slice();
            let block = u32le(&mut slice).unwrap();
            let _birth = u64le(&mut slice).unwrap();
            let count = (slice.len() / 4) as u32;
            for b in block..block + count {
                self.direct_blocks.insert(b);
            }
        }
    }

    fn mkdir(&mut self, parent: u64, prefix: &[u8], name: &[u8]) -> Result<u64> {
        let id = self.fs.mkdir(parent, name)?;
        self.model.insert(join(prefix, name), ModelNode::Dir);
        self.barrier_states.push(self.model.clone());
        Ok(id)
    }

    fn file(
        &mut self,
        parent: u64,
        prefix: &[u8],
        name: &[u8],
        data: &[u8],
        exec: bool,
    ) -> Result<u64> {
        let new = New::of(Kind::File, if exec { 0o755 } else { 0o644 });
        let id = self.fs.create(parent, name, &new, data)?;
        if data.len() >= 64 * 1024 {
            self.note_extents(id);
        }
        self.model.insert(
            join(prefix, name),
            ModelNode::File {
                exec,
                data: data.to_vec(),
            },
        );
        self.barrier_states.push(self.model.clone());
        Ok(id)
    }

    fn symlink(&mut self, parent: u64, prefix: &[u8], name: &[u8], target: &[u8]) -> Result<u64> {
        let id = self.fs.symlink(parent, name, target)?;
        self.model
            .insert(join(prefix, name), ModelNode::Symlink(target.to_vec()));
        self.barrier_states.push(self.model.clone());
        Ok(id)
    }

    fn append(&mut self, id: u64, path: &[u8], data: &[u8]) -> Result<()> {
        self.fs.append(id, data)?;
        if data.len() >= 64 * 1024 {
            self.note_extents(id);
        }
        if let Some(ModelNode::File { data: f, .. }) = self.model.get_mut(path) {
            f.extend_from_slice(data);
        }
        self.barrier_states.push(self.model.clone());
        Ok(())
    }

    fn write(&mut self, id: u64, path: &[u8], offset: usize, data: &[u8]) -> Result<()> {
        self.fs.write(id, offset, data)?;
        if data.len() >= 64 * 1024 {
            self.note_extents(id);
        }
        if let Some(ModelNode::File { data: f, .. }) = self.model.get_mut(path) {
            if f.len() < offset + data.len() {
                f.resize(offset + data.len(), 0);
            }
            f[offset..offset + data.len()].copy_from_slice(data);
        }
        self.barrier_states.push(self.model.clone());
        Ok(())
    }

    fn truncate(&mut self, id: u64, path: &[u8], size: usize) -> Result<()> {
        self.fs.truncate(id, size)?;
        if let Some(ModelNode::File { data: f, .. }) = self.model.get_mut(path) {
            f.resize(size, 0);
        }
        self.barrier_states.push(self.model.clone());
        Ok(())
    }

    fn rename(
        &mut self,
        from: (u64, &[u8], &[u8]),
        to: (u64, &[u8], &[u8]),
        flags: u32,
    ) -> Result<()> {
        self.fs.rename(from.0, from.2, to.0, to.2, flags)?;
        let old_path = join(from.1, from.2);
        let new_path = join(to.1, to.2);
        let moved = self.model.remove(&old_path).unwrap();
        let replaced = self.model.insert(new_path, moved);
        if flags == RENAME_EXCHANGE {
            self.model.insert(old_path, replaced.unwrap());
        }
        self.barrier_states.push(self.model.clone());
        Ok(())
    }

    fn remove(&mut self, parent: u64, prefix: &[u8], name: &[u8]) -> Result<()> {
        self.fs.remove(parent, name)?;
        self.model.remove(&join(prefix, name));
        self.barrier_states.push(self.model.clone());
        Ok(())
    }

    fn finish(self, name: String) -> Fixture {
        let mut check_copy = self.fs.disk.read_only_clone();
        let report = cairn_check::check(&mut check_copy);
        assert!(report.is_clean(), "fixture {name} not clean: {report:?}");
        let max_file_size = self
            .pre_checkpoint_states
            .iter()
            .chain(&self.post_checkpoint_states)
            .chain(&self.barrier_states)
            .flat_map(|m| m.values())
            .filter_map(|n| match n {
                ModelNode::File { data, .. } => Some(data.len()),
                _ => None,
            })
            .max()
            .unwrap_or(0)
            + 64 * 1024;
        let written_blocks = self.fs.disk.written_blocks();
        let written_sectors = self.fs.disk.written_sectors();
        Fixture {
            name,
            active_slot: self.fs.slot,
            log_head: self.fs.head,
            log_used: self.fs.used,
            image: self.fs.disk,
            barrier_states: self.barrier_states,
            post_checkpoint_states: self.post_checkpoint_states,
            pre_checkpoint_states: self.pre_checkpoint_states,
            old_supers: self.old_supers,
            direct_blocks: self.direct_blocks,
            written_blocks,
            written_sectors,
            max_file_size,
        }
    }
}

fn join(prefix: &[u8], name: &[u8]) -> Vec<u8> {
    if prefix.is_empty() {
        name.to_vec()
    } else {
        let mut out = prefix.to_vec();
        out.push(b'/');
        out.extend_from_slice(name);
        out
    }
}

fn build_fixture(name: &str, capacity: u32, log_state: LogState) -> Result<Fixture> {
    let mut b = Builder::new(capacity)?;

    // Store-like directory with small files, executable bits, and a symlink.
    let store = b.mkdir(ROOT, b"", b"store")?;
    for i in 0..12 {
        let fname = format!("f{i}");
        b.file(
            store,
            b"store",
            fname.as_bytes(),
            &pattern::<1024>(i),
            i % 3 == 0,
        )?;
    }
    b.symlink(store, b"store", b"link", b"../append")?;

    // Append-like file and database-like file with logged and direct extents.
    let append_id = b.file(ROOT, b"", b"append", &[], false)?;
    for i in 0..4 {
        b.append(append_id, b"append", &pattern::<BLOCK>(i))?;
    }
    let db_id = b.file(ROOT, b"", b"db", &vec![0x33; 18 * BLOCK], false)?;
    // Temporary file removed before the next checkpoint to force block reuse on
    // tight volumes so older superblocks can point at overwritten blocks.
    b.file(ROOT, b"", b"churn", &vec![0xaa; 20 * BLOCK], false)?;
    b.barrier_checkpoint()?;

    b.remove(ROOT, b"", b"churn")?;
    let extra = b.file(store, b"store", b"temp", &[0x55; 2500], false)?;
    b.write(db_id, b"db", 2 * BLOCK, &pattern::<8192>(10))?;
    b.barrier_sync(db_id)?;
    b.rename((store, b"store", b"temp"), (store, b"store", b"kept"), 0)?;
    b.truncate(extra, b"store/kept", 5000)?;
    b.barrier_checkpoint()?;

    // Third checkpoint populates both slots with non-blank history and reuses
    // retired blocks on small volumes.
    b.file(ROOT, b"", b"reused", &vec![0x77; 20 * BLOCK], false)?;
    b.rename(
        (store, b"store", b"f1"),
        (store, b"store", b"f2"),
        RENAME_EXCHANGE,
    )?;
    if matches!(log_state, LogState::Wrapped) {
        b.fs.head = LOG - 2;
        b.fs.used = 0;
    }
    b.barrier_checkpoint()?;

    // Post-checkpoint operations for partly-full and wrapped logs.
    if !matches!(log_state, LogState::Empty) {
        let small = b.mkdir(ROOT, b"", b"small")?;
        for i in 0..4 {
            let fname = format!("{i}");
            let fid = b.file(
                small,
                b"small",
                fname.as_bytes(),
                &pattern::<1024>(i),
                false,
            )?;
            b.barrier_sync(fid)?;
        }
        b.append(append_id, b"append", &pattern::<BLOCK>(4))?;
        b.barrier_sync(append_id)?;
        b.write(db_id, b"db", BLOCK, &pattern::<8192>(20))?;
        b.barrier_sync(db_id)?;
        let big = b.file(ROOT, b"", b"big", &[0x99; 65536], true)?;
        b.barrier_sync(big)?;
        b.remove(store, b"store", b"f0")?;
        b.barrier_sync(ROOT)?;
        if matches!(log_state, LogState::Wrapped) {
            assert!(
                u64::from(b.fs.head) + u64::from(b.fs.used) > u64::from(LOG),
                "wrapped fixture did not cross end of log ring"
            );
        }
    }

    Ok(b.finish(format!("{name}-{log_state:?}")))
}

#[derive(Clone, Copy, Debug)]
enum Damage {
    FlipBit,
    ZeroSectors,
    RandomSectors,
    SwapBlocks,
    RollbackSuper,
}

const DAMAGES: [Damage; 5] = [
    Damage::FlipBit,
    Damage::ZeroSectors,
    Damage::RandomSectors,
    Damage::SwapBlocks,
    Damage::RollbackSuper,
];

fn pick_sector(fixture: &Fixture, rng: &mut Rng) -> u64 {
    let total = u64::from(fixture.image.capacity) * u64::from(SECTORS);
    if !fixture.written_sectors.is_empty() && rng.below(10) < 9 {
        fixture.written_sectors[rng.below(fixture.written_sectors.len())]
    } else {
        rng.next() % total
    }
}

fn pick_block(fixture: &Fixture, rng: &mut Rng) -> u32 {
    if !fixture.written_blocks.is_empty() && rng.below(10) < 9 {
        fixture.written_blocks[rng.below(fixture.written_blocks.len())]
    } else {
        (rng.next() % u64::from(fixture.image.capacity)) as u32
    }
}

fn apply_damage(fixture: &Fixture, kind: Damage, rng: &mut Rng) -> (Image, Vec<u64>, String) {
    let mut img = fixture.image.clone();
    let total_sectors = u64::from(img.capacity) * u64::from(SECTORS);
    let mut touched = Vec::new();
    let desc = match kind {
        Damage::FlipBit => {
            let s = pick_sector(fixture, rng);
            let block = (s / u64::from(SECTORS)) as u32;
            let at = (s % u64::from(SECTORS)) as usize * SECTOR + rng.below(SECTOR);
            let bit = 1u8 << rng.below(8);
            img.block_mut(block)[at] ^= bit;
            touched.push(s);
            format!("flip sector {s} byte {} bit {bit:#x}", at % SECTOR)
        }
        Damage::ZeroSectors => {
            let s = pick_sector(fixture, rng);
            let count = [1u64, 2, 8][rng.below(3)].min(total_sectors - s);
            for i in 0..count {
                let cur = s + i;
                touched.push(cur);
                let block = (cur / u64::from(SECTORS)) as u32;
                let at = (cur % u64::from(SECTORS)) as usize * SECTOR;
                if img.blocks.contains_key(&block) {
                    img.block_mut(block)[at..at + SECTOR].fill(0);
                    if *img.blocks.get(&block).unwrap() == Arc::new([0; BLOCK]) {
                        img.blocks.remove(&block);
                    }
                }
            }
            format!("zero sector {s}..{}", s + count)
        }
        Damage::RandomSectors => {
            let s = pick_sector(fixture, rng);
            let count = [1u64, 2, 8][rng.below(3)].min(total_sectors - s);
            let mut noise = [0u8; SECTOR];
            for i in 0..count {
                rng.fill(&mut noise);
                let cur = s + i;
                touched.push(cur);
                let block = (cur / u64::from(SECTORS)) as u32;
                let at = (cur % u64::from(SECTORS)) as usize * SECTOR;
                img.block_mut(block)[at..at + SECTOR].copy_from_slice(&noise);
            }
            format!("random sector {s}..{}", s + count)
        }
        Damage::SwapBlocks => {
            let a = pick_block(fixture, rng);
            let mut b = pick_block(fixture, rng);
            if a == b {
                b = (a + 1) % img.capacity;
            }
            for blk in [a, b] {
                for s in 0..SECTORS {
                    touched.push(u64::from(blk) * u64::from(SECTORS) + u64::from(s));
                }
            }
            let ba = img.block_copy(a);
            let bb = img.block_copy(b);
            img.set_block(a, bb);
            img.set_block(b, ba);
            format!("swap blocks {a} and {b}")
        }
        Damage::RollbackSuper => {
            let slot = rng.below(2);
            let history = &fixture.old_supers[slot];
            let old = if history.len() > 1 {
                &history[rng.below(history.len() - 1)]
            } else {
                &[0u8; BLOCK]
            };
            for s in 0..SECTORS {
                touched.push(slot as u64 * u64::from(SECTORS) + u64::from(s));
            }
            img.set_block(slot as u32, *old);
            format!("rollback superblock slot {slot}")
        }
    };
    (img, touched, desc)
}

#[derive(Default, Debug)]
struct Stats {
    cases: usize,
    mount_err: usize,
    read_err: usize,
    ok_barrier_clean: usize,
    ok_barrier_interrupted: usize,
    ok_barrier_errors: usize,
    ok_earlier_clean: usize,
    ok_earlier_interrupted: usize,
    ok_earlier_errors: usize,
}

fn run_damage_suite(seed: u64, total_cases: usize) -> Stats {
    let fixtures = [
        build_fixture("tight", BASE + 176, LogState::Empty).unwrap(),
        build_fixture("tight", BASE + 176, LogState::PartlyFull).unwrap(),
        build_fixture("small", BASE + 320, LogState::Empty).unwrap(),
        build_fixture("small", BASE + 320, LogState::PartlyFull).unwrap(),
        build_fixture("small", BASE + 320, LogState::Wrapped).unwrap(),
        build_fixture("medium", BASE + 2048, LogState::Empty).unwrap(),
        build_fixture("medium", BASE + 2048, LogState::PartlyFull).unwrap(),
        build_fixture("medium", BASE + 2048, LogState::Wrapped).unwrap(),
        build_fixture("twogroup", BASE + (1 << 18) + 128, LogState::PartlyFull).unwrap(),
        build_fixture("fragment", BASE + (1 << 18) + 12, LogState::Wrapped).unwrap(),
    ];

    let mut rng = Rng(seed);
    let mut stats = Stats::default();

    for case in 0..total_cases {
        let fixture = &fixtures[case % fixtures.len()];
        let kind = DAMAGES[rng.below(DAMAGES.len())];
        let (damaged, touched, desc) = apply_damage(fixture, kind, &mut rng);
        stats.cases += 1;

        let mut check_img = damaged.read_only_clone();
        let report = cairn_check::check(&mut check_img);
        let mount_img = damaged.read_only_clone();

        match Volume::mount(mount_img) {
            Err(err) => {
                assert!(
                    !report.is_clean(),
                    "case {case} ({}, {desc}): cairn-check clean but mount failed with {err:?}",
                    fixture.name
                );
                stats.mount_err += 1;
            }
            Ok(mut fs) => match read_volume(&mut fs, fixture.max_file_size) {
                Err(err) => {
                    assert!(
                        !report.is_clean(),
                        "case {case} ({}, {desc}): cairn-check clean but read failed with {err:?}",
                        fixture.name
                    );
                    stats.read_err += 1;
                }
                Ok(state) => {
                    let at_barrier = fixture.barrier_states.contains(&state);
                    let since_checkpoint =
                        !at_barrier && fixture.post_checkpoint_states.contains(&state);
                    let before_checkpoint = !at_barrier
                        && !since_checkpoint
                        && fixture.pre_checkpoint_states.contains(&state);
                    assert!(
                        at_barrier || since_checkpoint || before_checkpoint,
                        "case {case} ({}, {desc}): mount returned wrong data! checker={report:?}",
                        fixture.name
                    );
                    if before_checkpoint {
                        assert!(
                            fixture.touches_active_super(&touched),
                            "case {case} ({}, {desc}): rolled back past active checkpoint without touching active superblock!",
                            fixture.name
                        );
                    } else if since_checkpoint {
                        assert!(
                            fixture.touches_log_or_super(&touched),
                            "case {case} ({}, {desc}): rolled back before last barrier without touching active superblock or log!",
                            fixture.name
                        );
                    }
                    if at_barrier {
                        if report.is_clean() {
                            stats.ok_barrier_clean += 1;
                        } else if report.errors.is_empty() {
                            stats.ok_barrier_interrupted += 1;
                        } else {
                            stats.ok_barrier_errors += 1;
                        }
                    } else if report.is_clean() {
                        stats.ok_earlier_clean += 1;
                    } else if report.errors.is_empty() {
                        stats.ok_earlier_interrupted += 1;
                    } else {
                        stats.ok_earlier_errors += 1;
                    }
                }
            },
        }
    }
    stats
}

#[test]
fn damaged_volumes() {
    let stats = run_damage_suite(0xca17_2026_0001_0000, 10_000);
    std::eprintln!("damaged_volumes: {stats:?}");
    assert_eq!(stats.cases, 10_000);
    assert!(stats.mount_err > 0);
    assert!(stats.read_err > 0);
    assert!(stats.ok_barrier_clean > 0);
}

#[test]
#[ignore = "long damaged-volume sweep"]
fn damaged_volume_sweep() {
    let cases = std::env::var("CAIRN_DAMAGE_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(100_000);
    let seed = std::env::var("CAIRN_DAMAGE_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0xca17_2026_0009_9999);
    let stats = run_damage_suite(seed, cases);
    std::eprintln!("damaged_volume_sweep: {stats:?}");
    assert_eq!(stats.cases, cases);
    assert!(stats.mount_err > 0);
    assert!(stats.read_err > 0);
}
