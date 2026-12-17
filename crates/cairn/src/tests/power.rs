//! Mount a separate copy at every cut. The writer continues on the uncut disk.
use super::*;

type State = BTreeMap<u8, Vec<u8>>;

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 as usize % n
    }

    fn data(&mut self) -> Vec<u8> {
        let len = match self.below(5) {
            0 => self.below(BLOCK),
            1 => self.below(20 * 1024),
            2 => self.below(64 * 1024),
            3 => 64 * 1024 + self.below(71 * 1024 + 1),
            _ => self.below(9 * 1024),
        };
        let base = self.below(256) as u8;
        (0..len)
            .map(|i| base.wrapping_add((i / SECTOR) as u8))
            .collect()
    }
}

// Share unchanged blocks between cuts. Most of the log is empty.
#[derive(Clone)]
struct Image {
    capacity: u32,
    blocks: BTreeMap<u64, Rc<[u8; BLOCK]>>,
}

fn location(sector: u64) -> (u64, usize) {
    let n = u64::from(SECTORS);
    (sector / n, (sector % n) as usize * SECTOR)
}

impl Device for Image {
    fn blocks(&self) -> u32 {
        self.capacity
    }

    fn read_sectors(&mut self, sector: u64, data: &mut [u8]) -> Result<()> {
        for (i, buf) in data.chunks_mut(SECTOR).enumerate() {
            let (block, at) = location(sector + i as u64);
            assert!(block < self.capacity.into());
            match self.blocks.get(&block) {
                Some(page) => buf.copy_from_slice(&page[at..at + SECTOR]),
                None => buf.fill(0),
            }
        }
        Ok(())
    }

    fn write_sectors(&mut self, sector: u64, data: &[u8]) -> Result<()> {
        for (i, buf) in data.chunks(SECTOR).enumerate() {
            let (block, at) = location(sector + i as u64);
            assert!(block < self.capacity.into());
            let page = self
                .blocks
                .entry(block)
                .or_insert_with(|| Rc::new([0; BLOCK]));
            Rc::make_mut(page)[at..at + SECTOR].copy_from_slice(buf);
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<()> {
        Ok(())
    }
}

fn state(fs: &mut Volume<impl Device>) -> Result<State> {
    let mut files = State::new();
    let mut entries = fs.list(ROOT)?;
    if let Some(i) = entries.iter().position(|e| e.name == b"store") {
        let dir = entries.remove(i);
        files.insert(b'/', Vec::new());
        assert_eq!(dir.kind, Kind::Directory);
        assert_eq!(fs.lookup(ROOT, b"store")?, dir.id);
        for e in fs.list(dir.id)? {
            assert!(e.name[0].is_ascii_uppercase());
            assert_eq!(fs.lookup(dir.id, &e.name)?, e.id);
            entries.push(e);
        }
    }
    for e in entries {
        assert_eq!(e.name.len(), 1);
        let parent = parent(fs, e.name[0])?;
        assert_eq!(fs.lookup(parent, &e.name)?, e.id);
        let (kind, size) = fs.stat(e.id)?;
        assert_eq!(kind, Kind::File);
        let mut data = vec![0; size];
        assert_eq!(fs.read(e.id, 0, &mut data)?, size);
        assert!(files.insert(e.name[0], data).is_none());
    }
    Ok(files)
}

struct Sim {
    stable: Image,
    queue: Vec<(u64, Vec<u8>)>,
    // First is the last completed barrier, last includes the operation in flight.
    states: Vec<State>,
    rng: Rng,
    cuts: usize,
}

impl Sim {
    fn ordered(&self) -> Result<Image> {
        let mut image = self.stable.clone();
        for (sector, bytes) in &self.queue {
            image.write_sectors(*sector, bytes)?;
        }
        Ok(image)
    }

    fn torn(&mut self) -> Result<Image> {
        let mut image = self.stable.clone();
        let mut order: Vec<_> = (0..self.queue.len()).collect();
        for i in (1..order.len()).rev() {
            order.swap(i, self.rng.below(i + 1));
        }
        for i in order {
            if self.rng.below(2) == 0 {
                continue;
            }
            let (sector, bytes) = &self.queue[i];
            let tear = self.rng.below(4) == 0;
            for (j, buf) in bytes.chunks(SECTOR).enumerate() {
                if !tear || self.rng.below(2) == 0 {
                    image.write_sectors(*sector + j as u64, buf)?;
                }
            }
        }
        Ok(image)
    }

    fn cut(&mut self) -> Result<()> {
        self.cuts += 1;
        for scenario in 0..4 {
            let image = match scenario {
                0 => self.stable.clone(),
                1 => self.ordered()?,
                _ => self.torn()?,
            };
            let recovered = Volume::mount(image).and_then(|mut fs| state(&mut fs));
            assert!(
                recovered.as_ref().is_ok_and(|s| self.states.contains(s)),
                "cut {}, scenario {scenario}, recovery error {:?}",
                self.cuts,
                recovered.err()
            );
            if self.queue.is_empty() {
                break;
            }
        }
        Ok(())
    }
}

impl Device for Sim {
    fn blocks(&self) -> u32 {
        self.stable.capacity
    }

    fn read_sectors(&mut self, sector: u64, data: &mut [u8]) -> Result<()> {
        if self.queue.is_empty() {
            return self.stable.read_sectors(sector, data);
        }
        self.ordered()?.read_sectors(sector, data)
    }

    fn write_sectors(&mut self, sector: u64, data: &[u8]) -> Result<()> {
        self.cut()?;
        self.queue.push((sector, data.to_vec()));
        self.cut()
    }

    fn flush(&mut self) -> Result<()> {
        self.cut()?;
        for (sector, data) in self.queue.drain(..) {
            self.stable.write_sectors(sector, &data)?;
        }
        Ok(())
    }
}

// Upper-case names live in a second directory.
fn parent(fs: &Volume<impl Device>, name: u8) -> Result<u64> {
    if name.is_ascii_uppercase() {
        fs.lookup(ROOT, b"store")
    } else {
        Ok(ROOT)
    }
}

enum Op {
    Store,
    Create(Vec<u8>),
    Append(Vec<u8>),
    Write(usize, Vec<u8>),
    Rename(u8, u32),
    Truncate(usize),
    Remove,
    Sync,
    Checkpoint,
}

fn step(fs: &mut Volume<Sim>, name: u8, op: Op) -> Result<()> {
    let mut next = fs.disk.states.last().unwrap().clone();
    match &op {
        Op::Store => {
            assert!(next.insert(b'/', Vec::new()).is_none());
        }
        Op::Create(data) => {
            assert!(next.insert(name, data.clone()).is_none());
        }
        Op::Append(data) => next.get_mut(&name).unwrap().extend(data),
        Op::Write(at, data) => {
            let file = next.get_mut(&name).unwrap();
            file.resize(file.len().max(at + data.len()), 0);
            file[*at..at + data.len()].copy_from_slice(data);
        }
        Op::Rename(dest, flags) => {
            let data = next.remove(&name).unwrap();
            let target = next.insert(*dest, data);
            if *flags == RENAME_EXCHANGE {
                next.insert(name, target.unwrap());
            } else if *flags == RENAME_NOREPLACE {
                assert!(target.is_none());
            }
        }
        Op::Truncate(size) => next.get_mut(&name).unwrap().resize(*size, 0),
        Op::Remove => {
            assert!(next.remove(&name).is_some());
        }
        Op::Sync | Op::Checkpoint => {}
    }
    fs.disk.states.push(next);
    let dir = parent(fs, name)?;
    let id = || fs.lookup(dir, &[name]);
    match op {
        Op::Store => {
            fs.mkdir(ROOT, b"store")?;
        }
        Op::Create(data) => {
            fs.file(dir, &[name], &data)?;
        }
        Op::Append(data) => fs.append(id()?, &data)?,
        Op::Write(at, data) => fs.write(id()?, at, &data)?,
        Op::Rename(dest, flags) => fs.rename(dir, &[name], parent(fs, dest)?, &[dest], flags)?,
        Op::Truncate(size) => fs.truncate(id()?, size)?,
        Op::Remove => fs.remove(dir, &[name])?,
        Op::Sync | Op::Checkpoint => {
            if matches!(op, Op::Sync) {
                fs.fsync(ROOT)?;
            } else {
                fs.checkpoint()?;
            }
            let durable = fs.disk.states.pop().unwrap();
            fs.disk.states.clear();
            fs.disk.states.push(durable);
            fs.disk.cut()?;
        }
    }
    assert!(
        state(fs)? == *fs.disk.states.last().unwrap(),
        "live state diverged"
    );
    Ok(())
}

fn volume(seed: u64, blocks: u32, wrap: bool) -> Result<Volume<Sim>> {
    let mut fs = Volume::format(Image {
        capacity: BASE + blocks,
        blocks: BTreeMap::new(),
    })?;
    if wrap {
        fs.head = LOG - 1;
        fs.checkpoint()?;
    }
    Volume::mount(Sim {
        stable: fs.disk,
        queue: Vec::new(),
        states: vec![State::new()],
        rng: Rng(seed ^ 0x9e3779b97f4a7c15),
        cuts: 0,
    })
}

fn run(seed: u64, blocks: u32, wrap: bool, resume: bool, ops: usize) -> Result<()> {
    let mut fs = volume(seed, blocks, wrap)?;
    let mut rng = Rng(seed);
    for op in [
        Op::Create(Vec::new()),
        Op::Append(vec![1; 65536]),
        Op::Append(vec![2; BLOCK]),
        Op::Sync,
        Op::Write(17, vec![3; BLOCK]),
        Op::Checkpoint,
        Op::Write(41, vec![4; 65536]),
        Op::Sync,
    ] {
        step(&mut fs, b'a', op)?;
    }
    for i in 0..ops {
        let name = b'a' + rng.below(5) as u8;
        let file = fs.disk.states.last().unwrap().get(&name);
        let op = match (file, rng.below(100)) {
            (None, 0..60) => Op::Create(rng.data()),
            (Some(_), 0..10) => Op::Append(rng.data()),
            (Some(f), 10..55) => Op::Write(rng.below(f.len() + 1), rng.data()),
            (Some(_), 55..65) => Op::Remove,
            (_, 0..92) => Op::Sync,
            _ => Op::Checkpoint,
        };
        step(&mut fs, name, op)?;
        if resume && i % 13 == 12 {
            let mut disk = fs.into_device();
            disk.stable = disk.torn()?;
            disk.queue.clear();
            fs = Volume::mount(disk)?;
            let recovered = state(&mut fs)?;
            assert!(fs.disk.states.contains(&recovered));
            fs.disk.states = vec![recovered];
        }
    }
    step(&mut fs, b'a', Op::Checkpoint)
}

#[test]
fn simulated_power_cuts() -> Result<()> {
    for (blocks, wrap, resume) in [
        (600, false, false),
        (2048, true, false),
        (2048, false, true),
    ] {
        run(7920, blocks, wrap, resume, 200)?;
    }
    Ok(())
}

#[test]
fn publish_and_resize_under_power_cuts() -> Result<()> {
    let mut fs = volume(912, 600, true)?;
    for (name, op) in [
        (b'/', Op::Store),
        (b'a', Op::Create(vec![1; 65537])),
        (b'a', Op::Sync),
        (b'a', Op::Rename(b'b', RENAME_NOREPLACE)),
        (b'b', Op::Sync),
        (b'b', Op::Rename(b'B', 0)),
        (b'B', Op::Checkpoint),
        (b'c', Op::Create(vec![7; 3 * BLOCK])),
        (b'c', Op::Sync),
        (b'c', Op::Rename(b'B', RENAME_EXCHANGE)),
        (b'B', Op::Sync),
        (b'c', Op::Rename(b'B', 0)),
        (b'B', Op::Sync),
    ] {
        step(&mut fs, name, op)?;
    }
    for size in [8193, 8192, 4095, 4096, 0, 17, 131073, 5500, 64000] {
        step(&mut fs, b'B', Op::Truncate(size))?;
        step(&mut fs, b'B', Op::Sync)?;
        step(&mut fs, b'B', Op::Checkpoint)?;
    }
    Ok(())
}

#[test]
fn reuse_after_power_cut() -> Result<()> {
    // Fill the data area. Only the second run is free in the durable root.
    let mut fs = volume(7920, 2 * space::MAP + 2 * tree::NODE_BLOCKS + 2 * 32, false)?;
    step(&mut fs, b'a', Op::Create(vec![1; 32 * BLOCK]))?;
    step(&mut fs, b'b', Op::Create(vec![2; 32 * BLOCK]))?;
    step(&mut fs, b'b', Op::Remove)?;
    step(&mut fs, b'a', Op::Checkpoint)?;
    step(&mut fs, b'a', Op::Remove)?;
    step(&mut fs, b'c', Op::Create(vec![3; 32 * BLOCK]))?;
    step(&mut fs, b'c', Op::Checkpoint)
}

#[test]
#[ignore = "long power-cut sweep"]
fn power_cut_sweep() -> Result<()> {
    for seed in 1..=40 {
        for (blocks, wrap, resume) in [
            (600, false, false),
            (2048, true, false),
            (2048, false, true),
        ] {
            run(seed * 7919 + 1, blocks, wrap, resume, 300)?;
        }
    }
    Ok(())
}
