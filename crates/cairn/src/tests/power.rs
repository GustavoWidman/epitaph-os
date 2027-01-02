//! Mount a separate copy at every cut. The writer continues on the uncut disk.
use super::*;
use alloc::collections::VecDeque;

#[derive(Clone, Default, PartialEq, Eq)]
struct Node {
    data: Vec<u8>,
    note: Option<Vec<u8>>,
    /// Every name of the object, in order.
    names: Vec<u8>,
}

#[derive(Clone, Default, PartialEq, Eq)]
pub(super) struct State {
    /// Each name with what is behind it. A slash stands for the second
    /// directory.
    files: BTreeMap<u8, Node>,
    /// The content of files without a name, sorted.
    orphans: Vec<Vec<u8>>,
}

impl State {
    pub fn data(&self, name: u8) -> Option<&Vec<u8>> {
        self.files.get(&name).map(|node| &node.data)
    }

    /// Adds a name for a new object.
    fn create(&mut self, name: u8, data: Vec<u8>) {
        let node = Node {
            data,
            note: None,
            names: vec![name],
        };
        assert!(self.files.insert(name, node).is_none());
    }

    /// Changes the object behind a name, which others may share.
    fn change(&mut self, name: u8, change: impl Fn(&mut Node)) {
        for name in self.files[&name].names.clone() {
            change(self.files.get_mut(&name).unwrap());
        }
    }

    /// Gives the object behind `name` the other name too.
    fn link(&mut self, name: u8, other: u8) {
        self.change(name, |node| {
            node.names.push(other);
            node.names.sort();
        });
        let node = self.files[&name].clone();
        assert!(self.files.insert(other, node).is_none());
    }

    /// Takes a name away, and gives the object if it was the last.
    fn unlink(&mut self, name: u8) -> Option<Node> {
        self.change(name, |node| node.names.retain(|&n| n != name));
        let node = self.files.remove(&name).unwrap();
        node.names.is_empty().then_some(node)
    }
}

pub struct Rng(pub u64);

impl Rng {
    pub fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 as usize % n
    }

    pub fn data(&mut self) -> Vec<u8> {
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
    /// A superblock that the cut of its write left unreadable.
    unreadable: Option<u32>,
    blocks: BTreeMap<u64, Arc<[u8; BLOCK]>>,
}

fn location(sector: u64) -> (u64, usize) {
    let n = u64::from(SECTORS);
    (sector / n, (sector % n) as usize * SECTOR)
}

impl Device for Image {
    type Block = HeapBlock;

    fn blocks(&self) -> u32 {
        self.capacity
    }

    fn read_sectors(&mut self, sector: u64, data: &mut [u8]) -> Result<()> {
        if self.unreadable.map(first_sector) == Some(sector) {
            return Err(Error::Io);
        }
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
        self.unreadable
            .take_if(|block| first_sector(*block) == sector);
        for (i, buf) in data.chunks(SECTOR).enumerate() {
            let (block, at) = location(sector + i as u64);
            assert!(block < self.capacity.into());
            let page = self
                .blocks
                .entry(block)
                .or_insert_with(|| Arc::new([0; BLOCK]));
            Arc::make_mut(page)[at..at + SECTOR].copy_from_slice(buf);
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<()> {
        Ok(())
    }
}

fn orphans(fs: &Volume<impl Device>) -> Vec<u64> {
    let (low, high) = (Key(0, ORPHAN, 0), Key(0, ORPHAN, u64::MAX));
    fs.tree
        .range(low, high)
        .map(|item| item.unwrap().0 .2)
        .collect()
}

fn state(fs: &mut Volume<impl Device>) -> Result<State> {
    let mut state = State::default();
    let mut names = BTreeMap::<u64, Vec<u8>>::new();
    let mut entries = list(fs, ROOT)?;
    if let Some(i) = entries.iter().position(|e| e.name == b"store") {
        let dir = entries.remove(i);
        state.create(b'/', Vec::new());
        assert_eq!(dir.kind, Kind::Directory);
        assert_eq!(fs.lookup(ROOT, b"store")?, dir.id);
        for e in list(fs, dir.id)? {
            assert!(e.name[0].is_ascii_uppercase());
            assert_eq!(fs.lookup(dir.id, &e.name)?, e.id);
            entries.push(e);
        }
    }
    let mut ids = BTreeMap::new();
    for e in entries {
        assert_eq!(e.name.len(), 1);
        let parent = parent(fs, e.name[0])?;
        assert_eq!(fs.lookup(parent, &e.name)?, e.id);
        let Inode { kind, size, .. } = fs.inode(e.id)?;
        assert_eq!(kind, Kind::File);
        let mut data = vec![0; size];
        assert_eq!(fs.read(e.id, 0, &mut data)?, size);
        state.files.insert(
            e.name[0],
            Node {
                data,
                note: match fs.attribute(e.id, b"user.note") {
                    Ok(note) => Some(note.to_vec()),
                    Err(Error::Missing) => None,
                    Err(err) => return Err(err),
                },
                names: Vec::new(),
            },
        );
        names.entry(e.id).or_default().push(e.name[0]);
        ids.insert(e.name[0], e.id);
    }
    for (name, id) in ids {
        let names = names.get_mut(&id).unwrap();
        names.sort();
        assert_eq!(fs.inode(id)?.links as usize, names.len());
        assert_eq!(fs.names(id).count(), names.len());
        state.files.get_mut(&name).unwrap().names = names.clone();
    }
    for id in orphans(fs) {
        let mut data = vec![0; fs.inode(id)?.size];
        assert_eq!(fs.read(id, 0, &mut data)?, data.len());
        state.orphans.push(data);
    }
    state.orphans.sort();
    Ok(state)
}

/// What the disk was told since the last flush.
enum Request {
    Write(u64, Vec<u8>),
    /// A discard that is over.
    Discard(u32, u32),
}

/// What a discarded block reads as.
static WIPED: [u8; BLOCK] = [0xa5; BLOCK];

impl Request {
    fn apply(&self, image: &mut Image) -> Result<()> {
        match self {
            Self::Write(sector, bytes) => image.write_sectors(*sector, bytes),
            Self::Discard(block, count) => {
                (*block..block + count).try_for_each(|block| image.write(block, &WIPED))
            }
        }
    }
}

/// What another thread writes of a checkpoint, a request at a time.
struct UnderWay {
    saving: Arc<Saving<HeapBlock>>,
    requests: VecDeque<Step>,
    /// The generation of its root.
    generation: u64,
    /// Which of the states it has, unless a later one is durable.
    state: Option<usize>,
}

enum Step {
    Write(u64, Vec<u8>),
    Flush,
}

#[derive(Default)]
struct Recorder(VecDeque<Step>);

impl Device for Recorder {
    type Block = HeapBlock;

    fn blocks(&self) -> u32 {
        unreachable!()
    }
    fn read_sectors(&mut self, _: u64, _: &mut [u8]) -> Result<()> {
        unreachable!()
    }
    fn write_sectors(&mut self, sector: u64, data: &[u8]) -> Result<()> {
        self.0.push_back(Step::Write(sector, data.to_vec()));
        Ok(())
    }
    fn flush(&mut self) -> Result<()> {
        self.0.push_back(Step::Flush);
        Ok(())
    }
}

pub(super) struct Sim {
    stable: Image,
    queue: Vec<Request>,
    /// Runs of the discards under way.
    discarding: Vec<(u32, u32)>,
    /// The last generation that a flush made durable.
    durable: u64,
    /// Whether checkpoints go on beside other operations.
    in_steps: bool,
    under_way: Option<UnderWay>,
    /// How many operations came during a checkpoint, and how many of them
    /// had to wait for its end.
    beside: usize,
    waits: usize,
    /// Whether the disk was told something since the last flush by another
    /// operation, and whether by the checkpoint under way.
    told: [bool; 2],
    /// How many cuts found requests of both.
    shared: usize,
    /// Whether the checkpoint under way makes the requests.
    going_on: bool,
    /// Leaves out the cuts.
    pub unchecked: bool,
    // First is the last completed barrier, last includes the operation in flight.
    pub states: Vec<State>,
    rng: Rng,
    cuts: usize,
}

impl Sim {
    /// Does the next `count` requests of the checkpoint under way.
    fn go_on(&mut self, count: usize) -> Result<()> {
        self.going_on = true;
        for _ in 0..count {
            let under_way = self.under_way.as_mut().unwrap();
            match under_way.requests.pop_front() {
                Some(Step::Write(sector, data)) => self.write_sectors(sector, &data)?,
                Some(Step::Flush) => self.flush()?,
                None => break,
            }
            let under_way = self.under_way.as_ref().unwrap();
            if under_way.requests.is_empty() {
                under_way.saving.end(true);
            }
        }
        self.going_on = false;
        Ok(())
    }

    fn ordered(&self) -> Result<Image> {
        let mut image = self.stable.clone();
        for request in &self.queue {
            request.apply(&mut image)?;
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
            let (sector, bytes) = match &self.queue[i] {
                Request::Write(sector, bytes) => (sector, bytes),
                discard => {
                    discard.apply(&mut image)?;
                    continue;
                }
            };
            let tear = self.rng.below(4) == 0;
            for (j, buf) in bytes.chunks(SECTOR).enumerate() {
                if !tear || self.rng.below(2) == 0 {
                    image.write_sectors(*sector + j as u64, buf)?;
                }
            }
            if *sector < first_sector(2) && self.rng.below(2) == 0 {
                image.unreadable = Some(location(*sector).0 as u32);
            }
        }
        Ok(image)
    }

    fn cut(&mut self) -> Result<()> {
        if self.unchecked {
            return Ok(());
        }
        self.cuts += 1;
        self.shared += usize::from(self.told == [true; 2]);
        for scenario in 0..4 {
            let mut image = match scenario {
                0 => self.stable.clone(),
                1 => self.ordered()?,
                _ => self.torn()?,
            };
            // A discard under way has come to any of its blocks.
            for &(block, count) in &self.discarding {
                for block in block..block + count {
                    if scenario == 1 || self.rng.below(2) == 0 {
                        image.write(block, &WIPED)?;
                    }
                }
            }
            let recovered = recover(image).and_then(|mut fs| state(&mut fs));
            assert!(
                recovered.as_ref().is_ok_and(|s| self.states.contains(s)),
                "cut {}, scenario {scenario}, recovery error {:?}",
                self.cuts,
                recovered.err()
            );
            if self.queue.is_empty() && self.discarding.is_empty() {
                break;
            }
        }
        Ok(())
    }

    fn is_discarding(&self, sector: u64, bytes: usize) -> bool {
        let n = u64::from(SECTORS);
        let end = sector + (bytes / SECTOR) as u64;
        self.discarding.iter().any(|&(block, count)| {
            sector < u64::from(block + count) * n && u64::from(block) * n < end
        })
    }
}

impl Device for Sim {
    type Block = HeapBlock;

    fn blocks(&self) -> u32 {
        self.stable.capacity
    }

    fn read_sectors(&mut self, sector: u64, data: &mut [u8]) -> Result<()> {
        assert!(!self.is_discarding(sector, data.len()));
        if self.queue.is_empty() {
            return self.stable.read_sectors(sector, data);
        }
        self.ordered()?.read_sectors(sector, data)
    }

    fn write_sectors(&mut self, sector: u64, data: &[u8]) -> Result<()> {
        assert!(!self.is_discarding(sector, data.len()));
        self.cut()?;
        self.queue.push(Request::Write(sector, data.to_vec()));
        self.told[usize::from(self.going_on)] = true;
        self.cut()
    }

    fn flush(&mut self) -> Result<()> {
        self.cut()?;
        for request in self.queue.drain(..) {
            request.apply(&mut self.stable)?;
        }
        self.told = [false; 2];
        Ok(())
    }

    fn discard(&mut self, runs: &[(u32, u32)]) -> Result<()> {
        assert!(self.discarding.is_empty());
        self.discarding = runs.to_vec();
        self.cut()
    }

    fn finish_discards(&mut self) {
        let over = self.discarding.drain(..);
        self.queue
            .extend(over.map(|(block, count)| Request::Discard(block, count)));
        self.cut().unwrap();
    }

    fn wait_until(&mut self, is_over: &dyn Fn() -> bool) {
        if !is_over() {
            self.waits += 1;
            self.go_on(usize::MAX).unwrap();
        }
        assert!(is_over());
    }
}

/// Begins a checkpoint, goes on with the one under way or ends it.
fn advance(fs: &mut Volume<Sim>) -> Result<()> {
    let Some(under_way) = &fs.disk.under_way else {
        if fs.disk.rng.below(6) == 0 {
            let saving = fs.begin_checkpoint()?;
            assert!(saving.begin());
            let mut recorder = Recorder::default();
            saving.send(&mut recorder)?;
            fs.disk.under_way = Some(UnderWay {
                saving,
                requests: recorder.0,
                generation: fs.generation(),
                state: Some(fs.disk.states.len() - 1),
            });
        }
        return Ok(());
    };
    if !under_way.requests.is_empty() {
        let count = fs.disk.rng.below(4);
        return fs.disk.go_on(count);
    }
    if fs.disk.rng.below(3) == 0 {
        let under_way = fs.disk.under_way.take().unwrap();
        fs.end_checkpoint(&under_way.saving)?;
        fs.disk.durable = fs.disk.durable.max(under_way.generation);
        fs.disk.states.drain(..under_way.state.unwrap_or(0));
        fs.disk.cut()?;
    }
    Ok(())
}

// Upper-case names live in a second directory.
fn parent(fs: &Volume<impl Device>, name: u8) -> Result<u64> {
    if name.is_ascii_uppercase() {
        fs.lookup(ROOT, b"store")
    } else {
        Ok(ROOT)
    }
}

pub(super) enum Op {
    Store,
    Create(Vec<u8>),
    Append(Vec<u8>),
    Write(usize, Vec<u8>),
    Rename(u8, u32),
    Truncate(usize),
    Punch(usize, usize),
    Link(u8),
    Note(Option<Vec<u8>>),
    Remove,
    /// Takes the name from a file in use.
    Orphan,
    /// Frees the oldest file without a name.
    Release,
    Sync,
    Checkpoint,
}

/// Does what `op` says, and nothing if the volume has no room for it.
fn carry_out(fs: &mut Volume<Sim>, name: u8, op: Op) -> Result<()> {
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
        Op::Punch(at, len) => fs.punch(id()?, at, len)?,
        Op::Link(dest) => fs.link(id()?, parent(fs, dest)?, &[dest])?,
        Op::Note(note) => fs.set_attribute(id()?, b"user.note", note.as_deref())?,
        Op::Orphan => fs.unlink(dir, &[name], true)?,
        Op::Release => fs.release(orphans(fs)[0])?,
        Op::Remove => fs.remove(dir, &[name])?,
        Op::Sync | Op::Checkpoint => {
            if matches!(op, Op::Sync) {
                fs.fsync(ROOT)?;
            } else {
                fs.checkpoint()?;
            }
            fs.disk.durable = fs.generation();
            let durable = fs.disk.states.pop().unwrap();
            fs.disk.states.clear();
            fs.disk.states.push(durable);
            if let Some(under_way) = &mut fs.disk.under_way {
                under_way.state = None;
            }
            fs.disk.cut()?;
        }
    }
    Ok(())
}

pub(super) fn step(fs: &mut Volume<Sim>, name: u8, op: Op) -> Result<()> {
    if fs.disk.in_steps {
        advance(fs)?;
        fs.disk.beside += usize::from(fs.saving.is_some());
    }
    let mut next = fs.disk.states.last().unwrap().clone();
    match &op {
        Op::Store => next.create(b'/', Vec::new()),
        Op::Create(data) => next.create(name, data.clone()),
        Op::Append(data) => next.change(name, |node| node.data.extend(data)),
        Op::Write(at, data) => next.change(name, |node| {
            let file = &mut node.data;
            file.resize(file.len().max(at + data.len()), 0);
            file[*at..at + data.len()].copy_from_slice(data);
        }),
        Op::Rename(dest, flags) => {
            // Between two names of one file it does nothing.
            if !next.files[&name].names.contains(dest) {
                let target = next.files.contains_key(dest);
                assert!(!target || *flags != RENAME_NOREPLACE);
                if *flags == RENAME_EXCHANGE {
                    next.link(name, b'?');
                    next.unlink(name);
                    next.link(*dest, name);
                    next.unlink(*dest);
                    next.link(b'?', *dest);
                    next.unlink(b'?');
                } else {
                    if target {
                        next.unlink(*dest);
                    }
                    next.link(name, *dest);
                    next.unlink(name);
                }
            }
        }
        Op::Truncate(size) => next.change(name, |node| node.data.resize(*size, 0)),
        Op::Punch(at, len) => next.change(name, |node| node.data[*at..at + len].fill(0)),
        Op::Link(dest) => next.link(name, *dest),
        Op::Note(note) => next.change(name, |node| node.note = note.clone()),
        Op::Remove => {
            next.unlink(name);
        }
        Op::Orphan => {
            let node = next.unlink(name).unwrap();
            next.orphans.push(node.data);
            next.orphans.sort();
        }
        Op::Release => {
            let id = orphans(fs)[0];
            let mut data = vec![0; fs.inode(id)?.size];
            fs.read(id, 0, &mut data)?;
            let at = next.orphans.iter().position(|o| *o == data).unwrap();
            next.orphans.remove(at);
        }
        Op::Sync | Op::Checkpoint => {}
    }
    fs.disk.states.push(next);
    // Data that the log has goes to its blocks a part at a time.
    if fs.disk.rng.below(3) == 0 {
        let from = fs.disk.rng.below(fs.disk.blocks() as usize) as u32;
        let most = fs.disk.rng.below(32 * BLOCK);
        fs.write_back(fs.disk.durable, from, most)?;
    }
    let done = carry_out(fs, name, op);
    if done == Err(Error::Full) {
        fs.disk.states.pop();
    }
    assert!(
        state(fs)? == *fs.disk.states.last().unwrap(),
        "live state diverged"
    );
    done
}

pub(super) fn volume(seed: u64, blocks: u32, wrap: bool) -> Result<Volume<Sim>> {
    let mut fs = format_disk(Image {
        capacity: BASE + blocks,
        unreadable: None,
        blocks: BTreeMap::new(),
    })?;
    if wrap {
        fs.head = LOG - 1;
        fs.checkpoint()?;
    }
    mount(Sim {
        stable: fs.disk,
        queue: Vec::new(),
        discarding: Vec::new(),
        durable: 0,
        in_steps: false,
        under_way: None,
        beside: 0,
        waits: 0,
        told: [false; 2],
        shared: 0,
        going_on: false,
        unchecked: false,
        states: vec![State::default()],
        rng: Rng(seed ^ 0x9e3779b97f4a7c15),
        cuts: 0,
    })
}

/// How the volume of a run begins and what becomes of it.
#[derive(Clone, Copy, Default)]
struct Setup {
    /// The log begins at the last sector of its ring.
    wrap: bool,
    /// Work goes on after a cut now and then.
    resume: bool,
    /// Checkpoints go on beside other operations.
    in_steps: bool,
    /// Somebody else goes on with the volume at rest now and then.
    hands_over: bool,
}

/// What a run saw: operations beside a checkpoint, those of them that waited
/// for its end, cuts that found unflushed requests of the checkpoint and of
/// another operation, and operations that found no room.
#[derive(Debug, Default)]
struct Seen {
    beside: usize,
    waits: usize,
    shared: usize,
    refused: usize,
}

impl Seen {
    fn of(fs: &Volume<Sim>, refused: usize) -> Self {
        Self {
            beside: fs.disk.beside,
            waits: fs.disk.waits,
            shared: fs.disk.shared,
            refused,
        }
    }

    /// Whether the run had enough of what only a checkpoint beside other
    /// operations brings.
    fn is_enough(&self) -> bool {
        self.beside > 40 && self.waits > 0 && self.shared > 20
    }
}

/// Whether a run goes on after `done` operations. It does `ops`, and with a
/// checkpoint beside them as many more as it takes to see enough: how often
/// one is under way depends on the random numbers, and each request of the
/// disk draws some.
fn goes_on(fs: &Volume<Sim>, done: usize, ops: usize) -> bool {
    done < ops || fs.disk.in_steps && done < 10 * ops && !Seen::of(fs, 0).is_enough()
}

fn run(seed: u64, blocks: u32, setup: Setup, ops: usize) -> Result<Seen> {
    let mut fs = volume(seed, blocks, setup.wrap)?;
    fs.disk.in_steps = setup.in_steps;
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
    let mut done = 0;
    while goes_on(&fs, done, ops) {
        done += 1;
        let name = b'a' + rng.below(5) as u8;
        let file = fs.disk.states.last().unwrap().data(name);
        let op = match (file, rng.below(100)) {
            (None, 0..60) => Op::Create(rng.data()),
            (Some(_), 0..10) => Op::Append(rng.data()),
            (Some(f), 10..55) => Op::Write(rng.below(f.len() + 1), rng.data()),
            (Some(_), 55..65) => Op::Remove,
            (_, 0..92) => Op::Sync,
            _ => Op::Checkpoint,
        };
        step(&mut fs, name, op)?;
        if setup.resume && done % 13 == 0 {
            let mut disk = fs.into_device();
            disk.stable = disk.torn()?;
            disk.queue.clear();
            disk.told = [false; 2];
            disk.under_way = None;
            fs = recover(disk)?;
            let recovered = state(&mut fs)?;
            assert!(fs.disk.states.contains(&recovered));
            fs.disk.states = vec![recovered];
        }
    }
    step(&mut fs, b'a', Op::Checkpoint)?;
    Ok(Seen::of(&fs, 0))
}

/// The volumes of [`run`], each with its size.
fn setups(in_steps: bool) -> [(u32, Setup); 3] {
    let setup = |wrap, resume| Setup {
        wrap,
        resume,
        in_steps,
        ..Setup::default()
    };
    [
        (600, setup(false, false)),
        (2048, setup(true, false)),
        (2048, setup(false, true)),
    ]
}

#[test]
#[ignore = "takes long"]
fn long_simulated_power_cuts() -> Result<()> {
    for (blocks, setup) in setups(false) {
        run(7920, blocks, setup, 200)?;
    }
    Ok(())
}

/// Files change while another thread writes a checkpoint, and power fails at
/// any request of either.
#[test]
#[ignore = "takes long"]
fn long_power_cuts_beside_a_checkpoint() -> Result<()> {
    for (blocks, setup) in setups(true) {
        let seen = run(7921, blocks, setup, 200)?;
        assert!(seen.is_enough(), "{seen:?}");
    }
    let setup = Setup {
        in_steps: true,
        ..Setup::default()
    };
    let seen = run_objects(3183, 1200, setup, 200)?;
    assert!(seen.is_enough(), "{seen:?}");
    // Here what waits for the end of the checkpoint is room.
    for (seed, blocks) in [(5, 170), (6, 220)] {
        let seen = run_full(seed, blocks, setup, 200)?;
        assert!(seen.is_enough(), "{seen:?}");
    }
    Ok(())
}

/// Random work with all that an object can have besides a name and data
/// written in order.
fn run_objects(seed: u64, blocks: u32, setup: Setup, ops: usize) -> Result<Seen> {
    let mut fs = volume(seed, blocks, setup.wrap)?;
    fs.disk.in_steps = setup.in_steps;
    let mut rng = Rng(seed);
    step(&mut fs, b'/', Op::Store)?;
    let mut done = 0;
    while goes_on(&fs, done, ops) {
        done += 1;
        let names = b"abcABC";
        let name = names[rng.below(names.len())];
        let other = names[rng.below(names.len())];
        let last = fs.disk.states.last().unwrap();
        let taken = last.files.contains_key(&other);
        let op = match (last.files.get(&name), rng.below(100)) {
            (None, 0..60) => Op::Create(rng.data()),
            (Some(node), 0..30) => {
                let past = node.data.len() + 40 * 1024;
                Op::Write(rng.below(past), rng.data())
            }
            (Some(node), 30..42) if !node.data.is_empty() => {
                let at = rng.below(node.data.len());
                Op::Punch(at, rng.below(node.data.len() - at + 1))
            }
            (Some(_), 42..50) => Op::Truncate(rng.below(100 * 1024)),
            (Some(_), 50..58) if !taken => Op::Link(other),
            (Some(_), 58..64) if taken && name != other => Op::Rename(other, RENAME_EXCHANGE),
            (Some(_), 58..64) => Op::Rename(other, 0),
            (Some(node), 64..70) => {
                let note = vec![done as u8; rng.below(3000)];
                Op::Note((node.note.is_none() || rng.below(3) != 0).then_some(note))
            }
            (Some(node), 70..75) if node.names.len() == 1 => Op::Orphan,
            (Some(_), 70..78) => Op::Remove,
            (_, 78..82) if !last.orphans.is_empty() => Op::Release,
            (_, 0..95) => Op::Sync,
            _ => Op::Checkpoint,
        };
        step(&mut fs, name, op)?;
        if setup.hands_over && done % 5 == 0 {
            step(&mut fs, name, Op::Checkpoint)?;
            // Now and then the second superblock is not durable yet.
            if fs.disk.rng.below(2) == 0 {
                fs.disk.flush()?;
            }
            let (rest, held) = (fs.check_rest()?, orphans(&fs));
            let told = fs.disk.queue.len();
            fs = Volume::resume(fs.into_device(), rest, &held, usize::MAX).unwrap();
            assert_eq!(fs.disk.queue.len(), told);
            fs.load_all()?;
            assert!(state(&mut fs)? == *fs.disk.states.last().unwrap());
        }
        if setup.resume && done % 13 == 0 {
            let mut disk = fs.into_device();
            disk.stable = disk.torn()?;
            disk.queue.clear();
            disk.told = [false; 2];
            disk.under_way = None;
            fs = recover(disk)?;
            let mut recovered = state(&mut fs)?;
            assert!(fs.disk.states.contains(&recovered));
            fs.disk.states = vec![recovered.clone()];
            // What a mount for writing does.
            recovered.orphans.clear();
            fs.disk.states.push(recovered.clone());
            for id in orphans(&fs) {
                // Several may go in records of their own.
                let mut data = vec![0; fs.inode(id)?.size];
                fs.read(id, 0, &mut data)?;
                let mut next = fs.disk.states[fs.disk.states.len() - 2].clone();
                let at = next.orphans.iter().position(|o| *o == data).unwrap();
                next.orphans.remove(at);
                let last = fs.disk.states.len() - 1;
                fs.disk.states.insert(last, next);
            }
            fs.release_orphans()?;
            fs.fsync(ROOT)?;
            fs.disk.states = vec![recovered];
        }
    }
    step(&mut fs, b'a', Op::Checkpoint)?;
    Ok(Seen::of(&fs, 0))
}

/// Random work on a volume that is too small for it. What frees room always
/// succeeds.
fn run_full(seed: u64, blocks: u32, setup: Setup, ops: usize) -> Result<Seen> {
    /// Few enough that one record frees all of a file.
    const MOST: usize = 60 * BLOCK;
    let mut fs = volume(seed, blocks, setup.wrap)?;
    fs.disk.in_steps = setup.in_steps;
    let mut rng = Rng(seed);
    let mut refused = 0;
    let mut done = 0;
    while goes_on(&fs, done, ops) {
        done += 1;
        let name = b'a' + rng.below(9) as u8;
        let other = b'a' + rng.below(9) as u8;
        let last = fs.disk.states.last().unwrap();
        let op = match (last.data(name), rng.below(14)) {
            (None, 0..10) => Op::Create(rng.data()),
            (Some(file), 0..5) => {
                let data = rng.data();
                let past = (file.len() + 2 * BLOCK).min(MOST - data.len());
                let at = rng.below(past);
                let at = if rng.below(2) == 0 {
                    at / BLOCK * BLOCK
                } else {
                    at
                };
                Op::Write(at, data)
            }
            (Some(file), 5..7) => Op::Truncate(rng.below(file.len() + 1)),
            (Some(file), 7..9) if !file.is_empty() => {
                let at = rng.below(file.len());
                Op::Punch(at, rng.below(file.len() - at + 1))
            }
            (Some(_), 7..9) => Op::Remove,
            (Some(_), 9) => Op::Orphan,
            (Some(_), 10) => Op::Rename(other, 0),
            (_, 0..12) if !last.orphans.is_empty() => Op::Release,
            (_, 0..13) => Op::Sync,
            _ => Op::Checkpoint,
        };
        let frees = matches!(op, Op::Remove | Op::Orphan | Op::Release);
        match step(&mut fs, name, op) {
            Err(Error::Full) if !frees => refused += 1,
            result => result?,
        }
    }
    step(&mut fs, b'a', Op::Checkpoint)?;
    Ok(Seen::of(&fs, refused))
}

#[test]
#[ignore = "takes long"]
fn long_full_volumes_under_power_cuts() -> Result<()> {
    for (seed, blocks) in [(5, 170), (6, 220)] {
        let refused = run_full(seed, blocks, Setup::default(), 200)?.refused;
        assert!(
            refused > 2,
            "{blocks} blocks were full {refused} times only"
        );
    }
    Ok(())
}

#[test]
fn links_holes_and_orphans_under_power_cuts() -> Result<()> {
    for (seed, resume) in [(3181, false), (3182, true)] {
        let setup = Setup {
            resume,
            ..Setup::default()
        };
        run_objects(seed, 1200, setup, 200)?;
    }
    Ok(())
}

/// Another one takes the volume at rest again and again, with its files that
/// have no name, and power fails at any request before and after that.
#[test]
#[ignore = "takes long"]
fn long_power_cuts_around_a_hand_over() -> Result<()> {
    let setup = Setup {
        hands_over: true,
        ..Setup::default()
    };
    for (seed, wrap) in [(11, false), (12, true)] {
        run_objects(seed, 2048, Setup { wrap, ..setup }, 200)?;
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
    // Fill the data area. What stays free for nodes is shorter than a file,
    // so only the second run is free in the durable root.
    let mut fs = volume(7920, 204, false)?;
    step(&mut fs, b'a', Op::Create(vec![1; 64 * BLOCK]))?;
    step(&mut fs, b'b', Op::Create(vec![2; 64 * BLOCK]))?;
    step(&mut fs, b'b', Op::Remove)?;
    step(&mut fs, b'a', Op::Checkpoint)?;
    step(&mut fs, b'a', Op::Remove)?;
    step(&mut fs, b'c', Op::Create(vec![3; 64 * BLOCK]))?;
    step(&mut fs, b'c', Op::Checkpoint)
}

#[test]
#[ignore = "takes long"]
fn long_power_cut_sweep() -> Result<()> {
    for (seed, in_steps) in (1..=20).flat_map(|seed| [(seed, false), (seed, true)]) {
        for (blocks, setup) in setups(in_steps) {
            run(seed * 7919 + 1, blocks, setup, 300)?;
        }
        let setup = Setup {
            resume: seed % 2 == 0,
            in_steps,
            ..Setup::default()
        };
        run_objects(seed * 6007 + 5, 1200, setup, 300)?;
        run_full(seed * 5003 + 7, 150 + seed as u32 % 10 * 8, setup, 300)?;
    }
    Ok(())
}
