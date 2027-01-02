extern crate std;

use super::*;
use alloc::format;

#[derive(Default, Clone)]
struct Disk {
    capacity: Option<u32>,
    fail_write: bool,
    fail_flush: bool,
    fail_discard: bool,
    sectors: BTreeMap<u64, Vec<u8>>,
    writes: Vec<(u64, usize)>,
    flushes: usize,
    /// How often it was asked to read.
    reads: usize,
    /// A block that reads fail for until it is written.
    unreadable: Option<u32>,
    /// Whether there is no memory for a checkpoint.
    lacks_memory: bool,
    /// What was written for whom: blocks at once, and shares of the log.
    direct: Vec<(u64, usize)>,
    shares: Vec<(u64, usize)>,
}
impl Device for Disk {
    type Block = HeapBlock;

    fn blocks(&self) -> u32 {
        self.capacity.unwrap_or(BASE + 32768)
    }
    fn has_memory(&mut self, _: usize) -> bool {
        !self.lacks_memory
    }
    fn read_sectors(&mut self, sector: u64, data: &mut [u8]) -> Result<()> {
        self.reads += 1;
        if self.unreadable.map(first_sector) == Some(sector) {
            return Err(Error::Io);
        }
        for (i, buf) in data.as_chunks_mut::<SECTOR>().0.iter_mut().enumerate() {
            if let Some(page) = self.sectors.get(&(sector + i as u64)) {
                buf.copy_from_slice(page);
            } else {
                buf.fill(0);
            }
        }
        Ok(())
    }
    fn read_each(&mut self, places: &mut [(u32, &mut [u8])]) -> Result<()> {
        let reads = self.reads;
        for (block, data) in places {
            self.read(*block, data)?;
        }
        self.reads = reads + 1;
        Ok(())
    }
    fn write_sectors(&mut self, sector: u64, data: &[u8]) -> Result<()> {
        if core::mem::take(&mut self.fail_write) {
            return Err(Error::Io);
        }
        assert!(data.len().is_multiple_of(SECTOR));
        assert!(sector as usize + data.len() / SECTOR <= self.blocks() as usize * SECTORS as usize);
        self.writes.push((sector, data.len()));
        self.unreadable
            .take_if(|block| first_sector(*block) == sector);
        for (i, buf) in data.as_chunks::<SECTOR>().0.iter().enumerate() {
            self.sectors.insert(sector + i as u64, buf.to_vec());
        }
        Ok(())
    }
    fn write_data(&mut self, block: u32, blocks: Vec<HeapBlock>, payer: u64) -> Result<()> {
        self.direct.push((payer, blocks.len() * BLOCK));
        self.write_blocks(block, blocks)
    }
    fn shares(&mut self, payer: u64, bytes: usize) {
        self.shares.push((payer, bytes));
    }
    fn flush(&mut self) -> Result<()> {
        if core::mem::take(&mut self.fail_flush) {
            return Err(Error::Io);
        }
        self.flushes += 1;
        Ok(())
    }
    fn discard(&mut self, runs: &[(u32, u32)]) -> Result<()> {
        for &(block, count) in runs {
            for (_, page) in self
                .sectors
                .range_mut(first_sector(block)..first_sector(block + count))
            {
                page.fill(0xa5);
            }
        }
        match core::mem::take(&mut self.fail_discard) {
            true => Err(Error::Io),
            false => Ok(()),
        }
    }
}

fn clean(disk: &mut impl Device) {
    let report = cairn_check::check(disk);
    assert!(report.is_clean(), "{report:?}");
}

const FORMAT: Format<'static> = Format {
    uuid: [7; 16],
    label: b"test",
    secret: *b"0123456789abcdef",
    now: 1,
};

fn format_disk<D: Device>(disk: D) -> Result<Volume<D>> {
    let mut fs = Volume::format(disk, &FORMAT)?;
    clean(&mut fs.disk);
    Ok(fs)
}

fn mount<D: Device>(mut disk: D) -> Result<Volume<D>> {
    clean(&mut disk);
    whole(disk)
}

/// Mounts a volume and reads all its leaves, so that tests can look at it
/// without [`Volume::look`].
fn whole<D: Device>(disk: D) -> Result<Volume<D>> {
    let mut fs = Volume::mount(disk)?;
    fs.load_all()?;
    Ok(fs)
}

const ALL: Absent = Absent {
    low: (0, 0, 0),
    high: (u64::MAX, u8::MAX, u64::MAX),
};

/// Set in the environment, it has every volume of the tests lose leaves again
/// and again.
const DROPS: &str = "CAIRN_TEST_DROPS";

std::thread_local! {
    static RANDOM: core::cell::Cell<u64> = const { core::cell::Cell::new(7920) };
}

fn drops() -> bool {
    static DROPS_SET: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *DROPS_SET.get_or_init(|| std::env::var_os(DROPS).is_some())
}

impl<D: Device> Volume<D> {
    fn load_all(&mut self) -> Result<()> {
        while !self.tree.wanted(&ALL, 0).is_empty() {
            self.fetch(&ALL)?;
        }
        Ok(())
    }

    /// Lets go of leaves before the first and between the next few rounds of
    /// a change. After that the change has its leaves for itself.
    pub(super) fn shake(&mut self, round: usize) {
        if drops() && round < 4 {
            let random = RANDOM.get();
            let random = random ^ (random << 13);
            let random = random ^ (random >> 7);
            let random = random ^ (random << 17);
            RANDOM.set(random);
            self.tree.drop_some(random >> 5);
        }
    }

    /// Has the leaves again that [`shake`](Self::shake) dropped, for tests
    /// that look at the volume themselves.
    pub(super) fn calm(&mut self) {
        if drops() {
            assert!(self.tree.counts());
            // One that cannot be read stays away.
            let _ = self.load_all();
        }
    }

    /// What no change may touch before it has its leaves.
    pub(super) fn state(&self) -> [u64; 7] {
        [
            self.generation,
            self.pending.size() as u64,
            self.space.free().into(),
            self.space.unused().into(),
            self.next,
            self.given,
            self.saving.is_some().into(),
        ]
    }
}

/// Runs all other tests once more in a process of its own, on volumes that
/// lose leaves all the time.
#[test]
#[ignore = "takes long"]
fn long_everything_again_with_leaves_that_go() {
    if drops() {
        return;
    }
    let tests = std::env::current_exe().unwrap();
    let again = std::process::Command::new(tests).env(DROPS, "1").output();
    let again = again.unwrap();
    let text = alloc::string::String::from_utf8_lossy(&again.stdout);
    assert!(again.status.success(), "{text}");
}

fn recover<D: Device>(mut disk: D) -> Result<Volume<D>> {
    let report = cairn_check::check(&mut disk);
    assert!(report.errors.is_empty(), "{report:?}");
    whole(disk)
}

struct Named {
    name: Vec<u8>,
    id: u64,
    kind: Kind,
}

fn list(fs: &Volume<impl Device>, dir: u64) -> Result<Vec<Named>> {
    let own = |e: Entry<'_>| Named {
        name: e.name.to_vec(),
        id: e.id,
        kind: e.kind,
    };
    fs.list(dir, 0)?.map(|e| e.map(own)).collect()
}

fn executable(fs: &mut Volume<impl Device>, parent: u64, name: &[u8], data: &[u8]) -> Result<u64> {
    fs.create(parent, name, &New::of(Kind::File, 0o755), data)
}

fn check(fs: &mut Volume<Disk>, id: u64, expected: &[u8]) {
    let mut buf = vec![0; expected.len() + 1];
    assert_eq!(fs.read(id, 0, &mut buf), Ok(expected.len()));
    assert_eq!(&buf[..expected.len()], expected);
}

#[test]
fn overwrite_replay_and_checkpoint() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    let mut data = vec![7; 40 * BLOCK + 1];
    let id = fs.file(ROOT, b"file", &data)?;
    fs.checkpoint()?;
    clean(&mut fs.disk);
    let original = block_of(&fs, id, 0);
    for (offset, len, byte) in [
        (23, 8000, 2),
        (4000, 4096, 4),
        (BLOCK * 3 + 7, 65536, 5),
        (BLOCK * 21, 8192, 6),
    ] {
        fs.disk.writes.clear();
        fs.write(id, offset, &vec![byte; len])?;
        assert_eq!(fs.disk.writes.is_empty(), len < 65536);
        data[offset..offset + len].fill(byte);
        fs.fsync(id)?;
        fs = mount(fs.disk)?;
        check(&mut fs, id, &data);
    }
    fs.checkpoint()?;
    assert_eq!(block_of(&fs, id, 0), original);
    assert_ne!(block_of(&fs, id, 4), original + 3);
    fs = mount(fs.disk)?;
    check(&mut fs, id, &data);
    fs.write(id, 0, &vec![8; 3 * BLOCK])?;
    assert_ne!(block_of(&fs, id, 0), original);
    Ok(())
}

#[test]
fn directories_splits_and_removal() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    let dir = fs.mkdir(ROOT, b"dir")?;
    let link = fs.symlink(dir, b"link", b"../dir")?;
    for i in 0..2000 {
        fs.file(dir, format!("{i}").as_bytes(), &[i as u8; 3000])?;
    }
    fs.checkpoint()?;
    let mut fs = mount(fs.disk)?;
    assert_eq!(fs.remove(ROOT, b"dir"), Err(Error::NotEmpty));
    check(&mut fs, link, b"../dir");
    assert_eq!(list(&fs, dir)?.len(), 2001);
    for i in 0..2000 {
        let name = format!("{i}");
        let id = fs.lookup(dir, name.as_bytes())?;
        check(&mut fs, id, &[i as u8; 3000]);
        fs.remove(dir, name.as_bytes())?;
    }
    fs.remove(dir, b"link")?;
    fs.remove(ROOT, b"dir")?;
    fs.fsync(ROOT)?;
    let mut fs = mount(fs.disk)?;
    assert!(list(&fs, ROOT)?.is_empty());
    fs.checkpoint()?;
    assert!(list(&mount(fs.disk)?, ROOT)?.is_empty());
    Ok(())
}

#[test]
fn broken_tail_and_alternate_root() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    let id = fs.file(ROOT, b"x", b"hi")?;
    fs.fsync(id)?;
    fs.append(id, &[4; BLOCK])?;
    fs.fsync(id)?;
    clean(&mut fs.disk);
    // Losing any sector of the append must discard the whole record.
    for sector in LOG_START + 1..LOG_START + u64::from(fs.used) {
        let mut lost = fs.disk.clone();
        assert!(lost.sectors.remove(&sector).is_some());
        check(&mut recover(lost)?, id, b"hi");
    }
    let mut torn = fs.disk.clone();
    torn.sectors.get_mut(&(LOG_START + 1)).unwrap()[38] ^= 1;
    check(&mut recover(torn)?, id, b"hi");
    fs.checkpoint()?;
    clean(&mut fs.disk);
    fs.disk.sectors.remove(&first_sector(fs.slot));
    assert_eq!(recover(fs.disk)?.inode(id)?.size, BLOCK + 2);
    Ok(())
}

#[test]
fn record_wraps() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    fs.head = LOG - 1;
    fs.checkpoint()?;
    fs.file(ROOT, b"x", &[4; 3500])?;
    fs.file(ROOT, b"y", &[5; 3500])?;
    fs.fsync(ROOT)?;
    assert_eq!(list(&mount(fs.disk)?, ROOT)?.len(), 2);
    Ok(())
}

#[test]
fn log_ends_inside_an_old_record() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    // Read as a header, this data has a great generation.
    let id = fs.file(ROOT, b"x", &[0xff; 12 * BLOCK])?;
    fs.fsync(id)?;
    let end = fs.used;
    fs.checkpoint()?;
    // The log comes round to the middle of that record.
    fs.head = LOG - 1;
    fs.checkpoint()?;
    for i in 0..end / 2 {
        fs.now = i.into();
        fs.write(id, 0, b"now")?;
        fs.fsync(id)?;
        clean(&mut fs.disk);
    }
    let fs = mount(fs.disk)?;
    assert_eq!(fs.inode(id)?.mtime, i64::from(end / 2 - 1));
    Ok(())
}

fn first_sector(block: u32) -> u64 {
    u64::from(block) * u64::from(SECTORS)
}

fn block_of(fs: &Volume<Disk>, id: u64, index: u64) -> u32 {
    let (_, mut v) = fs.tree.floor(Key(id, EXTENT, index)).unwrap().unwrap();
    u32le(&mut v).unwrap()
}

// A cut loses the entire volatile queue, including the request at which
// power failed. Keep the writer going on a separate branch of the simulation.
struct Power {
    recovered: Volume<Disk>,
    checker: cairn_check::Prefix,
    pending: Vec<(u64, Vec<u8>)>,
    files: usize,
    appends: usize,
    cuts: usize,
    flushes: usize,
}

impl Power {
    fn cut(&mut self) -> Result<()> {
        use cairn_loads::pattern;
        let fs = &mut self.recovered;
        let report = self.checker.check(&mut fs.disk);
        assert!(report.is_clean(), "{report:?}");
        // Memoize the common part of mount: the same checkpoint and log
        // prefix yield the same tree. flush() proves no byte they depend on
        // has changed. Also start cold periodically and after the last sync.
        let (_, _, header) = Volume::superblock(&mut fs.disk)?;
        assert_eq!(header.generation, fs.checkpoint_generation);
        fs.replay()?;
        let mut start_files = self.files.saturating_sub(1);
        let mut start_appends = self.appends.saturating_sub(1);
        if self.cuts.is_multiple_of(2048) || self.pending.is_empty() {
            *fs = mount(core::mem::take(&mut fs.disk))?;
            start_files = 0;
            start_appends = 0;
        }
        if self.files > 0 {
            let dir = fs.lookup(ROOT, b"small")?;
            for i in start_files..self.files {
                let id = fs.lookup(dir, format!("{i}").as_bytes())?;
                check(fs, id, &pattern::<1024>(i));
            }
        }
        // Induction over the durable prefix. No checked item can be
        // replaced or deleted, except for the growing file's size, the
        // empty inline value removed by its first append and the times of
        // the two directories, which a new name changes.
        let is_directory = |key| [ROOT, ROOT + 1].map(|id| Key(id, INODE, 0)).contains(&key);
        if self.appends > 0 {
            let id = fs.lookup(ROOT, b"append")?;
            let inode = fs.inode(id)?;
            assert_eq!((inode.kind, inode.size), (Kind::File, self.appends * BLOCK));
            for key in fs.tree.replaced.drain(..) {
                assert!(key == Key(id, INODE, 0) || key == Key(id, INLINE, 0) || is_directory(key));
            }
            for i in start_appends..self.appends {
                let mut page = [0; BLOCK];
                assert_eq!(fs.read(id, i * BLOCK, &mut page)?, BLOCK);
                assert_eq!(page, pattern(i));
            }
        } else {
            assert!(fs.tree.replaced.drain(..).all(is_directory));
        }
        Ok(())
    }
}

impl Device for Power {
    type Block = HeapBlock;

    fn blocks(&self) -> u32 {
        self.recovered.disk.blocks()
    }
    fn read_sectors(&mut self, sector: u64, data: &mut [u8]) -> Result<()> {
        assert!(self.pending.is_empty());
        self.recovered.disk.read_sectors(sector, data)
    }
    fn write_sectors(&mut self, sector: u64, data: &[u8]) -> Result<()> {
        self.pending.push((sector, data.to_vec()));
        self.cuts += 1;
        self.cut()
    }
    fn flush(&mut self) -> Result<()> {
        // A cut at the flush can still lose everything since the last one.
        self.flushes += 1;
        self.cut()?;
        let disk = &mut self.recovered.disk;
        for (sector, data) in self.pending.drain(..) {
            for (i, page) in data.as_chunks::<SECTOR>().0.iter().enumerate() {
                let old = disk.sectors.insert(sector + i as u64, page.to_vec());
                assert!(
                    old.is_none()
                        || ((LOG_START..LOG_START + u64::from(SECTORS))
                            .contains(&(sector + i as u64))
                            && old.unwrap() == [0; SECTOR])
                );
            }
        }
        Ok(())
    }
}

#[test]
fn every_write_of_durable_creates_and_appends() -> Result<()> {
    use cairn_loads::{pattern, COUNT};
    let blank = format_disk(Disk::default())?.disk;
    let mut fs = mount(Power {
        recovered: mount(blank)?,
        checker: cairn_check::Prefix::default(),
        pending: Vec::new(),
        files: 0,
        appends: 0,
        cuts: 0,
        flushes: 0,
    })?;
    let dir = fs.mkdir(ROOT, b"small")?;
    for i in 0..COUNT {
        let id = fs.file(dir, format!("{i}").as_bytes(), &pattern::<1024>(i))?;
        fs.fsync(id)?;
        fs.disk.files += 1;
    }
    fs.fsync(dir)?;
    fs.disk.cut()?;
    assert_eq!((fs.disk.cuts, fs.disk.flushes), (COUNT, COUNT + 1));
    let id = fs.file(ROOT, b"append", &[])?;
    for i in 0..COUNT {
        fs.append(id, &pattern::<BLOCK>(i))?;
        fs.fsync(id)?;
        fs.disk.appends += 1;
    }
    fs.disk.cut()?;
    assert_eq!((fs.disk.cuts, fs.disk.flushes), (2 * COUNT, 2 * COUNT + 1));
    Ok(())
}

#[test]
fn group_tail_has_room_for_both_maps() -> Result<()> {
    let mut fs = format_disk(Disk {
        capacity: Some(BASE + (1 << 18) + 9),
        ..Disk::default()
    })?;
    fs.file(ROOT, b"x", b"data")?;
    fs.checkpoint()?;
    assert_eq!(list(&mount(fs.disk)?, ROOT)?.len(), 1);
    Ok(())
}

#[test]
fn replay_repairs_an_interrupted_in_place_write() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    let id = fs.file(ROOT, b"db", &[1; BLOCK * 4])?;
    fs.fsync(id)?;
    fs.write(id, BLOCK, &[2; BLOCK * 2])?;
    fs.fsync(id)?;
    fs.write(id, BLOCK, &[3; BLOCK])?;
    fs.fsync(id)?;
    let block = block_of(&fs, id, 0);
    clean(&mut fs.disk);
    // The first page reached its home, the second did not. The old root
    // and log still have to recover both, including the repeated overwrite.
    fs.disk.write(block + 1, &[3; BLOCK])?;
    let mut fs = mount(fs.disk)?;
    let mut expected = [1; BLOCK * 4];
    expected[BLOCK..2 * BLOCK].fill(3);
    expected[2 * BLOCK..3 * BLOCK].fill(2);
    check(&mut fs, id, &expected);
    fs.checkpoint()?;
    let mut fs = mount(fs.disk)?;
    check(&mut fs, id, &expected);
    fs.disk.sectors.get_mut(&first_sector(block + 2)).unwrap()[0] ^= 1;
    assert!(!cairn_check::check(&mut fs.disk).is_clean());
    assert_eq!(fs.read(id, 2 * BLOCK, &mut [0]), Err(Error::Corrupt));
    Ok(())
}

/// A volume takes a checkpoint by itself when the log has as much as it may,
/// and tells how far it is from that.
#[test]
fn a_long_log_ends_in_a_checkpoint() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    let id = fs.file(ROOT, b"db", &[1; 512 * BLOCK])?;
    fs.checkpoint()?;
    assert_eq!(fs.logged(), 0);
    let mut most = 0;
    for i in 0.. {
        fs.write(id, i * 2 % 512 * BLOCK, &[i as u8; BLOCK])?;
        if i % 7 == 0 {
            fs.log()?;
        }
        if fs.unsent() == 0 {
            break;
        }
        assert!(fs.logged() > most && fs.logged() < MOST_LOGGED);
        most = fs.logged();
    }
    assert!(MOST_LOGGED - most < 2 * BLOCK, "{most}");
    assert_eq!(fs.logged(), 0);
    Ok(())
}

/// Overwrites go to their blocks while others use the volume, and a
/// checkpoint finds nothing left of them to write.
#[test]
fn data_goes_to_its_blocks_ahead_of_a_checkpoint() -> Result<()> {
    const COUNT: usize = 600;
    let mut fs = format_disk(Disk::default())?;
    let mut data = vec![1; 2 * COUNT * BLOCK];
    let id = fs.file(ROOT, b"db", &data)?;
    fs.checkpoint()?;
    for i in 0..COUNT {
        fs.write(id, 2 * i * BLOCK, &[2; BLOCK])?;
        data[2 * i * BLOCK..][..BLOCK].fill(2);
    }
    assert_eq!(fs.unsent(), COUNT * BLOCK);
    assert!(fs.needs_log());
    fs.disk.writes.clear();
    // The log does not have them yet.
    assert_eq!(fs.write_back(fs.generation(), 0, usize::MAX), Ok(None));
    assert!(fs.disk.writes.is_empty());

    fs.fsync(id)?;
    let durable = fs.generation();
    fs.disk.writes.clear();
    let mut from = Some(0);
    let mut parts = 0;
    while let Some(block) = from {
        from = fs.write_back(durable, block, 100 * BLOCK)?;
        parts += 1;
        assert_eq!(fs.disk.writes.len(), COUNT.min(100 * parts));
        check(&mut fs, id, &data);
    }
    assert_eq!((parts, fs.unsent(), fs.needs_log()), (6, 0, false));
    check(&mut recover(fs.disk.clone())?, id, &data);

    // One of them changes again, and that is all that is left.
    fs.write(id, 0, &[3; BLOCK])?;
    data[..BLOCK].fill(3);
    assert_eq!(fs.write_back(durable, 0, usize::MAX), Ok(None));
    assert_eq!(fs.unsent(), BLOCK);
    fs.disk.writes.clear();
    fs.checkpoint()?;
    let block = block_of(&fs, id, 0);
    let blocks = first_sector(block)..first_sector(block + 2 * COUNT as u32);
    let mut writes = fs.disk.writes.iter();
    assert_eq!(
        writes.clone().filter(|(at, _)| blocks.contains(at)).count(),
        1
    );
    assert!(writes.any(|&write| write == (blocks.start, BLOCK)));
    check(&mut mount(fs.disk)?, id, &data);
    Ok(())
}

/// Data that is in its blocks already needs no log for the next root.
#[test]
fn a_checkpoint_of_sent_data_flushes_twice() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    let id = fs.file(ROOT, b"db", &[1; 4 * BLOCK])?;
    fs.checkpoint()?;
    fs.write(id, BLOCK, &[2; BLOCK])?;
    fs.fsync(id)?;
    assert_eq!(fs.write_back(fs.generation(), 0, usize::MAX), Ok(None));
    fs.disk.flushes = 0;
    fs.checkpoint()?;
    assert_eq!(fs.disk.flushes, 2);
    let mut data = [1; 4 * BLOCK];
    data[BLOCK..2 * BLOCK].fill(2);
    check(&mut mount(fs.disk)?, id, &data);
    Ok(())
}

#[test]
fn missing_direct_write_ends_replay() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    let id = fs.file(ROOT, b"x", b"hi")?;
    fs.fsync(id)?;
    fs.append(id, &[4; 65536])?;
    fs.fsync(id)?;
    let block = block_of(&fs, id, 0);
    clean(&mut fs.disk);
    assert!(fs.disk.sectors.remove(&first_sector(block)).is_some());
    assert!(!cairn_check::check(&mut fs.disk).interrupted.is_empty());
    check(&mut recover(fs.disk)?, id, b"hi");
    Ok(())
}

#[test]
fn logged_appends_merge_at_checkpoint() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    let id = fs.file(ROOT, b"x", &[])?;
    fs.disk.writes.clear();
    let mut expected = Vec::new();
    for byte in 1..=4 {
        fs.append(id, &[byte; BLOCK])?;
        expected.extend([byte; BLOCK]);
        check(&mut fs, id, &expected);
        fs.fsync(id)?;
        clean(&mut fs.disk);
        assert_eq!(fs.disk.writes.len(), byte as usize);
        assert_eq!(fs.disk.writes.last().unwrap().1, BLOCK + SECTOR);
    }
    let home = first_sector(block_of(&fs, id, 0));
    assert!(!fs.disk.sectors.contains_key(&home));
    let mut fs = mount(fs.disk)?;
    check(&mut fs, id, &expected);
    fs.disk.writes.clear();
    fs.checkpoint()?;
    let blocks = home..home + (expected.len() / SECTOR) as u64;
    let writes = fs.disk.writes.iter().filter(|(at, _)| blocks.contains(at));
    assert!(writes.eq([&(home, expected.len())]));
    check(&mut mount(fs.disk)?, id, &expected);
    Ok(())
}

#[test]
fn direct_extent_survives_interrupted_overwrite() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    let mut expected = vec![1; 65536];
    let id = fs.file(ROOT, b"db", &expected)?;
    fs.fsync(id)?;
    fs.write(id, BLOCK, &[2; BLOCK * 2])?;
    fs.fsync(id)?;
    let block = block_of(&fs, id, 0);
    clean(&mut fs.disk);
    fs.disk.write(block + 1, &[2; BLOCK])?;
    expected[BLOCK..3 * BLOCK].fill(2);
    check(&mut mount(fs.disk)?, id, &expected);
    Ok(())
}

#[test]
fn eight_overwrites_fit_one_sector_of_overhead() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    let mut expected = vec![1; 65536];
    let id = fs.file(ROOT, b"db", &expected)?;
    fs.checkpoint()?;
    fs.disk.writes.clear();
    for (i, page) in expected.chunks_mut(8192).enumerate() {
        page.fill(i as u8 + 2);
        fs.write(id, i * 8192, page)?;
    }
    fs.fsync(id)?;
    assert_eq!(fs.disk.writes.len(), 1);
    assert_eq!(fs.disk.writes[0].1, expected.len() + SECTOR);
    check(&mut mount(fs.disk)?, id, &expected);
    Ok(())
}

#[test]
fn partial_and_replaced_allocations_share_a_record() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    fs.disk.writes.clear();
    let mut data = vec![7; 3 * BLOCK + 11];
    let id = fs.file(ROOT, b"x", &data)?;
    fs.write(id, BLOCK, &[5; BLOCK])?;
    data[BLOCK..2 * BLOCK].fill(5);
    fs.append(id, &[8; 2 * BLOCK])?;
    data.extend([8; 2 * BLOCK]);
    fs.file(ROOT, b"gone", &[3; BLOCK])?;
    fs.remove(ROOT, b"gone")?;
    assert!(fs.disk.writes.is_empty());
    fs.fsync(id)?;
    assert_eq!(fs.disk.writes.len(), 1);
    let mut fs = mount(fs.disk)?;
    assert_eq!(fs.lookup(ROOT, b"gone"), Err(Error::Missing));
    check(&mut fs, id, &data);
    fs.checkpoint()?;
    check(&mut mount(fs.disk)?, id, &data);
    Ok(())
}

#[test]
fn invalid_checksummed_records() -> Result<()> {
    for (key, value) in [
        (Key(ROOT, INLINE, 0), vec![0; 4 * BLOCK]),
        (Key(0, FREE, 0), 1u32.to_le_bytes().to_vec()),
        (Key(0, FREE, BASE.into()), 1u32.to_le_bytes().to_vec()),
        (Key(0, FREE, u64::MAX), 1u32.to_le_bytes().to_vec()),
    ] {
        let mut fs = format_disk(Disk::default())?;
        fs.pending.item(key, Some(&value));
        fs.fsync(ROOT)?;
        assert!(!cairn_check::check(&mut fs.disk).is_clean());
        assert!(matches!(Volume::mount(fs.disk), Err(Error::Corrupt)));
    }
    Ok(())
}

#[test]
fn failed_commit_requires_remount() -> Result<()> {
    for failure in 0..4 {
        let mut fs = format_disk(Disk::default())?;
        let id = fs.file(ROOT, b"x", b"pending")?;
        fs.disk.fail_write = failure != 2;
        fs.disk.fail_flush = failure == 2;
        let result = match failure {
            0 => fs.append(id, &[0; 65536]),
            1 | 2 => fs.fsync(id),
            _ => fs.checkpoint(),
        };
        assert_eq!(result, Err(Error::Io));
        let writes = fs.disk.writes.len();
        assert_eq!(fs.file(ROOT, b"y", b""), Err(Error::Io));
        assert_eq!(fs.append(id, b"z"), Err(Error::Io));
        assert_eq!(fs.remove(ROOT, b"x"), Err(Error::Io));
        assert_eq!(fs.rename(ROOT, b"x", ROOT, b"y", 0), Err(Error::Io));
        assert_eq!(fs.truncate(id, 0), Err(Error::Io));
        assert_eq!(fs.fsync(ROOT), Err(Error::Io));
        assert_eq!(fs.checkpoint(), Err(Error::Io));
        assert_eq!(fs.disk.writes.len(), writes);
        let mut fs = mount(fs.disk)?;
        fs.file(ROOT, b"y", b"")?;
        fs.checkpoint()?;
        clean(&mut fs.disk);
    }
    Ok(())
}

#[test]
fn full_during_allocation_returns_every_run() -> Result<()> {
    let mut fs = format_disk(Disk {
        capacity: Some(BASE + 330),
        ..Disk::default()
    })?;
    assert_eq!(
        fs.file(ROOT, b"big", &vec![7; 512 * BLOCK]),
        Err(Error::Full)
    );
    assert_eq!(fs.lookup(ROOT, b"big"), Err(Error::Missing));
    let bytes = vec![3; 256 * BLOCK];
    let id = fs.file(ROOT, b"fits", &bytes)?;
    fs.checkpoint()?;
    check(&mut mount(fs.disk)?, id, &bytes);
    Ok(())
}

/// Changes keep count of what is free, a mount counts it in the bitmaps.
#[test]
fn a_mount_counts_the_free_blocks() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    let name = |i| format!("{i}").into_bytes();
    // They begin and end anywhere in a byte of the bitmaps.
    for i in 0..300 {
        fs.file(ROOT, &name(i), &vec![1; (1 + i % 11) * BLOCK])?;
    }
    fs.checkpoint()?;
    let packed = fs.space.places();
    for i in (0..300).step_by(3) {
        fs.remove(ROOT, &name(i))?;
    }
    fs.checkpoint()?;
    let counts = |fs: &Volume<Disk>| (fs.space.free(), fs.space.places());
    let kept = counts(&fs);
    // Some of the runs in between have a place for a node, others are too
    // short or begin at the wrong block.
    assert!(kept.1 > packed && kept.0 / 4 > kept.1 + 50, "{kept:?}");
    assert_eq!(counts(&mount(fs.disk)?), kept);
    Ok(())
}

#[test]
fn blocks_of_a_cancelled_write_wait_for_a_checkpoint() -> Result<()> {
    let mut fs = format_disk(Disk {
        capacity: Some(BASE + 330),
        ..Disk::default()
    })?;
    let free = fs.space.free();
    let mut changes = Changes::new();
    // No `reserve` before it, so it runs out of blocks halfway.
    let data = fs.data(&vec![7; 512 * BLOCK])?;
    let full = fs.allocate(ROOT, 0, &data.blocks, data.len, false, &mut changes);
    assert_eq!(full, Err(Error::Full));
    assert!(!fs.disk.writes.is_empty());
    assert_eq!((fs.space.free(), fs.space.unused()), (0, free));
    fs.checkpoint()?;
    assert_eq!(fs.space.free(), free);
    clean(&mut fs.disk);
    Ok(())
}

#[test]
fn sync_after_unlink() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    let id = fs.file(ROOT, b"x", b"data")?;
    fs.fsync(id)?;
    clean(&mut fs.disk);
    fs.remove(ROOT, b"x")?;
    fs.fsync(id)?;
    assert_eq!(fs.fsync(id + 1), Err(Error::Missing));
    assert_eq!(mount(fs.disk)?.lookup(ROOT, b"x"), Err(Error::Missing));
    Ok(())
}

#[test]
fn colliding_names_survive_replay_and_removal() -> Result<()> {
    let (a, b) = (b"7118bffd47edf5", b"f49e843c621a84");
    assert_eq!(
        names::hash(&FORMAT.secret, a),
        names::hash(&FORMAT.secret, b)
    );
    // Nobody finds such a pair without the secret.
    assert_ne!(names::hash(&[1; 16], a), names::hash(&[1; 16], b));
    let mut fs = format_disk(Disk::default())?;
    let first = fs.file(ROOT, a, b"first")?;
    let second = fs.mkdir(ROOT, b)?;
    assert_eq!(fs.file(ROOT, a, b""), Err(Error::Exists));
    assert_eq!(fs.mkdir(ROOT, b), Err(Error::Exists));
    fs.fsync(ROOT)?;
    let mut fs = mount(fs.disk)?;
    assert_eq!(list(&fs, ROOT)?.len(), 2);
    assert_eq!(fs.lookup(ROOT, a)?, first);
    assert_eq!(fs.lookup(ROOT, b)?, second);
    fs.rename(ROOT, a, ROOT, b, RENAME_EXCHANGE)?;
    fs.fsync(ROOT)?;
    let mut fs = mount(fs.disk)?;
    assert_eq!(fs.lookup(ROOT, a)?, second);
    assert_eq!(fs.lookup(ROOT, b)?, first);
    fs.rename(ROOT, b, ROOT, a, RENAME_EXCHANGE)?;
    fs.checkpoint()?;
    let mut fs = mount(fs.disk)?;
    fs.remove(ROOT, a)?;
    fs.fsync(ROOT)?;
    let mut fs = mount(fs.disk)?;
    assert_eq!(fs.lookup(ROOT, a), Err(Error::Missing));
    assert_eq!(fs.lookup(ROOT, b)?, second);
    fs.file(ROOT, a, b"again")?;
    fs.remove(ROOT, a)?;
    fs.remove(ROOT, b)?;
    assert!(list(&fs, ROOT)?.is_empty());
    Ok(())
}

mod damage;
mod leaves;
mod objects;
pub mod power;
mod rest;
mod steps;
mod trim;

#[test]
fn checkpoint_writes_only_changed_map_paths() -> Result<()> {
    let mut fs = format_disk(Disk {
        capacity: Some(BASE + (1024 << 18)),
        ..Disk::default()
    })?;
    fs.disk.writes.clear();
    fs.checkpoint()?;
    clean(&mut fs.disk);
    let supers = [fs.slot, 1 - fs.slot].map(|slot| (first_sector(slot), BLOCK));
    assert_eq!(fs.disk.writes, supers);
    fs.disk.writes.clear();
    fs.file(ROOT, b"new", b"contents")?;
    fs.checkpoint()?;
    // One bitmap page, its parent and the root. The root is index page 16.
    let pages: Vec<_> = fs
        .disk
        .writes
        .iter()
        .filter(|&&(sector, len)| sector >= first_sector(BASE) && len == BLOCK)
        .map(|&(sector, _)| sector / u64::from(SECTORS))
        .collect();
    assert_eq!(
        pages,
        [BASE + 1, BASE + 17, BASE + (16 << 18) + 17].map(u64::from)
    );
    let mut fs = mount(fs.disk)?;
    let id = fs.lookup(ROOT, b"new")?;
    check(&mut fs, id, b"contents");
    Ok(())
}

#[test]
fn sparse_volume_changes_two_index_branches() -> Result<()> {
    const GROUP: u32 = 1 << 18;
    let mut fs = format_disk(Disk {
        capacity: Some(BASE + 1025 * GROUP),
        ..Disk::default()
    })?;
    fs.disk.writes.clear();
    // Move the cursor without changing this bitmap page. The two-block
    // file straddles pages 1 and 2 in the final group. The old leaf is
    // retired in group 0, under a different index page.
    let last = BASE + 1024 * GROUP;
    let start = last + 65535;
    fs.space.claim(last + 18, start - last - 18)?;
    fs.space.release(last + 18, start - last - 18);
    let data = [42; 2 * BLOCK];
    let id = fs.file(ROOT, b"far", &data)?;
    assert_eq!(block_of(&fs, id, 0), start);
    fs.checkpoint()?;
    let expected = [
        BASE + 1,
        last + 3,
        last + 5,
        BASE + 17,
        BASE + 16 * GROUP + 17,
        BASE + 17 * GROUP + 17,
    ];
    let pages: Vec<_> = fs
        .disk
        .writes
        .iter()
        .copied()
        .filter(|&(sector, _)| {
            sector >= first_sector(BASE)
                && (sector - first_sector(BASE)) % first_sector(GROUP) < first_sector(18)
        })
        .collect();
    assert_eq!(pages, expected.map(|block| (first_sector(block), BLOCK)));
    let mut fs = mount(fs.disk)?;
    check(&mut fs, id, &data);
    Ok(())
}

#[test]
fn rename_and_exchange() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    let dir = fs.mkdir(ROOT, b"dir")?;
    let sub = fs.mkdir(dir, b"sub")?;
    let old = fs.file(ROOT, b"out", &[3; 65536])?;
    let id = executable(&mut fs, dir, b"tmp", &[7; BLOCK])?;
    fs.checkpoint()?;
    clean(&mut fs.disk);
    assert_eq!(
        fs.rename(ROOT, b"dir", sub, b"nested", 0),
        Err(Error::Invalid)
    );
    assert_eq!(
        fs.rename(dir, b"tmp", ROOT, b"dir", RENAME_EXCHANGE),
        Err(Error::Invalid)
    );
    assert_eq!(fs.rename(dir, b"tmp", ROOT, b"dir", 0), Err(Error::Invalid));
    assert_eq!(fs.rename(dir, b"tmp", ROOT, b"out", 3), Err(Error::Invalid));
    assert_eq!(
        fs.rename(dir, b"tmp", ROOT, b"out", RENAME_NOREPLACE),
        Err(Error::Exists)
    );
    assert_eq!(
        fs.rename(dir, b"tmp", ROOT, b"gone", RENAME_EXCHANGE),
        Err(Error::Missing)
    );
    fs.rename(dir, b"tmp", dir, b"built", RENAME_NOREPLACE)?;
    fs.rename(dir, b"built", ROOT, b"out", 0)?;
    fs.fsync(id)?;
    let mut fs = mount(fs.disk)?;
    assert_eq!(fs.lookup(ROOT, b"out")?, id);
    assert_eq!(fs.inode(old), Err(Error::Missing));
    assert_eq!(fs.lookup(dir, b"built"), Err(Error::Missing));
    assert_eq!(fs.inode(id)?.perm, 0o755);
    check(&mut fs, id, &[7; BLOCK]);
    fs.rename(ROOT, b"out", dir, b"sub", RENAME_EXCHANGE)?;
    fs.checkpoint()?;
    let fs = mount(fs.disk)?;
    assert_eq!(fs.lookup(ROOT, b"out")?, sub);
    assert_eq!(fs.lookup(dir, b"sub")?, id);
    Ok(())
}

#[test]
fn truncate_preserves_prefix_and_clears_tail() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    let mut data = vec![5; 65537];
    let id = executable(&mut fs, ROOT, b"x", &data)?;
    assert_eq!(fs.truncate(ROOT, 0), Err(Error::Invalid));
    assert_eq!(fs.truncate(id, usize::MAX), Err(Error::TooLarge));
    for size in [
        8193,
        9500,
        8192,
        4096,
        4095,
        4096,
        0,
        5,
        2,
        300 * BLOCK + 3,
        257 * BLOCK,
        0,
    ] {
        fs.truncate(id, size)?;
        data.resize(size, 0);
        check(&mut fs, id, &data);
        fs.fsync(id)?;
        fs = mount(fs.disk)?;
        assert_eq!(fs.inode(id)?.perm, 0o755);
        check(&mut fs, id, &data);
        fs.checkpoint()?;
        fs = mount(fs.disk)?;
        check(&mut fs, id, &data);
        if size != 0 {
            fs.write(id, size - 1, &[9])?;
            data[size - 1] = 9;
        }
    }
    Ok(())
}

#[test]
fn failed_growth_keeps_contents_and_returns_reservations() -> Result<()> {
    let mut fs = format_disk(Disk {
        capacity: Some(BASE + 330),
        ..Disk::default()
    })?;
    let id = fs.file(ROOT, b"x", b"prefix")?;
    fs.fsync(id)?;
    clean(&mut fs.disk);
    let zeros = vec![0; 512 * BLOCK];
    assert_eq!(fs.append(id, &zeros), Err(Error::Full));
    check(&mut fs, id, b"prefix");
    fs.append(id, &zeros[..256 * BLOCK - 6])?;
    fs.checkpoint()?;
    let mut fs = mount(fs.disk)?;
    let mut expected = vec![0; 256 * BLOCK];
    expected[..6].copy_from_slice(b"prefix");
    check(&mut fs, id, &expected);
    Ok(())
}

/// Either superblock has the last checkpoint, whatever became of the other,
/// and the next checkpoint mends that one.
#[test]
fn one_superblock_is_enough() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    for (i, name) in [&b"a"[..], b"b", b"c"].into_iter().enumerate() {
        for slot in 0..2 {
            for damage in ["zeros", "a bit", "unreadable"] {
                let mut disk = fs.disk.clone();
                match damage {
                    "zeros" => disk.write(slot, &[0; BLOCK])?,
                    "a bit" => disk.sectors.get_mut(&first_sector(slot)).unwrap()[9] ^= 1,
                    _ => disk.unreadable = Some(slot),
                }
                assert!(!cairn_check::check(&mut disk).is_clean());
                let mut fs = recover(disk)?;
                assert_eq!(list(&fs, ROOT)?.len(), i, "{damage} in {slot}");
                assert!(!fs.is_saved());
                fs.checkpoint()?;
                assert!(fs.is_saved());
                assert!(mount(fs.disk)?.is_saved());
            }
        }
        fs.file(ROOT, name, b"content")?;
        fs.checkpoint()?;
    }

    let mut lost = fs.disk.clone();
    lost.write(0, &[0; 2 * BLOCK])?;
    assert!(!cairn_check::check(&mut lost).errors.is_empty());
    assert!(matches!(Volume::mount(lost), Err(Error::Corrupt)));

    // No checkpoint writes two that differ in more than the generation.
    let mut header = [0; BLOCK];
    fs.disk.read(0, &mut header)?;
    header[16] += 1;
    let sum = crc(&header[..SUPER_SIZE]);
    header[SUPER_SIZE..][..4].copy_from_slice(&sum.to_le_bytes());
    fs.disk.write(1, &header)?;
    assert!(!cairn_check::check(&mut fs.disk).errors.is_empty());
    assert!(matches!(Volume::mount(fs.disk), Err(Error::Corrupt)));
    Ok(())
}

/// A volume is as long as its device was when it was made, whatever becomes of
/// the device, mounted or not. It is good on a longer one, and refused on a
/// shorter one until that is long enough again.
#[test]
fn a_volume_keeps_its_length() -> Result<()> {
    const BLOCKS: u32 = BASE + 32768;
    const GROUP: u32 = 1 << 18;
    let store = |fs: &mut Volume<Disk>, name: &[u8]| {
        let id = fs.file(ROOT, name, b"content")?;
        fs.fsync(id)?;
        fs.checkpoint()?;
        fs.checkpoint()?;
        fs.file(ROOT, &[name, b" in the log"].concat(), b"")
            .and_then(|id| fs.fsync(id))
    };
    for other in [BLOCKS + 4096, BLOCKS + 2 * GROUP, BLOCKS - 4096] {
        let mut fs = format_disk(Disk::default())?;
        let total = fs.usage().total;
        fs.disk.capacity = Some(other);
        store(&mut fs, b"one")?;
        if other < BLOCKS {
            let refused = Volume::mount(fs.disk.clone());
            assert!(matches!(refused, Err(Error::Short(BLOCKS))));
            fs.disk.capacity = Some(BLOCKS);
        }
        let mut fs = mount(fs.disk)?;
        assert_eq!(fs.usage().total, total);
        store(&mut fs, b"two")?;
        fs.disk.capacity = Some(BLOCKS);
        let mut fs = mount(fs.disk)?;
        for name in [b"one", b"two"] {
            let id = fs.lookup(ROOT, name)?;
            check(&mut fs, id, b"content");
            fs.lookup(ROOT, &[&name[..], b" in the log"].concat())?;
        }
    }
    Ok(())
}

/// Without memory for a checkpoint the log takes the changes until it has as
/// many as it may. Then they fail before anything changes, whoever tries, and
/// what is there can still be made durable. The first change that finds memory
/// takes the checkpoint.
#[test]
fn changes_go_to_the_log_without_memory_for_a_checkpoint() -> Result<()> {
    const PIECE: usize = 60 << 10;
    const FILES: usize = 100;
    let mut fs = format_disk(Disk::default())?;
    let gone = fs.file(ROOT, b"gone", &[1; 2 * BLOCK])?;
    let ids: Vec<u64> = (0..FILES)
        .map(|i| fs.file(ROOT, format!("{i}").as_bytes(), b""))
        .collect::<Result<_>>()?;
    fs.checkpoint()?;
    let saved = fs.checkpoint_generation;
    fs.disk.lacks_memory = true;
    assert!(matches!(fs.begin_checkpoint(), Err(Error::Memory)));
    assert!(!fs.has_failed());
    // Each piece takes the place of an older one, so there is room for it.
    let mut last = vec![0; FILES];
    let mut count = 0;
    let refused = loop {
        let value = (count / FILES + 1) as u8;
        match fs.write(ids[count % FILES], 0, &vec![value; PIECE]) {
            Ok(()) => last[count % FILES] = value,
            Err(err) => break err,
        }
        count += 1;
        if count % 50 == 0 {
            fs.log()?;
        }
    };
    assert_eq!(refused, Error::Memory);
    let most = MOST_LOGGED..MOST_LOGGED + (1 << 20);
    assert!(most.contains(&fs.logged()), "{} bytes", fs.logged());
    let (before, usage) = (fs.logged(), fs.usage());
    assert_eq!(fs.file(ROOT, b"new", b"some"), Err(Error::Memory));
    assert_eq!(fs.remove(ROOT, b"gone"), Err(Error::Memory));
    assert_eq!(fs.write(gone, 5, b"a byte"), Err(Error::Memory));
    assert_eq!(fs.checkpoint(), Err(Error::Memory));
    assert_eq!((fs.logged(), fs.usage().free), (before, usage.free));
    assert!(!fs.has_failed());
    fs.fsync(gone)?;
    assert_eq!(fs.checkpoint_generation, saved);
    let whole = |fs: &mut Volume<Disk>| {
        for (&id, &value) in ids.iter().zip(&last) {
            check(fs, id, &vec![value; PIECE]);
        }
        check(fs, gone, &[1; 2 * BLOCK]);
    };
    // Nobody took a checkpoint, and the next mount finds all of it.
    let mut disk = fs.disk.clone();
    disk.lacks_memory = false;
    whole(&mut mount(disk)?);

    fs.disk.lacks_memory = false;
    fs.file(ROOT, b"new", b"some")?;
    assert!(fs.checkpoint_generation > saved && fs.logged() < BLOCK);
    fs.checkpoint()?;
    whole(&mut fs);
    whole(&mut mount(fs.disk)?);
    Ok(())
}

/// The bitmaps of a volume come in a few large reads, not one by one.
#[test]
fn a_mount_reads_many_bitmaps_at_once() -> Result<()> {
    const GROUPS: usize = 70;
    let mut fs = format_disk(Disk {
        capacity: Some(GROUPS as u32 * (1 << 18)),
        ..Disk::default()
    })?;
    let id = fs.file(ROOT, b"file", b"content")?;
    fs.checkpoint()?;
    fs.disk.reads = 0;
    let mut fs = Volume::mount(fs.disk)?;
    // One for the pages above, as many as needed for eight bitmaps of each
    // group, and a few for the superblocks, the log and the tree.
    let most = 1 + (GROUPS * 8).div_ceil(256) + 8;
    assert!(fs.disk.reads <= most, "{} reads", fs.disk.reads);
    fs.load_all()?;
    check(&mut fs, id, b"content");
    Ok(())
}

#[test]
fn nonzero_log_padding_ignored() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    let id = fs.file(ROOT, b"x", b"hi")?;
    fs.fsync(id)?;
    clean(&mut fs.disk);
    // Trailing bytes after the record checksum carry nothing and are ignored.
    fs.disk.sectors.get_mut(&LOG_START).unwrap()[SECTOR - 1] ^= 0xa5;
    clean(&mut fs.disk);
    let mut mounted = whole(fs.disk)?;
    check(&mut mounted, id, b"hi");
    Ok(())
}

#[test]
fn bitmap_reserved_and_out_of_range_bits_rejected() -> Result<()> {
    // Minimized 22-byte map_index fuzz input whose sparse write at bytes 17..22
    // sets reserved bits (bits 1, 4 and 16) in bitmap page 0 (slot 0).
    const FUZZ_INPUT: [u8; 22] = [
        0x7b, 0x22, 0x12, 0x00, 0x09, 0x00, 0x99, 0xef, 0x5d, 0xda, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x05, 0x01, 0x12, 0x00, 0x09, 0x5d, 0xda,
    ];
    let slot = u16::from_le_bytes([FUZZ_INPUT[13], FUZZ_INPUT[14]]);
    let payload = &FUZZ_INPUT[17..];
    assert_eq!(slot, 0);

    let capacity = BASE + 24;
    for case in 0..3 {
        let mut disk = format_disk(Disk {
            capacity: Some(capacity),
            ..Disk::default()
        })?
        .disk;
        let mut map = [0u8; BLOCK];
        disk.read(BASE + u32::from(slot), &mut map)?;
        match case {
            0 => {
                map.fill(0);
                map[..payload.len()].copy_from_slice(payload);
            }
            1 => map[0] |= 1, // reserved bit 0
            _ => map[3] |= 1, // out-of-range bit 24 on a 24-block group
        }
        disk.write(BASE + u32::from(slot), &map)?;

        let mut index = [0u8; BLOCK];
        disk.read(BASE + 16, &mut index)?;
        index[4..8].copy_from_slice(&crc(&map).to_le_bytes());
        disk.write(BASE + 16, &index)?;

        let mut sb = [0u8; BLOCK];
        disk.read(0, &mut sb)?;
        sb[52..56].copy_from_slice(&crc(&index).to_le_bytes());
        let sum = crc(&sb[..SUPER_SIZE]);
        sb[SUPER_SIZE..SUPER_SIZE + 4].copy_from_slice(&sum.to_le_bytes());
        disk.write(0, &sb)?;

        assert!(!cairn_check::check(&mut disk).is_clean());
        assert!(matches!(Volume::mount(disk), Err(Error::Corrupt)));
    }
    Ok(())
}
