use super::*;
use alloc::format;

#[derive(Default, Clone)]
struct Disk {
    capacity: Option<u32>,
    blocks: BTreeMap<u32, Vec<u8>>,
    writes: Vec<(u32, usize)>,
}
impl Device for Disk {
    fn blocks(&self) -> u32 {
        self.capacity.unwrap_or(BASE + 32768)
    }
    fn read(&mut self, block: u32, data: &mut [u8]) -> Result<()> {
        for (i, buf) in data.as_chunks_mut::<BLOCK>().0.iter_mut().enumerate() {
            if let Some(page) = self.blocks.get(&(block + i as u32)) {
                buf.copy_from_slice(page);
            } else {
                buf.fill(0);
            }
        }
        Ok(())
    }
    fn write(&mut self, block: u32, data: &[u8]) -> Result<()> {
        assert!(data.len().is_multiple_of(BLOCK));
        assert!(block as usize + data.len() / BLOCK <= self.blocks() as usize);
        self.writes.push((block, data.len()));
        for (i, buf) in data.as_chunks::<BLOCK>().0.iter().enumerate() {
            self.blocks.insert(block + i as u32, buf.to_vec());
        }
        Ok(())
    }
    fn flush(&mut self) -> Result<()> {
        Ok(())
    }
}

fn check(fs: &mut Volume<Disk>, id: u64, expected: &[u8]) {
    let mut buf = vec![0; expected.len() + 1];
    assert_eq!(fs.read(id, 0, &mut buf), Ok(expected.len()));
    assert_eq!(&buf[..expected.len()], expected);
}

#[test]
fn overwrite_replay_and_checkpoint() -> Result<()> {
    let mut fs = Volume::format(Disk::default())?;
    let mut data = vec![7; 40 * BLOCK + 1];
    let id = fs.file(ROOT, b"file", &data)?;
    fs.checkpoint()?;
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
        fs = Volume::mount(fs.disk)?;
        check(&mut fs, id, &data);
    }
    fs.checkpoint()?;
    assert_eq!(block_of(&fs, id, 0), original);
    assert_ne!(block_of(&fs, id, 4), original + 3);
    fs = Volume::mount(fs.disk)?;
    check(&mut fs, id, &data);
    fs.write(id, 0, &vec![8; 3 * BLOCK])?;
    assert_ne!(block_of(&fs, id, 0), original);
    Ok(())
}

#[test]
fn directories_splits_and_removal() -> Result<()> {
    let mut fs = Volume::format(Disk::default())?;
    let dir = fs.mkdir(ROOT, b"dir")?;
    let link = fs.symlink(dir, b"link", b"../dir")?;
    for i in 0..2000 {
        fs.file(dir, format!("{i}").as_bytes(), &[i as u8; 3000])?;
    }
    fs.checkpoint()?;
    let mut fs = Volume::mount(fs.disk)?;
    assert_eq!(fs.remove(ROOT, b"dir"), Err(Error::NotEmpty));
    check(&mut fs, link, b"../dir");
    assert_eq!(fs.list(dir)?.len(), 2001);
    for i in 0..2000 {
        let name = format!("{i}");
        let id = fs.lookup(dir, name.as_bytes())?;
        check(&mut fs, id, &[i as u8; 3000]);
        fs.remove(dir, name.as_bytes())?;
    }
    fs.remove(dir, b"link")?;
    fs.remove(ROOT, b"dir")?;
    fs.fsync(ROOT)?;
    let mut fs = Volume::mount(fs.disk)?;
    assert!(fs.list(ROOT)?.is_empty());
    fs.checkpoint()?;
    assert!(Volume::mount(fs.disk)?.list(ROOT)?.is_empty());
    Ok(())
}

#[test]
fn broken_tail_and_alternate_root() -> Result<()> {
    let mut fs = Volume::format(Disk::default())?;
    let id = fs.file(ROOT, b"x", b"hi")?;
    fs.fsync(id)?;
    fs.append(id, &[4; BLOCK])?;
    fs.fsync(id)?;
    let mut lost = fs.disk.clone();
    lost.blocks.remove(&block_of(&fs, id, 0));
    check(&mut Volume::mount(lost)?, id, b"hi");
    let mut torn = fs.disk.clone();
    torn.blocks.get_mut(&3).unwrap()[38] ^= 1;
    check(&mut Volume::mount(torn)?, id, b"hi");
    fs.checkpoint()?;
    fs.disk.blocks.remove(&fs.slot);
    assert_eq!(Volume::mount(fs.disk)?.stat(id)?.1, BLOCK + 2);
    Ok(())
}

#[test]
fn record_wraps() -> Result<()> {
    let mut fs = Volume::format(Disk::default())?;
    fs.head = LOG - 1;
    fs.checkpoint()?;
    fs.file(ROOT, b"x", &[4; 3500])?;
    fs.file(ROOT, b"y", &[5; 3500])?;
    fs.fsync(ROOT)?;
    assert_eq!(Volume::mount(fs.disk)?.list(ROOT)?.len(), 2);
    Ok(())
}

fn block_of(fs: &Volume<Disk>, id: u64, index: u64) -> u32 {
    let (_, mut v) = fs.tree.floor(Key(id, EXTENT, index)).unwrap();
    u32le(&mut v).unwrap()
}

// A cut loses the entire volatile queue, including the request at which
// power failed. Keep the writer going on a separate branch of the simulation.
struct Power {
    recovered: Volume<Disk>,
    pending: Vec<(u32, Vec<u8>)>,
    files: usize,
    appends: usize,
    cuts: usize,
}

impl Power {
    fn cut(&mut self) -> Result<()> {
        use cairn_loads::pattern;
        let fs = &mut self.recovered;
        // Memoize the common part of mount: the same checkpoint and log
        // prefix yield the same tree. flush() proves no byte they depend on
        // has changed. Also start cold periodically and after the last sync.
        let (generation, slot, _) = Volume::superblock(&mut fs.disk)?;
        assert_eq!((generation, slot), (fs.checkpoint_generation, fs.slot));
        fs.replay()?;
        let mut start_files = self.files.saturating_sub(1);
        let mut start_appends = self.appends.saturating_sub(1);
        if self.cuts.is_multiple_of(2048) || self.pending.is_empty() {
            *fs = Volume::mount(core::mem::take(&mut fs.disk))?;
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
        // replaced or deleted, except for the growing file's size and
        // the empty inline value removed by its first append.
        if self.appends > 0 {
            let id = fs.lookup(ROOT, b"append")?;
            assert_eq!(fs.stat(id)?, (Kind::File, self.appends * BLOCK));
            for key in fs.tree.replaced.drain(..) {
                assert!(key == Key(id, INODE, 0) || key == Key(id, INLINE, 0));
            }
            for i in start_appends..self.appends {
                let mut page = [0; BLOCK];
                assert_eq!(fs.read(id, i * BLOCK, &mut page)?, BLOCK);
                assert_eq!(page, pattern(i));
            }
        } else {
            assert!(fs.tree.replaced.is_empty());
        }
        Ok(())
    }
}

impl Device for Power {
    fn blocks(&self) -> u32 {
        self.recovered.disk.blocks()
    }
    fn read(&mut self, block: u32, data: &mut [u8]) -> Result<()> {
        assert!(self.pending.is_empty());
        self.recovered.disk.read(block, data)
    }
    fn write(&mut self, block: u32, data: &[u8]) -> Result<()> {
        self.pending.push((block, data.to_vec()));
        self.cuts += 1;
        self.cut()
    }
    fn flush(&mut self) -> Result<()> {
        let disk = &mut self.recovered.disk;
        for (block, data) in self.pending.drain(..) {
            for (i, page) in data.as_chunks::<BLOCK>().0.iter().enumerate() {
                let old = disk.blocks.insert(block + i as u32, page.to_vec());
                assert!(old.is_none() || (block == 2 && old.unwrap() == [0; BLOCK]));
            }
        }
        Ok(())
    }
}

#[test]
fn every_write_of_durable_creates_and_appends() -> Result<()> {
    use cairn_loads::{pattern, COUNT};
    let blank = Volume::format(Disk::default())?.disk;
    let mut fs = Volume::mount(Power {
        recovered: Volume::mount(blank)?,
        pending: Vec::new(),
        files: 0,
        appends: 0,
        cuts: 0,
    })?;
    let dir = fs.mkdir(ROOT, b"small")?;
    for i in 0..COUNT {
        let id = fs.file(dir, format!("{i}").as_bytes(), &pattern::<1024>(i))?;
        fs.fsync(id)?;
        fs.disk.files += 1;
    }
    fs.fsync(dir)?;
    fs.disk.cut()?;
    let id = fs.file(ROOT, b"append", &[])?;
    for i in 0..COUNT {
        fs.append(id, &pattern::<BLOCK>(i))?;
        fs.fsync(id)?;
        fs.disk.appends += 1;
    }
    fs.disk.cut()?;
    assert_eq!(fs.disk.cuts, 3 * COUNT);
    Ok(())
}

#[test]
fn group_tail_has_room_for_both_maps() -> Result<()> {
    let mut fs = Volume::format(Disk {
        capacity: Some(BASE + (1 << 18) + 9),
        ..Disk::default()
    })?;
    fs.file(ROOT, b"x", b"data")?;
    fs.checkpoint()?;
    assert_eq!(Volume::mount(fs.disk)?.list(ROOT)?.len(), 1);
    Ok(())
}

#[test]
fn replay_repairs_an_interrupted_in_place_write() -> Result<()> {
    let mut fs = Volume::format(Disk::default())?;
    let id = fs.file(ROOT, b"db", &[1; BLOCK * 4])?;
    fs.fsync(id)?;
    fs.write(id, BLOCK, &[2; BLOCK * 2])?;
    fs.fsync(id)?;
    fs.write(id, BLOCK, &[3; BLOCK])?;
    fs.fsync(id)?;
    let block = block_of(&fs, id, 0);
    // The first page reached its home, the second did not. The old root
    // and log still have to recover both, including the repeated overwrite.
    fs.disk.write(block + 1, &[3; BLOCK])?;
    let mut fs = Volume::mount(fs.disk)?;
    let mut expected = [1; BLOCK * 4];
    expected[BLOCK..2 * BLOCK].fill(3);
    expected[2 * BLOCK..3 * BLOCK].fill(2);
    check(&mut fs, id, &expected);
    fs.checkpoint()?;
    let mut fs = Volume::mount(fs.disk)?;
    check(&mut fs, id, &expected);
    fs.disk.blocks.get_mut(&(block + 2)).unwrap()[0] ^= 1;
    assert_eq!(fs.read(id, 2 * BLOCK, &mut [0]), Err(Error::Corrupt));
    Ok(())
}
