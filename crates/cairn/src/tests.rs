use super::*;
use alloc::format;

#[derive(Default, Clone)]
struct Disk {
    blocks: BTreeMap<u32, Vec<u8>>,
    writes: Vec<(u32, usize)>,
}
impl Device for Disk {
    fn blocks(&self) -> u32 {
        BASE + 32768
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
