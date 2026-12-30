//! Somebody goes on with a volume at rest in place of whoever had it.
use super::*;

fn left(mut fs: Volume<Disk>) -> Result<(Disk, Rest, Vec<u64>)> {
    let rest = fs.check_rest()?;
    let held = fs.look(Volume::without_names)?;
    Ok((fs.disk, rest, held))
}

fn resumed(disk: Disk, rest: Rest, held: &[u64]) -> core::result::Result<Volume<Disk>, NoResume> {
    let mut fs = Volume::resume(disk, rest, held, usize::MAX)?;
    fs.load_all()?;
    Ok(fs)
}

fn refused(disk: &Disk, rest: Rest, held: &[u64]) -> Option<NoResume> {
    resumed(disk.clone(), rest, held).err()
}

/// The next one has every file, those without a name too, and has written
/// nothing. Changes go on from there.
#[test]
fn the_next_one_has_it_all() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    let data = vec![3; 40 * BLOCK + 7];
    let open = fs.file(ROOT, b"open", &data)?;
    let small = fs.unnamed(&New::of(Kind::File, 0o600))?;
    fs.append(small, b"some")?;
    let named = fs.file(ROOT, b"named", b"text")?;
    fs.unlink(ROOT, b"open", true)?;
    assert_eq!(fs.check_rest(), Err(Error::Invalid));
    fs.fsync(named)?;
    assert_eq!(fs.check_rest(), Err(Error::Invalid));
    fs.checkpoint()?;
    let usage = fs.usage();
    let (mut disk, rest, held) = left(fs)?;
    assert_eq!(held, [open, small]);
    disk.writes.clear();
    let flushes = disk.flushes;
    assert_eq!(Volume::is_left_at(&mut disk, rest), Ok(()));

    let mut fs = resumed(disk, rest, &held).unwrap();
    assert!(fs.disk.writes.is_empty() && fs.disk.flushes == flushes);
    assert!(fs.is_saved());
    assert_eq!((fs.usage(), fs.check_rest()?), (usage, rest));
    check(&mut fs, open, &data);
    check(&mut fs, small, b"some");
    check(&mut fs, named, b"text");
    fs.write(open, 5, b"later")?;
    assert_eq!(fs.check_rest(), Err(Error::Invalid));
    fs.link(small, ROOT, b"small")?;
    fs.release(open)?;
    fs.checkpoint()?;
    let mut fs = mount(fs.disk)?;
    assert_eq!(fs.inode(open), Err(Error::Missing));
    let id = fs.look(|fs| fs.lookup(ROOT, b"small"))?;
    check(&mut fs, id, b"some");
    Ok(())
}

/// Only the log tells of an `fsync`: both superblocks are what they were.
#[test]
fn a_volume_that_was_used_is_another() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    let id = fs.file(ROOT, b"file", b"text")?;
    fs.checkpoint()?;
    let (disk, rest, _) = left(fs)?;
    let superblocks = |disk: &Disk| -> Vec<_> {
        let sectors = disk.sectors.range(..first_sector(2));
        sectors.map(|(_, sector)| sector.clone()).collect()
    };
    let is_used = |disk: &Disk| {
        assert_eq!(refused(disk, rest, &[]), Some(NoResume::Changed));
        let seen = Volume::is_left_at(&mut disk.clone(), rest);
        assert_eq!(seen, Err(NoResume::Changed));
    };

    let mut other = mount(disk.clone())?;
    other.write(id, 0, b"more")?;
    // Nothing of that is on the disk.
    assert!(resumed(other.disk.clone(), rest, &[]).is_ok());
    other.fsync(id)?;
    assert_eq!(superblocks(&other.disk), superblocks(&disk));
    is_used(&other.disk);
    other.checkpoint()?;
    is_used(&other.disk);
    // Whoever has it like that does not leave it either.
    let mut replayed = Volume::mount({
        let mut other = mount(disk.clone())?;
        other.write(id, 0, b"more")?;
        other.fsync(id)?;
        other.disk
    })?;
    assert_eq!(replayed.check_rest(), Err(Error::Invalid));

    // Another volume, and none.
    is_used(&format_disk(Disk::default())?.disk);
    is_used(&Disk::default());
    let mut short = disk.clone();
    short.capacity = Some(BASE + 16384);
    let why = refused(&short, rest, &[]);
    assert_eq!(why, Some(NoResume::Unusable(Error::Short(BASE + 32768))));
    // One that got longer is the same.
    let mut longer = disk;
    longer.capacity = Some(BASE + 65536);
    assert!(resumed(longer, rest, &[]).is_ok());
    Ok(())
}

/// A record without the data it tells of ends the log, and is still there
/// after a mount. The next checkpoint begins behind it.
#[test]
fn what_a_crash_left_in_the_log_does_not_stay() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    fs.checkpoint()?;
    let id = fs.file(ROOT, b"file", &[5; 40 * BLOCK])?;
    let block = block_of(&fs, id, 0);
    fs.fsync(id)?;
    let mut disk = fs.disk;
    disk.sectors.remove(&first_sector(block));
    let mut fs = whole(disk)?;
    assert_eq!(fs.lookup(ROOT, b"file"), Err(Error::Missing));
    assert!(!fs.is_saved());
    assert_eq!(fs.check_rest(), Err(Error::Corrupt));
    fs.checkpoint()?;
    let (disk, rest, held) = left(fs)?;
    assert!(resumed(disk, rest, &held).is_ok());
    Ok(())
}

/// The volume has read its bitmaps and the nodes above the leaves once. If the
/// disk has lost one since, nobody could go on, so who leaves finds that out. A
/// leaf is read when somebody needs it, by either.
#[test]
fn damage_shows_before_anybody_leaves() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    for i in 0..2000 {
        fs.file(ROOT, format!("{i}").as_bytes(), b"text")?;
    }
    fs.checkpoint()?;
    let rest = fs.check_rest()?;
    let (_, _, header) = Volume::superblock(&mut fs.disk)?;
    let bitmap = u32::from_le_bytes(header.space[..4].try_into().unwrap());
    let leaf = fs.tree.place_of(Key(ROOT + 1, INODE, 0));
    assert_ne!(leaf, header.root.0);
    // The page above the bitmaps, the first of these and the root.
    for block in [bitmap, BASE, BASE + 1, header.root.0] {
        let sector = first_sector(block);
        let Some(good) = fs.disk.sectors.get(&sector).cloned() else {
            continue;
        };
        fs.disk.sectors.get_mut(&sector).unwrap()[7] ^= 1;
        let is_live = Volume::mount(fs.disk.clone()).is_err();
        assert!(is_live || block < BASE + 2);
        assert_eq!(fs.check_rest().is_err(), is_live, "block {block}");
        assert_eq!(refused(&fs.disk, rest, &[]).is_some(), is_live);
        fs.disk.sectors.insert(sector, good);
    }
    fs.disk.unreadable = Some(header.root.0);
    assert_eq!(fs.check_rest(), Err(Error::Io));
    fs.disk.unreadable = Some(leaf);
    assert_eq!(fs.check_rest(), Ok(rest));
    // One good superblock is enough, as for a mount.
    fs.disk.unreadable = Some(0);
    assert_eq!(fs.check_rest(), Ok(rest));
    assert!(resumed(fs.disk.clone(), rest, &[]).is_ok());
    Ok(())
}

/// Numbers of files that are not without a name are refused.
#[test]
fn only_files_without_a_name_are_held() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    let named = fs.file(ROOT, b"named", b"text")?;
    let gone = fs.file(ROOT, b"gone", b"text")?;
    let open = fs.file(ROOT, b"open", b"text")?;
    fs.unlink(ROOT, b"open", true)?;
    fs.remove(ROOT, b"gone")?;
    // Between two parts of a truncation the file has a name.
    let cut = objects::sparse(&mut fs, b"cut")?;
    assert!(!fs.truncate_part(cut, 0)?);
    fs.checkpoint()?;
    let (disk, rest, held) = left(fs)?;
    assert_eq!(held, [open]);
    for id in [named, gone, cut, ROOT, cut + 1, 0] {
        let why = refused(&disk, rest, &[open, id]);
        assert_eq!(why, Some(NoResume::Held(id)));
    }
    // One that nobody told of stays for the next mount.
    let fs = resumed(disk, rest, &[]).unwrap();
    assert_eq!(mount(fs.disk)?.release_orphans()?, 2);
    Ok(())
}

/// A large file without a name goes a part at a time under the next one. When
/// power fails, whatever part was the last, an ordinary mount frees the rest.
#[test]
fn a_large_file_without_a_name_goes_after_a_cut() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    fs.checkpoint()?;
    let free = fs.usage().free;
    let id = objects::sparse(&mut fs, b"large")?;
    fs.unlink(ROOT, b"large", true)?;
    fs.checkpoint()?;
    let (disk, rest, held) = left(fs)?;
    let mut fs = resumed(disk, rest, &held).unwrap();
    let frees = |disk: &Disk| -> Result<()> {
        let mut fs = mount(disk.clone())?;
        assert_eq!(fs.release_orphans()?, 1);
        fs.checkpoint()?;
        assert_eq!(mount(fs.disk)?.usage().free, free);
        Ok(())
    };
    // Before the first change, after one that the log does not have, and
    // after each part.
    frees(&fs.disk)?;
    let mut parts = 0;
    loop {
        let has_more = fs.shrink(id)?;
        frees(&fs.disk)?;
        if !has_more {
            break;
        }
        fs.fsync(ROOT)?;
        frees(&fs.disk)?;
        parts += 1;
        if parts == 1 {
            // It may change hands in the middle as well.
            fs.checkpoint()?;
            let (disk, rest, held) = left(fs)?;
            fs = resumed(disk, rest, &held).unwrap();
        }
    }
    assert!(parts > 1);
    fs.release(id)?;
    fs.checkpoint()?;
    assert_eq!(mount(fs.disk)?.usage().free, free);
    Ok(())
}
