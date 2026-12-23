//! Changes between the steps of a checkpoint.
use super::*;

/// Neither the first step nor the last waits for the device, which is what
/// keeps others from the volume.
#[test]
fn only_the_middle_of_a_checkpoint_flushes() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    let id = fs.file(ROOT, b"db", &[1; 8 * BLOCK])?;
    fs.checkpoint()?;
    // The log has to have this one before its block does.
    fs.write(id, BLOCK, &[2; BLOCK])?;
    fs.disk.flushes = 0;
    let saving = fs.begin_checkpoint()?;
    assert_eq!(fs.disk.flushes, 0);
    assert!(!fs.is_saved() && fs.held() >= BLOCK);
    saving.write(&mut fs.disk)?;
    assert_eq!(fs.disk.flushes, 3);
    fs.end_checkpoint(&saving)?;
    assert_eq!((fs.disk.flushes, fs.held()), (3, 0));
    assert!(fs.is_saved());
    let mut data = [1; 8 * BLOCK];
    data[BLOCK..2 * BLOCK].fill(2);
    check(&mut mount(fs.disk)?, id, &data);
    Ok(())
}

/// A page that waits for the checkpoint changes again. Its readers have the
/// last version, and the checkpoint the one it began with.
#[test]
fn a_page_changes_beside_its_checkpoint() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    let mut data = vec![1; 8 * BLOCK];
    let id = fs.file(ROOT, b"db", &data)?;
    fs.checkpoint()?;
    for (at, byte) in [(1, 2), (3, 2)] {
        fs.write(id, at * BLOCK, &[byte; BLOCK])?;
        data[at * BLOCK..][..BLOCK].fill(byte);
    }
    let block = block_of(&fs, id, 0);
    let on_disk = |fs: &mut Volume<Disk>, at: u32| {
        let mut page = vec![0; BLOCK];
        fs.disk.read(block + at, &mut page).map(|()| page)
    };
    let saving = fs.begin_checkpoint()?;
    let saved = data.clone();
    check(&mut fs, id, &saved);
    // A part of one, for which the rest comes from what waits.
    fs.write(id, BLOCK + 10, &[3; 20])?;
    data[BLOCK + 10..][..20].fill(3);
    check(&mut fs, id, &data);
    // It goes to its block after its record, which is after the checkpoint.
    let durable = fs.generation();
    assert_eq!(fs.write_back(durable, 0, usize::MAX), Ok(None));
    assert_eq!(on_disk(&mut fs, 1)?, [1; BLOCK]);
    // The log has what the checkpoint puts there.
    check(&mut mount(fs.disk.clone())?, id, &saved);
    saving.write(&mut fs.disk)?;
    assert_eq!(on_disk(&mut fs, 1)?, [2; BLOCK]);
    check(&mut mount(fs.disk.clone())?, id, &saved);
    check(&mut fs, id, &data);
    fs.end_checkpoint(&saving)?;
    check(&mut mount(fs.disk.clone())?, id, &saved);
    fs.fsync(id)?;
    assert_eq!(fs.write_back(fs.generation(), 0, usize::MAX), Ok(None));
    assert_eq!(on_disk(&mut fs, 1)?, data[BLOCK..2 * BLOCK]);
    check(&mut fs, id, &data);
    check(&mut recover(fs.disk)?, id, &data);
    Ok(())
}

/// Nobody gets the blocks that a checkpoint sets free before it is durable.
/// Who has no other ends it, and who comes to write it after that writes
/// nothing.
#[test]
fn who_needs_room_ends_the_checkpoint() -> Result<()> {
    let mut fs = format_disk(Disk {
        capacity: Some(BASE + 330),
        ..Disk::default()
    })?;
    let old = vec![1; 200 * BLOCK];
    fs.file(ROOT, b"old", &old)?;
    fs.checkpoint()?;
    let free = fs.space.free();
    fs.remove(ROOT, b"old")?;
    let saving = fs.begin_checkpoint()?;
    assert!(fs.space.free() <= free);
    assert!(fs.space.unused() >= free + 200);
    // This one finds room beside it.
    fs.file(ROOT, b"small", &[2; 2 * BLOCK])?;
    assert!(fs.saving.is_some());
    let new = vec![3; 200 * BLOCK];
    let id = fs.file(ROOT, b"new", &new)?;
    assert!(fs.saving.is_none());
    let (writes, flushes) = (fs.disk.writes.len(), fs.disk.flushes);
    saving.write(&mut fs.disk)?;
    fs.end_checkpoint(&saving)?;
    assert_eq!((fs.disk.writes.len(), fs.disk.flushes), (writes, flushes));
    check(&mut fs, id, &new);
    fs.fsync(id)?;
    check(&mut recover(fs.disk)?, id, &new);
    Ok(())
}

/// What is durable says so only once the new root is, and a change that the
/// root does not have is in the first record after it.
#[test]
fn a_barrier_beside_a_checkpoint() -> Result<()> {
    for is_changed in [false, true] {
        let mut fs = format_disk(Disk::default())?;
        let id = fs.file(ROOT, b"x", b"one")?;
        let saving = fs.begin_checkpoint()?;
        if is_changed {
            fs.write(id, 0, b"two")?;
        }
        fs.fsync(id)?;
        assert!(fs.saving.is_none());
        let expected = if is_changed { b"two" } else { b"one" };
        check(&mut recover(fs.disk.clone())?, id, expected);
        fs.end_checkpoint(&saving)?;
        fs.file(ROOT, b"y", b"")?;
        fs.fsync(id)?;
        let mut fs = recover(fs.disk)?;
        check(&mut fs, id, expected);
        fs.lookup(ROOT, b"y")?;
    }
    Ok(())
}

/// An error of the device in the middle is one of the volume, which takes no
/// changes from then on.
#[test]
fn a_checkpoint_that_fails_beside_changes() -> Result<()> {
    for (fail_write, fail_flush) in [(true, false), (false, true)] {
        let mut fs = format_disk(Disk::default())?;
        let id = fs.file(ROOT, b"x", b"one")?;
        fs.checkpoint()?;
        fs.write(id, 0, b"two")?;
        let saving = fs.begin_checkpoint()?;
        fs.file(ROOT, b"y", b"")?;
        fs.disk.fail_write = fail_write;
        fs.disk.fail_flush = fail_flush;
        assert_eq!(saving.write(&mut fs.disk), Err(Error::Io));
        assert_eq!(saving.write(&mut fs.disk), Err(Error::Io));
        assert_eq!(fs.end_checkpoint(&saving), Err(Error::Io));
        assert_eq!(fs.file(ROOT, b"z", b""), Err(Error::Io));
        assert_eq!(fs.checkpoint(), Err(Error::Io));
        check(&mut mount(fs.disk)?, id, b"one");
    }
    Ok(())
}
