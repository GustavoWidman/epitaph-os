//! What objects have besides a name and dense content, and full volumes.
use super::{power::Rng, *};
use core::ops::Range;

fn small(blocks: u32) -> Disk {
    Disk {
        capacity: Some(BASE + blocks),
        ..Disk::default()
    }
}

#[test]
fn inodes_keep_every_field() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    let mut ids = Vec::new();
    for (i, kind) in [
        Kind::Directory,
        Kind::File,
        Kind::Symlink,
        Kind::CharDevice,
        Kind::BlockDevice,
        Kind::Fifo,
        Kind::Socket,
    ]
    .into_iter()
    .enumerate()
    {
        fs.now = -5 + i as i64;
        let new = New {
            kind,
            perm: 0o7000 | i as u16,
            flags: 0x10 + i as u32,
            uid: u32::MAX - i as u32,
            gid: 100 + i as u32,
            rdev: if matches!(kind, Kind::CharDevice | Kind::BlockDevice) {
                0x0010_0801
            } else {
                0
            },
            attributes: &[],
        };
        let name = format!("{i}");
        let id = fs.create(ROOT, name.as_bytes(), &new, &[])?;
        ids.push((id, new, fs.now));
    }
    assert_eq!(fs.inode(ROOT)?.mtime, fs.now);
    fs.fsync(ROOT)?;
    for _ in 0..2 {
        fs = mount(fs.disk)?;
        for &(id, new, time) in &ids {
            let inode = fs.inode(id)?;
            let expected = Inode {
                generation: inode.generation,
                ..new.inode(1, 0, time)
            };
            assert_eq!(inode, expected);
        }
        fs.checkpoint()?;
    }
    let (id, ..) = ids[1];
    fs.now = 1 << 61;
    fs.update(id, |inode| {
        inode.perm = 0o640;
        inode.uid = 7;
        inode.atime = i64::MIN;
        // What a caller must not reach.
        inode.size = 99;
        inode.links = 0;
        inode.kind = Kind::Fifo;
    })?;
    fs.fsync(id)?;
    let fs = mount(fs.disk)?;
    let inode = fs.inode(id)?;
    assert_eq!((inode.perm, inode.uid, inode.atime), (0o640, 7, i64::MIN));
    assert_eq!((inode.kind, inode.size, inode.links), (Kind::File, 0, 1));
    Ok(())
}

#[test]
fn only_files_and_links_have_content() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    for kind in [Kind::Directory, Kind::Fifo, Kind::CharDevice] {
        let new = New::of(kind, 0o600);
        assert_eq!(fs.create(ROOT, b"x", &new, b"data"), Err(Error::Invalid));
        let id = fs.create(ROOT, b"x", &new, &[])?;
        assert_eq!(fs.write(id, 0, b"data"), Err(Error::Invalid));
        assert_eq!(fs.truncate(id, 5), Err(Error::Invalid));
        assert_eq!(fs.punch(id, 0, 5), Err(Error::Invalid));
        assert_eq!(fs.read(id, 0, &mut [0]), Err(Error::Invalid));
        fs.remove(ROOT, b"x")?;
    }
    assert_eq!(fs.symlink(ROOT, b"x", &[b'a'; BLOCK]), Err(Error::Invalid));
    Ok(())
}

#[test]
fn hard_links_share_an_object() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    let dir = fs.mkdir(ROOT, b"dir")?;
    let id = fs.file(ROOT, b"first", &[1; 3 * BLOCK])?;
    // More names in one directory than one item could hold.
    let long = |i: usize| format!("{i:0>200}");
    for i in 0..100 {
        fs.link(id, dir, long(i).as_bytes())?;
    }
    assert_eq!(fs.link(id, dir, long(3).as_bytes()), Err(Error::Exists));
    assert_eq!(fs.link(dir, ROOT, b"again"), Err(Error::Invalid));
    fs.fsync(id)?;
    fs = mount(fs.disk)?;
    assert_eq!(fs.inode(id)?.links, 101);
    assert_eq!(
        fs.names(id)
            .filter(|n| matches!(n, Ok((d, _)) if *d == dir))
            .count(),
        100
    );
    // Renaming one name over another of the same object does nothing.
    fs.rename(ROOT, b"first", dir, long(0).as_bytes(), 0)?;
    assert_eq!(fs.lookup(ROOT, b"first")?, id);
    fs.rename(ROOT, b"first", ROOT, b"second", 0)?;
    // Replacing a name leaves the others.
    fs.file(ROOT, b"other", b"other")?;
    fs.rename(ROOT, b"other", dir, long(0).as_bytes(), 0)?;
    assert_eq!(fs.inode(id)?.links, 100);
    for i in 1..100 {
        fs.remove(dir, long(i).as_bytes())?;
    }
    fs.checkpoint()?;
    fs = mount(fs.disk)?;
    assert_eq!(fs.inode(id)?.links, 1);
    check(&mut fs, id, &[1; 3 * BLOCK]);
    fs.remove(ROOT, b"second")?;
    assert_eq!(fs.inode(id), Err(Error::Missing));
    fs.checkpoint()?;
    mount(fs.disk)?;
    Ok(())
}

#[test]
fn files_in_use_outlive_their_names_until_a_crash() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    fs.checkpoint()?;
    let free = fs.usage().free;
    let id = fs.file(ROOT, b"x", &[1; 100 * 1024])?;
    let other = fs.file(ROOT, b"y", b"y")?;
    fs.unlink(ROOT, b"x", true)?;
    fs.append(id, b"more")?;
    fs.rename(ROOT, b"y", ROOT, b"z", RENAME_KEEP)?;
    let temporary = fs.unnamed(&New::of(Kind::File, 0o600))?;
    fs.write(temporary, 0, b"temporary")?;
    let replaced = fs.file(ROOT, b"w", b"w")?;
    fs.rename(ROOT, b"z", ROOT, b"w", RENAME_KEEP)?;
    assert_eq!(fs.lookup(ROOT, b"w")?, other);
    assert_eq!(fs.inode(replaced)?.links, 0);
    let lasting = fs.unnamed(&New::of(Kind::File, 0o600))?;
    fs.write(lasting, 0, b"lasting")?;
    fs.link(lasting, ROOT, b"lasting")?;
    assert_eq!(fs.release(lasting), Err(Error::Invalid));
    fs.fsync(id)?;

    let mut fs = mount(fs.disk)?;
    let mut end = [0; 4];
    assert_eq!(fs.read(id, 100 * 1024, &mut end)?, 4);
    assert_eq!(&end, b"more");
    fs.disk.writes.clear();
    assert_eq!(fs.release_orphans()?, 3);
    for id in [id, temporary, replaced] {
        assert_eq!(fs.inode(id), Err(Error::Missing));
    }
    check(&mut fs, lasting, b"lasting");
    fs.remove(ROOT, b"lasting")?;
    fs.remove(ROOT, b"w")?;
    fs.checkpoint()?;
    let fs = mount(fs.disk)?;
    assert_eq!(fs.usage().free, free);
    Ok(())
}

/// Who has a directory open that is removed keeps all of it but its name, and
/// nothing gets a name in there any more.
#[test]
fn directories_in_use_outlive_their_names_until_a_crash() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    fs.checkpoint()?;
    let free = fs.usage().free;
    let gone = fs.mkdir(ROOT, b"gone")?;
    fs.set_attribute(gone, b"user.note", Some(b"stays"))?;
    let file = fs.file(gone, b"file", b"text")?;
    assert_eq!(fs.unlink(ROOT, b"gone", true), Err(Error::NotEmpty));
    fs.rename(gone, b"file", ROOT, b"file", 0)?;
    fs.unlink(ROOT, b"gone", true)?;
    let replaced = fs.mkdir(ROOT, b"replaced")?;
    fs.mkdir(ROOT, b"other")?;
    fs.rename(ROOT, b"other", ROOT, b"replaced", RENAME_KEEP)?;
    for id in [gone, replaced] {
        assert_eq!(fs.inode(id)?.links, 0);
        assert_eq!(fs.list(id, 0)?.count(), 0);
        assert_eq!(fs.mkdir(id, b"new"), Err(Error::Missing));
        assert_eq!(fs.link(file, id, b"new"), Err(Error::Missing));
        let moved = fs.rename(ROOT, b"file", id, b"new", 0);
        assert_eq!(moved, Err(Error::Missing));
    }
    assert_eq!(fs.attribute(gone, b"user.note")?, b"stays");
    fs.fsync(ROOT)?;
    clean(&mut fs.disk);
    fs.checkpoint()?;
    clean(&mut fs.disk);

    fs.release(replaced)?;
    let mut fs = mount(fs.disk)?;
    assert_eq!(fs.release_orphans()?, 2);
    fs.remove(ROOT, b"replaced")?;
    fs.remove(ROOT, b"file")?;
    fs.checkpoint()?;
    clean(&mut fs.disk);
    assert_eq!(mount(fs.disk)?.usage().free, free);
    Ok(())
}

/// Items of files without a name come before all others. When the last one
/// goes, the leaf after theirs can be too full to join.
#[test]
fn a_volume_that_lost_its_first_items_mounts() -> Result<()> {
    for names in (0..200).step_by(20) {
        let mut fs = format_disk(Disk::default())?;
        let orphans = (0..800)
            .map(|_| fs.unnamed(&New::of(Kind::File, 0o600)))
            .collect::<Result<Vec<_>>>()?;
        for id in orphans {
            fs.release(id)?;
        }
        for i in 0..names {
            fs.file(ROOT, format!("a name that stays {i:04}").as_bytes(), b"")?;
        }
        fs.checkpoint()?;
        let mut fs = mount(fs.disk)?;
        assert_eq!(list(&fs, ROOT)?.len(), names);
        // Both kinds of items still find their place.
        let id = fs.unnamed(&New::of(Kind::File, 0o600))?;
        fs.checkpoint()?;
        let mut fs = mount(fs.disk)?;
        fs.release(id)?;
        fs.checkpoint()?;
        assert_eq!(list(&mount(fs.disk)?, ROOT)?.len(), names);
    }
    Ok(())
}

#[test]
fn an_empty_first_leaf_is_read() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    let orphans = (0..800)
        .map(|_| fs.unnamed(&New::of(Kind::File, 0o600)))
        .collect::<Result<Vec<_>>>()?;
    for id in orphans {
        fs.release(id)?;
    }
    for i in 0..400 {
        fs.file(ROOT, format!("{i}").as_bytes(), b"")?;
    }
    fs.tree.keep_first = true;
    fs.checkpoint()?;
    let mut fs = mount(fs.disk)?;
    assert!(fs.tree.has_empty_first());
    assert_eq!(list(&fs, ROOT)?.len(), 400);
    // The next checkpoint has none.
    fs.file(ROOT, b"x", b"")?;
    fs.checkpoint()?;
    let fs = mount(fs.disk)?;
    assert!(!fs.tree.has_empty_first());
    assert_eq!(list(&fs, ROOT)?.len(), 401);
    Ok(())
}

#[test]
fn holes_read_as_zeros_and_take_no_blocks() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    let id = fs.file(ROOT, b"x", b"head")?;
    fs.checkpoint()?;
    let free = fs.usage().free;
    // Past the end of a file that is an item, then of one with extents.
    fs.write(id, 10 * BLOCK + 5, b"middle")?;
    fs.write(id, 1 << 40, b"tail")?;
    fs.truncate(id, 1 << 41)?;
    fs.fsync(id)?;
    for _ in 0..2 {
        fs = mount(fs.disk)?;
        assert_eq!(fs.inode(id)?.size, 1 << 41);
        let mut data = vec![9; 12 * BLOCK];
        assert_eq!(fs.read(id, 0, &mut data)?, data.len());
        let mut expected = vec![0; 12 * BLOCK];
        expected[..4].copy_from_slice(b"head");
        expected[10 * BLOCK + 5..][..6].copy_from_slice(b"middle");
        assert_eq!(data, expected);
        let mut tail = [9; 6];
        assert_eq!(fs.read(id, (1 << 40) - 1, &mut tail)?, 6);
        assert_eq!(&tail, b"\0tail\0");
        assert_eq!(fs.place(id, 1)?, Place::Hole(9));
        fs.checkpoint()?;
    }
    assert_eq!(free - fs.usage().free, 3);
    fs.truncate(id, 11)?;
    check(&mut fs, id, b"head\0\0\0\0\0\0\0");
    assert_eq!(fs.write(id, MAX_SIZE, b"x"), Err(Error::TooLarge));
    assert_eq!(fs.truncate(id, MAX_SIZE + 1), Err(Error::TooLarge));
    fs.checkpoint()?;
    mount(fs.disk)?;
    Ok(())
}

#[test]
fn punched_ranges_free_whole_blocks() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    let mut data: Vec<u8> = (0..300 * BLOCK).map(|i| (i / 700) as u8 | 1).collect();
    let id = fs.file(ROOT, b"x", &data)?;
    let inline = fs.file(ROOT, b"small", &[5; 100])?;
    fs.checkpoint()?;
    let before = fs.usage().free;
    for (offset, len) in [
        (100, 50),
        (BLOCK - 1, 2),
        (2 * BLOCK, 3 * BLOCK),
        (10 * BLOCK + 7, 5 * BLOCK),
        (250 * BLOCK, 20 * BLOCK),
        (299 * BLOCK + 1, usize::MAX),
    ] {
        fs.punch(id, offset, len)?;
        let end = offset.saturating_add(len).min(data.len());
        data[offset..end].fill(0);
        check(&mut fs, id, &data);
        fs.fsync(id)?;
        fs = mount(fs.disk)?;
        check(&mut fs, id, &data);
    }
    fs.checkpoint()?;
    assert_eq!(fs.usage().free - before, 3 + 4 + 20);
    fs.punch(inline, 10, 20)?;
    let mut small = [5; 100];
    small[10..30].fill(0);
    check(&mut fs, inline, &small);
    fs.punch(id, 0, usize::MAX)?;
    fs.checkpoint()?;
    let mut fs = mount(fs.disk)?;
    check(&mut fs, id, &vec![0; data.len()]);
    assert_eq!(fs.usage().free - before, 300);
    Ok(())
}

#[test]
fn attributes_replace_and_go_with_their_object() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    let id = fs.file(ROOT, b"x", b"")?;
    assert_eq!(fs.attribute(id, b"user.a"), Err(Error::Missing));
    assert_eq!(fs.set_attribute(id, b"user.a", None), Err(Error::Missing));
    fs.now = 9;
    fs.set_attribute(id, b"user.a", Some(b"one"))?;
    assert_eq!(fs.inode(id)?.ctime, 9);
    fs.set_attribute(id, b"user.a", Some(b"longer"))?;
    fs.set_attribute(id, b"user.empty", Some(b""))?;
    let most = vec![3; BLOCK - 1 - 6];
    fs.set_attribute(id, b"user.b", Some(&most))?;
    assert_eq!(
        fs.set_attribute(id, b"user.bb", Some(&most)),
        Err(Error::Full)
    );
    for name in [&b""[..], &[b'a'; 256], b"user.\0"] {
        assert_eq!(fs.set_attribute(id, name, Some(b"")), Err(Error::Invalid));
    }
    fs.fsync(id)?;
    let mut fs = mount(fs.disk)?;
    let mut all = fs.attributes(id).collect::<Result<Vec<_>>>()?;
    all.sort();
    assert_eq!(
        all,
        [
            (&b"user.a"[..], &b"longer"[..]),
            (b"user.b", &most),
            (b"user.empty", b"")
        ]
    );
    fs.set_attribute(id, b"user.a", None)?;
    fs.remove(ROOT, b"x")?;
    fs.checkpoint()?;
    assert_eq!(mount(fs.disk)?.attributes(id).count(), 0);
    Ok(())
}

#[test]
fn positions_hold_while_a_directory_changes() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    let dir = fs.mkdir(ROOT, b"dir")?;
    for i in 0..500 {
        fs.file(dir, format!("stay-{i}").as_bytes(), b"")?;
        fs.file(dir, format!("go-{i}").as_bytes(), b"")?;
    }
    let mut seen = alloc::collections::BTreeSet::new();
    let mut from = 0;
    let mut round = 0;
    loop {
        // A few names at a time, with names that come and go in between.
        let mut next = None;
        for entry in fs.list(dir, from)?.take(7) {
            let entry = entry?;
            assert!(entry.position >= from);
            assert!(entry.position < 1 << 62);
            next = Some(entry.position + 1);
            if entry.name.starts_with(b"stay") {
                assert!(seen.insert(entry.name.to_vec()));
            }
        }
        let Some(next) = next else { break };
        from = next;
        if round < 500 {
            fs.remove(dir, format!("go-{round}").as_bytes())?;
            fs.file(dir, format!("new-{round}").as_bytes(), b"")?;
        }
        round += 1;
        if round % 50 == 0 {
            fs.checkpoint()?;
            fs = mount(fs.disk)?;
        }
    }
    assert_eq!(seen.len(), 500);
    Ok(())
}

#[test]
fn a_rename_can_leave_a_whiteout() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    let dir = fs.mkdir(ROOT, b"dir")?;
    let id = fs.file(ROOT, b"x", b"x")?;
    fs.file(dir, b"y", b"y")?;
    fs.rename_over(ROOT, b"x", dir, b"y", 0, Some((3, 4)))?;
    fs.fsync(ROOT)?;
    let mut fs = mount(fs.disk)?;
    assert_eq!(fs.lookup(dir, b"y")?, id);
    let left = fs.inode(fs.lookup(ROOT, b"x")?)?;
    assert_eq!((left.kind, left.rdev), (Kind::CharDevice, 0));
    assert_eq!((left.uid, left.gid, left.links), (3, 4, 1));
    fs.rename_over(dir, b"y", dir, b"z", RENAME_NOREPLACE, Some((3, 4)))?;
    assert_eq!(list(&fs, dir)?.len(), 2);
    fs.checkpoint()?;
    mount(fs.disk)?;
    Ok(())
}

#[test]
fn a_full_volume_can_be_emptied() -> Result<()> {
    for blocks in [400, 3000] {
        let mut fs = format_disk(small(blocks))?;
        let free = fs.usage().free;
        let mut files = Vec::new();
        // Files of a block each leave no two free blocks together, with
        // names enough for many nodes.
        for i in 0.. {
            let name = format!("{i:0>150}");
            match fs.file(ROOT, name.as_bytes(), &[i as u8; 4096]) {
                Ok(id) => files.push((name, id)),
                Err(err) => {
                    assert_eq!(err, Error::Full);
                    break;
                }
            }
        }
        assert!(files.len() > blocks as usize / 2, "{}", files.len());
        assert_eq!(fs.usage().available, 0);
        fs.checkpoint()?;
        let mut fs = mount(fs.disk)?;
        // What is there can still change in its place.
        let (_, id) = &files[files.len() / 2];
        fs.write(*id, 0, &[0xee; 4096])?;
        fs.fsync(*id)?;
        for (name, _) in files.iter().step_by(2) {
            fs.remove(ROOT, name.as_bytes())?;
        }
        // The room is in single blocks.
        let id = fs.file(ROOT, b"pieces", &vec![7; blocks as usize / 5 * BLOCK])?;
        check(&mut fs, id, &vec![7; blocks as usize / 5 * BLOCK]);
        fs.checkpoint()?;
        let mut fs = mount(fs.disk)?;
        check(&mut fs, id, &vec![7; blocks as usize / 5 * BLOCK]);
        for (name, _) in files.iter().skip(1).step_by(2) {
            fs.remove(ROOT, name.as_bytes())?;
        }
        fs.remove(ROOT, b"pieces")?;
        fs.checkpoint()?;
        let fs = mount(fs.disk)?;
        assert_eq!(fs.usage().free, free);
    }
    Ok(())
}

/// Fills the volume with one file until no block goes in, and takes the last
/// `spare` blocks back. A change that adds an item needs more room than data
/// does, so without them the first one would find none.
fn fill(fs: &mut Volume<Disk>, name: &[u8], spare: usize) -> Result<u64> {
    let id = fs.file(ROOT, name, b"")?;
    let (mut at, mut blocks) = (0, 256);
    while blocks != 0 {
        match fs.write(id, at, &vec![7; blocks * BLOCK]) {
            Ok(()) => at += blocks * BLOCK,
            Err(Error::Full) => blocks /= 2,
            Err(err) => return Err(err),
        }
    }
    fs.truncate(id, at - spare * BLOCK)?;
    Ok(id)
}

/// Makes a change for each number until one finds no room, and says how many
/// there were.
fn until_full(count: usize, mut change: impl FnMut(usize) -> Result<()>) -> Result<usize> {
    for i in 0..count {
        match change(i) {
            Ok(()) => {}
            Err(Error::Full) => return Ok(i),
            Err(err) => return Err(err),
        }
    }
    Ok(count)
}

/// Every other block that a file loses leaves an extent more and no place
/// for a node.
#[test]
fn a_volume_full_of_extents_can_be_emptied() -> Result<()> {
    let mut fs = format_disk(small(20_000))?;
    let empty = fs.usage().free;
    let names: Vec<_> = (0..1000).map(|i| format!("small {i}")).collect();
    for name in &names {
        fs.file(ROOT, name.as_bytes(), b"abc")?;
    }
    let large = fill(&mut fs, b"large", 32)?;
    fs.checkpoint()?;
    let blocks = fs.inode(large)?.size / BLOCK;
    let holes = until_full(blocks / 2, |i| fs.punch(large, (2 * i + 1) * BLOCK, BLOCK))?;
    assert!((100..blocks / 2).contains(&holes), "{holes}");
    // One that is in use loses its name and goes later.
    fs.unlink(ROOT, names[0].as_bytes(), true)?;
    fs.update(ROOT, |inode| inode.perm = 0o700)?;
    fs.fsync(ROOT)?;
    let mut fs = mount(fs.disk)?;
    assert_eq!(fs.release_orphans()?, 1);
    for name in &names[1..500] {
        fs.remove(ROOT, name.as_bytes())?;
    }
    fs.truncate(large, blocks / 2 * BLOCK)?;
    fs.checkpoint()?;
    let mut fs = mount(fs.disk)?;
    fs.remove(ROOT, b"large")?;
    for name in &names[500..] {
        fs.remove(ROOT, name.as_bytes())?;
    }
    fs.checkpoint()?;
    assert_eq!(mount(fs.disk)?.usage().free, empty);
    Ok(())
}

/// A directory that takes names from another needs new leaves for them long
/// before the other loses any.
#[test]
fn a_volume_full_of_names_can_be_emptied() -> Result<()> {
    // Without a block to spare no name moves.
    for (spare, least) in [(0, 0), (160, 100)] {
        let mut fs = format_disk(small(8000))?;
        let empty = fs.usage().free;
        let (from, to) = (fs.mkdir(ROOT, b"from")?, fs.mkdir(ROOT, b"to")?);
        let names: Vec<_> = (0..20_000).map(|i| format!("name {i:06}")).collect();
        for name in &names {
            fs.file(from, name.as_bytes(), b"x")?;
        }
        fill(&mut fs, b"large", spare)?;
        fs.checkpoint()?;
        let moved = until_full(names.len(), |i| {
            let name = names[i].as_bytes();
            fs.rename(from, name, to, name, 0)
        })?;
        assert!(moved >= least, "{moved}");
        for (i, name) in names.iter().enumerate() {
            let dir = if i < moved { to } else { from };
            fs.remove(dir, name.as_bytes())?;
        }
        for name in [&b"from"[..], b"to", b"large"] {
            fs.remove(ROOT, name)?;
        }
        fs.checkpoint()?;
        assert_eq!(mount(fs.disk)?.usage().free, empty);
    }
    Ok(())
}

/// The rest of a file that is cut below a block goes into the tree.
#[test]
fn a_volume_full_of_cut_files_can_be_emptied() -> Result<()> {
    let mut fs = format_disk(small(8000))?;
    let empty = fs.usage().free;
    let names: Vec<_> = (0..3000).map(|i| format!("{i}")).collect();
    let ids = names
        .iter()
        .map(|name| fs.file(ROOT, name.as_bytes(), &[1; BLOCK]))
        .collect::<Result<Vec<_>>>()?;
    fill(&mut fs, b"large", 160)?;
    fs.checkpoint()?;
    let cut = until_full(ids.len(), |i| fs.truncate(ids[i], BLOCK - 96))?;
    assert!((10..ids.len()).contains(&cut), "{cut}");
    for id in ids {
        fs.truncate(id, 0)?;
    }
    for name in &names {
        fs.remove(ROOT, name.as_bytes())?;
    }
    fs.remove(ROOT, b"large")?;
    fs.checkpoint()?;
    assert_eq!(mount(fs.disk)?.usage().free, empty);
    Ok(())
}

/// Data in memory for one file, as a page cache would have it.
#[derive(Default)]
struct Held {
    id: u64,
    /// The file has this size once all is stored, below a block for one
    /// that stays an item.
    size: usize,
    pages: alloc::collections::BTreeSet<usize>,
}

impl Held {
    /// The rows of pages as ranges.
    fn rows(&self) -> Vec<(usize, usize)> {
        let mut rows: Vec<(usize, usize)> = Vec::new();
        for &page in &self.pages {
            match rows.last_mut() {
                Some((_, end)) if *end == page => *end += 1,
                _ => rows.push((page, page + 1)),
            }
        }
        rows
    }
}

fn promise(held: &[Held]) -> Promise {
    Promise {
        blocks: held.iter().map(|held| held.pages.len()).sum(),
        rows: held.iter().map(|held| held.rows().len()).sum(),
    }
}

/// What fits when it is promised finds room when it is stored, whatever
/// names, attributes, holes, cuts and overwrites come before. Blocks beside it
/// that the file has already may be stored with it.
#[test]
fn promised_data_finds_room() -> Result<()> {
    let mut mixed = 0;
    for seed in 0..40 {
        let mut rng = Rng(seed + 1);
        let mut fs = format_disk(small([600, 1500, 4000][seed as usize % 3]))?;
        let large = fs.file(ROOT, b"large", b"")?;
        let mut held: Vec<Held> = Vec::new();
        let (mut stored, mut refused, mut made) = (0, 0, 0);
        for step in 0..5000 {
            fs.promised = promise(&held);
            match rng.below(12) {
                0..=3 => {
                    let name = format!("{step:0>len$}", len = 5 + rng.below(200));
                    let old = [&b""[..], b"old"][rng.below(2)];
                    let id = match fs.file(ROOT, name.as_bytes(), old) {
                        Err(Error::Full) => {
                            refused += 1;
                            continue;
                        }
                        id => id?,
                    };
                    let mut new = Held {
                        id,
                        ..Held::default()
                    };
                    if rng.below(2) == 0 {
                        new.size = 1 + rng.below(BLOCK - 1);
                        new.pages.insert(0);
                    } else {
                        for _ in 0..1 + rng.below(6) {
                            let start = 1 + rng.below(200);
                            new.pages.extend(start..start + 1 + rng.below(40));
                        }
                        new.size = (new.pages.last().unwrap() + 1) * BLOCK;
                    }
                    held.push(new);
                    if !fs.make_room(promise(&held))? {
                        refused += 1;
                        held.pop();
                    }
                }
                4..=5 if !held.is_empty() => {
                    let at = rng.below(held.len());
                    let Held { id, size, .. } = held[at];
                    let (start, end) = held[at].rows()[0];
                    // A row goes in parts of 16 blocks or more.
                    let end = match end - start {
                        ..=16 => end,
                        count => start + 16 + rng.below(count - 15),
                    };
                    // With what is dirty beside it in its 16 blocks.
                    let has_block = |page: usize| {
                        let place = fs.place(id, page)?;
                        Result::Ok(!matches!(place, Place::Inline(_) | Place::Hole(_)))
                    };
                    let (mut first, mut last) = (start, end);
                    while first % 16 != 0 && has_block(first - 1)? {
                        first -= 1;
                    }
                    while last % 16 != 0
                        && last * BLOCK < size
                        && (held[at].pages.contains(&last) || has_block(last)?)
                    {
                        last += 1;
                    }
                    mixed += usize::from(first != start || last != end);
                    let len = size.min(last * BLOCK) - first * BLOCK;
                    fs.store(id, first * BLOCK, &vec![3; len], None, true)?;
                    stored += 1;
                    for page in first..last {
                        held[at].pages.remove(&page);
                    }
                    if held[at].pages.is_empty() {
                        held.swap_remove(at);
                    }
                }
                change => {
                    made += 1;
                    let name = format!("user.{}", rng.below(1000));
                    let blocks = fs.inode(large)?.size / BLOCK;
                    let changed = match change {
                        6 => {
                            let len = 1 + rng.below(3800);
                            fs.set_attribute(large, name.as_bytes(), Some(&vec![1; len]))
                        }
                        // Room for the next ones, also on the smallest volume.
                        7 if rng.below(8) == 0 => fs.truncate(large, rng.below(blocks + 1) * BLOCK),
                        7 => fs.punch(large, rng.below(blocks + 1) * BLOCK, BLOCK),
                        8 => fs.append(large, &vec![2; (1 + rng.below(40)) * BLOCK]),
                        9 => {
                            let len = (1 + rng.below(40)).min(blocks) * BLOCK;
                            let at = rng.below(blocks + 1) * BLOCK;
                            fs.write(large, at.min(blocks * BLOCK - len), &vec![4; len])
                        }
                        10 => fs.link(large, ROOT, format!("l{step:0>200}").as_bytes()),
                        _ => fs.checkpoint(),
                    };
                    match changed {
                        Ok(()) => {}
                        Err(Error::Full) => refused += 1,
                        Err(err) => return Err(err),
                    }
                }
            }
        }
        assert!(
            stored > 20 && refused > 200 && made > 200,
            "seed {seed}: {stored} stored, {refused} refused, {made} made"
        );
        fs.promised = Promise::default();
        fs.checkpoint()?;
        clean(&mut fs.disk);
    }
    assert!(mixed > 200, "{mixed} stored with blocks beside them");
    Ok(())
}

#[test]
fn filling_a_hole_ends_in_a_full_disk() -> Result<()> {
    // Writes to the log, and past it to new blocks.
    for len in [3 * BLOCK, 80 * 1024] {
        let mut fs = format_disk(small(1000))?;
        let id = fs.file(ROOT, b"x", b"")?;
        // Far more than the disk has, and nothing of it is taken yet.
        fs.truncate(id, MAX_SIZE)?;
        fs.truncate(id, 1 << 40)?;
        fs.checkpoint()?;
        let empty = fs.usage();
        let mut written = 0;
        let err = loop {
            let data = vec![(written / len) as u8 | 1; len];
            match fs.write(id, written, &data) {
                Ok(()) => written += len,
                Err(err) => break err,
            }
        };
        assert_eq!(err, Error::Full);
        assert!(written > empty.available / 2 * BLOCK, "{written}");
        assert!(fs.usage().available < len.div_ceil(BLOCK));
        // Nothing of the write that failed is there, and the rest is.
        for _ in 0..2 {
            let mut data = vec![0; len];
            for at in (0..written).step_by(len) {
                assert_eq!(fs.read(id, at, &mut data)?, len);
                assert!(data.iter().all(|&b| b == (at / len) as u8 | 1));
            }
            assert_eq!(fs.read(id, written, &mut data)?, len);
            assert!(data.iter().all(|&b| b == 0));
            fs.fsync(id)?;
            fs = mount(fs.disk)?;
            fs.checkpoint()?;
            clean(&mut fs.disk);
        }
        fs.truncate(id, 0)?;
        fs.checkpoint()?;
        assert_eq!(mount(fs.disk)?.usage().free, empty.free);
    }
    Ok(())
}

#[test]
fn large_overwrites_of_a_full_volume_stay_in_place() -> Result<()> {
    let mut fs = format_disk(small(400))?;
    let mut size = 300;
    let id = loop {
        match fs.file(ROOT, b"x", &vec![1; size * BLOCK]) {
            Ok(id) => break id,
            Err(_) => size -= 1,
        }
    };
    fs.checkpoint()?;
    let block = block_of(&fs, id, 0);
    fs.write(id, 0, &vec![2; size * BLOCK])?;
    fs.fsync(id)?;
    let mut fs = mount(fs.disk)?;
    check(&mut fs, id, &vec![2; size * BLOCK]);
    fs.checkpoint()?;
    assert_eq!(block_of(&fs, id, 0), block);
    let mut fs = mount(fs.disk)?;
    check(&mut fs, id, &vec![2; size * BLOCK]);
    Ok(())
}

/// A small overwrite of what a large write put in new blocks begins with a
/// checkpoint, and the volume says so before.
#[test]
fn overwrites_of_new_blocks_take_a_checkpoint() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    let id = fs.file(ROOT, b"x", &[1; 40 * BLOCK])?;
    let needs = |fs: &mut Volume<Disk>, at: usize, count: usize| {
        fs.look(|fs| fs.needs_checkpoint(id, at * BLOCK, count * BLOCK))
    };
    // Past the end, over all of the extent, and in it.
    for (at, count, expected) in [(40, 1, false), (0, 40, false), (3, 1, true)] {
        assert_eq!(needs(&mut fs, at, count)?, expected);
    }
    let before = fs.checkpoint_generation;
    fs.write(id, 3 * BLOCK, &[2; BLOCK])?;
    assert!(fs.checkpoint_generation > before);

    fs.append(id, &[1; 40 * BLOCK])?;
    assert!(needs(&mut fs, 43, 1)?);
    fs.checkpoint()?;
    assert!(!needs(&mut fs, 43, 1)?);
    let before = fs.checkpoint_generation;
    fs.write(id, 43 * BLOCK, &[2; BLOCK])?;
    assert_eq!(fs.checkpoint_generation, before);
    assert!(!needs(&mut fs, 43, 1)?);

    // Data that is new in another file changes nothing for this one, and what
    // a replay finds in the log counts too.
    let other = fs.file(ROOT, b"y", &[1; 40 * BLOCK])?;
    assert!(!needs(&mut fs, 43, 1)?);
    fs.log()?;
    let mut fs = recover(fs.disk)?;
    assert!(!needs(&mut fs, 43, 1)?);
    assert!(fs.look(|fs| fs.needs_checkpoint(other, 0, BLOCK))?);
    Ok(())
}

/// A file with as many extents of one block each as fill some leaves.
pub(super) fn sparse(fs: &mut Volume<Disk>, name: &[u8]) -> Result<u64> {
    let id = fs.file(ROOT, name, b"")?;
    for i in 0..2500 {
        fs.write(id, 2 * i * BLOCK, &[1])?;
    }
    assert!(fs.is_large(id));
    Ok(id)
}

#[test]
fn files_of_many_extents_go_in_steps() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    fs.checkpoint()?;
    let free = fs.usage().free;
    let id = sparse(&mut fs, b"cut")?;
    fs.truncate(id, 20 * BLOCK + 1)?;
    fs.fsync(id)?;
    let mut fs = mount(fs.disk)?;
    assert_eq!(fs.inode(id)?.size, 20 * BLOCK + 1);
    fs.checkpoint()?;
    assert_eq!(free - fs.usage().free, 11);
    fs.remove(ROOT, b"cut")?;
    let removed = sparse(&mut fs, b"removed")?;
    let replaced = sparse(&mut fs, b"replaced")?;
    let punched = sparse(&mut fs, b"punched")?;
    fs.punch(punched, 0, usize::MAX)?;
    fs.remove(ROOT, b"removed")?;
    fs.rename(ROOT, b"punched", ROOT, b"replaced", 0)?;
    fs.checkpoint()?;
    let fs = mount(fs.disk)?;
    assert_eq!(fs.usage().free, free);
    assert_eq!(fs.inode(removed), Err(Error::Missing));
    assert_eq!(fs.inode(replaced), Err(Error::Missing));
    Ok(())
}

/// So nobody waits long for the volume, nor is much of the tree in memory.
#[test]
fn large_files_go_a_few_leaves_at_a_time() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    fs.checkpoint()?;
    let free = fs.usage().free;
    let id = sparse(&mut fs, b"large")?;
    fs.unlink(ROOT, b"large", true)?;
    fs.checkpoint()?;
    let extents = (Key(id, EXTENT, 0), Key(id, EXTENT, u64::MAX));
    let mut fs = Volume::mount(fs.disk)?;
    let mut leaves = fs.tree.leaves_of(extents);
    assert!(leaves > 3 * fs.at_once, "{leaves}");
    let mut parts = 0;
    while fs.shrink(id)? {
        parts += 1;
        let left = fs.tree.leaves_of(extents);
        assert!(
            (1..=fs.at_once + 1).contains(&(leaves - left)),
            "{left} of {leaves}"
        );
        leaves = left;
        // The first leaf has what is asked for of the inode.
        let most = (fs.at_once + 3) * 2 * tree::NODE;
        assert!(drops() || fs.memory() <= most, "{}", fs.memory());
        // Others have the volume, and a crash leaves the rest to a mount.
        fs.update(ROOT, |inode| inode.mtime += 1)?;
        fs.fsync(ROOT)?;
        let mut crashed = mount(fs.disk.clone())?;
        assert_eq!(crashed.release_orphans()?, 1);
        crashed.checkpoint()?;
        assert_eq!(mount(crashed.disk)?.usage().free, free);
    }
    assert!(parts >= 2, "{parts}");
    fs.release(id)?;
    fs.checkpoint()?;
    assert_eq!(mount(fs.disk)?.usage().free, free);
    Ok(())
}

/// Whoever mounts the volume after a crash between two parts of a truncation
/// finds the file as if there had been none.
#[test]
fn a_mount_ends_a_truncation() -> Result<()> {
    for size in [0, 100, 40 * BLOCK, 41 * BLOCK - 1] {
        let mut fs = format_disk(Disk::default())?;
        let id = sparse(&mut fs, b"cut")?;
        fs.checkpoint()?;
        let mut whole = Volume::mount(fs.disk.clone())?;
        whole.truncate(id, size)?;
        whole.checkpoint()?;
        let free = whole.usage().free;
        let mut expected = vec![0; size];
        assert_eq!(whole.read(id, 0, &mut expected)?, size);

        fs.now = 7;
        let mut parts = 0;
        while !fs.truncate_part(id, size)? {
            parts += 1;
            // Others change the volume meanwhile.
            fs.file(ROOT, format!("{parts}").as_bytes(), b"")?;
            fs.fsync(id)?;
            let mut crashed = mount(fs.disk.clone())?;
            let left = crashed.inode(id)?.size;
            assert!(left > size && left == fs.inode(id)?.size);
            assert_eq!(crashed.truncations()?, [id]);
            crashed.now = 9;
            assert_eq!(crashed.release_orphans()?, 1);
            assert_eq!(crashed.truncations()?, []);
            check(&mut crashed, id, &expected);
            assert_eq!(crashed.inode(id)?.mtime, 7);
            for i in 1..=parts {
                crashed.remove(ROOT, format!("{i}").as_bytes())?;
            }
            crashed.checkpoint()?;
            let mut crashed = mount(crashed.disk)?;
            assert_eq!(crashed.usage().free, free);
            assert_eq!(crashed.release_orphans()?, 0);
        }
        assert!(parts >= 3, "{parts}");
        fs.fsync(id)?;
        let mut fs = mount(fs.disk)?;
        assert_eq!(fs.release_orphans()?, 0);
        check(&mut fs, id, &expected);
    }
    Ok(())
}

#[test]
fn a_file_can_lose_its_name_halfway_through_a_truncation() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    fs.checkpoint()?;
    let free = fs.usage().free;
    for keep in [true, false] {
        let id = sparse(&mut fs, b"x")?;
        assert!(!fs.truncate_part(id, BLOCK)?);
        if keep {
            fs.unlink(ROOT, b"x", true)?;
            assert!(!fs.truncate_part(id, BLOCK)?);
            // It goes with whatever it has, not to a size.
            assert_eq!(fs.truncations()?, []);
            fs.fsync(id)?;
            let mut crashed = mount(fs.disk.clone())?;
            assert_eq!(crashed.release_orphans()?, 1);
            assert_eq!(crashed.inode(id), Err(Error::Missing));
            fs.truncate(id, BLOCK)?;
            fs.release(id)?;
        } else {
            fs.remove(ROOT, b"x")?;
        }
        assert_eq!(fs.inode(id), Err(Error::Missing));
        fs.checkpoint()?;
        let mut again = mount(fs.disk)?;
        assert_eq!(again.usage().free, free);
        assert_eq!(again.release_orphans()?, 0);
        fs = again;
    }
    Ok(())
}

/// What is in the file later has nothing to do with the truncation.
#[test]
fn a_truncation_that_failed_is_over() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    // The list of orphans is in another leaf than the inode.
    for i in 0..100 {
        fs.file(ROOT, format!("{i}").as_bytes(), &[1; 1000])?;
    }
    let id = sparse(&mut fs, b"x")?;
    fs.checkpoint()?;
    // The disk loses the leaf with the inode, or the one with the last extents.
    for has_inode in [false, true] {
        assert!(!fs.truncate_part(id, 0)?);
        assert_eq!(fs.look(|fs| fs.truncations())?, [id]);
        fs.checkpoint()?;
        let left = fs.look(|fs| fs.inode(id))?.size;
        fs.drop_clean(usize::MAX);
        let needed = |fs: &Volume<Disk>| match fs.need_to_truncate(id, 0) {
            Err(Error::Absent(absent)) => absent,
            other => panic!("the leaves are there: {other:?}"),
        };
        if has_inode {
            fs.fetch(&needed(&fs))?;
        }
        fs.disk.unreadable = Some(fs.wanted(&needed(&fs), 0)[0].block());
        assert_eq!(fs.truncate(id, 0), Err(Error::Io));
        assert!(!fs.has_failed());
        fs.disk.unreadable = None;
        assert_eq!(fs.look(|fs| fs.truncations())?, []);
        assert_eq!(fs.look(|fs| fs.inode(id))?.size, left);
        fs.fsync(id)?;
        fs = mount(fs.disk)?;
        assert_eq!(fs.release_orphans()?, 0);
        assert_eq!(fs.look(|fs| fs.inode(id))?.size, left);
    }
    Ok(())
}

#[test]
fn a_mount_reads_many_nodes_at_once() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    for i in 0..600 {
        fs.file(ROOT, format!("{i}").as_bytes(), &[1; 4000])?;
    }
    fs.checkpoint()?;
    let nodes = fs.tree.leaves_of((Key::default(), Key(u64::MAX, 0, 0)));
    assert!(nodes > 200, "{nodes}");
    let mut disk = fs.disk;
    disk.reads = 0;
    let fs = whole(disk)?;
    assert_eq!(list(&fs, ROOT)?.len(), 600);
    // The superblocks, the bitmaps with their index, and the log are few.
    assert!(fs.disk.reads < 30, "{}", fs.disk.reads);
    Ok(())
}

/// Has a record in the log that the volume would not write, but whose
/// checksum is good.
fn forge(fs: &mut Volume<Disk>, changes: &[Item]) -> Result<()> {
    for (key, value) in changes {
        fs.pending.item(*key, value.as_deref());
    }
    fs.write_log()
}

#[test]
fn extents_past_the_end_of_a_file_are_damage() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    let id = sparse(&mut fs, b"x")?;
    fs.checkpoint()?;
    let short = Inode {
        size: 2 * BLOCK,
        ..fs.inode(id)?
    };
    forge(&mut fs, &[(Key(id, INODE, 0), Some(short.encode()))])?;
    let mut fs = whole(fs.disk)?;
    assert_eq!(fs.inode(id)?.size, 2 * BLOCK);
    assert_eq!(fs.truncate(id, 1), Err(Error::Corrupt));
    assert_eq!(fs.remove(ROOT, b"x"), Err(Error::Corrupt));
    Ok(())
}

#[test]
fn a_log_cannot_free_more_than_the_volume_has() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    let first = BASE + 2 * space::MAP;
    let count = 8192;
    let free = (
        Key(0, FREE, u64::from(first)),
        Some(u32::to_le_bytes(count).to_vec()),
    );
    let times = fs.space.total() / count;
    let good = fs.disk.clone();
    forge(&mut fs, &vec![free.clone(); times as usize])?;
    assert!(Volume::mount(fs.disk).is_ok());
    let mut fs = mount(good)?;
    forge(&mut fs, &vec![free; times as usize + 1])?;
    assert!(matches!(Volume::mount(fs.disk), Err(Error::Corrupt)));
    Ok(())
}

/// A crash can leave the last root in the cache of the disk. What it set free
/// is not written before it is durable.
#[test]
fn a_mount_for_writing_flushes_first() -> Result<()> {
    let fs = format_disk(Disk::default())?;
    let mut fs = mount(fs.disk)?;
    fs.disk.fail_flush = true;
    assert_eq!(fs.release_orphans(), Err(Error::Io));
    assert!(fs.has_failed());
    Ok(())
}

/// A volume whose index has all the memory it may take is full, but what
/// frees some or needs no more goes on. A mount stops before it has it all.
#[test]
fn an_index_takes_no_more_memory_than_it_may() -> Result<()> {
    const LEAVES: usize = 250;
    const MOST: usize = Tree::index_of(LEAVES);
    let mut fs = format_disk(Disk::default())?;
    let old = fs.file(ROOT, b"old", &[1; 100_000])?;
    fs.most_memory = MOST;
    let mut count = 0;
    let error = loop {
        match fs.file(ROOT, format!("{count}").as_bytes(), &[2; 1000]) {
            Ok(_) => count += 1,
            Err(err) => break err,
        }
    };
    assert_eq!(error, Error::Full);
    // Each leaf is between half full and full of files of 1,000 bytes.
    assert!((LEAVES * 7..LEAVES * 16).contains(&count), "{count} files");
    // The last change may add a leaf.
    assert!((LEAVES..=LEAVES + 1).contains(&(fs.index() / Tree::index_of(1))));
    assert_eq!(fs.usage().available, 0);
    assert!(!fs.fits(Promise { blocks: 1, rows: 1 }));
    assert!(!fs.make_room(Promise::default())?);
    let grown = fs.attribute(old, b"user.a").map(<[u8]>::len);
    assert_eq!(grown, Err(Error::Missing));
    assert_eq!(
        fs.set_attribute(old, b"user.a", Some(b"value")),
        Err(Error::Full)
    );
    fs.write(old, 0, &[3; 100_000])?;
    fs.checkpoint()?;

    let small = Volume::mount_within(fs.disk.clone(), MOST / 2);
    assert!(matches!(small, Err(Error::Memory)));
    let mut fs = Volume::mount_within(fs.disk, 2 * MOST)?;
    fs.most_memory = MOST;
    let index = fs.index();
    for i in 0..count {
        fs.remove(ROOT, format!("{i}").as_bytes())?;
    }
    fs.checkpoint()?;
    let left = fs.index();
    assert!(left <= Tree::index_of(2), "{left} of {index} left");
    fs.file(ROOT, b"new", &[4; 1000])?;
    fs.checkpoint()?;
    let kept = fs.index();
    assert_eq!(mount(fs.disk)?.index(), kept);
    Ok(())
}

#[test]
fn a_superblock_says_which_volume_it_is() -> Result<()> {
    let label = [b'x'; LABEL];
    assert!(matches!(
        Volume::format(
            Disk::default(),
            &Format {
                label: &[b'x'; LABEL + 1],
                ..FORMAT
            }
        ),
        Err(Error::Invalid)
    ));
    let format = Format {
        uuid: [9; 16],
        label: &label,
        now: 5,
        ..FORMAT
    };
    let fs = Volume::format(Disk::default(), &format)?;
    let mut fs = mount(fs.disk)?;
    assert_eq!((fs.uuid(), fs.label()), ([9; 16], &label[..]));
    assert_eq!(fs.inode(ROOT)?.birth, 5);
    fs.checkpoint()?;
    let mut block = [0; BLOCK];
    fs.disk.read(0, &mut block)?;
    assert_eq!(identify(&block), Some(([9; 16], &label[..])));
    block[60] ^= 1;
    assert_eq!(identify(&block), None);
    Ok(())
}

/// Changes bytes of both superblocks, or of one, and mounts the volume.
fn mount_with(slots: Range<u32>, at: usize, bytes: &[u8]) -> (Error, cairn_check::Report) {
    let mut disk = format_disk(Disk::default()).unwrap().disk;
    for slot in slots {
        let mut block = [0; BLOCK];
        disk.read(slot, &mut block).unwrap();
        block[at..at + bytes.len()].copy_from_slice(bytes);
        let sum = crc(&block[..SUPER_SIZE]);
        block[SUPER_SIZE..][..4].copy_from_slice(&sum.to_le_bytes());
        disk.write(slot, &block).unwrap();
    }
    let report = cairn_check::check(&mut disk);
    (Volume::mount(disk).err().unwrap(), report)
}

#[test]
fn a_volume_of_another_version_is_refused() {
    let (err, report) = mount_with(0..2, 0, b"CAIRN005");
    assert_eq!(err, Error::Version);
    assert!(report.errors[0].contains("CAIRN005"), "{report:?}");
}

#[test]
fn a_feature_that_is_not_known_is_refused() {
    // One superblock is enough, as the log may have what it uses.
    for slots in [0..2, 0..1, 1..2] {
        let (err, report) = mount_with(slots, FEATURES_AT, &[0, 1, 0, 0]);
        assert_eq!(err, Error::Features(0x100));
        assert!(report.errors[0].contains("0x100"), "{report:?}");
    }
}

#[test]
fn new_objects_have_attributes() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    let new = New {
        attributes: &[(b"user.a", b"one"), (b"user.b", b"")],
        ..New::of(Kind::Directory, 0o700)
    };
    let id = fs.create(ROOT, b"d", &new, &[])?;
    let twice = New {
        attributes: &[(b"", b"")],
        ..new
    };
    assert_eq!(fs.create(ROOT, b"e", &twice, &[]), Err(Error::Invalid));
    fs.log()?;
    fs = mount(fs.disk)?;
    assert_eq!(fs.attribute(id, b"user.a")?, b"one");
    assert_eq!(fs.attributes(id).count(), 2);
    Ok(())
}

/// Data that a program changed earlier brings its time, or none.
#[test]
fn stored_data_brings_its_time() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    fs.now = 10;
    let id = fs.file(ROOT, b"f", b"")?;
    fs.now = 50;
    fs.store(id, 0, &[1; 100], Some(20), false)?;
    let inode = fs.inode(id)?;
    assert_eq!((inode.mtime, inode.ctime), (20, 20));
    fs.update(id, |inode| (inode.mtime, inode.ctime) = (5, 50))?;
    fs.store(id, 0, &[2; 9000], None, false)?;
    let inode = fs.inode(id)?;
    assert_eq!((inode.mtime, inode.ctime, inode.size), (5, 50, 9000));
    fs.store(id, 0, &[2; 9000], Some(30), false)?;
    assert_eq!(fs.inode(id)?.ctime, 50);
    Ok(())
}

#[test]
fn blocks_of_files_are_counted() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    let id = fs.file(ROOT, b"f", b"small")?;
    let start = fs.given();
    let count = |fs: &Volume<_>| -> Result<usize> {
        let blocks = fs.blocks(id)?;
        assert_eq!(fs.given().wrapping_sub(start), blocks as u64);
        Ok(blocks)
    };
    assert_eq!(count(&fs)?, 0);
    fs.write(id, 0, &[1; 5000])?;
    assert_eq!(count(&fs)?, 2);
    fs.write(id, 40 * BLOCK, &[2; 20 * BLOCK])?;
    assert_eq!(count(&fs)?, 22);
    fs.write(id, 45 * BLOCK, &[3; 10 * BLOCK])?;
    fs.write(id, 0, &[4; 17 * BLOCK])?;
    assert_eq!(count(&fs)?, 37);
    fs.punch(id, 44 * BLOCK, 4 * BLOCK)?;
    assert_eq!(count(&fs)?, 33);
    fs.checkpoint()?;
    fs.truncate(id, 41 * BLOCK)?;
    assert_eq!(count(&fs)?, 18);
    fs.truncate(id, 3)?;
    assert_eq!(count(&fs)?, 0);
    Ok(())
}

/// What is free changes at once with the blocks of files and at a checkpoint
/// with the nodes of the tree, and with nothing else. So a file that comes and
/// goes gives all its blocks back, and what differs over a checkpoint is what
/// the tree grew or shrank by, which other changes can have caused.
#[test]
fn free_blocks_follow_files_and_checkpoints() -> Result<()> {
    let all = (Key::default(), Key(u64::MAX, u8::MAX, u64::MAX));
    // After a checkpoint: the leaves, and those above that the next writes.
    let nodes = |fs: &Volume<Disk>| fs.tree.leaves_of(all) + fs.tree.written(0, 0);
    let (mut grew, mut shrank) = (false, false);
    for seed in 1..=40 {
        let mut rng = Rng(seed);
        let mut fs = format_disk(Disk::default())?;
        let (mut saved, mut given) = (nodes(&fs), 0u64);
        let free = |fs: &Volume<Disk>, saved: usize, given: u64| {
            let Usage { total, free, .. } = fs.usage();
            let blocks = given.wrapping_add(fs.given()) as usize;
            assert_eq!(total - free, saved * tree::NODE_BLOCKS as usize + blocks);
            free
        };
        let mut names: Vec<Vec<u8>> = Vec::new();
        for i in 0..400 {
            if rng.below(3) == 0 && !names.is_empty() {
                fs.remove(ROOT, &names.swap_remove(rng.below(names.len())))?;
            } else {
                let width = 8 + rng.below(80);
                let name = format!("{i:0width$}").into_bytes();
                let len = [100, 3000, 9000, 70_000][rng.below(4)];
                fs.file(ROOT, &name, &vec![i as u8; rng.below(len)])?;
                names.push(name);
            }
            let before = free(&fs, saved, given);
            if rng.below(20) != 0 {
                continue;
            }
            let id = fs.file(ROOT, b"counted", &vec![7; 64 * BLOCK])?;
            fs.write(id, 64 * BLOCK, &vec![7; 192 * BLOCK])?;
            fs.log()?;
            assert_eq!(free(&fs, saved, given), before - 256);
            fs.remove(ROOT, b"counted")?;
            fs.log()?;
            assert_eq!(free(&fs, saved, given), before);
            match rng.below(3) {
                0 => {
                    fs.checkpoint()?;
                    saved = nodes(&fs);
                    let after = free(&fs, saved, given);
                    grew |= after < before;
                    shrank |= after > before;
                }
                // This compares the bitmaps with what has an owner as well.
                1 => {
                    given = given.wrapping_add(fs.given());
                    fs = mount(fs.disk)?;
                    // It counts what it finds in the log.
                    given = given.wrapping_sub(fs.given());
                    assert_eq!(free(&fs, saved, given), before);
                }
                _ => {}
            }
        }
    }
    assert!(grew && shrank);
    Ok(())
}

/// A record larger than one write to the log, at the end of the ring too.
#[test]
fn large_records_go_in_pieces() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    let data: Vec<u8> = (0..60_000u32).flat_map(|i| i.to_le_bytes()).collect();
    for head in [0, LOG - 3000] {
        fs.checkpoint()?;
        fs.head = head;
        fs.checkpoint()?;
        let mut files = Vec::new();
        for i in 0..12 {
            let id = fs.file(ROOT, format!("{head}-{i}").as_bytes(), &data[i..50_000 + i])?;
            files.push((id, i));
        }
        assert!(fs.held() > PIECE / 2);
        for (id, i) in &files {
            fs.write(*id, 60_000, &data[*i..60_000 + i])?;
        }
        assert!(!fs.is_saved());
        let generation = fs.generation();
        fs.log()?;
        assert_eq!(fs.generation(), generation + 1);
        assert!(fs.used > 2 * (PIECE / SECTOR) as u32 / 2);
        fs = mount(fs.disk)?;
        for (id, i) in files {
            let mut out = vec![0; 60_000];
            assert_eq!(fs.read(id, 60_000, &mut out)?, 60_000);
            assert_eq!(out, &data[i..60_000 + i]);
        }
    }
    Ok(())
}

#[test]
fn stored_blocks_are_what_their_bytes_would_be() -> Result<()> {
    let blocks_of = |data: &[u8]| -> Result<Vec<HeapBlock>> {
        data.chunks(BLOCK).map(HeapBlock::copy).collect()
    };
    for seed in 0..40 {
        let mut rng = Rng(seed + 1);
        let mut volumes = [format_disk(Disk::default())?, format_disk(Disk::default())?];
        let id = volumes[0].file(ROOT, b"x", b"")?;
        assert_eq!(volumes[1].file(ROOT, b"x", b"")?, id);
        for step in 0..60 {
            let start = rng.below(24);
            let most = [BLOCK, 5 * BLOCK, 30 * BLOCK][rng.below(3)];
            let data = vec![step + 1; 1 + rng.below(most)];
            let [bytes, blocks] = &mut volumes;
            bytes.store(id, start * BLOCK, &data, Some(9), false)?;
            blocks.store_blocks(id, start, &blocks_of(&data)?, data.len(), Some(9), false)?;
            for fs in &mut volumes {
                match step % 16 {
                    3 => fs.truncate(id, start * BLOCK + 77)?,
                    7 => fs.log()?,
                    15 => fs.checkpoint()?,
                    _ => {}
                }
            }
            let size = volumes[0].inode(id)?.size;
            assert_eq!(volumes[1].inode(id)?, volumes[0].inode(id)?);
            let mut read = [vec![0; size], vec![0; size]];
            for (fs, read) in volumes.iter_mut().zip(&mut read) {
                assert_eq!(fs.read(id, 0, read)?, size);
            }
            assert!(read[0] == read[1], "seed {seed}, step {step}");
        }
        let [bytes, blocks] = volumes.map(|mut fs| {
            fs.fsync(id)?;
            clean(&mut fs.disk);
            Ok(fs.disk)
        });
        assert!(bytes?.sectors == blocks?.sectors, "seed {seed}");
    }
    Ok(())
}

#[test]
fn stored_blocks_are_not_copied() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    let id = fs.file(ROOT, b"x", &[1; 4 * BLOCK])?;
    fs.checkpoint()?;
    let data = [HeapBlock::copy(&[2; BLOCK])?, HeapBlock::copy(&[3; 10])?];
    fs.store_blocks(id, 3, &data, BLOCK + 10, None, false)?;
    for (index, block) in (3..).zip(&data) {
        let Place::Memory(found) = fs.place(id, index)? else {
            panic!("the log has it");
        };
        assert_eq!(found.as_ptr(), block.bytes().as_ptr());
    }
    assert_eq!(
        fs.store_blocks(id, 0, &data, BLOCK, None, false),
        Err(Error::Invalid)
    );
    Ok(())
}

#[test]
fn the_device_hears_whom_data_is_stored_for() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    let id = fs.file(ROOT, b"x", b"")?;
    fs.disk.shares.clear();
    let mut store = |payer: u64, offset: usize, len: usize| {
        fs.paid_by(payer, |fs| fs.store(id, offset, &vec![1; len], None, false))?;
        let disk = &mut fs.disk;
        let told = [&mut disk.direct, &mut disk.shares].map(core::mem::take);
        Ok::<_, Error>(told)
    };
    // In the inode's node, in new blocks by way of the log, and in place of
    // them.
    assert_eq!(store(5, 0, 100)?, [vec![], vec![(5, 100)]]);
    assert_eq!(store(6, 0, 3 * BLOCK)?, [vec![], vec![(6, 3 * BLOCK)]]);
    assert_eq!(store(7, BLOCK, BLOCK)?, [vec![], vec![(7, BLOCK)]]);
    // Straight to its blocks, whatever the file had.
    let large = 512 * 1024;
    let [direct, shares] = store(8, 0, large)?;
    assert!(direct.iter().all(|&(payer, _)| payer == 8));
    assert_eq!(direct.iter().map(|(_, bytes)| bytes).sum::<usize>(), large);
    assert_eq!(shares, []);
    // What follows is for nobody, and so is what a volume writes of its own.
    fs.store(id, 0, &[1; BLOCK], None, false)?;
    fs.checkpoint()?;
    assert_eq!(fs.disk.shares, [(0, BLOCK)]);
    assert_eq!(fs.disk.direct, []);
    Ok(())
}

#[test]
fn a_record_has_an_inode_once_for_writes_of_the_same_time() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    let id = fs.file(ROOT, b"x", &[1; 8 * BLOCK])?;
    let inode = Key(id, INODE, 0);
    let write = |fs: &mut Volume<Disk>, index: usize, time: i64| -> Result<usize> {
        fs.tree.replaced.clear();
        fs.store(id, index * BLOCK, &[2; BLOCK], Some(time), false)?;
        Ok(fs.tree.replaced.iter().filter(|&&key| key == inode).count())
    };
    assert_eq!(write(&mut fs, 0, 50)?, 1);
    assert_eq!(write(&mut fs, 1, 50)?, 0);
    assert_eq!(write(&mut fs, 2, 51)?, 1);
    // The next record needs it again, whatever ended the one before.
    fs.log()?;
    assert_eq!(write(&mut fs, 3, 51)?, 1);
    assert_eq!(write(&mut fs, 4, 51)?, 0);
    fs.checkpoint()?;
    assert_eq!(write(&mut fs, 5, 51)?, 1);
    fs.fsync(id)?;
    let generation = fs.generation();
    let fs = Volume::mount(fs.into_device())?;
    assert_eq!(fs.inode(id)?.mtime, 51);
    assert_eq!(fs.inode(id)?.generation, generation);
    Ok(())
}

#[test]
fn holes_are_the_blocks_without_a_place() -> Result<()> {
    for seed in 0..40 {
        let mut rng = Rng(seed + 1);
        let mut fs = format_disk(Disk::default())?;
        let id = fs.file(ROOT, b"x", b"inline")?;
        assert_eq!(fs.next_hole(id, 0, 9)?, Some(0..9));
        assert_eq!(fs.next_hole(id, 3, 3)?, None);
        for _ in 0..12 {
            fs.write(
                id,
                rng.below(60) * BLOCK,
                &vec![1; (1 + rng.below(4)) * BLOCK],
            )?;
            fs.punch(id, rng.below(60) * BLOCK, rng.below(4) * BLOCK)?;
        }
        let (start, end) = (rng.below(30), 30 + rng.below(40));
        let mut found = Vec::new();
        let mut index = start;
        while let Some(hole) = fs.next_hole(id, index, end)? {
            assert!(!hole.is_empty() && hole.end <= end);
            index = hole.end;
            found.extend(hole);
        }
        let is_hole = |&index: &usize| {
            let place = fs.place(id, index).unwrap();
            matches!(place, Place::Hole(_) | Place::Inline(_))
        };
        let holes: Vec<usize> = (start..end).filter(is_hole).collect();
        assert_eq!(found, holes, "seed {seed}");
    }
    Ok(())
}
