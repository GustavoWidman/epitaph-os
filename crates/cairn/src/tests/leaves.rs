//! Leaves that are not in memory.

use super::*;

/// A volume with 2,000 small files in one directory, mounted anew, and their
/// numbers.
fn many_files() -> Result<(Volume<Disk>, Vec<u64>)> {
    let mut fs = format_disk(Disk::default())?;
    let files = (0..2000)
        .map(|i| fs.file(ROOT, format!("{i}").as_bytes(), &[i as u8; 700]))
        .collect::<Result<Vec<_>>>()?;
    fs.checkpoint()?;
    clean(&mut fs.disk);
    Ok((Volume::mount(fs.disk)?, files))
}

fn drop_all(fs: &mut Volume<Disk>) {
    fs.tree.drop_some(0);
}

#[test]
fn a_mount_reads_no_leaves() -> Result<()> {
    let (mut fs, files) = many_files()?;
    let leaves = fs.tree.wanted(&ALL, 0).len();
    assert_eq!(leaves, tree::READ, "all that one round can ask for");
    // Who has the volume shared learns what to read, and that is one leaf.
    let Err(Error::Absent(absent)) = fs.inode(files[1000]) else {
        panic!("the leaf is there");
    };
    let reads = fs.disk.reads;
    fs.fetch(&absent)?;
    assert_eq!(fs.disk.reads, reads + 1);
    assert_eq!(fs.inode(files[1000])?.size, 700);
    assert!(matches!(fs.inode(files[0]), Err(Error::Absent(_))));
    Ok(())
}

/// Every leaf goes before each change, and the tree is as it would be with all
/// of them there.
#[test]
fn changes_find_their_leaves() -> Result<()> {
    let (mut fs, files) = many_files()?;
    for (i, &id) in files.iter().enumerate().step_by(7) {
        let name = format!("{i}");
        drop_all(&mut fs);
        match i % 5 {
            0 => fs.remove(ROOT, name.as_bytes())?,
            1 => fs.write(id, 5000, &[1; 9000])?,
            2 => fs.rename(ROOT, name.as_bytes(), ROOT, b"moved", 0)?,
            3 => fs.truncate(id, 1)?,
            _ => fs.link(id, ROOT, format!("{i}-too").as_bytes())?,
        }
        if i % 91 == 0 {
            fs.checkpoint()?;
        }
    }
    fs.checkpoint()?;
    clean(&mut fs.disk);
    let names = list(&whole(fs.disk)?, ROOT)?.len();
    let count = |rest: usize| (0..2000).step_by(7).filter(|i| i % 5 == rest).count();
    assert_eq!(names, 2000 - count(0) + count(4) - (count(2) - 1));
    Ok(())
}

/// One record may take all items of a leaf away and have new ones for its
/// keys, while the leaf before it is not in memory.
#[test]
fn a_leaf_that_loses_all_items_gets_new_ones() -> Result<()> {
    let (mut fs, files) = many_files()?;
    drop_all(&mut fs);
    let key = Key(files[1000], INODE, 0);
    let Err(Error::Absent(absent)) = fs.tree.need(key, key) else {
        panic!("the leaf is there");
    };
    fs.fetch(&absent)?;
    let items: Vec<(Key, Vec<u8>)> = fs
        .tree
        .range(Key::default(), Key(u64::MAX, u8::MAX, u64::MAX))
        .flatten()
        .map(|(key, value)| (key, value.to_vec()))
        .collect();
    assert!((10..1000).contains(&items.len()), "one leaf is there");
    let first = items[0].0;
    let mut changes = Changes::new();
    changes.extend(items.iter().map(|(key, _)| (*key, None)));
    changes.extend(items.iter().map(|(key, value)| (*key, Some(value.clone()))));
    fs.reserve(Needs {
        range: Some((first, items[items.len() - 1].0)),
        ..Needs::IN_PLACE
    })?;
    fs.record(changes)?;
    for (key, value) in &items {
        assert_eq!(fs.tree.get(*key)?, Some(&value[..]));
    }
    // The leaf before it was not needed.
    assert!(matches!(
        fs.tree.floor(Key(first.0 - 1, INODE, 0)),
        Err(Error::Absent(_))
    ));
    fs.checkpoint()?;
    clean(&mut fs.disk);
    assert_eq!(list(&whole(fs.disk)?, ROOT)?.len(), 2000);
    Ok(())
}

/// A leaf that is not there may be full or not, so nobody finds room for
/// items in it before it is read.
#[test]
fn room_is_known_with_the_leaves_only() -> Result<()> {
    let (mut fs, files) = many_files()?;
    let needs = || Needs {
        range: Some((Key(files[1000], INODE, 0), Key(files[1000], INODE, 0))),
        ..Needs::IN_PLACE
    };
    drop_all(&mut fs);
    let Err(Error::Absent(absent)) = fs.reserve(needs()) else {
        panic!("room for items in a leaf that is not there");
    };
    fs.fetch(&absent)?;
    fs.reserve(needs())
}

/// Those that nobody used go first. One that changed stays until a checkpoint
/// has it, and nothing is lost with those that go.
#[test]
fn clean_leaves_go_in_turn() -> Result<()> {
    let (mut fs, files) = many_files()?;
    fs.load_all()?;
    fs.write(files[300], 0, &[9; 10])?;
    let (whole, one) = (fs.memory(), tree::NODE);
    assert_eq!(whole - fs.clean(), fs.held() - fs.pending.items.len());
    // After a turn in which all are used, the hand takes the first.
    assert!((one..2 * one).contains(&fs.drop_clean(1)));
    // This one is used again each time.
    let mut left = fs.clean();
    while left > 2 * one {
        assert_eq!(fs.inode(files[1000])?.size, 700);
        assert!(fs.drop_clean(one) >= one);
        assert!(fs.clean() < left);
        left = fs.clean();
    }
    assert_eq!(fs.inode(files[1000])?.size, 700);
    assert!(matches!(fs.inode(files[1500]), Err(Error::Absent(_))));

    fs.drop_clean(usize::MAX);
    assert_eq!(fs.clean(), 0);
    // Whoever asks for more does not look at the whole index for it.
    let visited = fs.tree.visited;
    assert_eq!(fs.drop_clean(usize::MAX), 0);
    assert_eq!(fs.tree.visited, visited);
    assert!(fs.tree.counts());
    assert!((one..3 * one).contains(&fs.memory()), "{}", fs.memory());
    assert_eq!(fs.inode(files[300])?.size, 700);
    fs.checkpoint()?;
    assert!(fs.tree.counts());
    fs.drop_clean(usize::MAX);
    assert_eq!(fs.memory(), 0);
    for (i, &id) in files.iter().enumerate() {
        let mut data = vec![0; 700];
        let read = fs.read(id, 0, &mut data)?;
        let start = if i == 300 { 9 } else { i as u8 };
        assert_eq!((read, data[0], data[699]), (700, start, i as u8));
    }
    Ok(())
}

/// Leaves can be read while others change the volume, one after the other
/// ahead of who needs them. One that was written anew meanwhile stays out.
#[test]
fn leaves_come_from_outside() -> Result<()> {
    let (mut fs, files) = many_files()?;
    drop_all(&mut fs);
    let (early, late) = (files[500], files[1500]);
    let absent = |fs: &Volume<Disk>, id: u64| match fs.inode(id) {
        Err(Error::Absent(absent)) => absent,
        _ => panic!("the leaf is there"),
    };
    let read = |fs: &mut Volume<Disk>, wanted: &Wanted| {
        let mut node = vec![0; Wanted::BYTES];
        fs.disk.read(wanted.block(), &mut node).unwrap();
        node
    };

    let asked = absent(&fs, early);
    assert_eq!(fs.wanted(&asked, 0).len(), 1);
    let wanted = fs.wanted(&asked, 8);
    assert_eq!(wanted.len(), 8);
    assert!(wanted.windows(2).all(|pair| pair[1].is_behind(&pair[0])));
    for wanted in &wanted {
        let node = read(&mut fs, wanted);
        assert!(fs.wants(wanted));
        fs.put(wanted.check(&node)?);
        assert!(!fs.wants(wanted));
    }
    assert_eq!(fs.inode(early)?.size, 700);
    assert_eq!(fs.wanted(&asked, 8).len(), 0);
    // It ends before the first leaf that is there.
    let before = absent(&fs, files[450]);
    assert!((1..8).contains(&fs.wanted(&before, 8).len()));

    let asked = absent(&fs, late);
    let wanted = fs.wanted(&asked, 0).remove(0);
    let old = wanted.check(&read(&mut fs, &wanted))?;
    fs.truncate(late, 1)?;
    fs.checkpoint()?;
    drop_all(&mut fs);
    assert!(!fs.wants(&wanted), "the leaf has another place");
    fs.put(old);
    assert_eq!(absent(&fs, late).low, asked.low);
    assert_eq!(fs.look(|fs| fs.inode(late))?.size, 1);

    // Whatever is where the leaf was is not taken for it.
    drop_all(&mut fs);
    let wanted = fs.wanted(&absent(&fs, early), 0).remove(0);
    let mut node = read(&mut fs, &wanted);
    node[Wanted::BYTES - 1] ^= 1;
    assert_eq!(wanted.check(&node).err(), Some(Error::Corrupt));
    Ok(())
}

/// What needs a leaf that cannot be read fails and changes nothing, and
/// everything else goes on.
#[test]
fn a_leaf_that_cannot_be_read_harms_nothing_else() -> Result<()> {
    for is_damaged in [false, true] {
        let (mut fs, files) = many_files()?;
        let bad = fs.tree.place_of(Key(files[1000], INODE, 0));
        let expected = match is_damaged {
            false => {
                fs.disk.unreadable = Some(bad);
                Error::Io
            }
            true => {
                let sector = first_sector(bad) + 3;
                fs.disk.sectors.get_mut(&sector).unwrap()[9] ^= 1;
                Error::Corrupt
            }
        };
        let is_bad = |fs: &Volume<Disk>, id: u64| fs.tree.place_of(Key(id, INODE, 0)) == bad;
        let mut lost = 0;
        for &id in &files {
            // Also those that another one was read together with.
            drop_all(&mut fs);
            let result = fs.look(|fs| fs.inode(id));
            match is_bad(&fs, id) {
                true => {
                    lost += 1;
                    assert_eq!(
                        result,
                        Err(match is_damaged {
                            false => Error::Io,
                            true => Error::Corrupt,
                        })
                    );
                }
                false => assert_eq!(result?.size, 700),
            }
        }
        assert!((1..100).contains(&lost), "{lost}");
        let generation = fs.generation();
        assert_eq!(fs.write(files[1000], 0, b"x"), Err(expected));
        assert!(!fs.has_failed());
        assert_eq!(fs.generation(), generation);
        // Its neighbour changes, and a checkpoint goes well without it.
        let other = files.iter().find(|&&id| !is_bad(&fs, id)).copied();
        let other = other.unwrap();
        fs.write(other, 0, b"new")?;
        fs.checkpoint()?;
        drop_all(&mut fs);
        let mut data = [0; 3];
        fs.read(other, 0, &mut data)?;
        assert_eq!(&data, b"new");
    }
    Ok(())
}
