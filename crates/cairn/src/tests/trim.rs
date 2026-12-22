//! Trims of a volume that is in use, on a device that wipes what it is told
//! to discard.
use super::{
    power::{step, volume, Op, Rng},
    space::REGION,
    *,
};

const ALL: u64 = u64::MAX;

/// Trims everything, with nothing in between.
fn trim(fs: &mut Volume<impl Device>, shortest: u64) -> Result<u64> {
    let mut trimming = fs.trim(0, ALL, shortest, 0)?.unwrap();
    while fs.start_discards(&mut trimming)? {
        fs.disk.finish_discards();
        fs.finish_discards(&mut trimming, true);
    }
    Ok(trimming.trimmed())
}

/// Random work while trims come and go. The disk checks each cut, and that
/// nobody reads or writes what it is discarding.
fn run(seed: u64, blocks: u32, ops: usize) -> Result<()> {
    let mut fs = volume(seed, blocks, false)?;
    let mut rng = Rng(seed);
    let mut trimming: Option<Trimming> = None;
    let mut trims = 0;
    let mut checkpoints = 0;
    for _ in 0..ops {
        if let Some(mut trim) = trimming.take_if(|_| rng.below(4) == 0) {
            fs.disk.finish_discards();
            fs.finish_discards(&mut trim, true);
            trims += u32::from(trim.trimmed() != 0);
        } else if trimming.is_none() && rng.below(3) == 0 {
            let shortest = rng.below(3 * BLOCK) as u64;
            // Every change has to wait for one that takes all free blocks.
            let start = match rng.below(3) {
                0 => 0,
                _ => u64::from(BASE) + rng.below(blocks as usize) as u64,
            };
            let mut trim = fs.trim(start * BLOCK as u64, ALL, shortest, 0)?.unwrap();
            if fs.start_discards(&mut trim)? {
                trimming = Some(trim);
            }
        }
        let name = b'a' + rng.below(4) as u8;
        let file = fs.disk.states.last().unwrap().data(name);
        let op = match (file, rng.below(100)) {
            (None, 0..70) => Op::Create(rng.data()),
            (Some(file), 0..35) => Op::Write(rng.below(file.len() + 1), rng.data()),
            (Some(_), 35..65) => Op::Remove,
            (_, 0..85) => Op::Sync,
            _ => Op::Checkpoint,
        };
        let generation = fs.checkpoint_generation;
        step(&mut fs, name, op)?;
        checkpoints += u32::from(fs.checkpoint_generation != generation && fs.space.is_holding());
    }
    assert!(trims > 5, "{trims}");
    assert!(checkpoints > 0);
    step(&mut fs, b'a', Op::Checkpoint)
}

#[test]
fn power_cuts_among_discards() -> Result<()> {
    run(4177, 600, 150)?;
    run(4178, 300, 150)
}

#[test]
#[ignore = "long power-cut sweep"]
fn power_cuts_among_discards_sweep() -> Result<()> {
    for seed in 1..=40 {
        run(seed * 5003 + 2, 280 + 20 * (seed as u32 % 16), 300)?;
    }
    Ok(())
}

/// What was free once the last checkpoint was durable is wiped, and nothing
/// else.
#[test]
fn removed_files_go_after_a_checkpoint() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    let kept = vec![3; 90 * BLOCK];
    let id = fs.file(ROOT, b"kept", &kept)?;
    let gone = fs.file(ROOT, b"gone", &[4; 100 * BLOCK])?;
    let block = block_of(&fs, gone, 0);
    fs.checkpoint()?;
    let free = fs.space.free();
    assert_eq!(trim(&mut fs, 0)?, u64::from(free) * BLOCK as u64);
    fs.remove(ROOT, b"gone")?;
    fs.fsync(ROOT)?;
    // Without the end of the log the file is still there.
    assert_eq!(trim(&mut fs, 0)?, 0);
    fs.checkpoint()?;
    assert!(trim(&mut fs, 0)? >= 100 * BLOCK as u64);
    assert!(fs.space.is_trimmed(block, 1));
    assert_eq!(trim(&mut fs, 0)?, 0);
    clean(&mut fs.disk);
    check(&mut mount(fs.disk)?, id, &kept);
    Ok(())
}

#[test]
fn ranges_and_lengths() -> Result<()> {
    let block = BLOCK as u64;
    let mut fs = format_disk(Disk {
        capacity: Some(BASE + 3 * REGION / 2),
        ..Disk::default()
    })?;
    let end = u64::from(fs.disk.blocks()) * block;
    for (start, len, shortest) in [
        (0, block - 1, 0),
        (end, block, 0),
        (0, ALL, u64::from(REGION + 1) * block),
    ] {
        let refused = fs.trim(start, len, shortest, 0);
        assert_eq!(refused.err(), Some(Error::Invalid));
    }
    // The superblocks and the log are never free.
    let log = u64::from(BASE) * block;
    assert!(fs.trim(0, log, 0, 0)?.is_none());
    assert!(fs.trim(0, ALL, 0, u64::from(REGION + 1) * block)?.is_none());

    let part = |fs: &mut Volume<Disk>, start, len, shortest, granularity| {
        let mut trimming = fs.trim(start, len, shortest, granularity)?.unwrap();
        while fs.start_discards(&mut trimming)? {
            fs.finish_discards(&mut trimming, true);
        }
        Ok(trimming.trimmed() / block)
    };
    let second = log + u64::from(REGION) * block;
    // A run counts with what it has past the range, up to its region's end.
    let half = u64::from(REGION / 2);
    assert_eq!(part(&mut fs, second + 7 * block, block, 0, 0)?, half - 7);
    assert_eq!(part(&mut fs, second, block, 0, 0)?, half);
    // Neither saw the whole region, so it is still worth a trim.
    let long = u64::from(REGION / 2 + 1) * block;
    assert_eq!(part(&mut fs, second, ALL, long, 0)?, 0);
    assert_eq!(part(&mut fs, second, ALL, 0, long)?, 0);
    assert_eq!(part(&mut fs, second, ALL, half * block, 0)?, half);
    assert_eq!(part(&mut fs, second, ALL, half * block, 0)?, 0);
    // Shorter runs than any trim looked for may be left.
    assert_eq!(part(&mut fs, second, ALL, 0, 0)?, half);
    assert_eq!(part(&mut fs, second, ALL, 0, 0)?, 0);
    let free = u64::from(fs.space.free());
    assert_eq!(part(&mut fs, 0, ALL, 0, 0)?, free - half);
    Ok(())
}

/// Free blocks in more runs than one step has.
#[test]
fn scattered_blocks_go_in_steps() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    let first = BASE + 1000;
    for i in 0..600 {
        fs.space.claim(first + 2 * i, 1)?;
    }
    let free = fs.space.free();
    let mut trimming = fs.trim(0, ALL, 0, 0)?.unwrap();
    let mut steps = 0;
    while fs.start_discards(&mut trimming)? {
        assert!(fs.space.held().len() <= 256);
        assert_eq!(fs.space.unused(), free);
        fs.finish_discards(&mut trimming, true);
        steps += 1;
    }
    assert_eq!(steps, 3);
    assert_eq!(trimming.trimmed(), u64::from(free) * BLOCK as u64);
    assert_eq!(fs.space.free(), free);
    assert_eq!(trim(&mut fs, 0)?, 0);
    Ok(())
}

/// How many files of `size` bytes fit, with all free blocks in a trim before
/// each if `trims`.
fn fill(blocks: u32, size: usize, trims: bool) -> Result<(usize, usize)> {
    let mut fs = volume(1, blocks, false)?;
    fs.disk.unchecked = true;
    let mut waits = 0;
    let mut count = 0;
    loop {
        let mut trimming = fs.trim(0, ALL, 0, 0)?.unwrap();
        let usage = fs.usage();
        if trims {
            assert!(fs.start_discards(&mut trimming)?);
            assert_eq!(fs.usage(), usage);
        }
        let made = fs.file(ROOT, format!("{count}").as_bytes(), &vec![9; size]);
        waits += usize::from(trims && !fs.space.is_holding());
        // The next trim has to have every block again, so this one failed.
        fs.disk.finish_discards();
        fs.finish_discards(&mut trimming, false);
        match made {
            Ok(_) => count += 1,
            Err(Error::Full) => break,
            Err(err) => return Err(err),
        }
    }
    // What a full volume has goes, with a trim under way too.
    for i in 0..count {
        let mut trimming = fs.trim(0, ALL, 0, 0)?.unwrap();
        if trims {
            fs.start_discards(&mut trimming)?;
        }
        fs.remove(ROOT, format!("{i}").as_bytes())?;
        fs.checkpoint()?;
        fs.disk.finish_discards();
        fs.finish_discards(&mut trimming, false);
    }
    clean(&mut fs.into_device());
    Ok((count, waits))
}

/// Who writes to a volume of which a trim has every free block waits for the
/// device and gets them: as much fits as without the trim.
#[test]
fn a_trim_leaves_no_writer_without_room() -> Result<()> {
    for (blocks, size) in [(300, 20 * 1024), (300, 130 * 1024), (700, 200 * 1024)] {
        let (count, _) = fill(blocks, size, false)?;
        let (same, waits) = fill(blocks, size, true)?;
        assert!(count > 2);
        assert_eq!(count, same);
        assert!(waits >= count);
    }
    Ok(())
}

/// Changes and checkpoints that find enough room do not wait for a trim, and
/// the new root has as free what the trim has.
#[test]
fn checkpoints_go_on_during_a_trim() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    let free = fs.space.free();
    let start = u64::from(BASE + 16384) * BLOCK as u64;
    let mut trimming = fs.trim(start, ALL, 0, 0)?.unwrap();
    assert!(fs.start_discards(&mut trimming)?);
    assert_eq!((fs.space.free(), fs.space.unused()), (free - 16384, free));
    let id = fs.file(ROOT, b"file", &[1; 70 * BLOCK])?;
    fs.checkpoint()?;
    assert!(fs.space.is_holding());
    clean(&mut fs.disk);
    fs.finish_discards(&mut trimming, true);
    assert_eq!(trimming.trimmed(), 16384 * BLOCK as u64);
    check(&mut mount(fs.disk)?, id, &[1; 70 * BLOCK]);
    Ok(())
}

/// A checkpoint takes back what its nodes need.
#[test]
fn a_checkpoint_needs_blocks_of_a_trim() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    let id = fs.file(ROOT, b"file", b"inline")?;
    let mut trimming = fs.trim(0, ALL, 0, 0)?.unwrap();
    assert!(fs.start_discards(&mut trimming)?);
    assert_eq!(fs.space.free(), 0);
    fs.checkpoint()?;
    fs.finish_discards(&mut trimming, true);
    clean(&mut fs.disk);
    check(&mut mount(fs.disk)?, id, b"inline");
    Ok(())
}

/// Who only lacks the blocks of a trim takes no checkpoint for them.
#[test]
fn a_writer_takes_blocks_back_without_a_checkpoint() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    let generation = fs.checkpoint_generation;
    let mut trimming = fs.trim(0, ALL, 0, 0)?.unwrap();
    assert!(fs.start_discards(&mut trimming)?);
    fs.file(ROOT, b"file", &[1; 70 * BLOCK])?;
    assert!(!fs.space.is_holding());
    assert_eq!(fs.checkpoint_generation, generation);
    fs.finish_discards(&mut trimming, true);
    fs.checkpoint()?;
    clean(&mut fs.disk);
    Ok(())
}

/// The blocks of a discard that failed are free again and the next trim
/// takes them.
#[test]
fn failed_discards_give_their_blocks_back() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    let free = fs.space.free();
    let bytes = u64::from(free) * BLOCK as u64;
    let mut trimming = fs.trim(0, ALL, 0, 0)?.unwrap();
    fs.disk.fail_discard = true;
    assert_eq!(fs.start_discards(&mut trimming), Err(Error::Io));
    assert_eq!((fs.space.free(), fs.space.is_holding()), (free, false));
    // It started and went wrong later.
    let mut trimming = fs.trim(0, ALL, 0, 0)?.unwrap();
    assert!(fs.start_discards(&mut trimming)?);
    assert_eq!(fs.space.free(), 0);
    let mut other = fs.trim(0, ALL, 0, 0)?.unwrap();
    assert_eq!(fs.start_discards(&mut other), Err(Error::Invalid));
    fs.finish_discards(&mut trimming, false);
    assert_eq!((fs.space.free(), trimming.trimmed()), (free, 0));
    assert_eq!(trim(&mut fs, 0)?, bytes);
    let id = fs.file(ROOT, b"file", &[1; 70 * BLOCK])?;
    fs.checkpoint()?;
    check(&mut mount(fs.disk)?, id, &[1; 70 * BLOCK]);
    Ok(())
}

/// A region that a checkpoint sets blocks free in during its trim is worth
/// another.
#[test]
fn blocks_freed_during_a_trim_are_left_for_the_next() -> Result<()> {
    let mut fs = format_disk(Disk::default())?;
    fs.file(ROOT, b"gone", &[4; 100 * BLOCK])?;
    fs.checkpoint()?;
    let mut trimming = fs.trim(0, ALL, 0, 0)?.unwrap();
    assert!(fs.start_discards(&mut trimming)?);
    fs.remove(ROOT, b"gone")?;
    fs.checkpoint()?;
    fs.finish_discards(&mut trimming, true);
    assert!(trim(&mut fs, 0)? >= 100 * BLOCK as u64);
    assert_eq!(trim(&mut fs, 0)?, 0);
    clean(&mut fs.disk);
    Ok(())
}
