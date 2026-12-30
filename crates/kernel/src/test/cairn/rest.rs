//! Volumes at rest before another kernel takes the machine, and going on with
//! a copy of their disks, as that one does with the disks themselves.

use alloc::string::ToString;

use handover::parts::{CairnVolume, DiskFilesystem};
use vfs::{flags::DIRSYNC, Dev};

use super::*;
use crate::{
    block::{
        self,
        known::{recognize, Candidate, KnownDisk},
    },
    fs::{cairn::resume, rest},
    test::storage::rest::{begin, holds, lower, on_a_loop, Stack},
    time::skip,
};

/// What a kernel leaves of its only filesystem.
struct Left {
    part: DiskFilesystem,
    volume: CairnVolume,
    disk: Sectors,
}

/// Brings the volume on `disk` to rest, and has it go on.
fn leave(disk: &Fragile) -> Result<Left, &'static str> {
    let mut at_rest = begin()?;
    let mut parts = at_rest.take_parts();
    let (part, volume) = (parts.filesystems.pop(), parts.volumes.pop());
    check(
        parts.filesystems.is_empty() && parts.volumes.is_empty(),
        "there are more filesystems than one",
    )?;
    let sectors = disk.written.lock().clone();
    check(
        sectors == *disk.durable.lock(),
        "a disk at rest has something in its cache",
    )?;
    Ok(Left {
        part: part.ok_or("no filesystem is in the record")?,
        volume: volume.ok_or("no volume is in the record")?,
        disk: sectors,
    })
}

type Arrived = (resume::Resumed, Arc<BlockDevice>, Arc<Fragile>);

/// Goes on with `left` as the next kernel, which writes nothing for that.
fn arrive(left: &Left) -> Result<Arrived, &'static str> {
    let (device, disk) = device_of(left.disk.clone(), true);
    let resumed = resume::one(device.clone(), &left.part, &left.volume);
    let resumed = resumed.map_err(|_| "a volume at rest does not go on")?;
    check(
        disk.changes.load(Ordering::Relaxed) == 0,
        "going on wrote to the disk",
    )?;
    Ok((resumed, device, disk))
}

fn nameless(root: &Arc<dyn Inode>, linkable: bool) -> Result<Arc<dyn Inode>, &'static str> {
    let file = root.unnamed(new_node(NodeKind::Regular), linkable);
    file.map_err(|_| "making a file without a name failed")
}

fn fill(file: &Arc<dyn Inode>, data: &[u8]) -> TestResult {
    let written = file.write_at(WriteAt::Offset(0), data);
    written.map(drop).map_err(|_| "writing a file failed")
}

fn found(root: &Arc<dyn Inode>, name: &[u8], data: &[u8]) -> TestResult {
    let file = root.lookup(name).map_err(|_| "a file is gone")?;
    holds(&file, data)
}

/// How many files without a name `disk` has.
fn nameless_on(disk: &Fragile) -> Result<usize, &'static str> {
    let mut volume = open(disk.durable.lock().clone())?;
    let files = volume.look(|volume| volume.without_names());
    files.map(|files| files.len()).map_err(|_| "no list")
}

/// Files that are open and have no name keep their data under the next kernel
/// and take more. One from `O_TMPFILE` still gets its name, the others get none,
/// and all of them are freed once nobody uses them.
pub(super) fn with_open_files() -> TestResult {
    let data = [
        pattern(2, 90 * PAGE_SIZE + 9),
        pattern(3, 5 * PAGE_SIZE),
        pattern(4, 70),
    ];
    let named = pattern(1, 11 * PAGE_SIZE + 3);
    let (left, inodes) = {
        let (fs, disk) = mount(empty()?)?;
        let root = fs.root();
        file(&root, b"named", &named)?;
        let deleted = file(&root, b"deleted", &data[0])?;
        root.unlink(b"deleted").map_err(|_| "unlink failed")?;
        let files = [deleted, nameless(&root, true)?, nameless(&root, false)?];
        fill(&files[1], &data[1])?;
        fill(&files[2], &data[2])?;
        let left = leave(&disk)?;
        let inodes = files.each_ref().map(|file| file.metadata().ino);
        drop(files);
        fs.unmounted();
        (left, inodes)
    };
    check(
        left.volume.unnamed.len() == 3,
        "a file is not in the record",
    )?;

    let (mut resumed, device, disk) = arrive(&left)?;
    let root = resumed.filesystem().root();
    let unnamed = resumed.take_unnamed();
    let find = |ino| {
        let found = unnamed.iter().find(|file| file.metadata().ino == ino);
        found.cloned().ok_or("a file is missing")
    };
    let files = [find(inodes[0])?, find(inodes[1])?, find(inodes[2])?];
    drop(unnamed);
    let have_all = || {
        let mut all = files.iter().zip(&data);
        all.try_for_each(|(file, data)| holds(file, data))
    };
    have_all()?;
    // The first commit frees what nobody holds.
    file(&root, b"later", b"x")?;
    let synced = resumed.filesystem().sync();
    synced.map_err(|_| "a sync failed")?;
    have_all()?;
    let more = pattern(5, 9 * PAGE_SIZE);
    resize(&files[0], 0)?;
    fill(&files[0], &more)?;
    holds(&files[0], &more)?;
    for file in [&files[0], &files[2]] {
        check(
            root.link(b"back", file) == Err(Errno::ENOENT),
            "a deleted file got a name",
        )?;
    }
    let linked = root.link(b"linked", &files[1]);
    linked.map_err(|_| "a file from O_TMPFILE got no name")?;

    // Whoever mounts the disk gets this volume.
    let again = cairnfs::mount(device, b"other".to_vec(), false);
    let again = again.map_err(|_| "a disk in use does not mount")?;
    let same = again.root().lookup(b"later");
    let same = same.map_err(|_| "a mount found another volume")?;
    fill(&same, b"y")?;
    found(&root, b"later", b"y")?;
    again.unmounted();
    drop((again, same, files, root, resumed));

    check(nameless_on(&disk)? == 0, "a file that is closed was kept")?;
    let mut volume = open(disk.durable.lock().clone())?;
    check(
        contents(&mut volume, &[b"named"])? == named
            && contents(&mut volume, &[b"linked"])? == data[1],
        "the disk differs after the next kernel",
    )
}

/// A directory that is removed while somebody has it open stays that one under
/// the next kernel, takes nothing in, and is freed with its last user.
pub(super) fn with_a_removed_directory() -> TestResult {
    let (left, number) = {
        let (fs, disk) = mount(empty()?)?;
        let root = fs.root();
        let made = root.create(b"gone", new_node(NodeKind::Directory));
        let gone = made.map_err(|_| "mkdir failed")?;
        root.rmdir(b"gone").map_err(|_| "rmdir failed")?;
        let left = leave(&disk)?;
        let number = gone.metadata().ino;
        drop(gone);
        fs.unmounted();
        (left, number)
    };
    let (mut resumed, _device, disk) = arrive(&left)?;
    let fs = resumed.filesystem().clone();
    let gone = resumed.inode(number).ok_or("the directory is missing")?;
    drop(resumed.take_unnamed());
    check(
        gone.metadata().nlink == 0 && gone.metadata().is_dir(),
        "it is not a directory without a name",
    )?;
    let new = gone.create(b"new", new_node(NodeKind::Regular));
    check(
        new.err() == Some(Errno::ENOENT),
        "a removed directory takes a name",
    )?;
    file(&fs.root(), b"later", b"x")?;
    fs.sync().map_err(|_| "a sync failed")?;
    check(
        gone.lookup(b"new").is_err(),
        "a name in a removed directory",
    )?;
    drop((gone, resumed));
    fs.unmounted();
    check(
        nameless_on(&disk)? == 0,
        "a directory that is closed was kept",
    )
}

/// `dirsync`, the source and being read-only stay.
pub(super) fn as_it_was_mounted() -> TestResult {
    let (fs, disk) = mount(empty()?)?;
    let synchrony = fs.synchrony().ok_or("no synchrony")?;
    synchrony.mounted(DIRSYNC);
    let left = leave(&disk)?;
    fs.unmounted();
    let (resumed, _, disk) = arrive(&left)?;
    let next = resumed.filesystem();
    check(next.source() == Some(b"ram".to_vec()), "another source")?;
    let synchrony = next.synchrony().ok_or("no synchrony")?;
    check(synchrony.get() == DIRSYNC, "dirsync is gone")?;
    let again = leave(&disk)?;
    check(
        (&again.part, &again.volume) == (&left.part, &left.volume),
        "another record of the same",
    )?;
    drop(resumed);

    let (fs, disk) = mount(empty()?)?;
    fs.remount(true).map_err(|_| "a remount failed")?;
    let left = leave(&disk)?;
    fs.unmounted();
    let (resumed, ..) = arrive(&left)?;
    let next = resumed.filesystem();
    let new = next.root().create(b"new", new_node(NodeKind::Regular));
    check(
        new.err() == Some(Errno::EROFS),
        "a volume to read takes changes",
    )?;
    next.remount(false).map_err(|_| "a remount failed")?;
    file(&next.root(), b"new", b"z").map(drop)
}

/// One kernel after another, each of which adds an open file without a name,
/// closes an older one and leaves a file that nobody synced.
pub(super) fn ten_times_in_a_row() -> TestResult {
    const KERNELS: u32 = 10;
    let name = |kernel: u32| format!("kernel-{kernel}").into_bytes();
    let data = |kernel: u32| pattern(kernel, 3 * PAGE_SIZE + kernel as usize);
    let mut left = {
        let (fs, disk) = mount(empty()?)?;
        let left = leave(&disk)?;
        fs.unmounted();
        left
    };
    // The inode of each open file, and which kernel made it.
    let mut open: Vec<(u64, u32)> = Vec::new();
    for kernel in 0..KERNELS {
        let (mut resumed, _, disk) = arrive(&left)?;
        let root = resumed.filesystem().root();
        let mut files = resumed.take_unnamed();
        check(files.len() == open.len(), "not the files that were open")?;
        for file in &files {
            let ino = file.metadata().ino;
            let made = open.iter().find(|(it, _)| *it == ino);
            holds(file, &data(made.ok_or("a file has another number")?.1))?;
        }
        for before in 0..kernel {
            found(&root, &name(before), &data(before))?;
        }
        file(&root, &name(kernel), &data(kernel))?;
        let new = nameless(&root, true)?;
        fill(&new, &data(kernel))?;
        open.push((new.metadata().ino, kernel));
        files.push(new);
        if open.len() > 3 {
            let (closed, _) = open.remove(0);
            files.retain(|file| file.metadata().ino != closed);
            // One that nobody has open is left too, unless it is gone by then.
            let synced = resumed.filesystem().sync();
            synced.map_err(|_| "a sync failed")?;
        }
        left = leave(&disk)?;
        check(
            left.volume.unnamed.len() == open.len(),
            "not the files that are open are in the record",
        )?;
        drop((files, root, resumed));
    }
    // The machine loses power instead of going on.
    let (fs, disk) = mount(left.disk)?;
    for kernel in 0..KERNELS {
        found(&fs.root(), &name(kernel), &data(kernel))?;
    }
    fs.unmounted();
    check(
        nameless_on(&disk)? == 0,
        "a file that nobody has open was kept",
    )
}

/// Nothing goes to a disk at rest, however long that lasts and although a file
/// without a name is closed meanwhile. The volume goes on after it.
pub(super) fn nothing_changes_at_rest() -> TestResult {
    let _skips = skip::idle_time();
    let (fs, disk) = mount(empty()?)?;
    let root = fs.root();
    let data = pattern(1, 30 * PAGE_SIZE + 1);
    file(&root, b"new", &data)?;
    let doomed = nameless(&root, true)?;
    fill(&doomed, &data)?;
    let at_rest = begin()?;
    disk.changes.store(0, Ordering::Relaxed);
    let mut volume = open(disk.durable.lock().clone())?;
    check(
        volume.is_saved() && contents(&mut volume, &[b"new"])? == data,
        "a disk at rest lacks something",
    )?;
    holds(&doomed, &data)?;
    drop(doomed);
    // The flusher commits every 5 s, and has a checkpoint every 30.
    sched::sleep(Duration::from_secs(70));
    let changes = disk.changes.load(Ordering::Relaxed);
    drop(at_rest);
    check(changes == 0, "a disk at rest was used")?;

    file(&root, b"later", &data)?;
    sched::sleep(Duration::from_secs(12));
    check(nameless_on(&disk)? == 0, "the flusher does not go on")?;
    let mut volume = open(disk.durable.lock().clone())?;
    check(
        contents(&mut volume, &[b"later"])? == data,
        "nobody writes files after a rest",
    )?;
    fs.unmounted();
    Ok(())
}

/// A disk that is not as it was left, or a file that is another one, is not gone
/// on with, and stays as it is.
pub(super) fn no_other_volume() -> TestResult {
    let left = {
        let (fs, disk) = mount(empty()?)?;
        let file = nameless(&fs.root(), true)?;
        let left = leave(&disk)?;
        drop(file);
        fs.unmounted();
        left
    };
    type Change = fn(&mut DiskFilesystem, &mut CairnVolume);
    let changes: [(Change, &str); 6] = [
        (|part, _| part.len += 512, "bytes, not"),
        (|part, _| part.superblock ^= 1, "not as it was left"),
        (|_, volume| volume.generation += 1, "not as it was left"),
        (|_, volume| volume.unnamed[0].inode += 1, "is not the file"),
        (|_, volume| volume.unnamed[0].inode = 1, "is not the file"),
        (|part, _| part.options.0.push(b'x'), "options are not known"),
    ];
    let refused = |device, part: &_, volume: &_| {
        let resumed = resume::one(device, part, volume);
        resumed.err().ok_or("another volume was gone on with")
    };
    for (change, why) in changes {
        let (mut part, mut volume) = (left.part.clone(), left.volume.clone());
        change(&mut part, &mut volume);
        let (device, disk) = device_of(left.disk.clone(), true);
        let error = refused(device, &part, &volume)?;
        check(error.contains(why), "another reason than expected")?;
        check(disk.changes.load(Ordering::Relaxed) == 0, "a refusal wrote")?;
    }
    let (resumed, device, _) = arrive(&left)?;
    refused(device, &left.part, &left.volume)?;
    drop(resumed);

    // Somebody else had it mounted, and only the log tells.
    let used = {
        let (fs, disk) = mount(left.disk.clone())?;
        let synced = file(&fs.root(), b"new", b"x")?.fsync(false);
        synced.map_err(|_| "an fsync failed")?;
        let used = disk.durable.lock().clone();
        fs.unmounted();
        used
    };
    let (device, _) = device_of(used.clone(), true);
    let error = refused(device, &left.part, &left.volume)?;
    check(error.contains("not as it was left"), "a used disk is fine")?;

    // Of two copies it is the one that nobody used, whatever its name.
    let mut volume = left.volume.clone();
    let mut part = left.part.clone();
    let number = Dev::new(65, 0);
    part.disk.0 = b"sdq".to_vec();
    part.number = 1;
    volume.filesystem = 1;
    (part.disk_device, part.device) = (number.encode(), number.encode());
    let known = KnownDisk::all_of(&[part], &[volume], &[], &[]);
    let mut known = known.map_err(|_| "the record names no disk")?;
    let candidate = |(name, disk): (&str, Sectors)| {
        let (device, _) = device_of(disk, true);
        Candidate::new(&device.disk, name.to_string())
    };
    let disks = [("sdq", used), ("sda", left.disk.clone())];
    let mut candidates: Vec<_> = disks.into_iter().map(candidate).collect();
    let given = recognize(&mut known, &mut candidates);
    let given = given.map_err(|_| "nobody can tell the disks apart")?;
    check(
        given[0].is_none() && given[1].as_ref().is_some_and(|disk| disk.name() == "sdq"),
        "a disk that somebody used was taken for the one at rest",
    )
}

/// What the next kernel could not go on with is told, and a rest fails.
pub(super) fn what_stands_in_the_way() -> TestResult {
    let is_told = |why: &str| {
        let lines = rest::in_the_way();
        check(
            lines.len() == 1 && lines[0].contains(why),
            "the log does not say what is in the way",
        )?;
        check(rest::begin().is_err(), "a volume came to rest with that")
    };
    let (fs, _) = mount(empty()?)?;
    fs.shut_down(LastWrites::Nothing)
        .map_err(|_| "shutting down failed")?;
    is_told("ram: is shut down")?;
    fs.unmounted();

    let (fs, disk) = mount(empty()?)?;
    file(&fs.root(), b"new", b"x")?;
    disk.fails_writes.store(true, Ordering::Relaxed);
    check(rest::begin().is_err(), "a disk that fails is at rest")?;
    is_told("ram: failed, and takes no changes")?;
    fs.unmounted();

    let (fs, disk) = mount(empty()?)?;
    let directory = fs.root().create(b"many", new_node(NodeKind::Directory));
    let directory = directory.map_err(|_| "no directory")?;
    let lossy = file(&directory, b"lossy", b"x")?;
    let errors = lossy.lost().ok_or("a file cannot lose data")?;
    let told = lossy.told();
    errors.record(Errno::EIO);
    is_told("ram: many/lossy lost data")?;
    check(
        lossy.fsync_told(false, &told) == Err(Errno::EIO),
        "fsync does not tell of lost data",
    )?;
    check(rest::in_the_way().is_empty(), "what was told is in the way")?;
    file(&fs.root(), b"new", b"x")?;
    let synced = fs.root().lookup(b"new").and_then(|new| new.fsync(false));
    synced.map_err(|_| "an fsync failed")?;
    let crashed = disk.durable.lock().clone();
    fs.unmounted();

    let (device, _) = device_of(crashed, true);
    let fs = cairnfs::mount(device, b"ram".to_vec(), true);
    let fs = fs.map_err(|_| "a volume does not mount after a crash")?;
    is_told("ram: is read-only, with changes in its log")?;
    fs.remount(false).map_err(|_| "a remount failed")?;
    drop(begin()?);
    fs.unmounted();
    Ok(())
}

/// Without memory for its checkpoint a volume does not come to rest, and is as
/// good as before.
pub(super) fn without_memory() -> TestResult {
    let (fs, disk) = mount(empty()?)?;
    let data = pattern(3, 20 * PAGE_SIZE);
    file(&fs.root(), b"first", &data)?;
    {
        let _lacks_memory = NoCheckpoints::begin();
        check(
            rest::begin().err() == Some(Errno::ENOMEM),
            "a rest did without memory",
        )?;
    }
    check(
        rest::in_the_way().is_empty(),
        "the volume did not survive a rest that failed",
    )?;
    file(&fs.root(), b"second", &data)?;
    let left = leave(&disk)?;
    fs.unmounted();
    let (resumed, ..) = arrive(&left)?;
    let root = resumed.filesystem().root();
    found(&root, b"first", &data)?;
    found(&root, b"second", &data)
}

/// A disk that does not answer ends the rest in time. The volume goes on once it
/// answers.
pub(super) fn with_a_disk_that_is_silent() -> TestResult {
    let _skips = skip::idle_time();
    let (fs, disk) = mount(empty()?)?;
    let data = pattern(3, 20 * PAGE_SIZE);
    file(&fs.root(), b"first", &data)?;
    disk.holds_flushes.store(true, Ordering::Relaxed);
    let result = rest::begin();
    disk.holds_flushes.store(false, Ordering::Relaxed);
    let is_silent = !disk.held.lock().is_empty();
    check(result.err() == Some(Errno::EIO), "a silent disk is at rest")?;
    check(is_silent, "the disk was not asked")?;
    let ends = waits_for(|| {
        disk.release();
        fs.sync() == Ok(())
    });
    check(ends, "the volume did not go on")?;
    let left = leave(&disk)?;
    fs.unmounted();
    let (resumed, ..) = arrive(&left)?;
    found(&resumed.filesystem().root(), b"first", &data)
}

/// A volume on a loop disk comes to rest before the ext4 filesystem below it,
/// and one that has the file of such a disk after the one above.
pub(super) fn on_and_below_a_loop_disk() -> TestResult {
    let data = pattern(6, 12 * PAGE_SIZE + 5);
    let rests = |upper: &Arc<dyn Inode>, lower: &Arc<dyn Inode>, volume: usize| {
        for name in [b"first", b"later"] {
            file(upper, name, &data)?;
            file(lower, name, &data)?;
            let parts = begin()?.take_parts();
            check(
                parts.filesystems.len() == 2
                    && parts.volumes.len() == 1
                    && parts.volumes[0].filesystem == volume as u32 + 1,
                "not both came to rest, each after what is on it",
            )?;
        }
        Ok(())
    };
    let (lower, _, entry) = lower()?;
    let upper = on_a_loop(lower.clone(), format_in, |device| {
        let mounted = cairnfs::mount(device, b"loop".to_vec(), false);
        mounted.map_err(|_| "the volume did not mount")
    })?;
    let result = rests(&upper.root(), &lower.root(), 0);
    upper.unmounted();
    lower.unmounted();
    block::withdraw(&entry);
    result?;

    let (device, disk) = device_of(empty()?, true);
    let entry = block::publish(None, device.clone());
    let lower = cairnfs::mount(device, b"ram".to_vec(), false);
    let lower = lower.map_err(|_| "the volume did not mount")?;
    let upper = Stack::upper_on(lower.clone())?;
    let result = rests(&upper.root(), &lower.root(), 1);
    upper.unmounted();
    lower.unmounted();
    block::withdraw(&entry);
    result?;
    let mut volume = open(disk.durable.lock().clone())?;
    check(
        contents(&mut volume, &[b"later"])? == data,
        "the lower volume lacks a file",
    )
}
