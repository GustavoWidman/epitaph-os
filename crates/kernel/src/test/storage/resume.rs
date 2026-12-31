//! Going on with a filesystem on a copy of its disk, as the next kernel does
//! with the disk itself.

use alloc::{format, sync::Arc, vec::Vec};

use abi::Errno;
use handover::parts::DiskFilesystem;
use vfs::{flags::DIRSYNC, FileSystem, Inode, NodeKind, WriteAt, PAGE_SIZE};

use super::{
    new_node, pattern, ram_device, ram_device_with,
    rest::{begin, holds, mount, mounted, word, write, ORPHANS},
    writable_image, RamDisk,
};
use crate::{
    block::{BlockDevice, Disk},
    fs::ext4::{
        self as ext4fs,
        resume::{self, Resumed},
        Ext4Fs, MountOptions,
    },
    test::{check, TestResult},
};

/// What a kernel leaves of its only filesystem: the part of the record, and
/// the disk.
pub(super) struct Left {
    pub(super) part: DiskFilesystem,
    pub(super) image: Vec<u8>,
}

/// Brings the filesystem on `disk` to rest, and has it go on.
pub(super) fn leave(disk: &RamDisk) -> Result<Left, &'static str> {
    let mut parts = begin()?.take_parts().filesystems;
    let part = parts.pop().ok_or("no filesystem is in the record")?;
    check(parts.is_empty(), "there are more filesystems than one")?;
    Ok(Left {
        part,
        image: disk.bytes.lock().clone(),
    })
}

type Arrived = (Resumed, Arc<BlockDevice>, Arc<RamDisk>);

/// Goes on with `left` as the next kernel, which writes nothing for that.
fn arrive(left: &Left) -> Result<Arrived, &'static str> {
    let (device, ram) = ram_device(left.image.clone(), 128);
    let resumed = resume::one(device.clone(), &left.part, Default::default());
    let resumed = resumed.map_err(|_| "a filesystem at rest does not go on")?;
    check(
        *ram.bytes.lock() == left.image,
        "going on wrote to the disk",
    )?;
    Ok((resumed, device, ram))
}

fn unnamed(root: &Arc<dyn Inode>, linkable: bool) -> Result<Arc<dyn Inode>, &'static str> {
    let file = root.unnamed(new_node(NodeKind::Regular), linkable);
    file.map_err(|_| "making a file without a name failed")
}

fn fill(file: &Arc<dyn Inode>, data: &[u8]) -> TestResult {
    let written = file.write_at(WriteAt::Offset(0), data);
    written.map(drop).map_err(|_| "writing a file failed")
}

fn thawed(fs: &Ext4Fs) -> TestResult {
    fs.thaw().map_err(|_| "a filesystem is not frozen")
}

/// Files that are open and have no name keep their data under the next kernel
/// and take more. One from `O_TMPFILE` still gets its name, the others get
/// none, and all of them are freed once nobody uses them.
pub(super) fn with_open_files() -> TestResult {
    let contents = [
        pattern(2, 6 * PAGE_SIZE + 9),
        pattern(3, 5 * PAGE_SIZE),
        pattern(4, 70),
    ];
    let named = pattern(1, 11 * PAGE_SIZE + 3);
    let (left, inodes) = {
        let (fs, ram) = mounted(writable_image())?;
        let root = fs.root();
        write(&root, b"named", &named)?;
        let deleted = write(&root, b"deleted", &contents[0])?;
        root.unlink(b"deleted").map_err(|_| "unlink failed")?;
        let files = [deleted, unnamed(&root, true)?, unnamed(&root, false)?];
        fill(&files[1], &contents[1])?;
        fill(&files[2], &contents[2])?;
        let left = leave(&ram)?;
        check(
            fs.leaves_inodes_of_disk(),
            "an inode in memory is not that on the disk",
        )?;
        let inodes = files.each_ref().map(|file| file.metadata().ino);
        drop(files);
        fs.unmounted();
        (left, inodes)
    };
    check(word(&left.image, ORPHANS) != 0, "no file is on the list")?;

    let (mut resumed, device, ram) = arrive(&left)?;
    let root = resumed.filesystem().root();
    let unnamed = resumed.take_unnamed();
    let find = |ino| {
        let found = unnamed.iter().find(|file| file.metadata().ino == ino);
        found.cloned().ok_or("a file is missing")
    };
    let files = [find(inodes[0])?, find(inodes[1])?, find(inodes[2])?];
    drop(unnamed);
    let have_all = || {
        let mut all = files.iter().zip(&contents);
        all.try_for_each(|(file, content)| holds(file, content))
    };
    have_all()?;
    // The first commit frees what nobody holds.
    write(&root, b"later", b"x")?;
    let synced = resumed.filesystem().sync();
    synced.map_err(|_| "a sync failed")?;
    have_all()?;
    let more = pattern(5, 9 * PAGE_SIZE);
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

    // Whoever mounts the disk gets this filesystem.
    let again = mount(device)?;
    let same = again.root().lookup(b"later");
    let same = same.map_err(|_| "a mount found another filesystem")?;
    fill(&same, b"y")?;
    let seen = root.lookup(b"later").map_err(|_| "a file is gone")?;
    holds(&seen, b"y")?;
    again.unmounted();
    drop((again, same, seen, files, root, resumed));

    let image = ram.bytes.lock().clone();
    check(word(&image, ORPHANS) == 0, "a file that is closed was kept")?;
    let (after, _) = mounted(image)?;
    for (name, content) in [(&b"named"[..], &named), (b"linked", &contents[1])] {
        let file = after.root().lookup(name).map_err(|_| "a file is gone")?;
        holds(&file, content)?;
    }
    after.unmounted();
    Ok(())
}

/// The options, `dirsync`, a freeze by a program and being read-only stay.
pub(super) fn as_it_was_mounted() -> TestResult {
    let texts: [&[u8]; 3] = [
        b"grpid,minixdf,discard,resuid=7,resgid=9,data=writeback",
        b"nogrpid,bsddf,nodiscard,resuid=0,resgid=0,data=ordered",
        b"nogrpid,minixdf,nodiscard,resuid=70000,resgid=0",
    ];
    for text in texts {
        let (device, ram) = ram_device(writable_image(), 128);
        let options = MountOptions::parse(text).map_err(|_| "the options are none")?;
        let fs = ext4fs::mount_with(device, b"/dev/some".to_vec(), false, options);
        let fs = fs.map_err(|_| "the image did not mount")?;
        let synchrony = fs.synchrony().ok_or("no synchrony")?;
        synchrony.mounted(DIRSYNC);
        let shown = (fs.options(), FileSystem::source(&*fs));
        let left = leave(&ram)?;
        fs.unmounted();
        check(left.part.options.0 == text, "other options in the record")?;

        let (resumed, _, ram) = arrive(&left)?;
        let next = resumed.filesystem();
        check(
            (next.options(), FileSystem::source(&**next)) == shown,
            "another line in /proc/mounts",
        )?;
        let synchrony = next.synchrony().ok_or("no synchrony")?;
        check(synchrony.get() == DIRSYNC, "dirsync is gone")?;
        let mut again = leave(&ram)?;
        // It has the second in which it was written.
        again.part.superblock = left.part.superblock;
        check(again.part == left.part, "another record of the same")?;
    }

    let (fs, ram) = mounted(writable_image())?;
    fs.freeze().map_err(|_| "FIFREEZE failed")?;
    let left = leave(&ram)?;
    thawed(&fs)?;
    fs.unmounted();
    let (resumed, _, ram) = arrive(&left)?;
    let next = resumed.filesystem();
    check(next.freeze() == Err(Errno::EBUSY), "a freeze is over")?;
    thawed(next)?;
    write(&next.root(), b"later", b"y")?;
    let left = leave(&ram)?;
    check(!left.part.is_frozen, "a freeze goes on after its thaw")?;
    drop(resumed);

    let (fs, ram) = mounted(writable_image())?;
    fs.remount(true).map_err(|_| "a remount failed")?;
    let left = leave(&ram)?;
    fs.unmounted();
    let (resumed, ..) = arrive(&left)?;
    let next = resumed.filesystem();
    let new = next.root().create(b"new", new_node(NodeKind::Regular));
    check(
        new.err() == Some(Errno::EROFS),
        "a filesystem to read takes changes",
    )?;
    next.remount(false).map_err(|_| "a remount failed")?;
    write(&next.root(), b"new", b"z").map(drop)
}

/// One kernel after another, each of which adds an open file without a name,
/// closes an older one and leaves a file that nobody synced.
pub(super) fn ten_times_in_a_row() -> TestResult {
    const KERNELS: u32 = 10;
    let name = |kernel: u32| format!("kernel-{kernel}").into_bytes();
    let data = |kernel: u32| pattern(kernel, 3 * PAGE_SIZE + kernel as usize);
    let mut left = {
        let (fs, ram) = mounted(writable_image())?;
        let left = leave(&ram)?;
        fs.unmounted();
        left
    };
    // The inode of each open file, and which kernel made it.
    let mut open: Vec<(u64, u32)> = Vec::new();
    for kernel in 0..KERNELS {
        let (mut resumed, _, ram) = arrive(&left)?;
        let root = resumed.filesystem().root();
        let mut files = resumed.take_unnamed();
        check(files.len() == open.len(), "not the files that were open")?;
        for file in &files {
            let ino = file.metadata().ino;
            let made = open.iter().find(|(it, _)| *it == ino);
            holds(file, &data(made.ok_or("a file has another number")?.1))?;
        }
        for before in 0..kernel {
            let file = root.lookup(&name(before));
            holds(&file.map_err(|_| "a file is gone")?, &data(before))?;
        }
        write(&root, &name(kernel), &data(kernel))?;
        let new = unnamed(&root, true)?;
        fill(&new, &data(kernel))?;
        open.push((new.metadata().ino, kernel));
        files.push(new);
        if open.len() > 3 {
            let (closed, _) = open.remove(0);
            files.retain(|file| file.metadata().ino != closed);
        }
        left = leave(&ram)?;
        check(
            left.part.unnamed.len() == open.len(),
            "not the files that are open are in the record",
        )?;
        drop((files, root, resumed));
    }
    // The machine loses power instead of going on.
    let (fs, ram) = mounted(left.image)?;
    for kernel in 0..KERNELS {
        let file = fs.root().lookup(&name(kernel));
        holds(&file.map_err(|_| "a file is gone")?, &data(kernel))?;
    }
    fs.unmounted();
    let image = ram.bytes.lock().clone();
    check(
        word(&image, ORPHANS) == 0,
        "a file nobody has open was kept",
    )
}

/// A disk that is not as it was left, or a file that is another one, is not
/// gone on with, and stays as it is.
pub(super) fn no_other_disk() -> TestResult {
    let left = {
        let (fs, ram) = mounted(writable_image())?;
        let file = unnamed(&fs.root(), true)?;
        let left = leave(&ram)?;
        drop(file);
        fs.unmounted();
        left
    };
    type Change = fn(&mut DiskFilesystem);
    let changes: [(Change, &str); 6] = [
        (|part| part.len += 512, "bytes, not"),
        (|part| part.superblock ^= 1, "not as it was left"),
        (|part| part.sequence += 1, "not as it was left"),
        (|part| part.unnamed[0].generation ^= 1, "is not the file"),
        (|part| part.unnamed[0].inode += 1, "is not the file"),
        (|part| part.options.0.push(b'x'), "options are not known"),
    ];
    for (change, why) in changes {
        let mut part = left.part.clone();
        change(&mut part);
        let (device, ram) = ram_device(left.image.clone(), 128);
        let resumed = resume::one(device, &part, Default::default());
        let error = resumed.err().ok_or("another disk was gone on with")?;
        check(error.contains(why), "another reason than expected")?;
        check(*ram.bytes.lock() == left.image, "a refusal wrote")?;
    }
    let locked = |disk: &mut Disk| disk.features.read_only = true;
    let (device, _) = ram_device_with(left.image.clone(), left.part.len, locked);
    check(
        resume::one(device, &left.part, Default::default()).is_err(),
        "a disk that takes no writes was gone on with to write",
    )?;
    let (resumed, device, _) = arrive(&left)?;
    let twice = resume::one(device, &left.part, Default::default());
    check(twice.is_err(), "a disk in use was gone on with")?;
    drop(resumed);
    Ok(())
}
