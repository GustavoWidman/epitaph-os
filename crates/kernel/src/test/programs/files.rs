//! Files in memory as the next kernel gets them.

use alloc::{sync::Arc, vec, vec::Vec};
use core::sync::atomic::{AtomicBool, Ordering};

use abi::{Errno, FallocFlags};
use handover::Record;
use vfs::{tmpfs::Tmpfs, FileSystem, Inode, NodeKind, WriteAt};

use super::{each_request_fails, machine, page, room, Before, PAGE};
use crate::{
    block::Partition,
    fs::{self, disk::Links, memory},
    kexec::{
        kept::Kept,
        programs::{Holding, Programs},
    },
    mm::frame,
    sched::reschedule_if_needed,
    test::{
        check,
        sched::Join,
        storage::{new_node, ram_device_with},
        TestResult,
    },
};

/// A filesystem that nobody has mounted, with a file that has a hole and pages
/// past its end, one with another name, and an empty one.
fn filled() -> Result<Arc<Tmpfs>, Errno> {
    let fs = Tmpfs::new(fs::next_dev(), fs::host(), 0o755);
    let root = fs.root();
    let file = |dir: &Arc<dyn Inode>, name: &[u8]| dir.create(name, new_node(NodeKind::Regular));
    let first = file(&root, b"first")?;
    first.write_at(WriteAt::Offset(0), b"begin")?;
    first.write_at(WriteAt::Offset(5 * PAGE), b"end")?;
    let keep = FallocFlags::FALLOC_FL_KEEP_SIZE;
    first.fallocate(keep, 7 * PAGE, 2 * PAGE)?;
    let below = root.create(b"below", new_node(NodeKind::Directory))?;
    let second = file(&below, b"second")?;
    second.write_at(WriteAt::Offset(0), &[7; 3 * PAGE as usize])?;
    root.link(b"again", &second)?;
    file(&root, b"empty")?;
    Ok(fs)
}

fn holding(filesystems: &[Arc<Tmpfs>]) -> Result<Holding, Errno> {
    let mut record = machine();
    let mut kept = Kept::default();
    let filesystems: Vec<_> = (1..).zip(filesystems.iter().cloned()).collect();
    memory::leave_all(&filesystems, &Vec::new(), &mut record, &mut kept)?;
    Holding::new(record, kept, Vec::new())
}

/// Looks at the names, sizes and bytes of [`filled`].
fn has_all(fs: &Tmpfs) -> Result<bool, Errno> {
    let root = fs.root();
    let read = |file: &Arc<dyn Inode>, at: u64| {
        let mut bytes = [1; 5];
        file.read_at(at, &mut bytes).map(|_| bytes)
    };
    let first = root.lookup(b"first")?;
    let (second, again) = (
        root.lookup(b"below")?.lookup(b"second")?,
        root.lookup(b"again")?,
    );
    let sizes = [&first, &second, &root.lookup(b"empty")?].map(|file| file.metadata().size);
    let blocks = [&first, &second].map(|file| file.metadata().blocks);
    Ok(sizes == [5 * PAGE + 3, 3 * PAGE, 0]
        // Two that were written, and two more past the end.
        && blocks == [4 * PAGE / 512, 3 * PAGE / 512]
        && second.metadata().ino == again.metadata().ino
        && read(&first, 0)? == *b"begin"
        && read(&first, 2 * PAGE)? == [0; 5]
        && read(&first, 5 * PAGE)?[..3] == *b"end"
        && read(&second, 2 * PAGE)? == [7; 5])
}

/// The next kernel has the files with their bytes in the same pages, takes
/// more, and frees all of it with the last use.
pub fn files_in_memory_come_back() -> TestResult {
    let before = Before::at_rest()?;
    let failed = |_| "a call failed";
    {
        let old = filled().map_err(failed)?;
        let holding = holding(core::slice::from_ref(&old)).map_err(|_| "it cannot be left")?;
        let mut record = read_again(holding.record())?;
        // It has pages of its own only once the old one is gone.
        let mut own = |frame, _| frame::page_info(frame).get();
        let arrived = memory::arrive(&mut record, &mut own).map_err(|_| "it cannot be built")?;
        let new = arrived.with_dev(old.dev()).ok_or("it did not arrive")?;
        drop((old, holding));
        check(has_all(&new).map_err(failed)?, "it has other files")?;
        drop(arrived);
        let file = new.root().lookup(b"first").map_err(failed)?;
        let grown = file.write_at(WriteAt::End, &[9; 2 * PAGE as usize]);
        grown.map_err(failed)?;
        new.root().unlink(b"again").map_err(failed)?;
        check(file.metadata().size == 7 * PAGE + 3, "it does not grow")?;
    }
    before.is_back()
}

/// What the next kernel reads.
fn read_again(record: &Record) -> Result<Record, &'static str> {
    record
        .check_without_programs(&mut |_| true)
        .map_err(|_| "the record does not pass")?;
    Ok(record.clone())
}

pub fn no_memory_leaves_files_alone() -> TestResult {
    let fs = [filled().map_err(|_| "a call failed")?];
    let mut page = page()?;
    let first = holding(&fs).map_err(|_| "it cannot be left")?;
    drop(Programs::leave(first, &mut page, &room(u64::MAX)).map_err(|_| "leaving it failed")?);
    let before = Before::at_rest()?;
    let is_back = || {
        before.is_back()?;
        check(has_all(&fs[0]) == Ok(true), "it has other files")
    };
    each_request_fails(&mut page, || holding(&fs), is_back)
}

/// A page that two owners name would be freed under one of them.
pub fn a_file_is_in_the_record_once() -> TestResult {
    let fs = filled().map_err(|_| "a call failed")?;
    let twice = holding(&[fs.clone(), fs]).map_err(|_| "it cannot be left")?;
    let result = Programs::leave(twice, &mut page()?, &room(u64::MAX));
    check(
        matches!(result, Err(Errno::EIO)),
        "a page went to two filesystems",
    )
}

/// Drivers find devices and lose them while all programs rest. Each name in the
/// record has its inode there.
pub fn drivers_find_devices_meanwhile() -> TestResult {
    const ROUNDS: usize = 300;
    let fs = Tmpfs::new(fs::next_dev(), fs::host(), 0o755);
    let (mut device, _) = ram_device_with(vec![0; PAGE as usize], PAGE, |_| ());
    let own = Arc::get_mut(&mut device).ok_or("somebody else has the device")?;
    own.partition = Some(Partition {
        number: 1,
        label: "one".into(),
        uuid: Partition::gpt_uuid([1; 16]),
    });
    let over = Arc::new(AtomicBool::new(false));
    let join = Join::new();
    let (nodes, is_over) = (fs.clone(), over.clone());
    join.spawn(move || {
        while !is_over.load(Ordering::Relaxed) {
            Links::create_in(&nodes, &device).remove_in(&nodes, &device);
            reschedule_if_needed();
        }
        Ok(())
    })?;
    let fs = [fs];
    let left = (0..ROUNDS).try_for_each(|_| {
        let left = holding(&fs).map_err(|_| "it cannot be left")?;
        read_again(left.record()).map(drop)
    });
    over.store(true, Ordering::Relaxed);
    join.wait(1)?;
    left
}
