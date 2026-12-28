//! What a process hears of files through `inotify`.

use alloc::{sync::Arc, vec::Vec};

use abi::{AtFlags, Errno, OpenFlags, WatchMask, AT_FDCWD};
use handover::{
    parts::{self, To},
    Record,
};
use vfs::{FdTable, OpenFile, Vfs};

use super::{
    check_found, copy_of, page,
    process::{arrive_all, first, leaves, left, Damage},
    room, Next, Program,
};
use crate::{
    inotify::Inotify,
    kexec::programs::Programs,
    log,
    test::{
        check,
        process::{as_root, Lone},
        TestResult,
    },
};

const WATCHER: i32 = 0;
const GONE: i32 = 1;

fn make(vfs: &Vfs, name: &[u8]) -> Result<Arc<OpenFile>, Errno> {
    let flags = OpenFlags::O_RDWR | OpenFlags::O_CREAT;
    as_root(vfs, |caller| vfs.open(caller, AT_FDCWD, name, flags, 0o600))
}

/// An instance that watches a directory, and a file that has lost its name. It
/// has heard of one file in the first and of the name.
fn open_all(vfs: &Vfs, files: &FdTable) -> Result<(), Errno> {
    let inotify = Inotify::new(0)?;
    let watcher = OpenFile::anonymous(inotify.clone(), OpenFlags::O_NONBLOCK)?;
    files.insert(watcher, true)?;
    files.insert(make(vfs, b"/gone")?, false)?;
    as_root(vfs, |caller| {
        vfs.mkdirat(caller, AT_FDCWD, b"/dir", 0o700)?;
        let look_up = |name: &[u8]| vfs.lookup(caller, AT_FDCWD, name, AtFlags::empty());
        let created = WatchMask::IN_CREATE | WatchMask::IN_DELETE_SELF;
        inotify.watch(&look_up(b"/dir")?, created)?;
        inotify.watch(&look_up(b"/gone")?, WatchMask::IN_ALL_EVENTS)?;
        vfs.unlinkat(caller, AT_FDCWD, b"/gone", AtFlags::empty())
    })?;
    make(vfs, b"/dir/first").map(drop)
}

fn read(files: &FdTable) -> Result<Vec<u8>, Errno> {
    let mut events = alloc::vec![0; 4096];
    let len = files.get(WATCHER)?.read(&mut events)?;
    events.truncate(len);
    Ok(events)
}

/// The mask of each event in `events`.
fn masks(mut events: &[u8]) -> Vec<WatchMask> {
    let mut masks = Vec::new();
    while let Some((head, rest)) = events.split_first_chunk::<16>() {
        let word = |at: usize| u32::from_ne_bytes([0, 1, 2, 3].map(|byte| head[at + byte]));
        masks.push(WatchMask(word(4)));
        events = &rest[word(12) as usize..];
    }
    masks
}

pub fn watches_come_back() -> TestResult {
    let program = Program::new()?;
    let files = FdTable::new(vfs::DEFAULT_NOFILE);
    open_all(&program.vfs, &files).map_err(|_| "a file is not watched")?;
    let lone = first(&program, files)?;
    let left = || {
        let holding = left(&lone, &program.vfs);
        holding.map_err(|_| "the process cannot be kept")
    };
    let holding = left().and_then(|holding| {
        // That checks whether the parts of the record fit together, too.
        let programs = Programs::leave(holding, &mut page()?, &room(u64::MAX));
        drop(programs.map_err(|_| "leaving the process failed")?);
        left()
    });
    let heard = lone.thread().live_files().map(|files| read(&files));
    lone.end();
    let holding = holding?;
    let heard = heard.and_then(Result::ok).ok_or("it heard of nothing")?;
    let wanted = [WatchMask::IN_ATTRIB, WatchMask::IN_CREATE];
    check(masks(&heard) == wanted, "it heard of something else")?;
    come_back(holding.record(), &heard)?;
    takes_no_other(holding.record())
}

fn come_back(record: &Record, heard: &[u8]) -> TestResult {
    let (arrived, next) = arrive_all(record).map_err(|_| "it cannot be made")?;
    let Next { mut files, vfs } = next;
    let entered = arrived.enter(record, &mut files).map_err(|error| {
        log!(Error, "ktest: {error}");
        "it has no place"
    })?;
    // They keep the one that has lost its name.
    drop(files);
    let task = { entered }.threads.pop().ok_or("no thread")?;
    let lone = Lone::of(task);
    let files = lone.thread().live_files().expect("it has not ended");
    let result = leaves(&lone, record, &vfs).and_then(|()| {
        let hears = |what: Result<_, Errno>, wanted: &[WatchMask]| {
            let heard = what.and_then(|_| read(&files));
            heard.is_ok_and(|heard| masks(&heard) == wanted)
        };
        check(read(&files).as_deref() == Ok(heard), "other events")?;
        check(read(&files) == Err(Errno::EAGAIN), "more events")?;
        let made = make(&vfs, b"/dir/second").map(drop);
        check(hears(made, &[WatchMask::IN_CREATE]), "it hears of no name")?;
        // Only the descriptor had the file.
        let closed = files.close(GONE);
        let ends = [
            WatchMask::IN_CLOSE_WRITE,
            WatchMask::IN_DELETE_SELF,
            WatchMask::IN_IGNORED,
        ];
        check(hears(closed, &ends), "it hears of no end")
    });
    drop(files);
    lone.end();
    result
}

/// Each of these is refused.
fn takes_no_other(record: &Record) -> TestResult {
    let wrong: [Damage; 3] = [
        ("a watch on no file", |record| {
            record.watches[0].watches[0].inode = 1 << 40
        }),
        ("two watches on one file", |record| {
            let watches = &mut record.watches[0].watches;
            watches[1].inode = watches[0].inode;
        }),
        ("events of another file", |record| {
            let is_other = |file: &&parts::File| !matches!(file.to, To::Watcher(_));
            let other = record.files.iter().find(is_other);
            record.heard[0].file = other.expect("it has two").number;
        }),
    ];
    check_found(record, &wrong)?;
    let (mut arrived, mut next) = arrive_all(record).map_err(|_| "it cannot be made")?;
    let published = arrived.publish(record, &mut next.files);
    let result = wrong.iter().try_for_each(|(what, change)| {
        let mut record = copy_of(record);
        change(&mut record);
        let is_refused = arrived.open(&record, &mut next.files).is_err();
        if !is_refused {
            log!(Error, "ktest: takes {what}");
        }
        check(is_refused, "it watches what it cannot")
    });
    let opened = arrived.open(record, &mut next.files);
    let task = arrived.threads.pop();
    drop(arrived);
    Lone::of(task.ok_or("no thread")?).end();
    result?;
    check(published.is_ok() && opened.is_ok(), "it takes no good one")
}
