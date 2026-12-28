//! Who reads the kernel's log, and who writes to it.

use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use abi::{Errno, OpenFlags, AT_FDCWD};
use handover::Record;
use vfs::{Dev, FdTable, Vfs, Whence};

use super::{
    check_found, copy_of, page,
    process::{arrive_all, first, leaves, left, Damage},
    room, Next, Program,
};
use crate::{
    kexec::programs::Programs,
    log,
    test::{
        check,
        process::{as_root, Lone},
        TestResult,
    },
};

/// One that has read some, one at the end, one that wrote more than it may, and
/// one that stands for the device alone.
const READER: i32 = 0;
const AT_END: i32 = 1;
const WRITER: i32 = 2;
const PLACE: i32 = 3;

const SAID: &str = "ktest: read by the next kernel";

fn open_all(vfs: &Vfs, files: &FdTable) -> Result<(), Errno> {
    const NODE: &[u8] = b"/kmsg";
    // A thread of the kernel has no capability to show.
    let restricted = log::RESTRICTED.swap(0, Ordering::Relaxed);
    let reads = OpenFlags::O_RDONLY | OpenFlags::O_NONBLOCK;
    let opened = as_root(vfs, |caller| {
        vfs.mknodat(caller, AT_FDCWD, NODE, 0o020_600, Dev::new(1, 11))?;
        for flags in [reads, reads, OpenFlags::O_WRONLY, OpenFlags::O_PATH] {
            files.insert(vfs.open(caller, AT_FDCWD, NODE, flags, 0)?, false)?;
        }
        Ok(())
    });
    log::RESTRICTED.store(restricted, Ordering::Relaxed);
    opened?;
    files.get(READER)?.seek(0, Whence::End)?;
    log!(Debug, "{SAID}");
    files.get(AT_END)?.seek(0, Whence::End)?;
    for _ in 0..=log::BURST {
        files.get(WRITER)?.write(b"<7>ktest: again and again")?;
    }
    Ok(())
}

fn next(files: &FdTable, descriptor: i32) -> Result<Vec<u8>, Errno> {
    let mut message = alloc::vec![0; 8192];
    let len = files.get(descriptor)?.read(&mut message)?;
    message.truncate(len);
    Ok(message)
}

pub fn readers_of_the_log_come_back() -> TestResult {
    let program = Program::new()?;
    let files = FdTable::new(vfs::DEFAULT_NOFILE);
    open_all(&program.vfs, &files).map_err(|_| "the log does not open")?;
    let lone = first(&program, files)?;
    let left = || {
        let holding = left(&lone, &program.vfs);
        let holding = holding.and_then(|holding| holding.with_log());
        holding.map_err(|_| "the process cannot be kept")
    };
    let holding = left().and_then(|holding| {
        // That checks whether the parts of the record fit together, too.
        let programs = Programs::leave(holding, &mut page()?, &room(u64::MAX));
        drop(programs.map_err(|_| "leaving the process failed")?);
        left()
    });
    lone.end();
    let holding = holding?;
    let record = holding.record();
    has_all(record)?;
    come_back(record)?;
    takes_no_other(record)
}

/// The messages of `record` are those that the readers are at.
fn has_all(record: &Record) -> TestResult {
    let log = record.log.as_ref().ok_or("there is no log")?;
    check(record.log_readers.len() == 3, "not one for each opening")?;
    let table = &record.descriptors[0].descriptors;
    let behind = |descriptor: i32| {
        let file = table[descriptor as usize].file;
        let own = record.log_readers.iter().find(|own| own.file == file);
        own.ok_or("an opening without its place in the log")
    };
    let (reader, at_end, writer) = (behind(READER)?, behind(AT_END)?, behind(WRITER)?);
    let first = log.next - log.messages.len() as u64;
    let at = |number: u64| log.messages.get(number.checked_sub(first)? as usize);
    let text = at(reader.next).map(|message| &message.text.0[..]);
    check(text == Some(SAID.as_bytes()), "another message is next")?;
    check(reader.next < at_end.next, "both are at one message")?;
    check(at_end.next <= log.next, "a message that nobody said")?;
    let limit = [reader, writer].map(|own| (own.since.is_some(), own.spoke, own.missed));
    let wanted = [(false, 0, 0), (true, log::BURST, 1)];
    check(limit == wanted, "another number of messages that it wrote")
}

fn come_back(record: &Record) -> TestResult {
    let (arrived, next_kernel) = arrive_all(record).map_err(|_| "it cannot be made")?;
    let Next { mut files, vfs } = next_kernel;
    let entered = arrived.enter(record, &mut files).map_err(|error| {
        log!(Error, "ktest: {error}");
        "it has no place"
    })?;
    drop(files);
    let task = { entered }.threads.pop().ok_or("no thread")?;
    let lone = Lone::of(task);
    let files = lone.thread().live_files().expect("it has not ended");
    let result = leaves(&lone, record, &vfs).and_then(|()| {
        let message = next(&files, READER).map_err(|_| "it reads nothing")?;
        let is_it = message.trim_ascii_end().ends_with(SAID.as_bytes());
        check(is_it, "it reads another message")?;
        let message = next(&files, AT_END).map_err(|_| "it reads nothing new")?;
        let is_it = message.trim_ascii_end().ends_with(b"again and again");
        check(is_it, "it is at another end")?;
        let place = files.get(PLACE).map_err(|_| "no place")?;
        check(place.ops().is_none(), "a place that is open")
    });
    drop(files);
    lone.end();
    result
}

/// Each of these is refused.
fn takes_no_other(record: &Record) -> TestResult {
    let wrong: [Damage; 2] = [
        ("a message that nobody said", |record| {
            record.log_readers[0].next = 1 << 40
        }),
        ("a reader of a file without the log", |record| {
            let places = &record.files;
            let is_other = |number| record.log_readers.iter().all(|own| own.file != number);
            let mut numbers = places.iter().map(|file| file.number);
            let other = numbers.find(|&number| is_other(number));
            record.log_readers[0].file = other.expect("one is a place alone");
        }),
    ];
    // Which files read the log is for whoever opens them to see.
    check_found(record, &wrong[..1])?;
    let (mut arrived, mut next) = arrive_all(record).map_err(|_| "it cannot be made")?;
    let published = arrived.publish(record, &mut next.files);
    let result = wrong.iter().try_for_each(|(what, change)| {
        let mut record = copy_of(record);
        change(&mut record);
        let is_refused = arrived.open(&record, &mut next.files).is_err();
        if !is_refused {
            log!(Error, "ktest: takes {what}");
        }
        check(is_refused, "it reads what it cannot")
    });
    let opened = arrived.open(record, &mut next.files);
    let task = arrived.threads.pop();
    drop(arrived);
    Lone::of(task.ok_or("no thread")?).end();
    result?;
    check(published.is_ok() && opened.is_ok(), "it takes no good one")
}
