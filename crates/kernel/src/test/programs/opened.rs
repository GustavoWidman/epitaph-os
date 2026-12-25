//! Files that a process has open, and what it asked of them.

use alloc::sync::Arc;

use abi::{
    AtFlags, EpollEvent, EpollFlags, Errno, FcntlCmd, Flock, FlockOp, LockType, OpenFlags, Signal,
    AT_FDCWD,
};
use cred::Cred;
use handover::{
    parts::{Chooser, Hearer, Lease, Lock, Notice, To},
    Record,
};
use vfs::{Dev, FdTable, OpenFile, Vfs, Whence};

use super::{
    leaves_alone, page,
    process::{arrive_all, first, leaves, left, owners, Damage},
    room, Program,
};
use crate::{
    epoll::{self, Control, Epoll},
    eventfd::EventFd,
    kexec::programs::Programs,
    locks::{self, leases},
    log,
    namespace::UtsNs,
    process::{alarm::Setting, signal},
    sigio,
    test::{
        check,
        process::{as_root, Lone},
        TestResult,
    },
};

/// Whom each of the descriptors is for.
const WRITTEN: i32 = 0;
const READ: i32 = 1;
const AGAIN: i32 = 2;
const NULL: i32 = 3;
const PLACE: i32 = 4;
const LEASED: i32 = 5;
const BROKEN: i32 = 6;
const GONE: i32 = 7;
const SHARED: i32 = 8;

const TEXT: &[u8] = b"0123456789";
/// What tells of the lease.
const TOLD: Signal = Signal(41);
const NOW: u32 = FlockOp::LOCK_NB.0;

/// Those that a process of its own opens in `vfs`.
fn open_all(vfs: &Vfs, files: &FdTable) -> Result<(), Errno> {
    let created = OpenFlags::O_RDWR | OpenFlags::O_CREAT;
    as_root(vfs, |caller| {
        vfs.mknodat(caller, AT_FDCWD, b"/null", 0o020_600, Dev::new(1, 3))?;
        let open = |name: &[u8], flags| vfs.open(caller, AT_FDCWD, name, flags, 0o600);
        files.insert(open(b"/data", created)?, false)?;
        files.get(WRITTEN)?.write(TEXT)?;
        files.insert(open(b"/data", OpenFlags::O_RDONLY)?, false)?;
        files.get(READ)?.read(&mut [0; 4])?;
        files.dup(READ)?;
        let null = OpenFlags::O_WRONLY | OpenFlags::O_APPEND;
        files.insert(open(b"/null", null)?, true)?;
        files.insert(open(b"/data", OpenFlags::O_PATH)?, false)?;
        for name in [b"/leased", b"/broken"] {
            open(name, created)?;
            files.insert(open(name, OpenFlags::O_RDONLY)?, false)?;
        }
        files.insert(open(b"/gone", created)?, false)?;
        files.get(GONE)?.write(TEXT)?;
        vfs.unlinkat(caller, AT_FDCWD, b"/gone", AtFlags::empty())?;
        files.insert(open(b"/shared", created)?, false)?;
        Ok(())
    })
}

/// A lock of `len` bytes from `start` on.
fn span(kind: LockType, start: i64, len: i64) -> Flock {
    Flock {
        l_type: kind.0,
        l_whence: 0,
        _pad: 0,
        l_start: start,
        l_len: len,
        l_pid: 0,
        _pad2: 0,
    }
}

/// Has them locked in each way, and signal the process of `lone`.
fn ask(vfs: &Vfs, lone: &Lone, files: &FdTable) -> Result<(), Errno> {
    let lock = |first, last, is_exclusive| Lock {
        first,
        last,
        is_exclusive,
        process: 1,
    };
    // `F_SETLK` takes them for whoever calls it.
    let of_process = handover::parts::Locks {
        file: 0,
        descriptors: 0,
        is_whole: false,
        locks: alloc::vec![lock(0, 3, true), lock(6, 7, false)],
    };
    let table = lone.thread().live_files();
    locks::record::go_on(&of_process, &files.get(WRITTEN)?, table.as_ref())
        .map_err(|_| Errno::EAGAIN)?;
    let own = span(LockType::F_WRLCK, 20, 0);
    locks::fcntl(files, WRITTEN, FcntlCmd::F_OFD_SETLK, &own)?;
    locks::flock(&*files.get(READ)?, FlockOp::LOCK_SH.0)?;
    // `F_SETLEASE` and `F_SETOWN` ask who calls them, too.
    let notice = Notice {
        signal: TOLD.0,
        descriptor: LEASED,
        to: Hearer::Process(1),
        chooser: Some(Chooser {
            credentials: 1,
            process: 1,
        }),
    };
    for descriptor in [LEASED, BROKEN, SHARED] {
        let lease = Lease {
            file: 0,
            process: 1,
            is_exclusive: descriptor == SHARED,
            shared_at: None,
            over_at: None,
        };
        let file = files.get(descriptor)?;
        let root = |_| Ok(Arc::new(Cred::root()));
        sigio::record::go_on(&file, file.flags(), Some(&notice), root)
            .and_then(|()| locks::record::go_on_with_lease(&lease, &file))
            .map_err(|_| Errno::EAGAIN)?;
    }
    // They have some time to go, as nobody is let in at once: one goes for who
    // writes, and one is shared with who reads.
    let read = open_at_once(vfs, b"/shared", OpenFlags::O_RDONLY);
    match (write_to(vfs, b"/broken"), read) {
        (Err(Errno::EAGAIN), Err(Errno::EAGAIN)) => Ok(()),
        _ => Err(Errno::EINVAL),
    }
}

fn write_to(vfs: &Vfs, name: &[u8]) -> Result<Arc<OpenFile>, Errno> {
    open_at_once(vfs, name, OpenFlags::O_WRONLY)
}

fn open_at_once(vfs: &Vfs, name: &[u8], access: OpenFlags) -> Result<Arc<OpenFile>, Errno> {
    let flags = access | OpenFlags::O_NONBLOCK;
    as_root(vfs, |caller| vfs.open(caller, AT_FDCWD, name, flags, 0))
}

/// Adds an epoll that waits for a count.
fn add_epoll(files: &FdTable) -> Result<(), Errno> {
    let counted = OpenFile::anonymous(EventFd::new(1, false), OpenFlags::O_RDWR)?;
    epoll::init();
    let epoll = Epoll::new(0);
    let file = OpenFile::anonymous(epoll.clone(), OpenFlags::O_RDWR)?;
    files.insert(file.clone(), false)?;
    let descriptor = files.insert(counted.clone(), false)?;
    let event = EpollEvent {
        events: EpollFlags::EPOLLIN.0,
        data: 1,
    };
    epoll.control(&file, descriptor, &counted, Control::Add(event))
}

/// The first process, with all of that.
fn filled(program: &Program) -> Result<Lone, &'static str> {
    let files = FdTable::new(vfs::DEFAULT_NOFILE);
    open_all(&program.vfs, &files)
        .and_then(|()| add_epoll(&files))
        .map_err(|_| "a file does not open")?;
    let lone = first(program, files)?;
    // Whom a file signals has to be found, and does not lose the signal.
    lone.process.publish();
    signal::set_mask_of(lone.thread(), 1 << (TOLD.0 - 1));
    let files = lone.thread().live_files().expect("it has not ended");
    let asked = ask(&program.vfs, &lone, &files);
    if asked.is_err() {
        lone.end();
        return Err("a lock is not taken");
    }
    Ok(lone)
}

/// The record names what the process has.
fn has_what_it_asked_for(record: &Record) -> TestResult {
    let table = &record.descriptors[0];
    let file = |descriptor: i32| {
        let number = table.descriptors[descriptor as usize].file;
        &record.files[number as usize - 1]
    };
    let written = file(WRITTEN).number;
    let all: usize = record.locks.iter().map(|own| own.locks.len()).sum();
    check(all == 4, "not four locks")?;
    let of_process = record.locks.iter().find(|own| own.descriptors != 0);
    let of_process = of_process.ok_or("no lock of the process")?;
    let spans = |lock: &Lock| (lock.first, lock.last, lock.is_exclusive);
    check(
        of_process
            .locks
            .iter()
            .map(spans)
            .eq([(0, 3, true), (6, 7, false)]),
        "other locks of the process",
    )?;
    let own = |is_whole, number| {
        let is_it = |own: &&handover::parts::Locks| {
            (own.descriptors, own.is_whole, own.file) == (0, is_whole, number)
        };
        record.locks.iter().any(|own| is_it(&own))
    };
    check(own(false, written), "no lock of an open file")?;
    check(own(true, file(READ).number), "no lock of a whole file")?;
    let [leased, broken, shared] = [LEASED, BROKEN, SHARED].map(|descriptor| {
        let number = file(descriptor).number;
        record.leases.iter().find(|lease| lease.file == number)
    });
    let is_over = |lease: &handover::parts::Lease| lease.over_at.is_some();
    check(leased.map(is_over) == Some(false), "no lease")?;
    check(broken.map(is_over) == Some(true), "no end of a lease")?;
    let is_to_share = |lease: &handover::parts::Lease| lease.shared_at.is_some();
    let ends = shared.map(|lease| (is_to_share(lease), is_over(lease)));
    check(ends == Some((true, false)), "a lease that is not shared")?;
    let notice = file(LEASED).notice.as_ref().ok_or("nobody to signal")?;
    check(
        (notice.signal, &notice.to) == (TOLD.0, &Hearer::Process(1)),
        "another one to signal",
    )
}

/// Looks at the same files in the process that came back, and lets others in
/// the way.
fn look(vfs: &Vfs, files: &FdTable) -> Result<TestResult, Errno> {
    let mut rest = [0; 10];
    let len = files.get(AGAIN)?.read(&mut rest)?;
    if rest[..len] != TEXT[4..] || files.get(READ)?.position() != 10 {
        return Ok(Err("another position"));
    }
    if files.get(WRITTEN)?.position() != 10 || !Arc::ptr_eq(&files.get(READ)?, &files.get(AGAIN)?) {
        return Ok(Err("another file"));
    }
    if files.get(NULL)?.write(TEXT)? != TEXT.len() {
        return Ok(Err("another device"));
    }
    if files.get(PLACE)?.read(&mut rest) != Err(Errno::EBADF) {
        return Ok(Err("a place is an open file"));
    }
    let gone = files.get(GONE)?;
    gone.seek(0, Whence::Set)?;
    if gone.read(&mut rest)? != TEXT.len() || rest != TEXT {
        return Ok(Err("a file without a name has other bytes"));
    }
    for file in [&gone, &files.get(READ)?] {
        file.set_position(if Arc::ptr_eq(file, &gone) { 10 } else { 4 })?;
    }

    // Somebody else, who finds each lock and lease.
    let other = FdTable::new(1);
    other.insert(write_to(vfs, b"/data")?, false)?;
    let taken = locks::flock(&*other.get(0)?, FlockOp::LOCK_EX.0 | NOW);
    if taken != Err(Errno::EAGAIN) {
        return Ok(Err("a lock of a whole file is gone"));
    }
    for (start, wanted) in [(0, true), (4, false), (6, true), (8, false), (30, true)] {
        let lock = span(LockType::F_WRLCK, start, 1);
        let found = locks::fcntl(&other, 0, FcntlCmd::F_OFD_GETLK, &lock)?;
        let is_free = found.is_none_or(|found| found.l_type == LockType::F_UNLCK.0);
        if is_free == wanted {
            return Ok(Err("not the bytes that were locked"));
        }
    }
    let of = |descriptor| leases::get(&*files.get(descriptor)?);
    if of(LEASED)? != LockType::F_RDLCK.0 as u64 || of(BROKEN)? != LockType::F_UNLCK.0 as u64 {
        return Ok(Err("another lease"));
    }
    if of(SHARED)? != LockType::F_RDLCK.0 as u64 {
        return Ok(Err("a lease that nobody is to share"));
    }
    Ok(Ok(()))
}

pub fn open_files_come_back() -> TestResult {
    let program = Program::new()?;
    let lone = filled(&program)?;
    let leave = || left(&lone, &UtsNs::initial(), &program.vfs);
    let left = || leave().map_err(|_| "the process cannot be kept");
    let result = left().and_then(|holding| {
        has_what_it_asked_for(holding.record())?;
        // That checks whether the parts of the record fit together, too.
        let programs = Programs::leave(holding, &mut page()?, &room(u64::MAX));
        drop(programs.map_err(|_| "leaving the process failed")?);
        leaves_alone(&program, leave)?;
        left()
    });
    lone.end();
    let holding = result?;
    let record = holding.record();
    let before = owners(record);
    let result = come_back(record);
    let after = owners(record);
    drop(holding);
    result?;
    check(after == before, "a page has another count of owners")
}

fn come_back(record: &Record) -> TestResult {
    let (arrived, mut next) = arrive_all(record).map_err(|_| "it cannot be made")?;
    let entered = arrived.enter(record, &mut next.files).map_err(|error| {
        log!(Error, "ktest: {error}");
        "it has no place"
    })?;
    let task = { entered }.threads.pop().ok_or("no thread")?;
    let lone = Lone::of(task);
    let files = lone.thread().live_files().expect("it has not ended");
    let looked = look(&next.vfs, &files).map_err(|_| "a file does not do what it did");
    let result = looked
        .and_then(|result| result)
        .and_then(|()| leaves(&lone, record, &next.vfs))
        .and_then(|()| lets_go(&next.vfs, &lone));
    lone.process.set_alarm(Setting::default());
    drop(files);
    lone.end();
    result?;
    // With the process its locks go.
    let data = write_to(&next.vfs, b"/data").map_err(|_| "it does not open")?;
    let taken = locks::flock(&data, FlockOp::LOCK_EX.0 | NOW);
    check(taken.is_ok(), "a lock of nobody stays")?;
    let other = FdTable::new(1);
    let whole = span(LockType::F_WRLCK, 0, 0);
    let taken = other
        .insert(data, false)
        .and_then(|_| locks::fcntl(&other, 0, FcntlCmd::F_OFD_SETLK, &whole));
    check(taken.is_ok(), "a lock of some bytes stays")?;
    check(write_to(&next.vfs, b"/leased").is_ok(), "a lease stays")
}

/// Who writes to a file with a lease waits, and the process hears of it.
fn lets_go(vfs: &Vfs, lone: &Lone) -> TestResult {
    let written = write_to(vfs, b"/leased").map(drop);
    check(written == Err(Errno::EAGAIN), "a lease keeps nobody out")?;
    let holding = left(lone, &UtsNs::initial(), vfs);
    let holding = holding.map_err(|_| "it cannot be kept again")?;
    let pending = &holding.record().processes[0].pending;
    let is_told = pending
        .iter()
        .any(|signal| signal.info[..4] == TOLD.0.to_ne_bytes());
    check(is_told, "nobody hears of a lease")
}

/// Each of these is refused, and does not harm what comes after.
pub fn takes_no_file_that_it_cannot_open() -> TestResult {
    fn node(record: &mut Record) -> &mut handover::parts::Node {
        let nodes = record
            .files
            .iter_mut()
            .filter_map(|file| match &mut file.to {
                To::Node(node) if file.notice.is_some() => Some(node),
                _ => None,
            });
        { nodes }.next().expect("one has a lease")
    }
    let wrong: [Damage; 7] = [
        ("a file that is not there", |record| {
            node(record).place.file = 1000
        }),
        ("an opener that is not there", |record| {
            node(record).opener = 1000
        }),
        ("a signal", |record| {
            let mut notices = record
                .files
                .iter_mut()
                .filter_map(|file| file.notice.as_mut());
            notices.next().expect("one signals").signal = 65
        }),
        ("a process to signal", |record| {
            let mut notices = record
                .files
                .iter_mut()
                .filter_map(|file| file.notice.as_mut());
            notices.next().expect("one signals").to = Hearer::Process(4_000_000)
        }),
        ("an epoll of a descriptor that no file has", |record| {
            record.interests[0].interests[0].descriptor = 1 << 31
        }),
        ("locks that exclude each other", |record| {
            let own = record.locks.iter().find(|own| own.descriptors != 0);
            let mut own = own.expect("the process has some").clone();
            own.descriptors = 0;
            record.locks.push(own)
        }),
        ("a descriptor that no table has", |record| {
            record.descriptors[0].descriptors[0].number = u32::MAX
        }),
    ];
    let program = Program::new()?;
    let lone = filled(&program)?;
    let holding = left(&lone, &UtsNs::initial(), &program.vfs);
    lone.end();
    let holding = holding.map_err(|_| "the process cannot be kept")?;
    let record = holding.record();
    let before = owners(record);
    let (mut arrived, mut next) = arrive_all(record).map_err(|_| "it cannot be made")?;
    let published = arrived.publish(record, &mut next.files);
    let result = wrong.iter().try_for_each(|(what, change)| {
        let mut record = record.clone();
        change(&mut record);
        let is_refused = arrived.open(&record, &mut next.files).is_err();
        if !is_refused {
            log!(Error, "ktest: takes {what}");
        }
        check(is_refused, "it opens a file that it cannot")
    });
    let opened = arrived.open(record, &mut next.files);
    let task = arrived.threads.pop();
    drop(arrived);
    let lone = Lone::of(task.ok_or("no thread")?);
    let result = result.and_then(|()| {
        check(published.is_ok() && opened.is_ok(), "it takes no good one")?;
        leaves(&lone, record, &next.vfs)
    });
    lone.end();
    drop(next);
    let after = owners(record);
    drop(holding);
    result?;
    check(after == before, "a page has another count of owners")
}
