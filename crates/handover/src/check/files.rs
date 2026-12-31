//! Whether what is about open files names what is there, whether the locks on a
//! file and the watches of an instance are in order, and whether whoever stores to
//! a file through a mapping may.

use super::{
    each, exists, find, list_of,
    mounts::{has_file_again, inode_at, is_file_of},
    namespaces, nets, sort_by_key, Checked, NO_CREDENTIALS, NO_EPOLL, NO_FILE, NO_OBJECT,
    NO_PROCESS, NO_TERMINAL, NO_THREAD, SIGNALS,
};
use crate::{
    parts::{
        Contents, End, Event, File, Heard, Hearer, Lease, Lock, Locks, Machine, MappedFile,
        Mapping, Node, Notice, Protection, To, Unread, Watch, Watcher, Watches,
    },
    section::Section,
    Error, Record, Why,
};

/// The last byte that a lock may have.
pub(super) const LAST_BYTE: u64 = i64::MAX as u64;
/// `O_ACCMODE` and `O_RDWR`, which a file has to be open with for a mapping that
/// takes stores.
const ACCESS: u32 = 0o3;
const READ_AND_WRITE: u32 = 0o2;
/// The highest number of an error.
pub(super) const ERRORS: u32 = 4095;
/// All `IN_*` of an event that a watch may ask for.
const EVENTS: u32 = 0xfff;
/// `IN_EXCL_UNLINK` and `IN_ONESHOT`, which a watch keeps besides.
const WAYS: u32 = 1 << 26 | 1 << 31;
/// `IN_UNMOUNT`, `IN_Q_OVERFLOW`, `IN_IGNORED` and `IN_ISDIR`, which an event
/// may be or have besides.
const TOLD: u32 = 1 << 13 | OVERFLOW | 1 << 15 | 1 << 30;
const OVERFLOW: u32 = 1 << 14;
/// The process of a lock that a file has itself.
const NOBODY: i32 = -1;

pub fn check(record: &Record) -> Result<(), Error> {
    each(&record.files, |file| check_file(record, file))?;
    check_fifos(record).map_err(|why| why.of(File::NAME))?;
    each(&record.locks, |locks| check_locks(record, locks))?;
    let last_of = |locks: &Locks| locks.locks.last().map(|lock| lock.last);
    let first_of = |locks: &Locks| locks.locks.first().map(|lock| lock.first);
    let in_order = record.locks.is_sorted_by(|one, next| {
        let of = |locks: &Locks| (locks.file, locks.descriptors, locks.is_whole);
        of(one) < of(next) || of(one) == of(next) && last_of(one) < first_of(next)
    });
    if !in_order {
        return Err(Why::Value("locks out of order").of(Locks::NAME));
    }
    each(&record.leases, |lease| is_node(record, lease.file))?;
    match record.machine.translator {
        0 => Ok(()),
        file => is_node(record, file).map_err(|what| Why::Value(what).of(Machine::NAME)),
    }?;
    if !record.leases.is_sorted_by(|one, next| one.file < next.file) {
        return Err(Why::Value("leases out of order").of(Lease::NAME));
    }
    each(&record.watches, |own| check_watches(record, own))?;
    let last_of = |own: &Watches| own.watches.last().map(|watch| watch.descriptor);
    let first_of = |own: &Watches| own.watches.first().map(|watch| watch.descriptor);
    let in_order = record.watches.is_sorted_by(|one, next| {
        one.file < next.file || one.file == next.file && last_of(one) < first_of(next)
    });
    if !in_order {
        return Err(Why::Value("watches out of order").of(Watches::NAME));
    }
    each(&record.heard, |own| check_events(record, own))?;
    if !record.heard.is_sorted_by_key(|own| own.file) {
        return Err(Why::Value("events out of order").of(Heard::NAME));
    }
    each(&record.unread, |own| check_text(record, own))?;
    if !record.unread.is_sorted_by_key(|own| own.file) {
        return Err(Why::Value("texts out of order").of(Unread::NAME));
    }
    each(&record.mapped_files, |mapped| check_mapped(record, mapped))?;
    let rise = |one: &MappedFile, next: &MappedFile| one.object < next.object;
    if !record.mapped_files.is_sorted_by(rise) {
        return Err(Why::Value("objects out of order").of(MappedFile::NAME));
    }
    each(&record.spaces, |space| {
        let mut shared = space.mappings.iter().filter(|mapping| mapping.is_shared);
        shared.try_for_each(|mapping| check_shared(record, mapping))
    })
}

fn check_mapped(record: &Record, mapped: &MappedFile) -> Checked {
    let object = find(&record.objects, |at| at.number, mapped.object).ok_or(NO_OBJECT)?;
    let Contents::File(place) = &object.contents else {
        return Err("an object of no file");
    };
    let file = find(&record.files, |at| at.number, mapped.file).ok_or(NO_FILE)?;
    match &file.to {
        To::Node(node) if node.place == *place => {}
        _ => return Err("a file at another place than its object"),
    }
    match mapped.takes_stores && file.flags & ACCESS != READ_AND_WRITE {
        true => Err("stores to a file that is not open for them"),
        false => Ok(()),
    }
}

/// `mapping` is one that others see the stores of.
fn check_shared(record: &Record, mapping: &Mapping) -> Checked {
    let object = find(&record.objects, |at| at.number, mapping.object).ok_or(NO_OBJECT)?;
    if !matches!(object.contents, Contents::File(_)) {
        return Ok(());
    }
    let through = find(&record.mapped_files, |at| at.object, mapping.object);
    let through = through.ok_or("a shared mapping of a file that is not open")?;
    match mapping.protection.contains(Protection::WRITE) && !through.takes_stores {
        true => Err("stores to a file that takes none"),
        false => Ok(()),
    }
}

fn check_file(record: &Record, file: &File) -> Checked {
    if let Some(notice) = &file.notice {
        check_notice(record, notice)?;
    }
    match &file.to {
        To::Line(line) if line.is_hung_up && line.outlives_hangup => {
            Err("a hangup of a file that outlives them")
        }
        To::Line(line) => {
            exists(
                &record.terminals,
                |at| at.number,
                line.terminal,
                NO_TERMINAL,
            )?;
            check_node(record, &line.node)
        }
        // Its terminal is looked for with the others.
        To::Master(master) => check_node(record, &master.node),
        // So is its queue.
        To::Queue(own) => check_node(record, &own.node),
        To::Pipe(end) => check_end(record, end),
        To::Fifo(fifo) => {
            check_end(record, &fifo.end)?;
            check_node(record, &fifo.node)
        }
        // Its queue has one file, which is looked for with the devices.
        To::Tun(opening) => check_node(record, &opening.node),
        To::EventFd(number) => exists(&record.eventfds, |at| at.number, *number, "no such eventfd"),
        To::TimerFd(number) => exists(&record.timerfds, |at| at.number, *number, "no such timerfd"),
        To::Signals(_) => Ok(()),
        To::TcpSocket(number) => exists(
            &record.tcp_sockets,
            |at| at.number,
            *number,
            "no such socket",
        ),
        To::Epoll(number) => exists(&record.epolls, |at| at.number, *number, NO_EPOLL),
        // Whoever has it is looked for with the serial numbers.
        To::PidFd(_) => Ok(()),
        // Each has one file, which is looked for with the queues and the rings.
        To::NativeQueue(_) | To::IoRing(_) => Ok(()),
        // Each has one file, which is looked for with the sockets.
        To::Unix(_)
        | To::UdpSocket(_)
        | To::RawSocket(_)
        | To::PacketSocket(_)
        | To::NetlinkSocket(_) => Ok(()),
        To::Node(node) => check_node(record, node),
        To::Written(written) => {
            // It goes by who opened it.
            if written.node.opener == 0 {
                return Err(NO_CREDENTIALS);
            }
            nets::exists(record, written.net)?;
            check_node(record, &written.node)
        }
        To::Namespace(own) => {
            has_credentials(record, own.opener)?;
            namespaces::is_there(record, own.kind, own.namespace)?;
            own.place
                .iter()
                .try_for_each(|place| is_file_of(record, own, place))
        }
        To::Watcher(watcher) => match watcher.last < 0 {
            true => Err("a descriptor below 0"),
            false => Ok(()),
        },
        To::BpfProgram(number) => super::bpf::is_program(record, *number),
        To::BpfMap(number) => super::bpf::is_map(record, *number),
    }
}

fn check_end(record: &Record, end: &End) -> Checked {
    exists(&record.pipes, |pipe| pipe.number, end.pipe, "no such pipe")
}

/// Whether all who open one FIFO meet at one pipe, and nobody else has that.
fn check_fifos(record: &Record) -> Result<(), Why> {
    let mut named = list_of(record.files.len())?;
    let mut nameless = list_of(record.files.len())?;
    for file in &record.files {
        match &file.to {
            To::Fifo(fifo) => {
                let inode = inode_at(record, &fifo.node.place).map_err(Why::Value)?;
                named.push((fifo.end.pipe, inode));
            }
            To::Pipe(end) => nameless.push(end.pipe),
            _ => {}
        }
    }
    sort_by_key(&mut nameless, |pipe| *pipe);
    if named
        .iter()
        .any(|(pipe, _)| nameless.binary_search(pipe).is_ok())
    {
        return Err(Why::Value("a pipe with a name and without"));
    }
    sort_by_key(&mut named, |own| *own);
    named.dedup();
    if !named.is_sorted_by(|(one, _), (next, _)| one < next) {
        return Err(Why::Value("one pipe for two files"));
    }
    sort_by_key(&mut named, |(_, inode)| *inode);
    match named.is_sorted_by(|(_, one), (_, next)| one < next) {
        true => Ok(()),
        false => Err(Why::Value("two pipes for one file")),
    }
}

fn check_node(record: &Record, node: &Node) -> Checked {
    has_credentials(record, node.opener)?;
    match node.errors.iter().any(|&error| error > ERRORS) {
        true => Err("no such error"),
        false => Ok(()),
    }
}

/// `number` may be 0, for none.
pub(super) fn has_credentials(record: &Record, number: u32) -> Checked {
    match number {
        0 => Ok(()),
        _ => exists(&record.credentials, |at| at.number, number, NO_CREDENTIALS),
    }
}

fn check_notice(record: &Record, notice: &Notice) -> Checked {
    let process = |pid| exists(&record.processes, |at| at.pid, pid, NO_PROCESS);
    if notice.signal > SIGNALS {
        return Err("no such signal");
    }
    match notice.to {
        // Those are gone.
        Hearer::Thread(0) | Hearer::Process(0) => {}
        Hearer::Thread(tid) => exists(&record.threads, |at| at.tid, tid, NO_THREAD)?,
        Hearer::Process(pid) => process(pid)?,
        Hearer::Nobody | Hearer::Group(_) => {}
    }
    match &notice.chooser {
        Some(chooser) => {
            has_credentials(record, chooser.credentials)?;
            match chooser.process {
                0 => Ok(()),
                pid => process(pid),
            }
        }
        None => Ok(()),
    }
}

/// Whether the open file `number` has a place in a filesystem.
pub(super) fn is_node(record: &Record, number: u32) -> Checked {
    let file = find(&record.files, |at| at.number, number).ok_or(NO_FILE)?;
    match file.to {
        To::Node(_) | To::Written(_) | To::Fifo(_) | To::Tun(_) => Ok(()),
        To::Line(_)
        | To::Master(_)
        | To::Queue(_)
        | To::Pipe(_)
        | To::EventFd(_)
        | To::TimerFd(_)
        | To::Signals(_)
        | To::Epoll(_)
        | To::NativeQueue(_)
        | To::IoRing(_)
        | To::PidFd(_)
        | To::TcpSocket(_)
        | To::UdpSocket(_)
        | To::RawSocket(_)
        | To::PacketSocket(_)
        | To::NetlinkSocket(_)
        | To::Unix(_)
        | To::Watcher(_)
        | To::BpfProgram(_)
        | To::BpfMap(_)
        | To::Namespace(_) => Err("a file without a place"),
    }
}

fn watcher(record: &Record, number: u32) -> Result<&Watcher, &'static str> {
    let file = find(&record.files, |at| at.number, number).ok_or(NO_FILE)?;
    match &file.to {
        To::Watcher(watcher) => Ok(watcher),
        To::Line(_)
        | To::Master(_)
        | To::Queue(_)
        | To::Pipe(_)
        | To::EventFd(_)
        | To::TimerFd(_)
        | To::Signals(_)
        | To::Epoll(_)
        | To::NativeQueue(_)
        | To::IoRing(_)
        | To::PidFd(_)
        | To::TcpSocket(_)
        | To::UdpSocket(_)
        | To::RawSocket(_)
        | To::PacketSocket(_)
        | To::NetlinkSocket(_)
        | To::Unix(_)
        | To::Node(_)
        | To::Written(_)
        | To::BpfProgram(_)
        | To::BpfMap(_)
        | To::Fifo(_)
        | To::Tun(_)
        | To::Namespace(_) => Err("a file that watches nothing"),
    }
}

fn check_watches(record: &Record, own: &Watches) -> Checked {
    let last = watcher(record, own.file)?.last;
    let is_there = |watch: &Watch| 0 < watch.descriptor && watch.descriptor <= last;
    let rise = |one: &Watch, next: &Watch| one.descriptor < next.descriptor;
    let watches = &own.watches[..];
    if watches.is_empty() || !watches.iter().all(is_there) || !watches.is_sorted_by(rise) {
        return Err("descriptors out of order");
    }
    watches.iter().try_for_each(|watch| {
        if watch.mask & !(EVENTS | WAYS) != 0 {
            return Err("no such events");
        }
        if !has_file_again(record, watch.filesystem) {
            return Err("no such filesystem");
        }
        let mut mounted = record.mounted_filesystems.iter();
        match mounted.any(|own| own.filesystem == watch.filesystem) {
            true => Ok(()),
            false => Err("a filesystem that is mounted nowhere"),
        }
    })
}

fn check_events(record: &Record, own: &Heard) -> Checked {
    let last = watcher(record, own.file)?.last;
    if own.events.is_empty() {
        return Err("no events");
    }
    own.events.iter().try_for_each(|event| {
        let says_that_some_are_lost = event.mask == OVERFLOW;
        let is_of_none = event.watch == -1;
        let is_there = is_of_none || 0 < event.watch && event.watch <= last;
        if !is_there || is_of_none != says_that_some_are_lost {
            return Err("an event of no watch");
        }
        if event.mask & !(EVENTS | TOLD) != 0 {
            return Err("no such event");
        }
        let name = &event.name.0;
        match name.len() <= Event::NAME && !name.contains(&0) {
            true => Ok(()),
            false => Err("no such name"),
        }
    })
}

fn check_locks(record: &Record, locks: &Locks) -> Checked {
    exists(&record.files, |at| at.number, locks.file, NO_FILE)?;
    let is_own = locks.descriptors == 0;
    if !is_own {
        let number = locks.descriptors;
        exists(&record.descriptors, |at| at.number, number, "no such table")?;
    }
    let all = &locks.locks[..];
    let has_owner = |lock: &Lock| match locks.is_whole {
        true => lock.process == NOBODY || lock.process > 0,
        false => (lock.process == NOBODY) == is_own,
    };
    if !all.iter().all(has_owner) {
        return Err("a lock of another owner");
    }
    let covers_all = |lock: &Lock| lock.first == 0 && lock.last == LAST_BYTE;
    if locks.is_whole && !(is_own && matches!(all, [lock] if covers_all(lock))) {
        return Err("a lock on a part of a whole");
    }
    let is_there = |lock: &Lock| lock.first <= lock.last && lock.last <= LAST_BYTE;
    let rise = all.is_sorted_by(|one, next| one.last < next.first);
    match !all.is_empty() && all.iter().all(is_there) && rise {
        true => Ok(()),
        false => Err("bytes out of order"),
    }
}

fn check_text(record: &Record, own: &Unread) -> Checked {
    let file = find(&record.files, |at| at.number, own.file).ok_or(NO_FILE)?;
    match &file.to {
        To::Written(written) if !written.is_over && !own.text.0.is_empty() => Ok(()),
        To::Written(_) => Err("a text that is over"),
        To::Line(_)
        | To::Master(_)
        | To::Queue(_)
        | To::Pipe(_)
        | To::EventFd(_)
        | To::TimerFd(_)
        | To::Signals(_)
        | To::Epoll(_)
        | To::NativeQueue(_)
        | To::IoRing(_)
        | To::PidFd(_)
        | To::TcpSocket(_)
        | To::UdpSocket(_)
        | To::RawSocket(_)
        | To::PacketSocket(_)
        | To::NetlinkSocket(_)
        | To::Unix(_)
        | To::Node(_)
        | To::Watcher(_)
        | To::BpfProgram(_)
        | To::BpfMap(_)
        | To::Fifo(_)
        | To::Tun(_)
        | To::Namespace(_) => Err("a text of another file"),
    }
}
