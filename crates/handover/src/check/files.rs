//! Whether what is about open files names what is there, and whether the locks
//! on a file are in order.

use super::{
    each, exists, find, Checked, NO_CREDENTIALS, NO_EPOLL, NO_FILE, NO_PROCESS, NO_TERMINAL,
    NO_THREAD, SIGNALS,
};
use crate::{
    parts::{File, Hearer, Lease, Lock, Locks, Notice, To},
    section::Section,
    Error, Record, Why,
};

/// The last byte that a lock may have.
const LAST_BYTE: u64 = i64::MAX as u64;
/// The highest number of an error.
const ERRORS: u32 = 4095;
/// The process of a lock that a file has itself.
const NOBODY: i32 = -1;

pub fn check(record: &Record) -> Result<(), Error> {
    each(&record.files, |file| check_file(record, file))?;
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
    match record.leases.is_sorted_by(|one, next| one.file < next.file) {
        true => Ok(()),
        false => Err(Why::Value("leases out of order").of(Lease::NAME)),
    }
}

fn check_file(record: &Record, file: &File) -> Checked {
    if let Some(notice) = &file.notice {
        check_notice(record, notice)?;
    }
    match &file.to {
        To::Line(line) => exists(
            &record.terminals,
            |at| at.number,
            line.terminal,
            NO_TERMINAL,
        ),
        To::Pipe(end) => exists(&record.pipes, |pipe| pipe.number, end.pipe, "no such pipe"),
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
        // Each has one file, which is looked for with the sockets.
        To::Unix(_) => Ok(()),
        To::Node(node) => {
            has_credentials(record, node.opener)?;
            match node.errors.iter().any(|&error| error > ERRORS) {
                true => Err("no such error"),
                false => Ok(()),
            }
        }
    }
}

/// `number` may be 0, for none.
fn has_credentials(record: &Record, number: u32) -> Checked {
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
fn is_node(record: &Record, number: u32) -> Checked {
    let file = find(&record.files, |at| at.number, number).ok_or(NO_FILE)?;
    match file.to {
        To::Node(_) => Ok(()),
        To::Line(_)
        | To::Pipe(_)
        | To::EventFd(_)
        | To::TimerFd(_)
        | To::Signals(_)
        | To::Epoll(_)
        | To::PidFd(_)
        | To::TcpSocket(_)
        | To::Unix(_) => Err("a file without a place"),
    }
}

fn check_locks(record: &Record, locks: &Locks) -> Checked {
    exists(&record.files, |at| at.number, locks.file, NO_FILE)?;
    let is_own = locks.descriptors == 0;
    if !is_own {
        let number = locks.descriptors;
        exists(&record.descriptors, |at| at.number, number, "no such table")?;
    }
    let all = &locks.locks[..];
    if all.iter().any(|lock| (lock.process == NOBODY) != is_own) {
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
