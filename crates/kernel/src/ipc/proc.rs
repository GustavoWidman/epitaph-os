//! `/proc/sysvipc`, and the limits in `/proc/sys/kernel` and
//! `/proc/sys/fs/mqueue`, of the reader's namespace.

use alloc::{format, string::String};
use core::{fmt::Write, ops::RangeInclusive, str::FromStr};

use ::ipc::mq::{LONGEST_MESSAGE, MOST_MESSAGES};
use abi::Errno;

use super::{Limit, Namespace};
use crate::{mm::PAGE_SIZE, process, procfs::Piece};

/// The places in a table, which bound how many objects there can be.
const PLACES: u64 = 1 << ::ipc::INDEX_BITS;
/// How many objects a piece of a table has.
const MOST: usize = 128;

pub fn shm(piece: &mut Piece) {
    let header =
        "       key      shmid perms                  size  cpid  lpid nattch   uid   gid  cuid  \
         cgid      atime      dtime      ctime                   rss                  swap\n";
    if piece.is_first() {
        piece.lines.push(header);
    }
    let from = piece.from() as u32;
    for (id, perm, it) in Namespace::current().shm.list(from, MOST) {
        piece.takes(id as u64 % PLACES);
        let _ = writeln!(
            piece.lines,
            "{:10} {id:10}  {:4o} {:21} {:5} {:5}  {:5} {:5} {:5} {:5} {:5} {:10} {:10} {:10} \
             {:21} {:21}",
            perm.key,
            perm.mode,
            it.size,
            process::shown(it.creator),
            process::shown(it.last),
            it.attached,
            perm.uid,
            perm.gid,
            perm.cuid,
            perm.cgid,
            it.attach_time,
            it.detach_time,
            it.change_time,
            it.resident().next_multiple_of(PAGE_SIZE as u64),
            0,
        );
    }
}

pub fn sem(piece: &mut Piece) {
    let header =
        "       key      semid perms      nsems   uid   gid  cuid  cgid      otime      ctime\n";
    if piece.is_first() {
        piece.lines.push(header);
    }
    let from = piece.from() as u32;
    for (id, it) in Namespace::current().sem.list(from, MOST) {
        piece.takes(id as u64 % PLACES);
        let perm = it.perm;
        let _ = writeln!(
            piece.lines,
            "{:10} {id:10}  {:4o} {:10} {:5} {:5} {:5} {:5} {:10} {:10}",
            perm.key,
            perm.mode,
            it.count,
            perm.uid,
            perm.gid,
            perm.cuid,
            perm.cgid,
            it.operated,
            it.changed,
        );
    }
}

pub fn msg(piece: &mut Piece) {
    let header =
        "       key      msqid perms      cbytes       qnum lspid lrpid   uid   gid  cuid  cgid      \
         stime      rtime      ctime\n";
    if piece.is_first() {
        piece.lines.push(header);
    }
    let from = piece.from() as u32;
    for (id, it) in Namespace::current().msg.list(from, MOST) {
        piece.takes(id as u64 % PLACES);
        let (perm, times) = (it.perm, it.times);
        let _ = writeln!(
            piece.lines,
            "{:10} {id:10}  {:4o}  {:10} {:10} {:5} {:5} {:5} {:5} {:5} {:5} {:10} {:10} {:10}",
            perm.key,
            perm.mode,
            it.bytes,
            it.messages,
            process::shown(times.sender),
            process::shown(times.receiver),
            perm.uid,
            perm.gid,
            perm.cuid,
            perm.cgid,
            times.sent,
            times.received,
            times.changed,
        );
    }
}

/// The kinds of objects, each with numbers of its own.
#[derive(Clone, Copy)]
pub enum Object {
    Message,
    Semaphore,
    Segment,
}

impl Object {
    /// The number that [`Object::request_id`] chose, until it is used.
    pub fn next_id(self) -> Option<u32> {
        let ns = Namespace::current();
        match self {
            Self::Message => ns.msg.next_id(),
            Self::Semaphore => ns.sem.next_id(),
            Self::Segment => ns.shm.next_id(),
        }
    }

    /// Asks for the number `id` for the next object of the kind.
    pub fn request_id(self, id: u32) {
        let ns = Namespace::current();
        match self {
            Self::Message => ns.msg.request_id(id),
            Self::Semaphore => ns.sem.request_id(id),
            Self::Segment => ns.shm.request_id(id),
        }
    }
}

fn show(limit: fn(&Namespace) -> &Limit) -> String {
    format!("{}\n", limit(&Namespace::current()).get())
}

/// Sets the limit to the number in `text`, which is one of `allowed`.
fn set(
    limit: fn(&Namespace) -> &Limit,
    allowed: RangeInclusive<u64>,
    text: &[u8],
) -> vfs::Result<()> {
    let number = parse(
        core::str::from_utf8(text)
            .map_err(|_| Errno::EINVAL)?
            .trim(),
    );
    let number = number.filter(|number| allowed.contains(number));
    limit(&Namespace::current()).set(number.ok_or(Errno::EINVAL)?);
    Ok(())
}

fn parse(text: &str) -> Option<u64> {
    u64::from_str(text).ok()
}

/// The text and the write of a limit, which is one of `$allowed`.
macro_rules! limit {
    ($show:ident, $set:ident, $($field:ident).+, $allowed:expr) => {
        pub fn $show() -> String {
            show(|namespace| &namespace.$($field).+)
        }

        pub fn $set(text: &[u8]) -> vfs::Result<()> {
            set(|namespace| &namespace.$($field).+, $allowed, text)
        }
    };
}

const INT_MAX: u64 = i32::MAX as u64;

limit!(shmmax, set_shmmax, shm.max, 0..=u64::MAX);
limit!(shmall, set_shmall, shm.all, 0..=u64::MAX);
limit!(shmmni, set_shmmni, shm.count, 0..=PLACES);
limit!(msgmax, set_msgmax, msg.message, 0..=INT_MAX);
limit!(msgmnb, set_msgmnb, msg.room, 0..=INT_MAX);
limit!(msgmni, set_msgmni, msg.count, 0..=PLACES);

limit!(
    mq_msg_max,
    set_mq_msg_max,
    mqueue.most_messages,
    1..=MOST_MESSAGES
);
limit!(
    mq_msgsize_max,
    set_mq_msgsize_max,
    mqueue.most_size,
    128..=LONGEST_MESSAGE
);
limit!(
    mq_msg_default,
    set_mq_msg_default,
    mqueue.messages,
    1..=MOST_MESSAGES
);
limit!(
    mq_msgsize_default,
    set_mq_msgsize_default,
    mqueue.size,
    128..=LONGEST_MESSAGE
);
limit!(mq_queues_max, set_mq_queues_max, mqueue.count, 0..=INT_MAX);

/// `/proc/sys/kernel/sem`: the semaphores in a set and in all, the
/// operations in a call, and the sets.
pub fn sem_limits() -> String {
    let sem = &Namespace::current().sem;
    let [per_set, all, ops, count] = [&sem.per_set, &sem.all, &sem.ops, &sem.count].map(Limit::get);
    format!("{per_set}\t{all}\t{ops}\t{count}\n")
}

/// Sets the limits from the first on, as many as `text` has.
pub fn set_sem_limits(text: &[u8]) -> vfs::Result<()> {
    let text = core::str::from_utf8(text).map_err(|_| Errno::EINVAL)?;
    let sem = &Namespace::current().sem;
    let limits = [
        (&sem.per_set, INT_MAX),
        (&sem.all, INT_MAX),
        (&sem.ops, INT_MAX),
        (&sem.count, PLACES),
    ];
    for ((limit, max), number) in limits.into_iter().zip(text.split_whitespace()) {
        let number = parse(number).filter(|&number| number <= max);
        limit.set(number.ok_or(Errno::EINVAL)?);
    }
    Ok(())
}
