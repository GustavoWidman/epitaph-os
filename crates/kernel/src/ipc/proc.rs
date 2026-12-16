//! `/proc/sysvipc`, and the limits in `/proc/sys/kernel` and
//! `/proc/sys/fs/mqueue`, of the reader's namespace.

use alloc::{format, string::String};
use core::{ops::RangeInclusive, str::FromStr};

use ::ipc::mq::{LONGEST_MESSAGE, MOST_MESSAGES};
use abi::Errno;

use super::{Limit, Namespace};
use crate::{mm::PAGE_SIZE, process};

/// The places in a table, which bound how many objects there can be.
const PLACES: u64 = 1 << ::ipc::INDEX_BITS;

pub fn shm() -> String {
    let mut text = String::from(
        "       key      shmid perms                  size  cpid  lpid nattch   uid   gid  cuid  \
         cgid      atime      dtime      ctime                   rss                  swap\n",
    );
    for (id, perm, it) in Namespace::current().shm.list() {
        text += &format!(
            "{:10} {id:10}  {:4o} {:21} {:5} {:5}  {:5} {:5} {:5} {:5} {:5} {:10} {:10} {:10} \
             {:21} {:21}\n",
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
    text
}

pub fn sem() -> String {
    let mut text = String::from(
        "       key      semid perms      nsems   uid   gid  cuid  cgid      otime      ctime\n",
    );
    for (id, it) in Namespace::current().sem.list() {
        let perm = it.perm;
        text += &format!(
            "{:10} {id:10}  {:4o} {:10} {:5} {:5} {:5} {:5} {:10} {:10}\n",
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
    text
}

pub fn msg() -> String {
    let mut text = String::from(
        "       key      msqid perms      cbytes       qnum lspid lrpid   uid   gid  cuid  cgid      \
         stime      rtime      ctime\n",
    );
    for (id, it) in Namespace::current().msg.list() {
        let (perm, times) = (it.perm, it.times);
        text += &format!(
            "{:10} {id:10}  {:4o}  {:10} {:10} {:5} {:5} {:5} {:5} {:5} {:5} {:10} {:10} {:10}\n",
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
    text
}

/// The three independent choices for restoring System V objects.
#[derive(Clone, Copy)]
pub enum Object {
    Message,
    Semaphore,
    Segment,
}

impl Object {
    pub fn next_id(self) -> String {
        let ns = Namespace::current();
        let id = match self {
            Self::Message => ns.msg.next_id(),
            Self::Semaphore => ns.sem.next_id(),
            Self::Segment => ns.shm.next_id(),
        };
        format!("{id}\n")
    }

    pub fn request_id(self, id: u32) {
        let ns = Namespace::current();
        match self {
            Self::Message => ns.msg.request_id(id),
            Self::Semaphore => ns.sem.request_id(id),
            Self::Segment => ns.shm.request_id(id),
        }
    }
}

pub fn may_restore() -> bool {
    let ns = Namespace::current();
    let cred = process::cred();
    cred.capable_in(&ns.origin.owner, cred::Capability::CheckpointRestore)
        || cred.capable_in(&ns.origin.owner, cred::Capability::SysAdmin)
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
