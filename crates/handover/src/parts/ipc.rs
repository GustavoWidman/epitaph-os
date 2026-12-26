//! The objects of System V and the message queues of POSIX that the members of
//! an IPC namespace share.

use alloc::vec::Vec;

use super::{Node, Owned, Place};
use crate::{
    wire::{choices, fields},
    Bytes,
};

/// The type of the [`super::KernelFilesystem`] that each [`QueueDirectory`] is.
pub const MQUEUE: &[u8] = b"mqueue";

fields! {
    /// The tables of an IPC namespace, without the objects in them.
    pub struct Ipc {
        /// [`super::INITIAL`], or that of a [`super::Namespace`].
        pub namespace: u32,
        pub segments: Table,
        pub sets: Table,
        pub queues: Table,
        /// `shmmax`, `shmall` and `shmmni`.
        pub segment_limits: [u64; 3],
        /// The four of `/proc/sys/kernel/sem`.
        pub set_limits: [u64; 4],
        /// `msgmax`, `msgmnb` and `msgmni`.
        pub queue_limits: [u64; 3],
        /// `msg_max`, `msgsize_max`, `msg_default`, `msgsize_default` and
        /// `queues_max` of the queues of POSIX.
        pub posix_limits: [u64; 5],
    }

    /// What the ids of the next objects in a table follow from, besides those
    /// that it has.
    pub struct Table {
        /// The place that is tried first.
        pub place: u32,
        /// The id that `/proc/sys/kernel/*_next_id` asks for.
        pub requested: Option<u32>,
        /// The place that was given last, and the number that the ids have above
        /// it.
        pub last: Option<u32>,
        pub sequence: u32,
    }

    /// What every object of System V has.
    pub struct Granted {
        /// That of an [`Ipc`].
        pub namespace: u32,
        pub id: i32,
        /// The key that finds it, or 0.
        pub key: i32,
        pub user: u32,
        pub group: u32,
        /// Those of who made it.
        pub creator_user: u32,
        pub creator_group: u32,
        /// The permissions, and `SHM_DEST` and `SHM_LOCKED` of a segment.
        pub mode: u32,
    }

    /// Memory of `shmget`. How often it is attached follows from the mappings
    /// that have its [name](super::Name::Segment).
    pub struct Segment {
        pub number: u32,
        pub granted: Granted,
        /// The file with the memory, which has no name.
        pub file: Place,
        /// The bytes that were asked for.
        pub size: u64,
        /// The processes that made it, and that attached or detached it last.
        pub creator: i32,
        pub last: i32,
        /// When it was attached, detached and changed last, in seconds of the wall
        /// clock.
        pub times: [i64; 3],
    }

    /// Semaphores of `semget`.
    pub struct SemaphoreSet {
        pub number: u32,
        pub granted: Granted,
        /// When something was done to it and when it was changed last, as those of
        /// a [`Segment`].
        pub times: [i64; 2],
        pub semaphores: Vec<Semaphore>,
    }

    pub struct Semaphore {
        pub value: u16,
        /// The process that changed it last.
        pub changer: i32,
    }

    /// What `SEM_UNDO` has a set take back when the threads that share this end.
    pub struct SemaphoreUndo {
        pub set: u32,
        /// [`super::Thread::semaphores`] of those threads.
        pub owner: u32,
        /// In the order of their semaphores. There may be none, as when all is
        /// taken back already.
        pub changes: Vec<Change>,
    }

    pub struct Change {
        /// The place of the semaphore in its set.
        pub semaphore: u32,
        /// What the end adds to its value.
        pub by: i32,
    }

    /// What a thread waits for in `semop`, which it calls again. The set has the
    /// operations all the time.
    pub struct SemaphoreWait {
        pub thread: i32,
        pub now: WaitNow,
    }

    /// Those of one set wait in the order in which they are in the record.
    pub struct Waited {
        pub set: u32,
        pub operations: Vec<Operation>,
    }

    /// A `struct sembuf`.
    pub struct Operation {
        /// The place of the semaphore in its set.
        pub semaphore: u32,
        pub change: i32,
        /// `IPC_NOWAIT`
        pub is_hasty: bool,
        /// `SEM_UNDO`
        pub is_undone: bool,
    }

    /// A queue of `msgget`.
    pub struct MessageQueue {
        pub number: u32,
        pub granted: Granted,
        /// The bytes that it has room for, and as many messages.
        pub room: u64,
        /// The processes that sent and received last.
        pub sender: i32,
        pub receiver: i32,
        /// When somebody sent, received and changed it last, as those of a
        /// [`Segment`].
        pub times: [i64; 3],
        /// The oldest first. Their bytes follow each other in
        /// [`super::Waiting`].
        pub letters: Vec<Letter>,
    }

    /// One message, without its bytes.
    pub struct Letter {
        /// Above 0.
        pub kind: i64,
        pub len: u32,
    }

    /// The directory with the queues of `mq_open` in a namespace, once there was
    /// one of those or somebody saw it.
    pub struct QueueDirectory {
        /// That of an [`Ipc`].
        pub namespace: u32,
        /// The [`super::KernelFilesystem`] that it is.
        pub filesystem: u32,
        pub root: Owned,
        /// The inode number of the next queue.
        pub next_inode: u64,
    }

    /// A queue of `mq_open`.
    pub struct PosixQueue {
        pub number: u32,
        /// That of a [`QueueDirectory`].
        pub namespace: u32,
        pub inode: u64,
        /// Nothing for one that was removed and that somebody has open.
        pub name: Option<Bytes>,
        pub file: Owned,
        /// The user who made it, whose `RLIMIT_MSGQUEUE` it counts for.
        pub counts_for: u32,
        /// How many messages it has room for, and how many bytes each may have.
        pub most_messages: u64,
        pub most_bytes: u64,
        pub told: Option<Told>,
        /// In the order in which somebody receives them. Their bytes follow each
        /// other in [`super::Waiting`].
        pub letters: Vec<PosixLetter>,
    }

    /// An open file of a [`PosixQueue`].
    pub struct QueueFile {
        pub node: Node,
        pub queue: u32,
    }

    /// Whom `mq_notify` has told of the next message.
    pub struct Told {
        pub process: i32,
        /// It has run another program since, which gets no signal.
        pub is_another_program: bool,
        /// The signal and its value, or nothing for one that asks itself.
        pub signal: Option<Signalled>,
    }

    pub struct Signalled {
        /// May be 0.
        pub signal: u32,
        pub value: u64,
    }

    /// One message, without its bytes.
    pub struct PosixLetter {
        pub priority: u32,
        pub len: u32,
    }
}

choices! {
    pub enum WaitNow {
        1 => For(Waited),
        /// Somebody let the operations go on while programs came to rest.
        2 => Done,
        /// They end with this error, as those of a set that is gone.
        3 => Failed(i32),
    }
}

impl SemaphoreSet {
    /// The most semaphores that a record has of one set.
    pub const MOST: usize = 1 << 16;
}

impl MessageQueue {
    /// The most messages that a record has of one queue.
    pub const MOST: usize = 1 << 16;

    /// How many bytes the messages have together.
    pub fn waiting(&self) -> u64 {
        self.letters
            .iter()
            .map(|letter| u64::from(letter.len))
            .sum()
    }
}

impl PosixQueue {
    /// How many bytes the messages have together.
    pub fn waiting(&self) -> u64 {
        self.letters
            .iter()
            .map(|letter| u64::from(letter.len))
            .sum()
    }
}
