//! The calls of Epitaph's own, which a program makes beside those of Linux
//! once it says that it is made for them: with the note that [`Note`]
//! describes.
//!
//! The numbers are those of the architecture's Linux calls with [`CALL`] set,
//! in the same registers, and results come back in the same way. None of this
//! is settled: [`REVISION`] changes with it, and a program runs as one for
//! Linux under a kernel of another revision.

pub mod translation;

use crate::Pod;

/// What the calls and the structures here are. A kernel has one revision of
/// them.
pub const REVISION: u32 = 1;

/// The note that makes a program one of Epitaph's: an ELF note in a segment
/// of type `PT_NOTE`.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct Note {
    pub name_len: u32,
    pub desc_len: u32,
    pub kind: u32,
    pub name: [u8; 8],
    pub revision: u32,
}

impl Note {
    pub const NAME: [u8; 8] = *b"Epitaph\0";
    /// The only kind there is.
    pub const KIND: u32 = 1;
    /// That of a program made for these calls.
    pub const OURS: Note = Note {
        name_len: 8,
        desc_len: 4,
        kind: Note::KIND,
        name: Note::NAME,
        revision: REVISION,
    };
}

/// Set in the number of each of these calls.
pub const CALL: u64 = 1 << 28;

/// `queue(bytes, place)` makes a queue that can have up to `bytes` of what
/// arrived in memory, writes a [`Place`] and returns its descriptor.
pub const QUEUE: u64 = CALL;
/// `attach(queue, fd, how)` has the queue serve what `fd` names and returns
/// the handle that it has there.
pub const ATTACH: u64 = CALL + 1;
/// `turn(queue, ops, op_count, events, event_count, patience)` carries out
/// the [`Op`]s in order, writes [`Event`]s and returns how many. If there are
/// none it waits for `patience` nanoseconds, or for as long as it takes if
/// that is negative. A signal ends the wait with none. One turn carries out
/// up to [`MOST_OPS`].
pub const TURN: u64 = CALL + 2;
/// `descriptor(queue, handle)` returns a Linux descriptor of the connection,
/// for the calls that want one. The queue goes on to serve it.
pub const DESCRIPTOR: u64 = CALL + 3;

/// Where a queue lends what arrived. The memory can only be read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct Place {
    pub base: u64,
    pub len: u64,
}

/// What lies in a queue's memory is in blocks of this size, and nothing goes
/// across the end of one.
pub const BLOCK: usize = 64 << 10;

/// The bits of a handle in which no two that a queue has at a time are the
/// same. They are low numbers, which a program can have a table by.
pub const INDEX: u32 = (1 << 20) - 1;

/// For [`ATTACH`]: say [`READY`] when the descriptor is, which can be of
/// anything that `poll` takes, and move nothing.
pub const WATCH: u32 = 1;

/// The most ops of one turn, which fails with `EINVAL` if there are more.
/// What they have to say waits until the program has room for it, and turns
/// fail with `EBUSY` once four times as many events do.
pub const MOST_OPS: u64 = 4096;

/// The fewest events that a turn has to have room for, unless it has room for
/// none. It fails with `EINVAL` otherwise.
pub const FEWEST_EVENTS: u64 = 32;

/// The most bytes of its own that a program sends in one op.
pub const MOST_DATA: u32 = 1 << 20;

/// One thing to do at the start of a turn.
#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct Op {
    pub code: u32,
    /// What it is for.
    pub handle: u32,
    /// Bytes of the program that are copied before the call returns.
    pub data: u64,
    /// Bytes that the queue lent.
    pub lent: u64,
    pub data_len: u32,
    pub lent_len: u32,
    /// The connection that `lent` came from, and how many bytes of it the
    /// program is done with.
    pub from: u32,
    pub credit: u32,
}

/// Sends `data` and then `lent`. A connection takes all of it. If it has more
/// than it should then, [`BEHIND`] says so, and one that the program goes on
/// to send a lot more to refuses.
pub const SEND: u32 = 1;
/// The program is done with `lent`, which may be any byte of what an event
/// lent.
pub const RELEASE: u32 = 2;
/// Nothing more is sent: the other end reads to the end of the stream.
pub const FINISH: u32 = 3;
/// The queue lets go of the handle, which ends a connection that no
/// descriptor names. What was sent still goes out, unless something arrived
/// that the program was not told of, which resets the connection. There are no
/// more events for the handle, and what those before lent is still lent.
pub const CLOSE: u32 = 4;
/// Ends the wait of one thread for this queue with [`WOKEN`], or the next wait
/// if there is none. Never that of the call that sends this. Several that no
/// thread took yet are one.
pub const WAKE: u32 = 5;
/// With [`SEND`]: the program is done with `lent` as well.
pub const GIVES: u32 = 1 << 8;

/// What happened.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct Event {
    pub kind: u32,
    pub handle: u32,
    /// What is lent, from the start of the queue's memory on.
    pub at: u64,
    pub len: u32,
    pub value: u32,
}

/// Bytes arrived and are lent.
pub const DATA: u32 = 1;
/// The other end sends no more.
pub const END: u32 = 2;
/// The connection failed with the error `value`, and no more arrives. With
/// `EPIPE` only what the program sends goes nowhere.
pub const ERROR: u32 = 3;
/// The other end does not read what it is sent.
pub const BEHIND: u32 = 4;
/// It has read of that.
pub const ROOM: u32 = 5;
/// Somebody connected to the listening socket `handle`. The connection's
/// handle is `value`, and [`Names`] are lent.
pub const ACCEPTED: u32 = 6;
/// A descriptor is ready for what `value` says, in the bits of `poll`.
pub const READY: u32 = 7;
/// The op at index `at` was not carried out, with the error `value`.
pub const REFUSED: u32 = 8;
/// Somebody wants the program to look around.
pub const WOKEN: u32 = 9;

/// The two ends of a connection. An IPv4 address is in the first four bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct Names {
    pub peer: [u8; 16],
    pub local: [u8; 16],
    pub peer_port: u16,
    pub local_port: u16,
    /// 4 or 6.
    pub version: u16,
    pub reserved: u16,
    pub peer_scope: u32,
    pub local_scope: u32,
}

// SAFETY: integers without padding.
unsafe impl Pod for Place {}
// SAFETY: as above.
unsafe impl Pod for Op {}
// SAFETY: as above.
unsafe impl Pod for Event {}
// SAFETY: as above.
unsafe impl Pod for Names {}

const _: () = assert!(size_of::<Op>() == 40 && size_of::<Event>() == 24);
const _: () = assert!(size_of::<Names>() == 48 && size_of::<Note>() == 24);
