//! The calls of Epitaph's own, which a program makes beside those of Linux
//! once it says that it is made for them: with the note that [`Note`]
//! describes.
//!
//! The numbers are those of the architecture's Linux calls with [`CALL`] set,
//! in the same registers, and results come back in the same way. None of this
//! is settled: [`REVISION`] changes with it, and a program runs as one for
//! Linux under a kernel of another revision.

pub mod translation;

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};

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
/// For [`ATTACH`]: serve the datagrams of a UDP socket, which come as
/// [`RUN`]s. A kernel without this fails with `EINVAL`.
pub const DATAGRAMS: u32 = 2;

/// The most ops of one turn, which fails with `EINVAL` if there are more.
/// What they have to say waits until the program has room for it, and turns
/// fail with `EBUSY` once four times as many events do.
pub const MOST_OPS: u64 = 4096;

/// The fewest events that a turn has to have room for, unless it has room for
/// none. It fails with `EINVAL` otherwise.
pub const FEWEST_EVENTS: u64 = 32;

/// The most bytes of its own that a program sends in one op.
pub const MOST_DATA: u32 = 1 << 20;

/// The most datagrams of one run.
pub const MOST_RUN: u32 = 512;

/// The longest run, or datagram, that a queue lends: a block without the
/// [`Label`]. A longer datagram is not told of other than as [`LOST`].
pub const LONGEST_RUN: usize = BLOCK - size_of::<Label>();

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
/// to send a lot more to refuses. To a socket of datagrams the two are one
/// datagram, or a run with [`LABELED`].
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
/// With [`SEND`] to a socket of datagrams: `data` begins with a [`Label`], and
/// what is behind that and in `lent` is one run. The socket sends all of it or
/// refuses it before any of it went out.
pub const LABELED: u32 = 1 << 9;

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
/// The op at index `at` was not carried out, with the error `value`. If it was
/// to send datagrams, the upper 32 bits of `at` say how many, or 0 if the
/// kernel could not read that, and with `EMSGSIZE`, `len` is the longest IP
/// packet that the path takes.
pub const REFUSED: u32 = 8;
/// Somebody wants the program to look around.
pub const WOKEN: u32 = 9;
/// A run of `value` datagrams arrived. A [`Label`] is lent, and the `len` bytes
/// of the datagrams right behind it.
pub const RUN: u32 = 10;
/// `value` datagrams were dropped since the last run, as the socket was full
/// or they were longer than [`LONGEST_RUN`]. This comes before the next run.
pub const LOST: u32 = 11;
/// What a connected socket of datagrams sent did not get there, says the error
/// `value`. That comes after everything that had arrived before. The handle
/// goes on. With `EMSGSIZE`, `at` is the longest IP packet that the path takes.
pub const TROUBLE: u32 = 12;

impl Event {
    /// The [`Op::credit`] that gives back what this lends.
    pub const fn credit(&self) -> u32 {
        match self.kind {
            RUN => self.len + size_of::<Label>() as u32,
            _ => self.len,
        }
    }
}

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

impl Names {
    /// Those of `peer` and `local`, which are both of IPv4 or both of IPv6.
    pub fn new(peer: SocketAddr, local: SocketAddr) -> Names {
        let bytes = |address: SocketAddr| match address {
            SocketAddr::V4(address) => {
                let mut bytes = [0; 16];
                bytes[..4].copy_from_slice(&address.ip().octets());
                (bytes, 0)
            }
            SocketAddr::V6(address) => (address.ip().octets(), address.scope_id()),
        };
        let ((peer_bytes, peer_scope), (local_bytes, local_scope)) = (bytes(peer), bytes(local));
        Names {
            peer: peer_bytes,
            local: local_bytes,
            peer_port: peer.port(),
            local_port: local.port(),
            version: if peer.is_ipv4() { 4 } else { 6 },
            reserved: 0,
            peer_scope,
            local_scope,
        }
    }

    /// The peer and the own address, unless there are none.
    pub fn ends(&self) -> Option<(SocketAddr, SocketAddr)> {
        let address = |bytes: [u8; 16], port, scope| match self.version {
            4 => {
                let [a, b, c, d, ..] = bytes;
                let ip = IpAddr::V4(Ipv4Addr::new(a, b, c, d));
                Some(SocketAddr::new(ip, port))
            }
            6 => {
                let ip = Ipv6Addr::from(bytes);
                Some(SocketAddrV6::new(ip, port, 0, scope).into())
            }
            _ => None,
        };
        Some((
            address(self.peer, self.peer_port, self.peer_scope)?,
            address(self.local, self.local_port, self.local_scope)?,
        ))
    }
}

/// What the datagrams of a run have in common: datagrams that follow each other
/// between the same two ends, all `each` bytes long but for the last, which
/// may be shorter.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct Label {
    /// Where they came from, or go to, and the address here. A version of 0
    /// says neither, which a connected socket takes. That one always sends to
    /// its peer. With a `local` of zeros the kernel picks an address, and its
    /// port is always that of the socket. What was sent to a multicast or
    /// broadcast address arrives with such a `local`.
    pub names: Names,
    /// How long each datagram is; 0 if there is one only.
    pub each: u32,
    /// The bits of ECN in their IP headers, 0 to 3.
    pub ecn: u8,
    pub reserved: [u8; 11],
}

impl Label {
    /// That of what goes to `peer`, one datagram from whatever address the
    /// kernel picks.
    pub fn to(peer: SocketAddr) -> Label {
        let any = match peer {
            SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        };
        Label {
            names: Names::new(peer, SocketAddr::new(any, 0)),
            ..Label::default()
        }
    }

    /// That of one datagram back to where this one came from.
    pub fn answer(&self) -> Label {
        Label {
            names: self.names,
            ..Label::default()
        }
    }
}

// SAFETY: integers without padding.
unsafe impl Pod for Place {}
// SAFETY: as above.
unsafe impl Pod for Op {}
// SAFETY: as above.
unsafe impl Pod for Event {}
// SAFETY: as above.
unsafe impl Pod for Names {}
// SAFETY: as above.
unsafe impl Pod for Label {}

const _: () = assert!(size_of::<Op>() == 40 && size_of::<Event>() == 24);
const _: () = assert!(size_of::<Names>() == 48 && size_of::<Note>() == 24);
const _: () = assert!(size_of::<Label>() == 64);
