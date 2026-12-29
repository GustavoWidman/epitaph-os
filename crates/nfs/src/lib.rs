//! The protocol between a client of NFS and its server.
//!
//! Nothing here waits, takes a lock, reads a clock or knows of a socket. The
//! caller hands in the bytes that came from a server and gets back what they
//! say, or an [`Error`]. A server is not trusted: whatever it sends, nothing
//! here panics, reads past the end or asks for memory in proportion to a
//! number that it only claims.
//!
//! What goes over a connection is a row of [records](record), each a call or a
//! reply of [ONC RPC](rpc), whose contents are in [XDR](xdr). A call of NFS is
//! a row of [operations](ops), and its reply has [the result](answer) of each.
//! Files have [handles](handle) and [attributes](attr). [`options`] are those
//! of a mount.
//!
//! A [`client`] is what one machine is to one server, whatever it has mounted
//! from there. It says when to connect, sends what keeps the server's trust and
//! puts things right after a restart of either. Requests go in the [`slots`] of
//! its session, files are [open](opens) and [locked](locks) through it, and the
//! server [calls back](callback) with what it wants from it.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod answer;
pub mod attr;
pub mod callback;
pub mod client;
pub mod handle;
pub mod locks;
pub mod opens;
pub mod ops;
pub mod options;
pub mod record;
pub mod rpc;
pub mod slots;
pub mod status;
pub mod xdr;

use alloc::collections::TryReserveError;

/// Why something could not be read or written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The bytes are not what the protocol allows here.
    Garbled,
    /// There is no memory for it.
    NoMemory,
}

pub type Result<T> = core::result::Result<T, Error>;

impl From<TryReserveError> for Error {
    fn from(_: TryReserveError) -> Error {
        Error::NoMemory
    }
}

/// How long the client waits before it asks again after the server said "not
/// now", in nanoseconds. It doubles from the first to the last.
const FIRST_PAUSE: u64 = 100_000_000;
const LAST_PAUSE: u64 = 4_000_000_000;

/// The pause after one of `last`, which is 0 for none.
fn next_pause(last: u64) -> u64 {
    (last * 2).clamp(FIRST_PAUSE, LAST_PAUSE)
}

/// FNV-1a.
fn hash<'a>(bytes: impl Iterator<Item = &'a u8>) -> u64 {
    bytes.fold(0xcbf2_9ce4_8422_2325, |hash, &byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3)
    })
}
