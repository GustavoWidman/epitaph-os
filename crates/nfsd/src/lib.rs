//! A server of NFS 4.1 and 4.2, without its files and its connections.
//!
//! Nothing here waits, takes a lock, reads a clock or knows of a socket. The
//! caller hands in the time and the bytes that came from a client. No client is
//! trusted, and most of this runs before anybody knows who it is: whatever
//! arrives, nothing here panics or asks for memory in proportion to a number
//! that a client only claims. Every table has [`limits`], and memory that is
//! not there is an answer to the client and no more.
//!
//! [`request`] reads what a client asks for. What the server knows of its
//! clients is its [`state`]. Which connection has to go if there are too many
//! is decided by [`connections`].
//!
//! Which files whom is shown is decided by a program, `rpc.mountd`. It is asked
//! over [caches](cache) in [lines](mod@line) of text, which are about
//! addresses, users and [exports](export). A [`handle`] says of a file which
//! export it is in.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![deny(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::string_slice,
    clippy::unreachable,
    clippy::unwrap_used
)]

extern crate alloc;

pub mod address;
pub mod cache;
pub mod connections;
pub mod error;
pub mod export;
pub mod handle;
pub mod limits;
pub mod line;
pub mod request;
pub mod state;
mod table;

pub use nfs::status::Status;

/// What an operation comes to.
pub type Outcome<T> = core::result::Result<T, Status>;
