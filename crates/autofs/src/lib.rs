//! Directories that something is mounted on once somebody goes there.
//!
//! An autofs is an empty directory with a program behind it, its daemon. Who
//! comes to the directory waits while the kernel tells the daemon through a
//! pipe that a mount is [missing](packet::Kind::Missing). The daemon mounts
//! something on the directory and answers through `/dev/autofs`, and the
//! walk goes on into the mount. When the daemon asks whether the mount has
//! been idle for a while, the kernel tells it the same way to let it
//! [expire](packet::Kind::Expire).
//!
//! This is protocol 5 of Linux. Its `direct` and `offset` mounts have a root
//! that is the one directory something is mounted on. In an `indirect` one
//! that is each name in the root ([`names`]), and the daemon makes a missing
//! one for who asks for it. Here is what the pipe carries ([`packet`]), the
//! calls on `/dev/autofs` ([`control`]), the options of a
//! mount ([`options`]), what the daemon has yet to answer ([`requests`]) and
//! what one goes through ([`state`]).

#![no_std]

extern crate alloc;

pub mod control;
pub mod names;
pub mod options;
pub mod packet;
pub mod requests;
pub mod state;

/// The version of the protocol, and what Linux counts below it.
pub const PROTOCOL: u32 = 5;
pub const SUBPROTOCOL: u32 = 6;

/// What `statfs` says of an autofs: `AUTOFS_SUPER_MAGIC`.
pub const MAGIC: u32 = 0x187;
