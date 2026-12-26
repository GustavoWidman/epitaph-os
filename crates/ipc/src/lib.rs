//! What System V IPC and POSIX message queues keep and decide, without a
//! kernel: the table that gives objects their ids and finds them by key,
//! who may use one, semaphore sets with their undo lists and the operations
//! that wait on them, and both kinds of message queue.
//!
//! Nothing here sleeps. A call that has to wait says so, and whatever lets
//! it go on says whom to wake.

#![no_std]

extern crate alloc;

mod ids;
pub mod mq;
pub mod msg;
mod perm;
pub mod sem;

pub use self::ids::{Ids, Next, INDEX_BITS};
pub use self::perm::{Perm, IPC_PRIVATE, READ, WRITE};

pub type Result<T> = core::result::Result<T, abi::Errno>;
