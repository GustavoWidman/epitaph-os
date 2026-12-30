//! What filesystems share whose files a server has somewhere else, which takes
//! its time and may never answer: the pages of a file in memory, which of them
//! changed, and how these get to the server.
//!
//! A filesystem says with [`Served`] and [`OpenFile`] how it asks its server,
//! and has the rest from here.

use vfs::PollEvents;

mod data;
mod file;
mod open;
mod part;
pub mod turns;
mod unsaved;

#[cfg(feature = "ktest")]
pub use self::data::{unknown, LOOKS};
pub use self::{
    data::{
        dirty_pages, is_writing_of, reclaim, reclaim_of, sweep, wait_for, writeback_pages,
        Arriving, Data, PAGE,
    },
    file::{Served, Span},
    open::{OpenFile, Sink},
    part::{pages_of, parts, Fill, Part},
    unsaved::{ServedFrom, Unsaved},
};

/// What those who wait are told once there is something new.
pub const WRITABLE: PollEvents = PollEvents(PollEvents::OUT.0 | PollEvents::WRNORM.0);
