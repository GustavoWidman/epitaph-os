//! What filesystems share whose files a server has somewhere else, which takes
//! its time and may never answer.

use vfs::PollEvents;

pub mod turns;

/// What those who wait are told once there is something new.
pub const WRITABLE: PollEvents = PollEvents(PollEvents::OUT.0 | PollEvents::WRNORM.0);
