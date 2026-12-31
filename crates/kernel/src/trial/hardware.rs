//! The timer of the chipset that resets the machine if no CPU gets to look at
//! the deadlines any more.
//!
//! The deadlines of the kernel decide. The timer is set to run out a little
//! after the first of them, each time one of them changes, so it needs no
//! interrupt of its own unless a deadline is further away than it can count.
//! Without a deadline it stands still.

#[cfg(target_arch = "x86_64")]
mod timer;
/// No chipset with a timer that is known.
#[cfg(not(target_arch = "x86_64"))]
mod timer {
    use super::Next;

    pub(crate) fn find(_: bool) {}
    pub(crate) fn settle() {}
    pub(crate) fn follow() {}
    pub(crate) fn renew() {}
    pub(crate) fn fail(_: i32) {}

    pub(crate) struct Pause;

    impl Pause {
        pub(crate) fn before(next: Next) -> Self {
            let _ = (next.knows, next.asks);
            Self
        }

        pub(crate) fn begin(&self) {}
    }
}

pub(crate) use timer::{fail, find, settle, Pause};
pub(super) use timer::{follow, renew};

/// What the kernel that starts next does with a timer that runs.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Next {
    /// It takes it over.
    pub knows: bool,
    /// Its command line sets a limit.
    pub asks: bool,
}
