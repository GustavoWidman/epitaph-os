//! Who polls the files of procfs, some of which tell when what they show
//! has changed.

use alloc::sync::Arc;

use spin::Once;
use vfs::{PollEvents, PollHead};

use crate::poll::Head;

/// Those that poll files of one kind.
pub(super) struct Watchers(Once<Arc<Head>>);

/// Of the tables of mounts.
pub(super) static MOUNTS: Watchers = Watchers(Once::new());
/// Of `/proc/swaps`.
pub(super) static SWAPS: Watchers = Watchers(Once::new());
/// Of the host and domain names.
pub(super) static NAMES: Watchers = Watchers(Once::new());
/// Of what changes without a word.
pub(super) static OTHERS: Watchers = Watchers(Once::new());

impl Watchers {
    pub(super) fn head(&self) -> Arc<dyn PollHead> {
        self.0.call_once(|| Arc::new(Head::new())).clone()
    }

    fn tell(&self) {
        if let Some(head) = self.0.get() {
            head.notify(PollEvents::PRI | PollEvents::ERR);
        }
    }
}

/// The mounts of some namespace changed.
pub fn mounts_changed() {
    MOUNTS.tell();
}

/// A swap area came or went.
pub fn swaps_changed() {
    SWAPS.tell();
}

/// The host or domain name of some namespace changed.
pub fn names_changed() {
    NAMES.tell();
}
