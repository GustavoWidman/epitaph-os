//! Those that watch a file for what it becomes ready for.

use alloc::sync::Arc;
use core::pin::Pin;

use line::{Line, Place};

use crate::file::{same_watcher, PollEvents, Watcher};

/// One of the watchers of a file.
pub struct Watching {
    watcher: Arc<dyn Watcher>,
    events: PollEvents,
}

/// What a watcher brings along for as long as it watches one file: a task that
/// waits has it on its stack, and others in themselves. So to watch takes no
/// memory from anywhere, under whatever locks.
pub type WatchPlace = Place<Watching>;

/// The watchers of one file, each with the events it asked about.
pub struct Watchers {
    entries: Line<Watching>,
}

impl Watchers {
    pub const fn new() -> Watchers {
        Watchers {
            entries: Line::new(),
        }
    }

    /// Has `watcher` hear of `events`, behind all others. If it was in `place`
    /// here before, it no longer hears of what it asked about then.
    pub fn add(&mut self, place: Pin<&WatchPlace>, watcher: Arc<dyn Watcher>, events: PollEvents) {
        drop(self.remove(place));
        self.entries.push(place, Watching { watcher, events });
    }

    /// Takes out the watcher in `place`, if that is here. It may be the last
    /// reference, which the caller drops without a lock.
    #[must_use]
    pub fn remove(&mut self, place: Pin<&WatchPlace>) -> Option<Arc<dyn Watcher>> {
        self.entries.remove(place).map(|entry| entry.watcher)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Those that asked about one of `events`, in the order they came.
    pub fn of(&self, events: PollEvents) -> impl Iterator<Item = &Arc<dyn Watcher>> {
        let entries = self.entries.iter();
        entries
            .filter(move |entry| entry.events.intersects(events))
            .map(|entry| &entry.watcher)
    }

    /// Wakes those that asked about one of `events`, in the order they came.
    /// Of those that share their work, the others do not hear of it once
    /// somebody sees to it. Who can read may not be who can write, so all of
    /// them hear of both at once.
    pub fn wake(&self, events: PollEvents) {
        let one_is_enough = !events.contains(PollEvents::IN | PollEvents::OUT);
        let mut is_seen_to = false;
        let entries = self.entries.iter();
        for entry in entries.filter(|entry| entry.events.intersects(events)) {
            if !entry.events.intersects(PollEvents::SHARED) {
                entry.watcher.clone().wake(events);
            } else if !is_seen_to {
                let goes_on = entry.watcher.clone().wake_to_share(events);
                is_seen_to = goes_on && one_is_enough;
            }
        }
    }

    /// Wakes all that asked about one of `events`, those that share their work
    /// too.
    pub fn wake_all(&self, events: PollEvents) {
        self.of(events)
            .for_each(|watcher| watcher.clone().wake(events));
    }

    /// Wakes the next of those that share their work, after somebody heard of
    /// `events` and left something for others: the first, or with `behind` the
    /// first after that one, which goes on watching. Those before it went on
    /// watching for the same reason, or look again.
    pub fn pass_on(&self, behind: Option<&Arc<dyn Watcher>>, events: PollEvents) {
        let mut entries = self.entries.iter();
        if let Some(behind) = behind {
            entries.find(|entry| same_watcher(&entry.watcher, behind));
        }
        entries
            .filter(|entry| entry.events.intersects(events))
            .filter(|entry| entry.events.intersects(PollEvents::SHARED))
            .find(|entry| entry.watcher.clone().wake_to_share(events));
    }

    /// Wakes those that asked about one of `events`. Returns whether one of
    /// them goes on to see to it, as [`Watcher::wake_to_share`] says.
    pub fn wake_to_share(&self, events: PollEvents) -> bool {
        let wake =
            |goes_on, watcher: &Arc<dyn Watcher>| watcher.clone().wake_to_share(events) || goes_on;
        self.of(events).fold(false, wake)
    }
}

impl Default for Watchers {
    fn default() -> Self {
        Self::new()
    }
}
