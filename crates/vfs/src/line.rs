//! Lists of those that wait, which stay quick when there are many: a program
//! may have a hundred thousand requests wait for one file or one futex.

use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::Arc,
};

use crate::file::{same_watcher, PollEvents, Watcher};

/// A queue that keeps its order as its members leave from anywhere in it.
/// Each has a place, a number that grows from one to the next.
pub struct Line<T> {
    /// The first [`Line::NEAR`] members, ordered by place. Those that left are
    /// `None` until enough have, and neither the first nor the last is.
    members: VecDeque<(u64, Option<T>)>,
    gone: usize,
    next: u64,
    /// The members behind those, which are too many for one piece of memory.
    /// There are none unless `members` is full: whoever takes members out of
    /// that moves as many up before the call returns, in [`Line::move_up`].
    /// Few lines ever have any, so the others do without the tree.
    #[expect(
        clippy::box_collection,
        reason = "every watched file has room for it, and a box is a third of the tree's own size"
    )]
    far: Option<Box<BTreeMap<u64, T>>>,
}

impl<T> Line<T> {
    /// How many that left are not worth closing ranks for.
    const FEW: usize = 16;
    /// How many are kept in one piece, those that left and still have their
    /// place in it among them. It keeps its room, as waiting is not to take
    /// an allocation.
    const NEAR: usize = 512;

    pub const fn new() -> Line<T> {
        Line {
            members: VecDeque::new(),
            gone: 0,
            next: 0,
            far: None,
        }
    }

    /// Whether there may be members in `far`, which a short line does not
    /// look at.
    fn is_full(&self) -> bool {
        self.members.len() >= Self::NEAR
    }

    pub fn len(&self) -> usize {
        let near = self.members.len() - self.gone;
        match self.is_full() {
            true => near + self.far.as_ref().map_or(0, |far| far.len()),
            false => near,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }

    /// Adds `member` at the end and returns its place.
    pub fn push(&mut self, member: T) -> u64 {
        let place = self.next;
        self.next += 1;
        match self.is_full() {
            true => drop(self.far.get_or_insert_default().insert(place, member)),
            false => {
                // Most lines never have more than one.
                if self.members.capacity() == 0 {
                    self.members.reserve_exact(1);
                }
                self.members.push_back((place, Some(member)));
            }
        }
        place
    }

    /// Takes out whoever is at `place`.
    pub fn remove(&mut self, place: u64) -> Option<T> {
        let at = match self.members.front() {
            Some(&(first, _)) if first == place => Ok(0),
            _ => self
                .members
                .binary_search_by_key(&place, |&(place, _)| place),
        };
        let member = match at {
            Ok(at) => self.members[at].1.take()?,
            Err(_) if self.is_full() => return self.far.as_mut()?.remove(&place),
            Err(_) => return None,
        };
        self.gone += 1;
        self.close_ranks();
        Some(member)
    }

    /// Hands the first `most` members that `is_meant`, which leave, to `each`
    /// in order, and returns how many that were.
    pub fn extract(
        &mut self,
        most: u32,
        is_meant: impl Fn(&T) -> bool,
        mut each: impl FnMut(T),
    ) -> u32 {
        let mut count = 0;
        for (_, member) in &mut self.members {
            if count == most {
                break;
            }
            if let Some(member) = member.take_if(|member| is_meant(member)) {
                count += 1;
                each(member);
            }
        }
        let near = count;
        let has_far = self.is_full() && count < most;
        if let Some(far) = self.far.as_mut().filter(|_| has_far) {
            let meant = far.extract_if(.., |_, member| is_meant(member));
            for (_, member) in meant.take((most - count) as usize) {
                count += 1;
                each(member);
            }
        }
        if near > 0 {
            self.gone += near as usize;
            self.close_ranks();
        }
        count
    }

    /// The members in order, each with its place.
    pub fn iter(&self) -> impl Iterator<Item = (u64, &T)> {
        let near = self.members.iter();
        let near = near.filter_map(|(place, member)| Some((*place, member.as_ref()?)));
        let far = self.far.as_ref().filter(|_| self.is_full()).into_iter();
        near.chain(
            far.flat_map(|far| far.iter())
                .map(|(&place, member)| (place, member)),
        )
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut T> {
        let is_full = self.is_full();
        let far = self.far.as_mut().filter(|_| is_full).into_iter();
        let near = self.members.iter_mut();
        near.filter_map(|(_, member)| member.as_mut())
            .chain(far.flat_map(|far| far.values_mut()))
    }

    fn close_ranks(&mut self) {
        let was_full = self.is_full();
        while let Some((_, None)) = self.members.front() {
            self.members.pop_front();
            self.gone -= 1;
        }
        while let Some((_, None)) = self.members.back() {
            self.members.pop_back();
            self.gone -= 1;
        }
        if self.gone > Self::FEW && 2 * self.gone > self.members.len() {
            self.members.retain(|(_, member)| member.is_some());
            self.gone = 0;
        }
        if was_full {
            self.move_up();
        }
    }

    /// Fills the room in `members` with the first of those behind them.
    #[cold]
    fn move_up(&mut self) {
        while !self.is_full() {
            let first = self.far.as_mut().and_then(|far| far.pop_first());
            let Some((place, member)) = first else {
                self.far = None;
                return;
            };
            self.members.push_back((place, Some(member)));
        }
    }
}

impl<T> Default for Line<T> {
    fn default() -> Self {
        Self::new()
    }
}

struct Entry {
    watcher: Arc<dyn Watcher>,
    events: PollEvents,
}

/// The watchers of one file, each with the events it asked about.
pub struct Watchers {
    entries: Line<Entry>,
    /// The places by the address of the watcher, once there are too many to
    /// look through.
    #[expect(
        clippy::box_collection,
        reason = "every watched file has room for it, and a box is a third of the tree's own size"
    )]
    places: Option<Box<BTreeSet<(usize, u64)>>>,
}

impl Watchers {
    /// The most that are looked through.
    const FEW: usize = 32;

    pub const fn new() -> Watchers {
        Watchers {
            entries: Line::new(),
            places: None,
        }
    }

    pub fn add(&mut self, watcher: Arc<dyn Watcher>, events: PollEvents) {
        let address = address_of(&watcher);
        let place = self.entries.push(Entry { watcher, events });
        if let Some(places) = &mut self.places {
            places.insert((address, place));
        } else if self.entries.len() > Self::FEW {
            let entries = self.entries.iter();
            let places = entries.map(|(place, entry)| (address_of(&entry.watcher), place));
            self.places = Some(Box::new(places.collect()));
        }
    }

    /// Takes out every entry of `watcher`.
    pub fn remove(&mut self, watcher: &Arc<dyn Watcher>) {
        let Some(places) = &mut self.places else {
            let is_it = |entry: &Entry| same_watcher(&entry.watcher, watcher);
            self.entries.extract(u32::MAX, is_it, drop);
            return;
        };
        let address = address_of(watcher);
        while let Some(&found) = places.range((address, 0)..=(address, u64::MAX)).next() {
            places.remove(&found);
            self.entries.remove(found.1);
        }
        // Well below where they began to count, so as not to go back and
        // forth.
        if places.len() <= Self::FEW / 2 {
            self.places = None;
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Those that asked about one of `events`, in the order they came.
    pub fn of(&self, events: PollEvents) -> impl Iterator<Item = &Arc<dyn Watcher>> {
        let entries = self.entries.iter().map(|(_, entry)| entry);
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
        let entries = self.entries.iter().map(|(_, entry)| entry);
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
        let mut entries = self.entries.iter().map(|(_, entry)| entry);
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

pub(crate) fn address_of(watcher: &Arc<dyn Watcher>) -> usize {
    Arc::as_ptr(watcher).cast::<()>() as usize
}
