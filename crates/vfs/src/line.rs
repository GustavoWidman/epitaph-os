//! Lists of those that wait, which stay quick when there are many: a program
//! may have a hundred thousand requests wait for one file or one futex.

use alloc::{collections::VecDeque, sync::Arc};
use core::ops::Range;

use abi::Errno;

use crate::{
    file::{same_watcher, PollEvents, Watcher},
    pieces::{Pieces, Spare, Thin},
};

/// A queue that keeps its order as its members leave from anywhere in it.
/// Each has a place, a number that grows from one to the next. Whoever adds one
/// may hold a lock, as the memory for that is made before, in a [`Room`].
pub struct Line<T> {
    /// The first [`Line::NEAR`] members, ordered by place. Those that left are
    /// `None` until enough have, and neither the first nor the last is.
    members: VecDeque<(u64, Option<T>)>,
    gone: usize,
    next: u64,
    /// The members behind those, which are too many for one piece of memory.
    /// There are none unless `members` is full: whoever takes members out of
    /// that moves as many up before the call returns, in [`Line::move_up`].
    /// Few lines ever have any, so the others have no more than a pointer.
    far: Option<Thin<Pieces<u64, T>>>,
}

/// What there is to add a member to a [`Line`] with. It starts with nothing: the
/// line says what it needs.
pub struct Room<T> {
    /// How many members the list is to have room for, or 0.
    needs_near: usize,
    near: VecDeque<(u64, Option<T>)>,
    needs_far: bool,
    far: Option<Thin<Pieces<u64, T>>>,
    spare: Spare<u64, T>,
}

impl<T> Room<T> {
    pub const fn new() -> Room<T> {
        Room {
            needs_near: 0,
            near: VecDeque::new(),
            needs_far: false,
            far: None,
            spare: Spare::new(),
        }
    }

    /// Makes what a line needed that refused a member. The caller holds no
    /// lock.
    pub fn make(&mut self) -> Result<(), Errno> {
        if self.needs_near > 0 {
            let count = core::mem::take(&mut self.needs_near);
            self.near = VecDeque::new();
            let made = self.near.try_reserve_exact(count);
            made.map_err(|_| Errno::ENOMEM)?;
        }
        if core::mem::take(&mut self.needs_far) {
            self.far = Some(Thin::new(Pieces::new())?);
        }
        self.spare.make()
    }
}

impl<T> Default for Room<T> {
    fn default() -> Self {
        Self::new()
    }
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

    /// Whether one more member fits, with what `room` has if it takes that. If
    /// not, that knows what is missing.
    pub fn fits(&mut self, room: &mut Room<T>) -> bool {
        if self.is_full() {
            if self.far.is_none() {
                self.far = room.far.take();
            }
            return match &mut self.far {
                Some(far) => far.fits(&self.next, &mut room.spare),
                None => {
                    room.needs_far = true;
                    false
                }
            };
        }
        let count = self.members.len();
        if count < self.members.capacity() {
            return true;
        }
        if room.near.capacity() <= count {
            // Most lines never have more than one.
            room.needs_near = match count {
                0 => 1,
                _ => (2 * count).clamp(4, Self::NEAR),
            };
            return false;
        }
        room.near.append(&mut self.members);
        core::mem::swap(&mut room.near, &mut self.members);
        true
    }

    /// Adds `member` at the end and returns its place. Gives it back if it does
    /// not fit, until `room` has been made.
    pub fn push(&mut self, member: T, room: &mut Room<T>) -> Result<u64, T> {
        if !self.fits(room) {
            return Err(member);
        }
        let place = self.next;
        match self
            .far
            .as_mut()
            .filter(|_| self.members.len() >= Self::NEAR)
        {
            Some(far) => far.insert(place, member, &mut room.spare)?,
            None => self.members.push_back((place, Some(member))),
        }
        self.next += 1;
        Ok(place)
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

    /// The place of the next member that is added.
    pub fn next_place(&self) -> u64 {
        self.next
    }

    /// Hands the first `most` members at `places` that `is_meant`, which leave,
    /// to `each` in order with their places, and returns how many that were.
    pub fn extract(
        &mut self,
        places: Range<u64>,
        most: u32,
        is_meant: impl Fn(&T) -> bool,
        mut each: impl FnMut(u64, T),
    ) -> u32 {
        let mut count = 0;
        let first = match places.start {
            0 => 0,
            start => self.members.partition_point(|(place, _)| *place < start),
        };
        for (place, member) in self.members.range_mut(first..) {
            if count == most || *place >= places.end {
                break;
            }
            if let Some(member) = member.take_if(|member| is_meant(member)) {
                count += 1;
                each(*place, member);
            }
        }
        let near = count;
        let has_far = self.is_full() && count < most;
        if let Some(far) = self.far.as_mut().filter(|_| has_far) {
            count += far.extract(places, most - count, &is_meant, &mut each);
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

    /// The member at `place`.
    pub fn get_mut(&mut self, place: u64) -> Option<&mut T> {
        let at = self
            .members
            .binary_search_by_key(&place, |&(place, _)| place);
        match at {
            Ok(at) => self.members[at].1.as_mut(),
            Err(_) if self.is_full() => self.far.as_mut()?.get_mut(&place),
            Err(_) => None,
        }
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
    places: Option<Thin<Places>>,
}

type Places = Pieces<(usize, u64), ()>;

/// What there is to add a watcher to [`Watchers`] with, as a [`Room`] is for a
/// line.
pub struct WatcherRoom {
    entries: Room<Entry>,
    needs_places: bool,
    places: Option<Thin<Places>>,
    spare: Spare<(usize, u64), ()>,
}

impl WatcherRoom {
    pub const fn new() -> WatcherRoom {
        WatcherRoom {
            entries: Room::new(),
            needs_places: false,
            places: None,
            spare: Spare::new(),
        }
    }

    /// Makes what was missing. The caller holds no lock.
    pub fn make(&mut self) -> Result<(), Errno> {
        self.entries.make()?;
        if core::mem::take(&mut self.needs_places) {
            self.places = Some(Thin::new(Pieces::new())?);
        }
        self.spare.make()
    }
}

impl Default for WatcherRoom {
    fn default() -> Self {
        Self::new()
    }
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

    /// Adds `watcher`, or returns false if that takes memory that `room` has
    /// not: once that is made it is to be tried again.
    pub fn add(
        &mut self,
        watcher: &Arc<dyn Watcher>,
        events: PollEvents,
        room: &mut WatcherRoom,
    ) -> bool {
        if !self.entries.fits(&mut room.entries) || !self.has_places(room) {
            return false;
        }
        let address = address_of(watcher);
        let place = self.entries.next;
        if let Some(places) = &mut self.places {
            if places
                .insert((address, place), (), &mut room.spare)
                .is_err()
            {
                return false;
            }
        }
        let watcher = watcher.clone();
        let added = self
            .entries
            .push(Entry { watcher, events }, &mut room.entries);
        assert!(added.is_ok(), "a line has no room for who fits");
        true
    }

    /// Whether the places are there if one more entry needs them.
    fn has_places(&mut self, room: &mut WatcherRoom) -> bool {
        if self.places.is_some() || self.entries.len() < Self::FEW {
            return true;
        }
        let Some(places) = &mut room.places else {
            room.needs_places = true;
            // It has all of them.
            room.spare.need_first_piece();
            return false;
        };
        for (place, entry) in self.entries.iter() {
            let key = (address_of(&entry.watcher), place);
            if places.insert(key, (), &mut room.spare).is_err() {
                return false;
            }
        }
        self.places = room.places.take();
        true
    }

    /// Has the entries of `watcher` be about `events` from here on.
    pub fn change(&mut self, watcher: &Arc<dyn Watcher>, events: PollEvents) {
        let Some(places) = &self.places else {
            let entries = self.entries.iter_mut();
            entries
                .filter(|entry| same_watcher(&entry.watcher, watcher))
                .for_each(|entry| entry.events = events);
            return;
        };
        let address = address_of(watcher);
        let own = places.from(&(address, 0)).map(|(&key, _)| key);
        for (_, place) in own.take_while(|&(other, _)| other == address) {
            if let Some(entry) = self.entries.get_mut(place) {
                entry.events = events;
            }
        }
    }

    /// Takes out every entry of `watcher`.
    pub fn remove(&mut self, watcher: &Arc<dyn Watcher>) {
        let Some(places) = &mut self.places else {
            let is_it = |entry: &Entry| same_watcher(&entry.watcher, watcher);
            self.entries
                .extract(0..u64::MAX, u32::MAX, is_it, |_, entry| drop(entry));
            return;
        };
        let address = address_of(watcher);
        loop {
            let found = places.from(&(address, 0)).next().map(|(&key, _)| key);
            let Some(found) = found.filter(|&(other, _)| other == address) else {
                break;
            };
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
