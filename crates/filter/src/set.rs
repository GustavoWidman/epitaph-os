//! Sets and maps.
//!
//! Most sets change only with the ruleset: each change makes a new one, with
//! an index for packets to look in that is built once and then only read.
//! Those that rules add to, or whose elements time out, are shared by all
//! the rulesets there are, and packets and programs change them in place
//! under the lock of one part.

use alloc::{
    boxed::Box,
    collections::{BTreeMap, LinkedList},
    sync::Arc,
    vec::Vec,
};
use core::{
    iter,
    ops::{
        Bound::{self, Excluded, Unbounded},
        Deref,
    },
    sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed},
};

use abi::Errno;
use net::{
    hash::Secret,
    map::{Map, Place as PlaceIn, Room as RoomFor},
    pieces::{Edit, Pieces},
    Instant,
};

use crate::{
    context::Host,
    data::{Data, Value},
    expr::{need, Expression},
    lock::Lock,
    meter::Meter,
    ruleset::{Blob, Name},
    wire::Result,
};

/// `NFT_SET_*`
pub mod flag {
    pub const ANONYMOUS: u32 = 0x1;
    pub const CONSTANT: u32 = 0x2;
    pub const INTERVAL: u32 = 0x4;
    pub const MAP: u32 = 0x8;
    pub const TIMEOUT: u32 = 0x10;
    /// Rules add elements.
    pub const EVAL: u32 = 0x20;
    pub const OBJECT: u32 = 0x40;
    pub const CONCAT: u32 = 0x80;
    pub const EXPRESSIONS: u32 = 0x100;
    pub const ALL: u32 = 0x1ff;
}

/// `NFT_SET_ELEM_*`
pub mod element {
    /// The first key past an interval.
    pub const END: u32 = 1;
    /// What every key is that no other element has.
    pub const CATCH_ALL: u32 = 2;
}

pub struct Element {
    pub key: Value,
    /// The last key, in a set of intervals of concatenated fields.
    pub end: Option<Value>,
    pub flags: u32,
    pub data: Option<Data>,
    /// The place of its object in the table.
    pub object: Option<u32>,
    pub userdata: Blob,
    pub expressions: Box<[Arc<dyn Expression>]>,
    /// How long it stays after its last use, in nanoseconds, or zero.
    pub timeout: AtomicU64,
    /// When it goes, or zero.
    pub expires: AtomicU64,
    /// The first state of a live set that has it, and the first that has it
    /// no more: see [`View`].
    pub(crate) since: AtomicU64,
    pub(crate) until: AtomicU64,
}

impl Element {
    pub fn new(key: Value) -> Element {
        Element {
            key,
            end: None,
            flags: 0,
            data: None,
            object: None,
            userdata: Blob::default(),
            expressions: Box::new([]),
            timeout: AtomicU64::new(0),
            expires: AtomicU64::new(0),
            since: AtomicU64::new(0),
            until: AtomicU64::new(u64::MAX),
        }
    }

    /// One to find others with: the key, or what every other key is.
    pub fn like(key: Value, catch_all: bool) -> Element {
        let flags = if catch_all { element::CATCH_ALL } else { 0 };
        Element {
            flags,
            ..Element::new(key)
        }
    }

    /// How much memory it counts for.
    pub fn cost(&self) -> usize {
        const ELEMENT: usize = 320;
        ELEMENT + self.userdata.len() + self.expressions.len() * 128
    }

    pub fn is_end(&self) -> bool {
        self.flags & element::END != 0
    }

    pub fn is_catch_all(&self) -> bool {
        self.flags & element::CATCH_ALL != 0
    }

    pub fn is_expired(&self, now: Instant) -> bool {
        let expires = self.expires.load(Relaxed);
        expires != 0 && expires <= now.nanos()
    }

    fn is_in(&self, state: u64) -> bool {
        self.since.load(Relaxed) <= state && !self.is_gone(state)
    }

    fn is_gone(&self, state: u64) -> bool {
        self.until.load(Relaxed) <= state
    }

    /// Starts its time anew.
    pub fn renew(&self, now: Instant) {
        let expires = match self.timeout.load(Relaxed) {
            0 => 0,
            timeout => now.nanos().saturating_add(timeout),
        };
        self.expires.store(expires, Relaxed);
    }

    /// Has it go `timeout` nanoseconds from now, unless it stays for good.
    pub fn extend(&self, now: Instant, timeout: u64) {
        if self.timeout.load(Relaxed) != 0 {
            let expires = now.nanos().saturating_add(timeout);
            self.expires.store(expires, Relaxed);
        }
    }

    fn tracks(&self) -> bool {
        self.expressions
            .iter()
            .any(|one| one.needs() & need::TRACK != 0)
    }

    /// Whether it goes once its time is over.
    fn is_timed(&self) -> bool {
        self.timeout.load(Relaxed) != 0
    }

    /// Whether another element says the same about its key.
    fn is_like(&self, other: &Element) -> bool {
        self.data == other.data && self.object == other.object
    }

    /// Whether an object or a chain is what it says.
    pub fn chain(&self) -> Option<u32> {
        match self.data {
            Some(Data::Verdict(verdict)) => verdict.chain(),
            _ => None,
        }
    }
}

/// An element of a set that packets look in.
pub enum Found<'a> {
    Fixed(&'a Element),
    Live(Arc<Element>),
}

impl Deref for Found<'_> {
    type Target = Element;

    fn deref(&self) -> &Element {
        match self {
            Found::Fixed(element) => element,
            Found::Live(element) => element,
        }
    }
}

/// The order of elements: by their keys, where an interval that ends comes
/// before one that starts there.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Order {
    key: Value,
    starts: bool,
    end: Option<Value>,
}

impl Order {
    fn of(element: &Element) -> Order {
        Order {
            key: element.key,
            starts: !element.is_end(),
            end: element.end,
        }
    }

    fn is_after(&self, one: &Element) -> bool {
        (&one.key, !one.is_end(), &one.end) < (&self.key, self.starts, &self.end)
    }

    fn is_of(&self, one: &Element) -> bool {
        (&one.key, !one.is_end(), &one.end) == (&self.key, self.starts, &self.end)
    }
}

/// Elements in their order. A copy shares them, and a change of one copies
/// those next to it and no others.
#[derive(Clone, Default)]
struct Sorted {
    list: Pieces<Arc<Element>>,
    count: usize,
}

impl Sorted {
    fn len(&self) -> usize {
        self.count
    }

    fn values(&self) -> impl DoubleEndedIterator<Item = &Arc<Element>> {
        self.list.iter()
    }

    /// The last element before `order`, and the first that is not.
    fn around(&self, order: &Order) -> (Option<&Arc<Element>>, Option<&Arc<Element>>) {
        let (mut before, mut after) = self.list.split(|one| order.is_after(one));
        (before.next_back(), after.next())
    }

    fn get(&self, order: &Order) -> Option<&Arc<Element>> {
        let found = self.list.seek(|one| order.is_after(one));
        found.filter(|one| order.is_of(one))
    }

    /// Adds `element`, or returns the one that has its place in the order.
    fn insert(&mut self, order: &Order, element: Arc<Element>) -> Option<Arc<Element>> {
        let is_after = |one: &Arc<Element>| order.is_after(one);
        let there = (self.list).insert_new(is_after, |one| order.is_of(one), element);
        self.count += usize::from(there.is_none());
        there
    }

    /// Has `element` in the place of the one that is there.
    fn replace(&mut self, order: &Order, element: Arc<Element>) {
        if let Some(old) = self.list.seek_mut(|one| order.is_after(one)) {
            *old = element;
        }
    }

    fn remove(&mut self, order: &Order) -> Option<Arc<Element>> {
        self.get(order)?;
        self.count -= 1;
        self.list.take(|one| order.is_after(one))
    }

    /// Adds up to `most` elements after `last` to `some`, or before it if they
    /// go `backwards`.
    fn some(
        &self,
        last: Option<Order>,
        backwards: bool,
        most: usize,
        some: &mut Vec<Arc<Element>>,
    ) {
        let is_before = |one: &Arc<Element>| match (&last, backwards) {
            (Some(last), true) => last.is_after(one),
            (Some(last), false) => last.is_after(one) || last.is_of(one),
            (None, _) => backwards,
        };
        let (before, after) = self.list.split(is_before);
        match backwards {
            true => some.extend(before.rev().take(most).cloned()),
            false => some.extend(after.take(most).cloned()),
        }
    }
}

/// How far somebody is who takes expired elements out of a set.
#[derive(Default)]
pub(crate) struct Expiry {
    at: usize,
    /// When the first of the elements before that place expires.
    expires: Option<u64>,
}

/// How many elements somebody gets at a time who goes through a set.
const SOME: usize = 32;

/// Where the elements go that somebody gets at a time.
#[derive(Default)]
struct Room {
    some: Vec<Arc<Element>>,
    /// The same with their hashes, from a set that changes in place. It does not
    /// grow, as the elements come under a lock.
    of_part: Vec<(u64, Arc<Element>)>,
}

impl Room {
    /// A few more may come than were asked for.
    const MOST: usize = 2 * SOME;
}

/// How far somebody got in the elements of a set.
pub struct Place {
    /// The last one of a set that changes with the ruleset.
    last: Option<Order>,
    /// The part of one that changes in place, and the place in that part.
    part: usize,
    from: Bound<u64>,
    /// They had the element for all other keys as well.
    is_over: bool,
}

impl Default for Place {
    fn default() -> Place {
        Place {
            last: None,
            part: 0,
            from: Unbounded,
            is_over: false,
        }
    }
}

/// The elements of a set that changes with the ruleset.
#[derive(Clone, Default)]
pub struct Fixed {
    tree: Sorted,
    catch_all: Option<Arc<Element>>,
    /// The start that waits for its end.
    open: Option<Value>,
    /// No element expires before this time.
    expires: Option<u64>,
    /// Where the boxes are, while a batch adds to them.
    near: Option<Near>,
}

/// The elements of a set that changes in place, shared by the rulesets that
/// have the set.
struct Live {
    secret: Secret,
    parts: [Lock<Map<Arc<Element>>>; PARTS],
    catch_all: Lock<Vec<Arc<Element>>>,
    count: AtomicUsize,
    tracking: AtomicUsize,
    /// How many elements time out. One that does not never will.
    timed: AtomicUsize,
    /// What the elements of all such sets of a ruleset count for.
    cost: Arc<AtomicUsize>,
}

/// The elements of a [`Live`] set as one ruleset sees them. A batch that
/// changes some counts one state on, so that packets on their way through the
/// rules before it find what those had, until nobody has these rules.
#[derive(Clone)]
pub struct View {
    live: Arc<Live>,
    state: u64,
}

/// Elements that a new ruleset has no more and the one before it does.
#[derive(Default)]
pub struct Leaving(Changed);

/// What a batch does to live sets, by the places of their tables and of
/// themselves.
pub(crate) type Changed = BTreeMap<(u32, u32), Coming>;

impl Leaving {
    /// Has the changes come true, for which there is memory. What goes stays
    /// for the rulesets before.
    pub(crate) fn after(mut changed: Changed) -> Leaving {
        changed.values_mut().for_each(Coming::come);
        Leaving(changed)
    }

    /// Takes them away, once no packet goes through the old ruleset.
    pub fn leave(self) {
        for Coming { view, changes, .. } in self.0.into_values() {
            for old in changes.into_iter().filter_map(|change| change.old) {
                view.live.take(&old, |one| Arc::ptr_eq(one, &old));
            }
        }
    }
}

/// What a batch is about to do to a live set, with the memory for all of it.
pub(crate) struct Coming {
    /// The set as the new ruleset sees it.
    view: View,
    changes: LinkedList<Change>,
    /// How many elements come.
    pub count: usize,
    /// Whether an element that is there then counts connections.
    pub tracks: bool,
}

/// What becomes of the element with one key.
struct Change {
    /// With its hash. None for the element for all other keys.
    key: Option<(u64, Value)>,
    new: Option<PlaceIn<Arc<Element>>>,
    /// The one before.
    old: Option<Arc<Element>>,
}

const PARTS: usize = 16;

/// The part that a key is in by its hash.
fn part_of(hash: u64) -> usize {
    (hash >> 32) as usize % PARTS
}

/// What the elements may count for that packets add, in all sets of a
/// ruleset.
const MOST_COST: usize = 64 << 20;

#[derive(Clone)]
pub enum Elements {
    Fixed(Arc<Fixed>),
    Live(View),
}

#[derive(Clone)]
pub struct Set {
    pub name: Name,
    pub handle: u64,
    pub flags: u32,
    pub key_type: u32,
    pub key_length: usize,
    pub data_type: u32,
    pub data_length: usize,
    pub object_type: u32,
    /// How long an element stays, in milliseconds.
    pub timeout: u64,
    pub gc_interval: u32,
    pub policy: u32,
    /// The most elements, or zero for any number.
    pub size: u32,
    /// The lengths of the concatenated fields.
    pub fields: Arc<[u8]>,
    pub userdata: Blob,
    /// What every element gets one of.
    pub expressions: Arc<[Arc<dyn Expression>]>,
    /// The rules that look in it or add to it.
    pub uses: u32,
    pub elements: Elements,
    pub index: Arc<Index>,
    /// The index is of other elements.
    pub stale: bool,
}

impl Set {
    pub fn is(&self, flags: u32) -> bool {
        self.flags & flags != 0
    }

    /// Whether elements come and go without a batch.
    pub fn is_live(flags: u32) -> bool {
        flags & flag::INTERVAL == 0 && flags & (flag::EVAL | flag::TIMEOUT) != 0
    }

    pub(crate) fn needs(&self) -> u32 {
        let tracks = match &self.elements {
            Elements::Fixed(fixed) => {
                self.index.tracks || fixed.catch_all.as_ref().is_some_and(|one| one.tracks())
            }
            Elements::Live(view) => view.live.tracking.load(Relaxed) != 0,
        };
        self.needs_if(tracks)
    }

    /// [`Set::needs`] once a batch changed the elements, which then count
    /// connections or not.
    pub(crate) fn needs_if(&self, tracks: bool) -> u32 {
        let needs = if tracks { need::TRACK } else { 0 };
        self.expressions
            .iter()
            .fold(needs, |all, one| all | one.needs())
    }

    /// The element that `key` finds at time `now`.
    #[inline]
    pub fn get(&self, key: &Value, now: Instant) -> Option<Found<'_>> {
        match &self.elements {
            Elements::Fixed(fixed) => {
                let found = self.index.get(key).filter(|found| !found.is_expired(now));
                found.or(fixed.catch_all.as_deref()).map(Found::Fixed)
            }
            Elements::Live(live) => live.get(key, now).or_else(|| live.default(now)),
        }
        .filter(|found| !found.is_expired(now))
    }

    /// Builds the index that packets look in, if it is an old one.
    pub fn seal(&mut self, secret: Secret) -> Result<()> {
        if let Elements::Fixed(fixed) = &mut self.elements {
            if self.stale {
                if fixed.near.is_some() {
                    Arc::make_mut(fixed).near = None;
                }
                let fixed = fixed.clone();
                self.index = Arc::new(Index::build(self, &fixed.tree, secret)?);
                self.stale = false;
            }
        }
        Ok(())
    }

    pub fn len(&self) -> usize {
        match &self.elements {
            Elements::Fixed(fixed) => fixed.len(),
            Elements::Live(live) => live.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The elements, in an order that a dump shows them in.
    pub fn all(&self) -> impl Iterator<Item = Arc<Element>> + '_ {
        let mut place = Place::default();
        let some = iter::from_fn(move || Some(self.some(&mut place)));
        some.take_while(|some| !some.is_empty()).flatten()
    }

    /// The next elements of [`Set::all`] for somebody who got as far as
    /// `place`, or none at the end. Others that come or go hide none.
    pub fn some(&self, place: &mut Place) -> Vec<Arc<Element>> {
        let room = match &self.elements {
            Elements::Fixed(_) => Room::default(),
            Elements::Live(_) => Room {
                some: Vec::new(),
                of_part: Vec::with_capacity(Room::MOST),
            },
        };
        self.some_in(room, place)
    }

    /// [`Set::some`], or `ENOMEM` if there is no memory for them.
    pub(crate) fn some_if_room(
        &self,
        place: &mut Place,
    ) -> core::result::Result<Vec<Arc<Element>>, Errno> {
        let room = Room {
            some: asked::room(Room::MOST)?,
            of_part: match &self.elements {
                Elements::Fixed(_) => Vec::new(),
                Elements::Live(_) => asked::room(Room::MOST)?,
            },
        };
        Ok(self.some_in(room, place))
    }

    fn some_in(&self, room: Room, place: &mut Place) -> Vec<Arc<Element>> {
        let Room { mut some, of_part } = room;
        match &self.elements {
            Elements::Fixed(fixed) => {
                // Programs rely on getting the end of an interval before its
                // start.
                let backwards = self.is(flag::INTERVAL) && self.fields.len() < 2;
                fixed.tree.some(place.last, backwards, SOME, &mut some);
            }
            Elements::Live(live) => live.some(place, of_part, &mut some),
        }
        if let Some(last) = some.last() {
            place.last = Some(Order::of(last));
            return some;
        }
        if core::mem::replace(&mut place.is_over, true) {
            return some;
        }
        let catch_all = match &self.elements {
            Elements::Fixed(fixed) => fixed.catch_all.clone(),
            Elements::Live(live) => live.catch_all(),
        };
        some.extend(catch_all);
        some
    }

    /// How many elements there are, without the ends of intervals.
    pub fn count(&self) -> usize {
        match &self.elements {
            Elements::Fixed(fixed) => {
                let ends = fixed.tree.values().filter(|element| element.is_end());
                fixed.len() - ends.count()
            }
            Elements::Live(live) => live.len(),
        }
    }

    /// What Linux calls the way it keeps the elements.
    pub fn backend(&self) -> &'static str {
        let concat = self.fields.len() > 1;
        match () {
            () if self.is(flag::INTERVAL) && concat => "nft_set_pipapo_type [nf_tables]",
            () if self.is(flag::INTERVAL) => "nft_set_rbtree_type [nf_tables]",
            () if self.key_length <= 2 && !self.is(flag::MAP | flag::EVAL | flag::TIMEOUT) => {
                "nft_set_bitmap_type [nf_tables]"
            }
            () => "nft_set_rhash_type [nf_tables]",
        }
    }
}

/// What came of adding an element.
#[derive(Clone)]
pub enum Added {
    New,
    /// One that says the same is there.
    Same(Arc<Element>),
}

fn note_expiry(first: &mut Option<u64>, element: &Element) {
    let expires = element.expires.load(Relaxed);
    if expires != 0 && first.is_none_or(|old| expires < old) {
        *first = Some(expires);
    }
}

impl Fixed {
    pub fn len(&self) -> usize {
        self.tree.len() + usize::from(self.catch_all.is_some())
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Looks at `most` elements or one more, and takes out the intervals that
    /// expired, each with its exclusive end if it has one. None at the end.
    pub(crate) fn expire(
        &mut self,
        now: Instant,
        so_far: &mut Expiry,
        most: usize,
    ) -> Option<Vec<Arc<Element>>> {
        if self.expires.is_none_or(|first| first > now.nanos()) {
            return None;
        }
        self.near = None;
        let (mut gone, mut seen, mut remove_end) = (Vec::new(), 0, false);
        let left = self.tree.list.edit(so_far.at, |element| {
            let remove = if element.is_end() {
                core::mem::take(&mut remove_end)
            } else if seen >= most {
                return Edit::Stop;
            } else {
                remove_end = element.is_expired(now);
                if remove_end && self.open == Some(element.key) {
                    self.open = None;
                }
                remove_end
            };
            seen += 1;
            if remove {
                gone.push(element.clone());
                return Edit::Remove;
            }
            note_expiry(&mut so_far.expires, element);
            Edit::Keep
        });
        self.tree.count -= gone.len();
        if let Some(at) = left {
            so_far.at = at;
            return Some(gone);
        }
        self.expires = so_far.expires;
        if let Some(old) = self.catch_all.take_if(|element| element.is_expired(now)) {
            gone.push(old);
        } else if let Some(element) = &self.catch_all {
            note_expiry(&mut self.expires, element);
        }
        Some(gone)
    }

    /// Adds an element, or fails with `EEXIST` when another one has one of
    /// its keys.
    pub(crate) fn add(
        &mut self,
        set: &Shape,
        element: Arc<Element>,
        meter: &Meter,
    ) -> Result<Added> {
        note_expiry(&mut self.expires, &element);
        let exists = |old: &Arc<Element>| match old.is_like(&element) {
            true => Ok(Added::Same(old.clone())),
            false => Err(Errno::EEXIST.into()),
        };
        if element.is_catch_all() {
            if let Some(old) = &self.catch_all {
                return exists(old);
            }
            self.catch_all = Some(element);
            return Ok(Added::New);
        }
        let order = Order::of(&element);
        if set.is_interval() {
            let (below, above) = self.tree.around(&order);
            let there = above.filter(|above| order.is_of(above));
            if set.fields.len() > 1 {
                if let Some(old) = there {
                    return exists(old);
                }
                self.check_boxes(set, &element, meter)?;
                if let Some(near) = &mut self.near {
                    near.add(&element, meter)?;
                }
            } else if element.is_end() {
                let open = self.open.take();
                let below = below.filter(|old| !old.is_end()).map(|old| old.key);
                let first = below.is_none() && element.key.as_slice().iter().all(|&b| b == 0);
                if !first && (below.is_none() || open.is_some() && open != below) {
                    return Err(Errno::EEXIST.into());
                }
                if let Some(old) = there {
                    return exists(old);
                }
                if above.is_some_and(|old| old.is_end()) {
                    return Err(Errno::EEXIST.into());
                }
            } else {
                self.open = Some(element.key);
                if let Some(old) = there {
                    return exists(old);
                }
                if below.is_some_and(|old| !old.is_end()) {
                    return Err(Errno::EEXIST.into());
                }
            }
        }
        match self.tree.insert(&order, element.clone()) {
            Some(old) => exists(&old),
            None => Ok(Added::New),
        }
    }

    /// Fails when the box of intervals that `element` is has its first or
    /// last corner in another one.
    fn check_boxes(&mut self, set: &Shape, element: &Element, meter: &Meter) -> Result<()> {
        let end = element.end.unwrap_or(element.key);
        if !set.contains(&element.key, &end, &element.key) {
            return Err(Errno::EINVAL.into());
        }
        let near = match &mut self.near {
            Some(near) => near,
            none => {
                let mut near = Near::new(&set.fields);
                let mut there = self.tree.values();
                there.try_for_each(|old| near.add(old, meter))?;
                none.insert(near)
            }
        };
        let taken = |corner| {
            near.around(corner).any(|old| {
                let old_end = old.end.unwrap_or(old.key);
                set.contains(&old.key, &old_end, corner)
            })
        };
        match taken(&element.key) || taken(&end) {
            true => Err(Errno::EEXIST.into()),
            false => Ok(()),
        }
    }

    /// Replace the times without resetting counters or changing a published element.
    pub(crate) fn renew(
        &mut self,
        old: &Arc<Element>,
        times: &Element,
        meter: &Meter,
    ) -> Result<()> {
        let renewed = Arc::new(Element {
            end: old.end,
            flags: old.flags,
            data: old.data,
            object: old.object,
            userdata: old.userdata.clone(),
            expressions: old.expressions.clone(),
            timeout: AtomicU64::new(times.timeout.load(Relaxed)),
            expires: AtomicU64::new(times.expires.load(Relaxed)),
            ..Element::new(old.key)
        });
        if old.is_catch_all() {
            self.catch_all = Some(renewed);
            return Ok(());
        }
        self.tree.replace(&Order::of(old), renewed.clone());
        if let Some(near) = &mut self.near {
            near.remove(old);
            near.add(&renewed, meter)?;
        }
        Ok(())
    }

    /// The elements of a set that a record tells of, without any so far. The
    /// start at `open` waits for its end.
    pub(crate) fn recorded(open: Option<Value>) -> Fixed {
        Fixed {
            open,
            ..Fixed::default()
        }
    }

    pub(crate) fn open(&self) -> Option<Value> {
        self.open
    }

    /// Adds an element that was in the set of the kernel before. Programs may
    /// have added its neighbours in an order that [`Fixed::add`] would need to
    /// know, so only an element in its very place is in its way.
    pub(crate) fn put(&mut self, element: Arc<Element>) -> Result<()> {
        note_expiry(&mut self.expires, &element);
        let old = match element.is_catch_all() {
            true => self.catch_all.replace(element),
            false => self.tree.insert(&Order::of(&element), element),
        };
        match old {
            None => Ok(()),
            Some(_) => Err(Errno::EEXIST.into()),
        }
    }

    /// The element with the key of `like`.
    pub fn find(&self, like: &Element) -> Option<Arc<Element>> {
        if like.is_catch_all() {
            return self.catch_all.clone();
        }
        self.tree.get(&Order::of(like)).cloned()
    }

    pub fn remove(&mut self, like: &Element) -> Option<Arc<Element>> {
        if like.is_catch_all() {
            return self.catch_all.take();
        }
        let old = self.tree.remove(&Order::of(like))?;
        if let Some(near) = &mut self.near {
            near.remove(&old);
        }
        Some(old)
    }

    /// The end of the interval, or its start, that `key` is in, for a
    /// program that asks for it.
    pub fn around(&self, set: &Shape, like: &Element) -> Option<Arc<Element>> {
        if set.fields.len() > 1 {
            let within = |old: &&Arc<Element>| {
                set.contains(&old.key, &old.end.unwrap_or(old.key), &like.key)
            };
            return self.tree.values().find(within).cloned();
        }
        let start = Order {
            key: like.key,
            starts: true,
            end: None,
        };
        let found = match like.is_end() {
            false => match self.tree.around(&start) {
                (_, Some(found)) if start.is_of(found) => found,
                (below, _) => below?,
            },
            true => self.tree.around(&Order::of(like)).1?,
        };
        (found.is_end() == like.is_end()).then(|| found.clone())
    }
}

/// Boxes of intervals by where they are in each field: a box counts for the
/// smallest block of keys that has its interval, where a block is all keys
/// that start with the same bits.
#[derive(Clone)]
struct Near {
    fields: Vec<Blocks>,
}

#[derive(Clone)]
struct Blocks {
    /// The field, by its first byte and its length.
    place: (usize, usize),
    /// How many blocks there are whose keys share so many bits.
    sizes: BTreeMap<usize, usize>,
    boxes: BTreeMap<(usize, Value), Vec<Arc<Element>>>,
}

impl Near {
    /// About how many bytes a box takes in each field.
    const EACH: usize = 256;

    fn new(lengths: &[u8]) -> Near {
        let fields = places(lengths)
            .map(|place| Blocks {
                place,
                sizes: BTreeMap::new(),
                boxes: BTreeMap::new(),
            })
            .collect();
        Near { fields }
    }

    fn add(&mut self, element: &Arc<Element>, meter: &Meter) -> Result<()> {
        meter.take(self.fields.len() * Near::EACH)?;
        for blocks in &mut self.fields {
            let block = blocks.of(element);
            let boxes = blocks.boxes.entry(block).or_default();
            if boxes.is_empty() {
                *blocks.sizes.entry(block.0).or_default() += 1;
            }
            boxes.push(element.clone());
        }
        Ok(())
    }

    fn remove(&mut self, element: &Arc<Element>) {
        for blocks in &mut self.fields {
            let block = blocks.of(element);
            let Some(boxes) = blocks.boxes.get_mut(&block) else {
                continue;
            };
            boxes.retain(|one| !Arc::ptr_eq(one, element));
            if !boxes.is_empty() {
                continue;
            }
            blocks.boxes.remove(&block);
            let count = blocks.sizes.entry(block.0).or_default();
            *count -= 1;
            if *count == 0 {
                blocks.sizes.remove(&block.0);
            }
        }
    }

    /// The boxes that may have `key`, as the field tells that has the
    /// fewest.
    fn around<'a>(&'a self, key: &'a Value) -> impl Iterator<Item = &'a Arc<Element>> {
        let count = |blocks: &&Blocks| blocks.around(key).map(Vec::len).sum::<usize>();
        let fewest = self.fields.iter().min_by_key(count);
        fewest
            .into_iter()
            .flat_map(|blocks| blocks.around(key))
            .flatten()
    }
}

impl Blocks {
    /// The block that the interval of `element` is in.
    fn of(&self, element: &Element) -> (usize, Value) {
        let first = part(&element.key, self.place);
        let last = part(&element.end.unwrap_or(element.key), self.place);
        let pairs = first.as_slice().iter().zip(last.as_slice());
        let mut bits = 0;
        for (first, last) in pairs {
            let same = (first ^ last).leading_zeros() as usize;
            bits += same;
            if same < 8 {
                break;
            }
        }
        (bits, start_of(first, bits))
    }

    fn around<'a>(&'a self, key: &'a Value) -> impl Iterator<Item = &'a Vec<Arc<Element>>> {
        let key = part(key, self.place);
        let sizes = self.sizes.keys();
        sizes.filter_map(move |&bits| self.boxes.get(&(bits, start_of(key, bits))))
    }
}

/// The first key that has the same first `bits` as `key`.
fn start_of(mut key: Value, bits: usize) -> Value {
    for (at, byte) in key.bytes_mut().iter_mut().enumerate() {
        let kept = bits.saturating_sub(at * 8).min(8);
        *byte &= !(0xffu32 >> kept) as u8;
    }
    key
}

/// The first byte and the length of each field of a key.
fn places(lengths: &[u8]) -> impl Iterator<Item = (usize, usize)> + '_ {
    lengths.iter().scan(0, |at, &length| {
        let field = (*at, usize::from(length));
        *at += usize::from(length).next_multiple_of(4);
        Some(field)
    })
}

/// How the keys of a set are made.
pub struct Shape {
    pub flags: u32,
    pub fields: Arc<[u8]>,
}

impl Shape {
    fn is_interval(&self) -> bool {
        self.flags & flag::INTERVAL != 0
    }

    /// Whether every field of `key` is from that of `from` to that of `to`.
    fn contains(&self, from: &Value, to: &Value, key: &Value) -> bool {
        places(&self.fields).all(|(at, length)| {
            let parts = [from, key, to].map(|value| value.as_slice().get(at..at + length));
            parts.is_sorted()
        })
    }
}

impl Live {
    /// Counts an element that came in, and returns whether it is the only one
    /// that times out.
    fn hold(&self, element: &Element) -> bool {
        if element.tracks() {
            self.tracking.fetch_add(1, Relaxed);
        }
        self.count.fetch_add(1, Relaxed);
        self.cost.fetch_add(element.cost(), Relaxed);
        element.is_timed() && self.timed.fetch_add(1, Relaxed) == 0
    }

    /// Counts an element no more.
    fn let_go(&self, element: &Element) {
        if element.tracks() && element.until.load(Relaxed) == u64::MAX {
            self.tracking.fetch_sub(1, Relaxed);
        }
        if element.is_timed() {
            self.timed.fetch_sub(1, Relaxed);
        }
        self.count.fetch_sub(1, Relaxed);
        self.cost.fetch_sub(element.cost(), Relaxed);
    }

    fn part(&self, key: &Value) -> (u64, &Lock<Map<Arc<Element>>>) {
        let hash = self.secret.hash_bytes(key.as_slice());
        (hash, &self.parts[part_of(hash)])
    }

    /// The element with the key of `like` that `is` picks.
    fn find(&self, like: &Element, is: impl Fn(&Element) -> bool) -> Option<Arc<Element>> {
        if like.is_catch_all() {
            return self.catch_all.lock().iter().find(|one| is(one)).cloned();
        }
        let (hash, part) = self.part(&like.key);
        let part = part.lock();
        part.get(hash, |one| one.key == like.key && is(one))
            .cloned()
    }

    /// Takes that out.
    fn take(&self, like: &Element, is: impl Fn(&Arc<Element>) -> bool) {
        let old = if like.is_catch_all() {
            let mut all = self.catch_all.lock();
            let place = all.iter().position(is);
            place.map(|place| all.remove(place))
        } else {
            let (hash, part) = self.part(&like.key);
            let mut part = part.lock();
            part.remove(hash, |one| one.key == like.key && is(one))
        };
        old.iter().for_each(|old| self.let_go(old));
    }

    /// Whether packets may add no more when there can be `most`.
    fn is_full(&self, most: usize) -> bool {
        self.count.load(Relaxed) >= most || self.cost.load(Relaxed) >= MOST_COST
    }

    /// Takes out what has timed out.
    fn sweep(&self, now: Instant) {
        if self.timed.load(Relaxed) == 0 {
            return;
        }
        let stays = |element: &Arc<Element>| {
            let stays = !element.is_expired(now);
            if !stays {
                self.let_go(element);
            }
            stays
        };
        self.catch_all.lock().retain(stays);
        for part in &self.parts {
            part.lock().retain(stays);
        }
    }
}

impl View {
    pub fn new(secret: Secret, cost: Arc<AtomicUsize>) -> View {
        let live = Live {
            secret,
            parts: Default::default(),
            catch_all: Lock::default(),
            count: AtomicUsize::new(0),
            tracking: AtomicUsize::new(0),
            timed: AtomicUsize::new(0),
            cost,
        };
        View {
            live: Arc::new(live),
            state: 0,
        }
    }

    /// What the order of the elements depends on.
    pub(crate) fn secret(&self) -> Secret {
        self.live.secret
    }

    /// Adds an element that was in the set of the kernel before.
    pub(crate) fn put(&self, element: Arc<Element>) -> Result<()> {
        let live = &*self.live;
        if live.find(&element, |_| true).is_some() {
            return Err(Errno::EEXIST.into());
        }
        live.hold(&element);
        if element.is_catch_all() {
            live.catch_all.lock().push(element);
        } else {
            let (hash, part) = live.part(&element.key);
            part.lock().insert(hash, element);
        }
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.live.count.load(Relaxed)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn default(&self, now: Instant) -> Option<Found<'_>> {
        self.catch_all()
            .filter(|element| !element.is_expired(now))
            .map(Found::Live)
    }

    fn catch_all(&self) -> Option<Arc<Element>> {
        let all = self.live.catch_all.lock();
        all.iter().find(|one| one.is_in(self.state)).cloned()
    }

    fn get(&self, key: &Value, now: Instant) -> Option<Found<'_>> {
        let (hash, part) = self.live.part(key);
        let is = |one: &Arc<Element>| one.key == *key && one.is_in(self.state);
        let found = part.lock().get(hash, is).cloned();
        found
            .filter(|element| !element.is_expired(now))
            .map(Found::Live)
    }

    pub fn find(&self, like: &Element, now: Instant) -> Option<Arc<Element>> {
        let found = self.live.find(like, |one| one.is_in(self.state));
        found.filter(|element| !element.is_expired(now))
    }

    /// The element with `key`, or the one that `make` makes unless there
    /// are `most`; whether it was there. One that the next ruleset has
    /// counts as well. The `host` hears of the first that times out.
    pub fn get_or_add(
        &self,
        key: &Value,
        now: Instant,
        most: usize,
        host: &dyn Host,
        make: impl FnOnce() -> Arc<Element>,
    ) -> Option<(Arc<Element>, bool)> {
        let live = &*self.live;
        let (hash, part) = live.part(key);
        let find = |part: &Map<Arc<Element>>| {
            let of = |one: &Arc<Element>| one.key == *key && !one.is_expired(now);
            let found = part.get(hash, |one| of(one) && one.is_in(self.state));
            let found = found.or_else(|| part.get(hash, |one| of(one) && !one.is_gone(self.state)));
            found.cloned()
        };
        if live.is_full(most) {
            if let Some(found) = find(&part.lock()) {
                return Some((found, true));
            }
            live.sweep(now);
            if live.is_full(most) {
                return None;
            }
        }
        let mut part = part.lock();
        if let Some(found) = find(&part) {
            return Some((found, true));
        }
        let old = part.remove(hash, |one| one.key == *key && one.is_expired(now));
        old.iter().for_each(|old| live.let_go(old));
        let element = make();
        part.insert(hash, element.clone());
        let is_first = live.hold(&element);
        drop(part);
        if is_first {
            host.must_sweep();
        }
        Some((element, false))
    }

    /// Takes the element with the key of `like` out for every ruleset.
    pub fn remove(&self, like: &Element) {
        self.live.take(like, |one| one.is_in(self.state));
    }

    /// Makes this the view of a new ruleset, which has the element of each
    /// change in the place of any with its key, or none, and takes the memory for
    /// all of that. Packets see none of it before [`Leaving::after`].
    pub(crate) fn change<'a>(
        &mut self,
        changes: impl Iterator<Item = (Value, bool, Option<&'a Arc<Element>>)>,
        meter: &Meter,
    ) -> Result<Coming> {
        let live = &*self.live;
        let mut tracking = live.tracking.load(Relaxed);
        let mut coming = Coming {
            view: View {
                live: self.live.clone(),
                state: self.state + 1,
            },
            changes: LinkedList::new(),
            count: 0,
            tracks: false,
        };
        let mut started = [false; PARTS];
        for (key, catch_all, new) in changes {
            meter.take(Change::COST)?;
            if tracking != 0 {
                let old = live.find(&Element::like(key, catch_all), |one| one.is_in(self.state));
                let goes = old.is_some_and(|old| old.tracks());
                tracking = tracking.saturating_sub(goes.into());
            }
            let (hash, part) = live.part(&key);
            let new = new.map(|new| {
                coming.count += 1;
                tracking += usize::from(new.tracks());
                if catch_all {
                    live.catch_all.lock().reserve(1);
                } else if !core::mem::replace(&mut started[part_of(hash)], true) {
                    part.lock().start();
                }
                PlaceIn::new(hash, new.clone())
            });
            coming.changes.push_back(Change {
                key: (!catch_all).then_some((hash, key)),
                new,
                old: None,
            });
        }
        coming.tracks = tracking != 0;
        self.state += 1;
        Ok(coming)
    }

    /// Adds the next elements after `place` to `some`, but for the one for all
    /// other keys. They come by way of `of_part`.
    fn some(
        &self,
        place: &mut Place,
        mut of_part: Vec<(u64, Arc<Element>)>,
        some: &mut Vec<Arc<Element>>,
    ) {
        while let Some(part) = self.live.parts.get(place.part) {
            let pick = |one: &Arc<Element>| one.is_in(self.state).then(|| one.clone());
            of_part = part.lock().some_in(of_part, place.from, SOME, pick);
            if let Some(&(last, _)) = of_part.last() {
                place.from = Excluded(last);
                some.extend(of_part.into_iter().map(|(_, one)| one));
                return;
            }
            place.part += 1;
            place.from = Unbounded;
        }
    }

    /// Whether elements time out.
    pub fn is_timed(&self) -> bool {
        self.live.timed.load(Relaxed) != 0
    }

    /// Takes out what has timed out.
    pub fn sweep(&self, now: Instant) {
        self.live.sweep(now);
    }
}

impl Change {
    /// What one takes with its place in the set. The first element of a part
    /// brings the array.
    const COST: usize = 384;
}

impl Coming {
    fn come(&mut self) {
        let View { live, state } = &self.view;
        let retire = |old: Option<&Arc<Element>>| {
            let old = old?;
            old.until.store(*state, Relaxed);
            if old.tracks() {
                live.tracking.fetch_sub(1, Relaxed);
            }
            Some(old.clone())
        };
        let before = state - 1;
        for Change { key, new, old } in &mut self.changes {
            let new = new.take();
            if let Some(new) = &new {
                new.value().since.store(*state, Relaxed);
                live.hold(new.value());
            }
            let Some((hash, key)) = key else {
                let mut all = live.catch_all.lock();
                *old = retire(all.iter().find(|one| one.is_in(before)));
                all.extend(new.map(PlaceIn::into_value));
                continue;
            };
            let part = &live.parts[part_of(*hash)];
            let mut locked = part.lock();
            *old = retire(locked.get(*hash, |one| one.key == *key && one.is_in(before)));
            let Some(new) = new else {
                continue;
            };
            locked.put(new);
            let wanted = locked.wants();
            drop(locked);
            // Without the memory for it, the set is only slower.
            if let Some(Ok(list)) = wanted.map(asked::room) {
                let room = RoomFor::within(list);
                let spare = part.lock().grow(room);
                drop(spare);
            }
        }
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        let parts = self.parts.iter().map(|part| part.lock());
        for part in parts {
            part.iter().for_each(|element| self.let_go(element));
        }
        let all = self.catch_all.lock();
        all.iter().for_each(|element| self.let_go(element));
    }
}

/// The elements of a fixed set as packets find them.
#[derive(Default)]
pub struct Index {
    tracks: bool,
    elements: Box<[Arc<Element>]>,
    lookup: Lookup,
}

#[derive(Default)]
enum Lookup {
    #[default]
    Empty,
    /// Keys of up to eight bytes, with the number of the element and one
    /// more, or zero in an empty place.
    Short(Multiply, Box<[(u64, u32)]>),
    /// The numbers alone, for longer keys.
    Long(Secret, Box<[u32]>),
    /// The first keys of intervals in order, with the number of the element
    /// and one more, or zero for a gap.
    ShortIntervals(Box<[u64]>, Box<[u32]>),
    LongIntervals(Box<[Value]>, Box<[u32]>),
    Boxes(Boxes),
}

/// A hash of one word, which is as good as its factor is secret.
#[derive(Clone, Copy)]
struct Multiply(u64, u64);

impl Multiply {
    #[inline]
    fn of(self, value: u64) -> usize {
        let wide = u128::from(value ^ self.0) * u128::from(self.1 | 1);
        (wide as u64 ^ (wide >> 64) as u64) as usize
    }
}

#[inline]
fn short(value: &Value) -> u64 {
    let mut bytes = [0; 8];
    let slice = value.as_slice();
    let length = slice.len().min(8);
    bytes[..length].copy_from_slice(&slice[..length]);
    u64::from_be_bytes(bytes)
}

/// The `count` values that `values` gives, for good.
fn row<T>(count: usize, values: impl Iterator<Item = T>) -> Result<Box<[T]>> {
    Ok(asked::boxed(asked::list(count, values)?)?)
}

/// `count` times `value`, for good.
fn row_of<T: Clone>(value: T, count: usize) -> Result<Box<[T]>> {
    Ok(asked::boxed(asked::filled(value, count)?)?)
}

impl Index {
    fn build(set: &Set, tree: &Sorted, secret: Secret) -> Result<Index> {
        let elements = row(tree.len(), tree.values().cloned())?;
        let is_short = set.key_length <= 8;
        let lookup = match () {
            () if elements.is_empty() => Lookup::Empty,
            () if set.is(flag::INTERVAL) && set.fields.len() > 1 => {
                Lookup::Boxes(Boxes::build(&set.fields, &elements)?)
            }
            () if set.is(flag::INTERVAL) => {
                let number = |(index, element): (usize, &Arc<Element>)| match element.is_end() {
                    true => 0,
                    false => index as u32 + 1,
                };
                let numbers = row(elements.len(), elements.iter().enumerate().map(number))?;
                match is_short {
                    true => Lookup::ShortIntervals(
                        row(
                            elements.len(),
                            elements.iter().map(|element| short(&element.key)),
                        )?,
                        numbers,
                    ),
                    false => Lookup::LongIntervals(
                        row(elements.len(), elements.iter().map(|element| element.key))?,
                        numbers,
                    ),
                }
            }
            () if is_short => {
                let hash = Multiply(secret.0[0], secret.0[1]);
                let size = (elements.len() * 2).next_power_of_two();
                let mut places = row_of((0, 0), size)?;
                for (index, element) in elements.iter().enumerate() {
                    let key = short(&element.key);
                    let mut at = hash.of(key) & (size - 1);
                    while places[at].1 != 0 {
                        at = (at + 1) & (size - 1);
                    }
                    places[at] = (key, index as u32 + 1);
                }
                Lookup::Short(hash, places)
            }
            () => {
                let size = (elements.len() * 2).next_power_of_two();
                let mut places = row_of(0, size)?;
                for (index, element) in elements.iter().enumerate() {
                    let hash = secret.hash_bytes(element.key.as_slice());
                    let mut at = hash as usize & (size - 1);
                    while places[at] != 0 {
                        at = (at + 1) & (size - 1);
                    }
                    places[at] = index as u32 + 1;
                }
                Lookup::Long(secret, places)
            }
        };
        let tracks = elements.iter().any(|one| one.tracks());
        Ok(Index {
            tracks,
            elements,
            lookup,
        })
    }

    #[inline]
    pub fn get(&self, key: &Value) -> Option<&Element> {
        let number = match &self.lookup {
            Lookup::Empty => return None,
            Lookup::Short(hash, places) => {
                let key = short(key);
                let mut at = hash.of(key) & (places.len() - 1);
                loop {
                    match places[at] {
                        (_, 0) => return None,
                        (found, number) if found == key => break number - 1,
                        _ => at = (at + 1) & (places.len() - 1),
                    }
                }
            }
            Lookup::Long(secret, places) => {
                let mut at = secret.hash_bytes(key.as_slice()) as usize & (places.len() - 1);
                loop {
                    let number = places[at].checked_sub(1)?;
                    if self.elements[number as usize].key == *key {
                        break number;
                    }
                    at = (at + 1) & (places.len() - 1);
                }
            }
            Lookup::ShortIntervals(keys, numbers) => {
                let key = short(key);
                let above = keys.partition_point(|&first| first <= key);
                numbers[above.checked_sub(1)?].checked_sub(1)?
            }
            Lookup::LongIntervals(keys, numbers) => {
                let above = keys.partition_point(|first| first <= key);
                numbers[above.checked_sub(1)?].checked_sub(1)?
            }
            Lookup::Boxes(boxes) => boxes.get(key)?,
        };
        self.elements.get(number as usize).map(|element| &**element)
    }
}

/// Boxes of intervals, one interval for each field. For every stretch of a
/// field between two ends of intervals there is a bit for each box that
/// covers it, so that the boxes with a key are those with their bit in the
/// stretches of all its fields.
struct Boxes {
    chunks: Vec<Chunk>,
    fields: Vec<(usize, usize)>,
}

const CHUNK: usize = 1024;
/// Words of one set of bits.
const BITS: usize = CHUNK / 64;

/// The boxes of up to [`CHUNK`] elements.
struct Chunk {
    first: u32,
    words: usize,
    fields: Vec<Field>,
}

struct Field {
    /// Where the stretches start.
    starts: Vec<Value>,
    /// The bits of each stretch, one after another.
    bits: Box<[u64]>,
}

impl Boxes {
    fn build(lengths: &[u8], elements: &[Arc<Element>]) -> Result<Boxes> {
        let fields: Vec<(usize, usize)> = places(lengths).collect();
        let mut chunks = Vec::new();
        for (index, elements) in elements.chunks(CHUNK).enumerate() {
            let words = elements.len().div_ceil(64);
            let of_fields = fields
                .iter()
                .map(|&field| Field::build(field, elements, words))
                .collect::<Result<_>>()?;
            let chunk = Chunk {
                first: (index * CHUNK) as u32,
                words,
                fields: of_fields,
            };
            asked::push(&mut chunks, chunk)?;
        }
        Ok(Boxes { chunks, fields })
    }

    fn get(&self, key: &Value) -> Option<u32> {
        self.chunks.iter().find_map(|chunk| {
            let mut left = [u64::MAX; BITS];
            for (field, &place) in chunk.fields.iter().zip(&self.fields) {
                let key = part(key, place);
                let above = field.starts.partition_point(|start| *start <= key);
                let stretch = above.checked_sub(1)? * chunk.words;
                let bits = &field.bits[stretch..stretch + chunk.words];
                for (left, bits) in left.iter_mut().zip(bits) {
                    *left &= bits;
                }
            }
            let bits = left[..chunk.words].iter().enumerate();
            let (word, bits) = bits.into_iter().find(|(_, &bits)| bits != 0)?;
            Some(chunk.first + (word * 64) as u32 + bits.trailing_zeros())
        })
    }
}

/// The field of `key` that starts at a byte and has a length.
fn part(key: &Value, (at, length): (usize, usize)) -> Value {
    let bytes = key.as_slice().get(at..at + length).unwrap_or_default();
    Value::new(bytes).unwrap_or(Value::zero(0))
}

/// The value after `value`, or nothing after the last one.
fn successor(mut value: Value) -> Option<Value> {
    for byte in value.bytes_mut().iter_mut().rev() {
        (*byte, _) = byte.overflowing_add(1);
        if *byte != 0 {
            return Some(value);
        }
    }
    None
}

/// The `values`, of which a [chunk](CHUNK) has few enough, in their order. Those
/// that are equal are the same, so nobody sees which of them comes first.
///
/// It sorts their places: the sort of the library keeps a buffer of many items in
/// its frame, which for values takes more than half of a page, and the kernel gets
/// here deep in its stack.
fn in_order(values: Vec<Value>) -> Result<Vec<Value>> {
    const { assert!(2 * CHUNK <= u16::MAX as usize) };
    let mut places = asked::list(values.len(), 0..values.len() as u16)?;
    let value = |place: u16| &values[usize::from(place)];
    places.sort_unstable_by(|&one, &other| value(one).cmp(value(other)));
    let sorted = places.iter().map(|&place| *value(place));
    Ok(asked::list(values.len(), sorted)?)
}

impl Field {
    fn build(field: (usize, usize), elements: &[Arc<Element>], words: usize) -> Result<Field> {
        let ranges = asked::list(
            elements.len(),
            elements.iter().map(|element| {
                let last = part(&element.end.unwrap_or(element.key), field);
                (part(&element.key, field), successor(last))
            }),
        )?;
        let mut starts = asked::room(2 * ranges.len())?;
        for &(first, after) in &ranges {
            starts.push(first);
            starts.extend(after);
        }
        let mut starts = in_order(starts)?;
        starts.dedup();
        let mut bits = row_of(0, starts.len() * words)?;
        for (index, (first, after)) in ranges.iter().enumerate() {
            let from = starts.partition_point(|start| start < first);
            let to = after.map_or(starts.len(), |after| {
                starts.partition_point(|start| *start < after)
            });
            for stretch in from..to {
                bits[stretch * words + index / 64] |= 1 << (index % 64);
            }
        }
        Ok(Field { starts, bits })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The `number`th element, with ends of intervals between the starts.
    fn element(number: u32) -> Arc<Element> {
        let key = Value::new(&(number / 2).to_be_bytes()).unwrap();
        let mut element = Element::new(key);
        if number.is_multiple_of(2) {
            element.flags = element::END;
        }
        Arc::new(element)
    }

    fn keys<'a>(some: impl IntoIterator<Item = &'a Arc<Element>>) -> Vec<Order> {
        some.into_iter().map(|one| Order::of(one)).collect()
    }

    #[test]
    fn elements_have_an_order() {
        const COUNT: u32 = 2000;
        let orders: Vec<Order> = (0..COUNT).map(|n| Order::of(&element(n))).collect();
        assert!(orders.is_sorted());
        let mut tree = Sorted::default();
        // Each number once, in no order.
        for n in (0..COUNT).map(|n| n * 777 % COUNT) {
            let order = Order::of(&element(n));
            assert!(tree.get(&order).is_none());
            assert!(tree.insert(&order, element(n)).is_none());
            assert!(tree.insert(&order, element(n)).is_some());
        }
        assert_eq!(keys(tree.values()), orders);
        assert_eq!(tree.len(), COUNT as usize);

        let before = tree.clone();
        for n in (0..COUNT).filter(|n| n % 3 == 0) {
            let order = Order::of(&element(n));
            assert!(tree.remove(&order).is_some_and(|one| order.is_of(&one)));
            assert!(tree.remove(&order).is_none());
        }
        assert_eq!(keys(before.values()), orders);
        let left: Vec<Order> = orders
            .iter()
            .enumerate()
            .filter(|(n, _)| n % 3 != 0)
            .map(|(_, order)| *order)
            .collect();
        assert_eq!(
            (keys(tree.values()), tree.len()),
            (left.clone(), left.len())
        );
        for order in &orders {
            let at = left.partition_point(|one| one < order);
            let (below, above) = tree.around(order);
            let of = |one: Option<&Arc<Element>>| one.map(|one| Order::of(one));
            assert_eq!(of(below), at.checked_sub(1).map(|at| left[at]));
            assert_eq!(of(above), left.get(at).copied());
        }
        for backwards in [false, true] {
            let (mut last, mut seen) = (None, Vec::new());
            loop {
                let mut some = Vec::new();
                tree.some(last, backwards, 7, &mut some);
                let some = keys(&some);
                let Some(&end) = some.last() else {
                    break;
                };
                last = Some(end);
                seen.extend(some);
            }
            if backwards {
                seen.reverse();
            }
            assert_eq!(seen, left);
        }
    }

    #[test]
    fn elements_expire_some_at_a_time() {
        let mut fixed = Fixed::default();
        for n in 1..200 {
            let one = element(n);
            let expires = if n % 4 == 1 { 5 } else { 50 };
            one.expires
                .store(if n % 2 == 1 { expires } else { 0 }, Relaxed);
            note_expiry(&mut fixed.expires, &one);
            fixed.tree.insert(&Order::of(&one), one);
        }
        let now = Instant::from_nanos(10);
        let (mut gone, mut so_far, mut steps) = (Vec::new(), Expiry::default(), 0);
        while let Some(some) = fixed.expire(now, &mut so_far, 7) {
            assert!(some.len() <= 8);
            gone.extend(some);
            steps += 1;
        }
        assert!((20..30).contains(&steps));
        assert_eq!(gone.len() + fixed.len(), 199);
        // Each start that is over goes with the end behind it.
        assert_eq!(gone.len(), 100);
        assert_eq!(fixed.expires, Some(50));
        assert!(gone
            .iter()
            .filter(|one| !one.is_end())
            .all(|one| one.is_expired(now)));
    }
}
