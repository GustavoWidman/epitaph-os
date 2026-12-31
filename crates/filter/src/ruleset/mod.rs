//! The tables of a network namespace with their chains, rules, sets and
//! objects, and the messages of `nf_tables` that change and list them.
//!
//! A [`Ruleset`] never changes once packets see it. A [`Batch`] works on a
//! copy, which shares with the old one every table, chain and set that the
//! batch leaves alone, and the copy takes the place of the old one when
//! nothing in the batch failed. Things name each other by their places in
//! the table, so that a copy of one of them needs no change in the others.

use alloc::{collections::LinkedList, sync::Arc, vec::Vec};
use core::{borrow::Borrow, sync::atomic::AtomicUsize};

use abi::Errno;
use net::pieces::Pieces;

use crate::{
    context::Hook,
    data::Chains,
    expr::{Counter, Expression, Kind, Op, Use},
    hooks::Hooks,
    legacy::Tables,
    set::{Elements, Set, View},
    wire::Result,
};

mod batch;
mod element;
mod get;
mod record;
mod write;

pub use batch::{is_batch, run as run_batch, Ack, Batch, Outcome};
pub use get::request;
pub(crate) use record::{name, Reader as Recorded};
pub(crate) use write::ITEM;

/// `NFNL_SUBSYS_NFTABLES`
pub const SUBSYSTEM: u8 = 10;
/// `NFNLGRP_NFTABLES`
pub const GROUP: u32 = 7;
/// The longest name with the zero that ends it, `NFT_NAME_MAXLEN`.
pub const NAME: usize = 256;
/// The most that a program may have kept with something,
/// `NFT_USERDATA_MAXLEN`.
const USERDATA: usize = 256;

pub type Name = Arc<[u8]>;
/// Bytes that a program keeps with something, and the kernel only hands
/// back.
pub type Blob = Arc<[u8]>;

/// `NFT_TABLE_F_*`
pub mod table_flag {
    /// Its chains see no packets.
    pub const DORMANT: u32 = 1;
    /// It goes with the socket that made it.
    pub const OWNER: u32 = 2;
    /// It stays when that closes.
    pub const PERSIST: u32 = 4;
    pub const ALL: u32 = 7;
}

/// What has a handle, which grows from one to the next that is made.
pub trait Handle {
    fn handle(&self) -> u64;
}

impl Handle for Table {
    fn handle(&self) -> u64 {
        self.handle
    }
}

impl Handle for Chain {
    fn handle(&self) -> u64 {
        self.handle
    }
}

impl Handle for Set {
    fn handle(&self) -> u64 {
        self.handle
    }
}

impl Handle for Object {
    fn handle(&self) -> u64 {
        self.handle
    }
}

/// The places of things by their names or handles. Copies share all of it that
/// neither changes.
#[derive(Clone)]
struct Directory<K>(Pieces<(K, u32)>);

impl<K> Default for Directory<K> {
    fn default() -> Directory<K> {
        Directory(Pieces::new())
    }
}

impl<K: Ord + Clone> Directory<K> {
    fn get<Q: Ord + ?Sized>(&self, key: &Q) -> Option<u32>
    where
        K: Borrow<Q>,
    {
        let found = self.0.seek(|(one, _)| one.borrow() < key);
        found.and_then(|(one, place)| (one.borrow() == key).then_some(*place))
    }

    /// Adds `place`, or returns the one that is there for `key`.
    fn insert(&mut self, key: K, place: u32) -> Option<u32> {
        let new = (key.clone(), place);
        let is_before = |one: &(K, u32)| one.0 < key;
        let there = self.0.insert_new(is_before, |one| one.0 == key, new);
        there.map(|(_, place)| place)
    }

    fn remove<Q: Ord + ?Sized>(&mut self, key: &Q)
    where
        K: Borrow<Q>,
    {
        if self.get(key).is_some() {
            self.0.take(|(one, _)| one.borrow() < key);
        }
    }

    fn len(&self) -> usize {
        self.0.len()
    }

    /// Those with `first` or a later key.
    fn since(&self, first: K) -> impl Iterator<Item = &(K, u32)> {
        self.0.split(|(one, _)| *one < first).1
    }
}

/// How many places a piece of [`Places`] has.
const PIECE: usize = 32;

/// Things by their places, which stay the same while they are there.
#[derive(Clone)]
pub struct Places<T> {
    /// [`PIECE`] places each, which copies share.
    things: Vec<Arc<[Option<Arc<T>>]>>,
    /// The place of each by its handle.
    order: Directory<u64>,
}

impl<T> Default for Places<T> {
    fn default() -> Places<T> {
        Places {
            things: Vec::new(),
            order: Directory::default(),
        }
    }
}

impl<T> Places<T> {
    #[inline]
    pub fn get(&self, place: u32) -> Option<&Arc<T>> {
        let piece = self.things.get(place as usize / PIECE)?;
        piece.get(place as usize % PIECE)?.as_ref()
    }

    fn thing_mut(&mut self, place: u32) -> Option<&mut Option<Arc<T>>> {
        let piece = self.things.get_mut(place as usize / PIECE)?;
        Arc::make_mut(piece).get_mut(place as usize % PIECE)
    }

    /// Whether a change of the thing makes a copy of it, as others have it.
    fn is_shared(&self, place: u32) -> bool {
        self.get(place)
            .is_some_and(|thing| Arc::strong_count(thing) > 1)
    }

    /// How many bytes a copy of the list takes.
    fn copied(&self) -> usize {
        size_of_val(&self.things[..]) + self.order.0.copied()
    }
}

impl<T: Handle> Places<T> {
    fn add(&mut self, value: Arc<T>) -> u32 {
        let mut things = self.things.iter().flat_map(|piece| piece.iter());
        let place = match things.position(Option::is_none) {
            Some(free) => free as u32,
            None => {
                let new = [const { None }; PIECE];
                self.things.push(Arc::new(new));
                ((self.things.len() - 1) * PIECE) as u32
            }
        };
        self.order.insert(value.handle(), place);
        *self.thing_mut(place).expect("a free place") = Some(value);
        place
    }

    fn remove(&mut self, place: u32) -> Option<Arc<T>> {
        let thing = self.thing_mut(place)?.take()?;
        self.order.remove(&thing.handle());
        Some(thing)
    }

    pub fn iter(&self) -> impl Iterator<Item = (u32, &Arc<T>)> {
        let all = self
            .things
            .iter()
            .flat_map(|piece| piece.iter())
            .enumerate();
        all.filter_map(|(place, value)| Some((place as u32, value.as_ref()?)))
    }

    /// Those with the handle `first` or a later one, in the order they were
    /// made in.
    fn since(&self, first: u64) -> impl Iterator<Item = (u32, &Arc<T>)> {
        let places = self.order.since(first);
        places.filter_map(|&(_, place)| Some((place, self.get(place)?)))
    }

    /// The first with the handle `from` or a later one that `is` picks, for who
    /// changes them meanwhile. `from` becomes the handle to go on with.
    fn next(&self, from: &mut u64, is: impl Fn(&T) -> bool) -> Option<u32> {
        let (place, thing) = self.since(*from).find(|(_, thing)| is(thing))?;
        *from = thing.handle() + 1;
        Some(place)
    }

    /// All of them in that order.
    fn in_order(&self) -> LinkedList<(u32, Arc<T>)> {
        let all = self.since(0);
        all.map(|(place, thing)| (place, thing.clone())).collect()
    }
}

impl<T: Clone> Places<T> {
    /// The thing to change, a copy of it if others have it as well.
    fn get_mut(&mut self, place: u32) -> Option<&mut T> {
        let thing = self.thing_mut(place)?.as_mut()?;
        Some(Arc::make_mut(thing))
    }
}

pub struct Rule {
    pub handle: u64,
    pub expressions: Vec<Arc<dyn Expression>>,
    pub userdata: Blob,
    /// What [`Build::compat`](crate::expr::Build::compat) was for it.
    compat: Option<(u16, bool)>,
    uses: Vec<Use>,
    /// What it counts for against the most of the namespace.
    cost: usize,
}

/// A binding to a link name. Match the name at the hook so a rename or
/// replacement takes effect together with the new link configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binding {
    /// Interface name or the bytes before the wildcard.
    pub name: Name,
    /// Whether the rest of the interface name may be anything.
    pub prefix: bool,
}

impl Binding {
    /// Whether this binding selects the unpadded interface name.
    pub fn matches(&self, name: &[u8]) -> bool {
        if self.prefix {
            name.starts_with(&self.name)
        } else {
            name == &*self.name
        }
    }
}

/// What makes a chain one that packets come to.
#[derive(Clone)]
pub struct Base {
    pub kind: Kind,
    pub hook: Hook,
    pub priority: i32,
    /// Interfaces of a device hook, empty for other hooks.
    pub devices: Arc<[Binding]>,
    /// Greater than of every base chain that was there before.
    pub serial: u64,
    /// Packets that pass it go on, instead of being dropped.
    pub accepts: bool,
    pub counter: Option<Arc<Counter>>,
}

#[derive(Clone)]
pub struct Chain {
    pub name: Name,
    pub handle: u64,
    pub base: Option<Base>,
    pub rules: Pieces<Arc<Rule>>,
    pub userdata: Blob,
    /// It is part of the rule that jumps to it.
    bound: bool,
    /// The jumps to it.
    jumps: u32,
    /// The rules as packets run through them.
    pub code: Arc<Vec<Op>>,
    stale: bool,
}

impl Chain {
    /// What `NFTA_CHAIN_USE` says.
    fn uses(&self) -> u32 {
        self.rules.len() as u32 + self.jumps
    }
}

/// A counter, limit or quota with a name.
#[derive(Clone)]
pub struct Object {
    pub name: Name,
    /// `NFT_OBJECT_*`
    pub kind: u32,
    pub handle: u64,
    pub state: Arc<dyn Expression>,
    pub userdata: Blob,
    pub uses: u32,
}

#[derive(Clone)]
pub struct Table {
    /// `NFPROTO_*`
    pub family: u8,
    pub name: Name,
    pub handle: u64,
    pub flags: u32,
    pub userdata: Blob,
    /// The port of the socket that it belongs to.
    owner: Option<u32>,
    /// The last handle of something in it.
    last: u64,
    chains: Places<Chain>,
    chain_names: Directory<Name>,
    sets: Places<Set>,
    set_names: Directory<Name>,
    objects: Places<Object>,
    object_names: Directory<(u32, Name)>,
}

impl Table {
    /// One with nothing in it, which stands for a legacy table where an
    /// expression asks for its own.
    pub(crate) fn frame(family: u8, name: &[u8]) -> Table {
        Table {
            family,
            name: name.into(),
            handle: 0,
            flags: 0,
            userdata: Blob::default(),
            owner: None,
            last: 0,
            chains: Places::default(),
            chain_names: Directory::default(),
            sets: Places::default(),
            set_names: Directory::default(),
            objects: Places::default(),
            object_names: Directory::default(),
        }
    }

    /// How many bytes a copy of it takes.
    fn copied(&self) -> usize {
        let things = self.chains.copied() + self.sets.copied() + self.objects.copied();
        let of_things = [&self.chain_names, &self.set_names];
        let names = of_things
            .map(|names| names.0.copied())
            .iter()
            .sum::<usize>();
        size_of::<Table>() + things + names + self.object_names.0.copied()
    }

    #[inline]
    pub fn chain(&self, place: u32) -> Option<&Arc<Chain>> {
        self.chains.get(place)
    }

    #[inline]
    pub fn set(&self, place: u32) -> Option<&Arc<Set>> {
        self.sets.get(place)
    }

    pub fn object(&self, place: u32) -> Option<&Arc<Object>> {
        self.objects.get(place)
    }

    pub fn find_object(&self, kind: u32, name: &[u8]) -> Option<u32> {
        self.object_names.get(&(kind, name.into()))
    }

    pub fn chains(&self) -> LinkedList<(u32, Arc<Chain>)> {
        self.chains.in_order()
    }

    pub fn sets(&self) -> LinkedList<(u32, Arc<Set>)> {
        self.sets.in_order()
    }

    /// The chains with their places, in the order they were made in.
    pub(crate) fn each_chain(&self) -> impl Iterator<Item = (u32, &Arc<Chain>)> {
        self.chains.since(0)
    }

    pub(crate) fn each_set(&self) -> impl Iterator<Item = (u32, &Arc<Set>)> {
        self.sets.since(0)
    }

    pub(crate) fn each_object(&self) -> impl Iterator<Item = &Arc<Object>> {
        self.objects.since(0).map(|(_, object)| object)
    }

    /// What `NFTA_TABLE_USE` says.
    fn uses(&self) -> u32 {
        let sets = self.sets.iter().map(|(_, set)| set);
        let named = sets.filter(|set| !set.is(crate::set::flag::ANONYMOUS));
        let all = self.chain_names.len() + named.count() + self.object_names.len();
        all as u32
    }

    fn next_handle(&mut self) -> u64 {
        self.last += 1;
        self.last
    }

    pub fn is_dormant(&self) -> bool {
        self.flags & table_flag::DORMANT != 0
    }
}

impl Chains for Table {
    fn find_chain(&self, name: Option<&[u8]>, _: Option<u32>) -> Result<u32> {
        let place = name.and_then(|name| self.chain_names.get(name));
        Ok(place.ok_or(Errno::ENOENT)?)
    }

    fn chain_name(&self, place: u32) -> Option<&[u8]> {
        Some(&self.chain(place)?.name)
    }
}

/// Everything there is in a network namespace at one time.
#[derive(Clone, Default)]
pub struct Ruleset {
    tables: Places<Table>,
    names: Directory<(u8, Name)>,
    /// The handle of the last table.
    last: u64,
    /// The serial of the last base chain.
    hooked: u64,
    /// One more after every batch.
    pub generation: u32,
    /// What all of it counts for against [`Limits::memory`].
    cost: usize,
    /// The same of the elements that come and go without a batch.
    live: Arc<AtomicUsize>,
    pub hooks: Arc<Hooks>,
    /// The tables of `iptables-legacy`.
    pub legacy: Tables,
}

/// What a namespace may have. It counts for what programs and packets add, not
/// for what a [record](crate::record) has.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Bytes, about.
    pub memory: usize,
    /// The most rules on the way of a packet through one base chain and all that
    /// it jumps to. A chain counts every time that something jumps to it.
    pub steps: u64,
}

impl Limits {
    pub const NONE: Limits = Limits {
        memory: usize::MAX,
        steps: u64::MAX,
    };
}

impl Ruleset {
    /// The ruleset of a new network namespace.
    pub fn new() -> Ruleset {
        Ruleset {
            generation: 1,
            ..Ruleset::default()
        }
    }

    pub fn table(&self, place: u32) -> Option<&Arc<Table>> {
        self.tables.get(place)
    }

    /// The tables in the order they were made in, of one family or of all
    /// for zero.
    pub fn tables(&self, family: u8) -> LinkedList<(u32, Arc<Table>)> {
        let all = self.tables.in_order().into_iter();
        all.filter(|(_, table)| family == 0 || table.family == family)
            .collect()
    }

    pub(crate) fn each_table(&self) -> impl Iterator<Item = (u32, &Arc<Table>)> {
        self.tables.since(0)
    }

    pub fn is_empty(&self) -> bool {
        self.names.0.is_empty()
    }

    fn find_table(&self, family: u8, name: &[u8]) -> Option<u32> {
        self.names.get(&(family, name.into()))
    }

    /// Takes out of the sets that rules add to what has timed out.
    pub fn sweep(&self, now: net::Instant) {
        self.live_sets().for_each(|live| live.sweep(now));
    }

    /// Whether [`Ruleset::sweep`] has anything to take out, now or later.
    pub fn is_timed(&self) -> bool {
        self.live_sets().any(View::is_timed)
    }

    /// The elements of the sets that rules add to.
    fn live_sets(&self) -> impl Iterator<Item = &View> {
        let sets = self.tables.iter().flat_map(|(_, table)| table.sets.iter());
        sets.filter_map(|(_, set)| match &set.elements {
            Elements::Live(live) => Some(live),
            Elements::Fixed(_) => None,
        })
    }

    /// Whether a table belongs to the socket with `port`.
    pub fn has_owner(&self, port: u32) -> bool {
        self.owners().any(|owner| owner == port)
    }

    /// The ports of the sockets that tables belong to, one for each table.
    pub fn owners(&self) -> impl Iterator<Item = u32> + '_ {
        self.tables.iter().filter_map(|(_, table)| table.owner)
    }
}
