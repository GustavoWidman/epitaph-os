//! Changing a ruleset: a batch of messages that all take effect at once, or
//! none of them.

use alloc::{
    boxed::Box,
    collections::{btree_map::Entry, BTreeMap, BTreeSet, LinkedList},
    format,
    sync::Arc,
    vec::Vec,
};
use core::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use abi::Errno;
use net::{
    hash::Secret,
    netlink::{flags as nlm, messages, Header, Message, Writer},
    pieces::Pieces,
};

use super::{
    table_flag,
    write::{self, attribute as a, kind, Where, ITEM},
    Base, Binding, Blob, Chain, Directory, Limits, Name, Object, Places, Rule, Ruleset, Table,
    NAME, SUBSYSTEM, USERDATA,
};
use crate::{
    context::{family, Hook, Host},
    data::{Chains, Value, MOST_DATA},
    expr::{self, Build, Counter, Expression, Kind, Place, Use},
    hooks::Hooks,
    ipset::Allowance,
    legacy::{self, Which},
    meter::Meter,
    set::{flag, Changed, Element, Elements, Expiry, Fixed, Leaving, Set, Shape, View},
    wire::{blame, Asker, Attrs, Generic, Refused, Result},
};

/// About how many bytes it takes to copy a chain, a set or an object without
/// the most of what is in it, which copies share.
const COPIED: usize = 2048;
/// What the answer to a message takes, with the id that it gives something.
const ANSWERED: usize = 256;
/// What it takes for a rule to tell of new ones next to it, or for a chain or a
/// set to be on a way that is looked at.
const TOLD: usize = 64;
/// What an event takes in the lists, beside its message.
const HEARD: usize = 160;
/// What a list takes for a live set that changes, or the index of a set without
/// what each element has in it.
const LISTED: usize = 256;
const INDEXED: usize = 96;
/// Longer lists come from [`asked`], which looks for the memory of each.
const PAGE: usize = 4096;

/// `NFNL_MSG_BATCH_*`
const BEGIN: u16 = 16;
const END: u16 = 17;
/// `NFNL_BATCH_GENID`
const GENERATION: u16 = 1;
/// The most chains on the way of a packet, `NFT_JUMP_STACK_SIZE`. It never gets
/// lower, for the sake of [records](crate::record).
pub const DEEPEST: usize = 16;
/// What a change of a live set takes until the batch is whole.
const STAGED: usize = 2 * size_of::<((u32, u32, Value, bool), Option<Arc<Element>>)>();
/// How many rules or elements go at a time.
const STEP: usize = 32;
/// The most that the expressions of one rule take in a message. It never gets
/// lower, for the sake of [records](crate::record).
const MOST_EXPRESSIONS: usize = 1 << 16;

/// What answers one message of a batch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ack {
    /// Where the message starts in the data, and its length.
    pub at: usize,
    pub length: usize,
    /// Nothing for a success.
    pub error: Option<Errno>,
    pub why: Option<&'static str>,
    /// Where in the message the attribute to blame starts.
    pub offset: Option<u32>,
}

/// What came of a batch.
#[derive(Default)]
pub struct Outcome {
    /// The ruleset that takes the place of the old one.
    pub ruleset: Option<Ruleset>,
    /// The messages that tell what changed, and whether the one who asked
    /// wants to hear them.
    pub events: LinkedList<(Vec<u8>, bool)>,
    pub acks: LinkedList<Ack>,
    /// What to take away once nobody has the old ruleset.
    pub leaving: Leaving,
}

/// An element that the batch puts in a live set, or takes out.
type Staged = BTreeMap<(u32, u32, Value, bool), Option<Arc<Element>>>;

/// What an event tells of, by the places of its table and of itself.
#[derive(Clone)]
enum Told {
    Table(u32),
    Chain(u32, u32),
    /// A rule of a chain.
    Rule(u32, u32, Arc<Rule>),
    Set(u32, u32),
    Object(u32, u32),
}

impl Told {
    /// The handle of what is at the place; nothing if that is empty.
    fn handle(&self, ruleset: &Ruleset) -> Option<u64> {
        let table = |place: &u32| ruleset.tables.get(*place);
        Some(match self {
            Told::Table(place) => table(place)?.handle,
            Told::Chain(of, place) => table(of)?.chain(*place)?.handle,
            Told::Rule(of, chain, rule) => table(of)?.chain(*chain).map(|_| rule.handle)?,
            Told::Set(of, place) => table(of)?.set(*place)?.handle,
            Told::Object(of, place) => table(of)?.object(*place)?.handle,
        })
    }

    /// Writes the event; `after` is the handle of the rule before a new one, and
    /// `coming` how many elements the batch adds to a live set in the end.
    fn write(
        &self,
        ruleset: &Ruleset,
        writer: &mut Writer,
        header: Header,
        after: Option<u64>,
        coming: usize,
    ) -> Option<()> {
        let place = match self {
            Told::Table(of)
            | Told::Chain(of, _)
            | Told::Rule(of, ..)
            | Told::Set(of, _)
            | Told::Object(of, _) => *of,
        };
        let table = ruleset.tables.get(place)?;
        let body = write::body(ruleset, table.family);
        match self {
            Told::Table(_) => write::table(writer, header, body, table),
            Told::Chain(_, place) => {
                write::chain(writer, header, body, table, table.chain(*place)?)
            }
            Told::Rule(_, chain, rule) => {
                let place = Where {
                    table,
                    chain: table.chain(*chain)?,
                    after,
                    reset: false,
                };
                write::rule(writer, header, body, &place, rule)
            }
            Told::Set(_, place) => {
                let set = table.set(*place)?;
                write::set(writer, header, body, table, set, set.count() + coming)
            }
            Told::Object(_, place) => {
                let object = table.object(*place)?;
                write::object(writer, header, body, table, object, false)
            }
        };
        Some(())
    }
}

/// An event that tells of something new. What uses it, and where in its chain
/// a rule is, only the end of the batch decides.
struct Made {
    event: usize,
    header: Header,
    what: Told,
    handle: u64,
}

/// Work left when removing a rule or a verdict map releases another chain.
enum Release {
    Clear(u32),
    Chain(u32),
    /// The rules that a chain had, from a place on.
    Rules(u32, Pieces<Arc<Rule>>, usize),
    Rule(u32, Arc<Rule>),
    Use(Use),
    Set(u32),
    /// The elements that a set had, from a place on.
    Elements(Arc<Set>, crate::set::Place),
    Element(Arc<Element>),
}

/// A ruleset that changes.
pub struct Batch<'a> {
    pub(super) ruleset: Ruleset,
    /// The places of what the batch made, by the ids it gave.
    chain_ids: BTreeMap<(u32, u32), u32>,
    set_ids: BTreeMap<(u32, u32), u32>,
    /// The chain and handle of a rule.
    rule_ids: BTreeMap<(u32, u32), (u32, u64)>,
    staged: Staged,
    /// Additions and displaced live elements, each key counted once.
    changes: BTreeMap<(u32, u32), (usize, usize)>,
    coming_cost: usize,
    /// Tables whose rules may lead packets another way.
    pub(super) touched: BTreeSet<u32>,
    events: LinkedList<(Vec<u8>, bool)>,
    /// The events that tell of what the batch made, in their order.
    made: LinkedList<Made>,
    /// Somebody hears of all changes.
    listening: bool,
    echo: bool,
    /// What events about new things repeat of the flags of the message.
    flags: u16,
    reply: Header,
    pub(super) limits: Limits,
    /// For what rules keep outside of the ruleset.
    allowance: Option<Allowance>,
    host: &'a dyn Host,
    meter: Meter<'a>,
    /// Why whoever asked for the batch is to have no more of it.
    ends: Option<Errno>,
    /// It comes to its end even so.
    insists: bool,
    /// What becomes of the live sets, once it is [sealed](Batch::seal).
    changed: Changed,
    pub(super) secret: Secret,
}

/// Whether `data` starts a batch.
pub fn is_batch(data: &[u8]) -> bool {
    messages(data)
        .next()
        .is_some_and(|message| message.header.kind == BEGIN)
}

/// Runs the batch in `data` on a copy of `ruleset`.
pub fn run(
    ruleset: &Ruleset,
    data: &[u8],
    asker: &Asker,
    host: &dyn Host,
    limits: Limits,
    listening: bool,
) -> Outcome {
    let attempt = |until| attempt(ruleset, data, asker, host, limits, listening, until);
    match attempt(None) {
        Attempt::Done(outcome) => outcome,
        // The message to blame is the first after which the whole makes no
        // sense.
        Attempt::Senseless(count) => {
            let (mut good, mut bad) = (0, count);
            while bad - good > 1 {
                let middle = good + (bad - good) / 2;
                match attempt(Some((middle, false))) {
                    Attempt::Senseless(_) => bad = middle,
                    Attempt::Done(_) => good = middle,
                }
            }
            match attempt(Some((bad, true))) {
                Attempt::Done(outcome) => outcome,
                Attempt::Senseless(_) => Outcome::default(),
            }
        }
    }
}

#[expect(
    clippy::large_enum_variant,
    reason = "there is one at a time, and it only comes back"
)]
enum Attempt {
    Done(Outcome),
    /// The messages, which are so many, work one by one, but what they make
    /// does not.
    Senseless(usize),
}

/// Runs a batch. Given a number of messages, it runs so many, and either
/// looks whether what they make has a sense, or runs the others as well and
/// refuses them all from the last of those on, for it has none.
fn attempt(
    ruleset: &Ruleset,
    data: &[u8],
    asker: &Asker,
    host: &dyn Host,
    limits: Limits,
    listening: bool,
    until: Option<(usize, bool)>,
) -> Attempt {
    let mut acks = LinkedList::new();
    let mut batch = Batch::new(ruleset, asker, host, limits, listening);
    let mut failed = false;
    let mut ended = false;
    let mut last = 0;
    let mut senseless = None;
    let mut add = |message: &Message, result: Result<()>, failed: &mut bool| {
        let refused = result.err();
        *failed |= refused.is_some();
        if refused.is_none() && message.header.flags & nlm::ACK == 0 {
            return;
        }
        acks.push_back(Ack {
            at: message.whole.as_ptr() as usize - data.as_ptr() as usize,
            length: message.whole.len(),
            error: refused.map(|refused| refused.errno),
            why: refused.and_then(|refused| refused.why),
            offset: refused.and_then(|refused| refused.offset(message.whole)),
        });
    };
    for (index, message) in messages(data).enumerate() {
        let header = message.header;
        if index == 0 {
            let result = begin(ruleset, &message);
            let stop = result.is_err();
            add(&message, result, &mut failed);
            if stop {
                break;
            }
            continue;
        }
        if header.kind == END {
            ended = true;
            // The packet path can still grow an ipset during the batch.
            // Reserve the difference before committing live changes.
            let mut result = match failed {
                true => Ok(()),
                false => batch.check(),
            };
            if matches!(&result, Err(refused) if refused.errno != Errno::ENOMEM) {
                return Attempt::Senseless(last);
            }
            if !failed {
                result = result.and_then(|()| batch.seal());
            }
            let fits = failed
                || result.is_err()
                || host
                    .ipsets()
                    .is_none_or(|sets| sets.rules(ruleset.cost, batch.ruleset.cost, limits.memory));
            if !fits {
                result = Err(Errno::ENOMEM.into());
            }
            add(&message, result, &mut failed);
            break;
        }
        batch.takes(ANSWERED);
        let goes_on = host.breathe().map_err(Refused::from);
        let mut result = match header.kind {
            _ if goes_on.is_err() => goes_on,
            _ if header.flags & nlm::REQUEST == 0 => Err(Errno::EINVAL.into()),
            kind if kind >> 8 != SUBSYSTEM.into() => Err(Errno::EINVAL.into()),
            _ => batch.take(&message).and_then(|()| batch.may_go_on()),
        };
        last = index;
        match until {
            Some((count, false)) if count == index => {
                return match batch.check() {
                    Ok(()) => Attempt::Done(Outcome::default()),
                    Err(_) => Attempt::Senseless(index),
                };
            }
            Some((count, true)) if count == index => senseless = batch.check().err(),
            _ => {}
        }
        result = result.and(senseless.map_or(Ok(()), Err));
        let exhausted = matches!(&result, Err(refused)
            if matches!(refused.errno, Errno::ENOMEM | Errno::EINTR));
        add(&message, result, &mut failed);
        if exhausted {
            break;
        }
    }
    if failed || !ended {
        return Attempt::Done(Outcome {
            acks,
            ..Outcome::default()
        });
    }
    let seq = batch.reply.seq;
    let (ruleset, mut events, leaving) = batch.commit();
    if listening {
        events.push_back((super::get::generation(&ruleset, asker, seq), false));
    }
    Attempt::Done(Outcome {
        ruleset: Some(ruleset),
        events,
        acks,
        leaving,
    })
}

/// Checks the message that starts a batch.
fn begin(ruleset: &Ruleset, message: &Message) -> Result<()> {
    let (body, rest) = message.parse::<Generic>().map_err(|_| Errno::EINVAL)?;
    // Old programs wrote the subsystem in the machine's order.
    let wanted = u16::from(SUBSYSTEM);
    if body.resource != wanted && body.resource.swap_bytes() != wanted {
        return Err(Errno::EOPNOTSUPP.into());
    }
    let expected = Attrs::new(rest).be32(GENERATION)?;
    match expected.is_some_and(|expected| expected != ruleset.generation) {
        true => Err(Errno::ERESTART.into()),
        false => Ok(()),
    }
}

/// The chains of a table, also by the ids of the batch.
pub struct ChainsOf<'a> {
    table: &'a Table,
    place: u32,
    ids: &'a BTreeMap<(u32, u32), u32>,
}

impl Chains for ChainsOf<'_> {
    fn find_chain(&self, name: Option<&[u8]>, id: Option<u32>) -> Result<u32> {
        let place = match name {
            Some(_) => self.table.find_chain(name, None)?,
            None => {
                let id = id.ok_or(Errno::EINVAL)?;
                *self.ids.get(&(self.place, id)).ok_or(Errno::ENOENT)?
            }
        };
        // Packets come to a base chain only from outside.
        match self.table.chain(place) {
            Some(chain) if chain.base.is_none() => Ok(place),
            _ => Err(Errno::EOPNOTSUPP.into()),
        }
    }

    fn chain_name(&self, place: u32) -> Option<&[u8]> {
        self.table.chain_name(place)
    }
}

/// What a batch does to the elements of a live set.
fn staged_in(
    staged: &Staged,
    table: u32,
    set: u32,
) -> impl Iterator<Item = (&(u32, u32, Value, bool), &Option<Arc<Element>>)> {
    let first = |set| (table, set, Value::zero(0), false);
    staged.range(first(set)..first(set + 1))
}

/// The elements that a set has once the batch is whole.
fn left_in<'a>(
    staged: &'a Staged,
    table: u32,
    place: u32,
    set: &'a Set,
) -> impl Iterator<Item = Arc<Element>> + 'a {
    let is_staged = move |element: &Arc<Element>| {
        staged.contains_key(&(table, place, element.key, element.is_catch_all()))
    };
    let kept = set.all().filter(move |element| !is_staged(element));
    kept.chain(staged_in(staged, table, place).filter_map(|(_, element)| element.clone()))
}

pub(super) fn userdata(attrs: &Attrs, kind: u16) -> Result<Blob> {
    let Some(data) = attrs.get(kind) else {
        return Ok(Blob::default());
    };
    match data.len() > USERDATA {
        true => blame(Errno::ERANGE, Some(data)),
        false => Ok(data.into()),
    }
}

/// Whether there may be tables of a family. Packets come only to the chains
/// of IP, and others may not be base chains.
fn known_family(family: u8) -> bool {
    matches!(
        family,
        family::INET | family::IPV4 | family::IPV6 | family::ARP | family::BRIDGE | family::NETDEV
    )
}

impl<'a> Batch<'a> {
    pub(super) fn new(
        ruleset: &Ruleset,
        asker: &Asker,
        host: &'a dyn Host,
        limits: Limits,
        listening: bool,
    ) -> Batch<'a> {
        let half = || u64::from(host.random()) << 32 | u64::from(host.random());
        let secret = Secret([half(), half()]);
        let allowance = host.ipsets().map(|sets| sets.allowance(limits.memory));
        let mut limits = limits;
        if let Some(sets) = host.ipsets() {
            limits.memory = sets.available(ruleset.cost, limits.memory);
        }
        let mut ruleset = ruleset.clone();
        ruleset.generation = match ruleset.generation.wrapping_add(1) {
            0 => 1,
            generation => generation,
        };
        Batch {
            ruleset,
            chain_ids: BTreeMap::new(),
            set_ids: BTreeMap::new(),
            rule_ids: BTreeMap::new(),
            staged: Staged::new(),
            changes: BTreeMap::new(),
            coming_cost: 0,
            touched: BTreeSet::new(),
            events: LinkedList::new(),
            made: LinkedList::new(),
            listening,
            echo: false,
            flags: 0,
            reply: Header {
                port: asker.port,
                ..Header::default()
            },
            limits,
            allowance,
            host,
            meter: Meter::new(host),
            ends: None,
            insists: false,
            changed: Changed::new(),
            secret,
        }
    }

    pub fn random(&self) -> u32 {
        self.host.random()
    }

    pub(super) fn now(&self) -> net::Instant {
        self.host.now()
    }

    /// The table at a place, which is there while a rule of it is built.
    pub fn table(&self, place: u32) -> &Table {
        self.ruleset.tables.get(place).expect("a table")
    }

    pub(super) fn table_mut(&mut self, place: u32) -> &mut Table {
        self.ruleset.tables.get_mut(place).expect("a table")
    }

    pub fn chains(&self, table: u32) -> ChainsOf<'_> {
        ChainsOf {
            table: self.table(table),
            place: table,
            ids: &self.chain_ids,
        }
    }

    /// The place of the set with a name, or of the one the batch made with
    /// an id.
    pub fn find_set(&self, table: u32, name: Option<&[u8]>, id: Option<u32>) -> Result<u32> {
        let named = name.and_then(|name| self.table(table).set_names.get(name));
        let made = || self.set_ids.get(&(table, id?)).copied();
        Ok(named.or_else(made).ok_or(Errno::ENOENT)?)
    }

    pub fn set(&self, table: u32, place: u32) -> Result<&Arc<Set>> {
        Ok(self.table(table).set(place).ok_or(Errno::ENOENT)?)
    }

    pub(crate) fn host(&self) -> &dyn Host {
        self.host
    }

    pub(crate) fn allowance(&self) -> Option<&Allowance> {
        self.allowance.as_ref()
    }

    pub(crate) fn ipsets(&self) -> Option<&crate::ipset::Sets> {
        self.host.ipsets()
    }

    pub(crate) fn limits(&self) -> &Limits {
        &self.limits
    }

    /// What the ruleset counts for as it is.
    pub(crate) fn cost(&self) -> usize {
        self.ruleset.cost
    }

    /// Counts what something new takes, or fails when it is too much.
    pub(crate) fn charge(&mut self, cost: usize) -> Result<()> {
        if self.ruleset.cost + cost > self.limits.memory {
            return Err(Errno::ENOMEM.into());
        }
        self.ruleset.cost += cost;
        self.takes(cost);
        self.may_go_on()
    }

    /// Counts `bytes` of memory in small pieces. The batch ends if there is
    /// too little for more of them.
    pub(super) fn takes(&mut self, bytes: usize) {
        if let Err(errno) = self.meter.take(bytes) {
            self.ends = Some(errno);
        }
    }

    /// The chain to change, a copy of it if packets have it.
    fn chain_mut(&mut self, table: u32, place: u32) -> Option<&mut Chain> {
        if self.table(table).chains.is_shared(place) {
            self.takes(COPIED);
        }
        self.table_mut(table).chains.get_mut(place)
    }

    fn set_mut(&mut self, table: u32, place: u32) -> Option<&mut Set> {
        if self.table(table).sets.is_shared(place) {
            self.takes(COPIED);
        }
        self.table_mut(table).sets.get_mut(place)
    }

    fn object_mut(&mut self, table: u32, place: u32) -> Option<&mut Object> {
        if self.table(table).objects.is_shared(place) {
            self.takes(COPIED);
        }
        self.table_mut(table).objects.get_mut(place)
    }

    /// Makes a copy of a table that packets have, before anything in it
    /// changes. An error if there is no memory for it.
    fn own(&mut self, place: u32) -> Result<u32> {
        if self.ruleset.tables.is_shared(place) {
            self.takes(self.table(place).copied());
            self.may_go_on()?;
            self.table_mut(place);
        }
        Ok(place)
    }

    pub(super) fn may_go_on(&self) -> Result<()> {
        match self.ends.filter(|_| !self.insists) {
            Some(errno) => Err(errno.into()),
            None => Ok(()),
        }
    }

    fn free(&mut self, cost: usize) {
        self.ruleset.cost = self.ruleset.cost.saturating_sub(cost);
    }

    /// Keeps a message that tells of a change, if anybody hears it.
    fn tell(&mut self, kind: u8, flags: u16, write: impl FnOnce(&Ruleset, &mut Writer, Header)) {
        let is_heard = self.listening || self.echo;
        if !is_heard || self.ends == Some(Errno::ENOMEM) {
            return;
        }
        let header = Header {
            flags,
            ..write::header(self.reply, kind)
        };
        let mut writer = Writer::new(usize::MAX);
        write(&self.ruleset, &mut writer, header);
        let message = writer.into_bytes();
        self.takes(message.capacity() + HEARD);
        self.events.push_back((message, self.echo));
    }

    /// Tells of something that a message made, changed or takes away.
    fn tell_of(&mut self, what: Told, kind: u8, flags: u16) {
        let event = self.events.len();
        let mut written = None;
        self.tell(kind, flags, |ruleset, writer, header| {
            written = Some(header);
            what.write(ruleset, writer, header, None, 0);
        });
        let is_new = matches!(
            kind,
            kind::NEW_TABLE | kind::NEW_CHAIN | kind::NEW_RULE | kind::NEW_SET | kind::NEW_OBJECT
        );
        let handle = what.handle(&self.ruleset);
        if let (Some(header), Some(handle), true) = (written, handle, is_new) {
            self.made.push_back(Made {
                event,
                header,
                what,
                handle,
            });
        }
    }

    /// Writes the events that tell of what is new once more, as the batch
    /// leaves it. Never inlined, as making the hooks before it goes deep.
    #[inline(never)]
    fn retell(&mut self, meter: &Meter) -> Result<()> {
        let mut before: BTreeMap<(u32, u32), BTreeMap<u64, u64>> = BTreeMap::new();
        let mut events = self.events.iter_mut().enumerate();
        for made in core::mem::take(&mut self.made) {
            let event = events.find(|(event, _)| *event == made.event);
            if made.what.handle(&self.ruleset) != Some(made.handle) {
                continue;
            }
            // Only a rule between others tells which one it comes after.
            let mut after = None;
            if let Told::Rule(of, place, _) = &made.what {
                let between = match before.entry((*of, *place)) {
                    Entry::Occupied(there) => there.into_mut(),
                    Entry::Vacant(none) => {
                        let table = self.ruleset.tables.get(*of);
                        let chain = table.and_then(|table| table.chain(*place));
                        let handles = chain.iter().flat_map(|chain| chain.rules.iter());
                        let handles = handles.map(|rule| rule.handle);
                        let (next, last) = (handles.clone().skip(1), handles.clone().skip(2));
                        let mut between = BTreeMap::new();
                        for ((before, rule), _) in handles.zip(next).zip(last) {
                            meter.take(TOLD)?;
                            between.insert(rule, before);
                        }
                        none.insert(between)
                    }
                };
                after = between.get(&made.handle).copied();
            }
            let coming = match &made.what {
                Told::Set(of, place) => self.changed.get(&(*of, *place)),
                _ => None,
            };
            let coming = coming.map_or(0, |coming| coming.count);
            let mut writer = Writer::new(usize::MAX);
            let whole = made
                .what
                .write(&self.ruleset, &mut writer, made.header, after, coming);
            if let (Some(()), Some((_, event))) = (whole, event) {
                let message = writer.into_bytes();
                meter.take(message.capacity().saturating_sub(event.0.capacity()))?;
                event.0 = message;
            }
        }
        Ok(())
    }

    /// Does what one message says.
    fn take(&mut self, message: &Message) -> Result<()> {
        let header = message.header;
        let (body, rest) = message.parse::<Generic>().map_err(|_| Errno::EINVAL)?;
        let attrs = &Attrs::new(rest);
        self.echo = header.flags & nlm::ECHO != 0;
        self.reply.seq = header.seq;
        self.flags = header.flags & (nlm::CREATE | nlm::EXCL);
        let family = body.family;
        let what = header.kind as u8;
        match what {
            kind::NEW_TABLE => self.new_table(family, attrs, header.flags),
            kind::NEW_CHAIN => self.new_chain(family, attrs, header.flags),
            kind::NEW_RULE => self.new_rule(family, attrs, header.flags),
            kind::NEW_SET => self.new_set(family, attrs, header.flags),
            kind::NEW_ELEMENT => self.new_elements(family, attrs, header.flags),
            kind::NEW_OBJECT => self.new_object(family, attrs, header.flags),
            kind::NEW_FLOWTABLE => Err(Errno::EOPNOTSUPP.into()),
            kind::DEL_TABLE | kind::DESTROY_TABLE => {
                let result = self.delete_tables(family, attrs, header.flags);
                forgive(result, what == kind::DESTROY_TABLE)
            }
            kind::DEL_CHAIN | kind::DESTROY_CHAIN => {
                let result = self.delete_chain(family, attrs, header.flags);
                forgive(result, what == kind::DESTROY_CHAIN)
            }
            kind::DEL_RULE | kind::DESTROY_RULE => {
                let result = self.delete_rules(family, attrs);
                forgive(result, what == kind::DESTROY_RULE)
            }
            kind::DEL_SET | kind::DESTROY_SET => {
                let result = self.delete_set(family, attrs, header.flags);
                forgive(result, what == kind::DESTROY_SET)
            }
            kind::DEL_ELEMENT | kind::DESTROY_ELEMENT => {
                self.delete_elements(family, attrs, what == kind::DESTROY_ELEMENT)
            }
            kind::DEL_OBJECT | kind::DESTROY_OBJECT => {
                let result = self.delete_object(family, attrs);
                forgive(result, what == kind::DESTROY_OBJECT)
            }
            _ => Err(Errno::EINVAL.into()),
        }
    }

    /// The table that a message names, which nobody else owns, to change it.
    fn named_table(&mut self, family: u8, attrs: &Attrs, kind: u16) -> Result<u32> {
        let name = attrs.string(kind, NAME)?.ok_or(Errno::EINVAL)?;
        let Some(place) = self.ruleset.find_table(family, name) else {
            return blame(Errno::ENOENT, attrs.get(kind));
        };
        match self.table(place).owner {
            Some(owner) if owner != self.reply.port => blame(Errno::EPERM, attrs.get(kind)),
            _ => self.own(place),
        }
    }

    fn new_table(&mut self, family: u8, attrs: &Attrs, flags: u16) -> Result<()> {
        if !known_family(family) {
            return Err(Errno::EOPNOTSUPP.into());
        }
        let name = attrs.string(a::table::NAME, NAME)?.ok_or(Errno::EINVAL)?;
        let wanted = attrs.be32(a::table::FLAGS)?;
        if wanted.unwrap_or(0) & !table_flag::ALL != 0 {
            return Err(Errno::EOPNOTSUPP.into());
        }
        if let Some(place) = self.ruleset.find_table(family, name) {
            self.named_table(family, attrs, a::table::NAME)?;
            if flags & nlm::EXCL != 0 {
                return blame(Errno::EEXIST, attrs.get(a::table::NAME));
            }
            if flags & nlm::REPLACE != 0 {
                return Err(Errno::EOPNOTSUPP.into());
            }
            return self.update_table(place, wanted);
        }
        let flags = wanted.unwrap_or(0);
        let owned = flags & table_flag::OWNER != 0;
        let name: Name = name.into();
        self.charge(512)?;
        self.ruleset.last += 1;
        let table = Table {
            family,
            name: name.clone(),
            handle: self.ruleset.last,
            flags,
            userdata: userdata(attrs, a::table::USERDATA)?,
            owner: owned.then_some(self.reply.port),
            last: 0,
            chains: Places::default(),
            chain_names: Directory::default(),
            sets: Places::default(),
            set_names: Directory::default(),
            objects: Places::default(),
            object_names: Directory::default(),
        };
        let place = self.ruleset.tables.add(Arc::new(table));
        self.ruleset.names.insert((family, name), place);
        self.tell_of(Told::Table(place), kind::NEW_TABLE, self.flags);
        Ok(())
    }

    fn update_table(&mut self, place: u32, wanted: Option<u32>) -> Result<()> {
        let old = self.table(place).flags;
        let Some(wanted) = wanted.filter(|&wanted| wanted != old) else {
            return Ok(());
        };
        let fixed = table_flag::OWNER | table_flag::PERSIST;
        if (wanted ^ old) & fixed != 0 {
            // A table whose owner went may get a new one.
            let adopts = old & fixed == table_flag::PERSIST && wanted & fixed == fixed;
            if !adopts {
                return Err(Errno::EOPNOTSUPP.into());
            }
            self.table_mut(place).owner = Some(self.reply.port);
        }
        self.table_mut(place).flags = wanted;
        self.tell_of(Told::Table(place), kind::NEW_TABLE, self.flags);
        Ok(())
    }

    fn delete_tables(&mut self, family: u8, attrs: &Attrs, flags: u16) -> Result<()> {
        const ONLY_EMPTY: u16 = 0x100;
        let handle = attrs.be64(a::table::HANDLE)?;
        if family == 0 || handle.is_none() && !attrs.has(a::table::NAME) {
            let name = attrs.string(a::table::NAME, NAME)?;
            let port = self.reply.port;
            let is_meant = |table: &Table| {
                (family == 0 || table.family == family)
                    && name.is_none_or(|name| *table.name == *name)
                    && table.owner.is_none_or(|owner| owner == port)
            };
            let mut from = 0;
            while let Some(place) = self.ruleset.tables.next(&mut from, is_meant) {
                self.own(place)?;
                self.delete_table(place);
            }
            return Ok(());
        }
        let place = match handle {
            Some(handle) => {
                let mut all = self.ruleset.tables.iter();
                let found = all.find(|(_, t)| t.family == family && t.handle == handle);
                let found = found.map(|(place, table)| (place, table.owner));
                drop(all);
                match found {
                    Some((_, Some(owner))) if owner != self.reply.port => {
                        return blame(Errno::EPERM, attrs.get(a::table::HANDLE));
                    }
                    Some((place, _)) => self.own(place)?,
                    None => return blame(Errno::ENOENT, attrs.get(a::table::HANDLE)),
                }
            }
            None => self.named_table(family, attrs, a::table::NAME)?,
        };
        if flags & ONLY_EMPTY != 0 && self.table(place).uses() > 0 {
            let named = attrs.get(a::table::HANDLE).or(attrs.get(a::table::NAME));
            return blame(Errno::EBUSY, named);
        }
        self.delete_table(place);
        Ok(())
    }

    /// Takes out a table with everything in it.
    fn delete_table(&mut self, place: u32) {
        let mut from = 0;
        while let Some(chain) = self.table(place).chains.next(&mut from, |_| true) {
            self.release(place, Release::Clear(chain));
        }
        from = 0;
        while let Some(set) = self.table(place).sets.next(&mut from, |_| true) {
            self.release(place, Release::Set(set));
        }
        from = 0;
        while let Some(object) = self.table(place).objects.next(&mut from, |_| true) {
            self.remove_object(place, object);
        }
        from = 0;
        while let Some(chain) = self.table(place).chains.next(&mut from, |_| true) {
            self.remove_chain(place, chain);
        }
        self.tell_of(Told::Table(place), kind::DEL_TABLE, 0);
        if let Some(table) = self.ruleset.tables.remove(place) {
            self.ruleset
                .names
                .remove(&(table.family, table.name.clone()));
        }
        self.free(512);
        self.touched.remove(&place);
        self.chain_ids.retain(|&(table, _), _| table != place);
        self.set_ids.retain(|&(table, _), _| table != place);
        self.rule_ids.retain(|&(table, _), _| table != place);
    }

    /// The chain that a message names, by its name or handle.
    fn named_chain(&self, table: u32, attrs: &Attrs, name: u16, handle: u16) -> Result<u32> {
        if let Some(wanted) = attrs.be64(handle)? {
            let mut all = self.table(table).chains.iter();
            return match all.find(|(_, chain)| chain.handle == wanted) {
                Some((place, _)) => Ok(place),
                None => blame(Errno::ENOENT, attrs.get(handle)),
            };
        }
        let wanted = attrs.string(name, NAME)?.ok_or(Errno::EINVAL)?;
        match self.table(table).chain_names.get(wanted) {
            Some(place) => Ok(place),
            None => blame(Errno::ENOENT, attrs.get(name)),
        }
    }

    fn new_chain(&mut self, family: u8, attrs: &Attrs, flags: u16) -> Result<()> {
        use a::chain::*;
        let table = self.named_table(family, attrs, TABLE)?;
        let name = attrs.string(NAME, super::NAME)?;
        let handle = attrs.be64(HANDLE)?;
        let old = match (handle, name) {
            (Some(_), _) => Some(self.named_chain(table, attrs, NAME, HANDLE)?),
            (None, Some(name)) => self.table(table).chain_names.get(name),
            (None, None) if attrs.has(ID) => None,
            (None, None) => return Err(Errno::EINVAL.into()),
        };
        let wanted = attrs.be32(FLAGS)?.unwrap_or(0);
        if wanted & !(IS_BASE | IS_BOUND) != 0 {
            return Err(Errno::EOPNOTSUPP.into());
        }
        let accepts = match attrs.be32(POLICY)? {
            None => None,
            Some(0) => Some(false),
            Some(1) => Some(true),
            Some(_) => return Err(Errno::EINVAL.into()),
        };
        let is_base = match old {
            Some(place) => self
                .table(table)
                .chain(place)
                .is_some_and(|c| c.base.is_some()),
            None => attrs.has(HOOK),
        };
        if accepts.is_some() && !is_base {
            return blame(Errno::EOPNOTSUPP, attrs.get(POLICY));
        }
        let counter = match attrs.nested(COUNTERS) {
            Some(counters) => Some(Arc::new(Counter::parse(&counters)?)),
            None => None,
        };
        if let Some(place) = old {
            if flags & nlm::EXCL != 0 {
                return blame(Errno::EEXIST, attrs.get(NAME));
            }
            if flags & nlm::REPLACE != 0 {
                return Err(Errno::EOPNOTSUPP.into());
            }
            return self.update_chain(table, place, attrs, accepts, counter);
        }
        let base = match attrs.nested(HOOK) {
            Some(hook) => {
                let mut base = read_base(family, attrs, &hook, hook.get(DEVICE))?;
                base.accepts = accepts.unwrap_or(true);
                base.counter = counter;
                self.ruleset.hooked += 1;
                base.serial = self.ruleset.hooked;
                Some(base)
            }
            None => None,
        };
        let bound = wanted & IS_BOUND != 0;
        if bound && (base.is_some() || name.is_some()) {
            return Err(Errno::EINVAL.into());
        }
        self.charge(512)?;
        let target = self.table_mut(table);
        let handle = target.next_handle();
        let name: Name = match name {
            Some(name) => name.into(),
            None => format!("__chain{handle}").into_bytes().into(),
        };
        let chain = Chain {
            name: name.clone(),
            handle,
            base,
            rules: Pieces::new(),
            userdata: userdata(attrs, USERDATA)?,
            bound,
            jumps: 0,
            code: Arc::default(),
            stale: false,
        };
        let place = target.chains.add(Arc::new(chain));
        target.chain_names.insert(name, place);
        if let Some(id) = attrs.be32(ID)? {
            self.chain_ids.insert((table, id), place);
        }
        self.tell_of(Told::Chain(table, place), kind::NEW_CHAIN, self.flags);
        Ok(())
    }

    fn update_chain(
        &mut self,
        table: u32,
        place: u32,
        attrs: &Attrs,
        accepts: Option<bool>,
        counter: Option<Arc<Counter>>,
    ) -> Result<()> {
        use a::chain::*;
        let chain = self.table(table).chain(place).ok_or(Errno::ENOENT)?;
        if let Some(hook) = attrs.nested(HOOK) {
            let Some(base) = &chain.base else {
                return blame(Errno::EEXIST, attrs.get(NAME));
            };
            let wanted = read_base(self.table(table).family, attrs, &hook, hook.get(DEVICE))?;
            let same = (base.kind, base.hook, base.priority)
                == (wanted.kind, wanted.hook, wanted.priority);
            if !same || base.devices != wanted.devices {
                return blame(Errno::EEXIST, attrs.get(NAME));
            }
        }
        if counter.is_some() && chain.base.is_none() {
            return Err(Errno::EOPNOTSUPP.into());
        }
        let renamed = match (attrs.has(HANDLE), attrs.string(NAME, super::NAME)?) {
            (true, Some(name)) if *name != *chain.name => Some(Name::from(name)),
            _ => None,
        };
        if let Some(name) = &renamed {
            if self.table(table).chain_names.get(name).is_some() {
                return blame(Errno::EEXIST, attrs.get(NAME));
            }
        }
        let chain = self.chain_mut(table, place).ok_or(Errno::ENOENT)?;
        if let Some(base) = &mut chain.base {
            base.accepts = accepts.unwrap_or(base.accepts);
            base.counter = counter.or(base.counter.take());
        }
        if let Some(name) = renamed {
            let old = core::mem::replace(&mut chain.name, name.clone());
            let names = &mut self.table_mut(table).chain_names;
            names.remove(&old);
            names.insert(name, place);
        }
        self.tell_of(Told::Chain(table, place), kind::NEW_CHAIN, self.flags);
        Ok(())
    }

    fn delete_chain(&mut self, family: u8, attrs: &Attrs, flags: u16) -> Result<()> {
        use a::chain::*;
        const ONLY_EMPTY: u16 = 0x100;
        let table = self.named_table(family, attrs, TABLE)?;
        let place = self.named_chain(table, attrs, NAME, HANDLE)?;
        let chain = self.table(table).chain(place).ok_or(Errno::ENOENT)?;
        if chain.bound {
            return Err(Errno::EOPNOTSUPP.into());
        }
        let in_use = blame(Errno::EBUSY, attrs.get(HANDLE).or(attrs.get(NAME)));
        if flags & ONLY_EMPTY != 0 && chain.uses() > 0 {
            return in_use;
        }
        self.release(table, Release::Clear(place));
        let jumps = self
            .table(table)
            .chain(place)
            .map_or(0, |chain| chain.jumps);
        if jumps > 0 || self.is_in_live(table, Use::Chain(place)) {
            return in_use;
        }
        self.remove_chain(table, place);
        Ok(())
    }

    /// Whether an element of a live set names something once the batch is
    /// whole.
    fn is_in_live(&self, table: u32, what: Use) -> bool {
        self.table(table).sets.iter().any(|(place, set)| {
            let is_live = matches!(set.elements, Elements::Live(_));
            let names = |element: Arc<Element>| match what {
                Use::Chain(chain) => element.chain() == Some(chain),
                Use::Object(object) => element.object == Some(object),
                Use::Set(_) => false,
            };
            let may = set.is(flag::OBJECT) || set.data_type == expr::VERDICT;
            is_live && may && left_in(&self.staged, table, place, set).any(names)
        })
    }

    fn remove_chain(&mut self, table: u32, place: u32) {
        self.tell_of(Told::Chain(table, place), kind::DEL_CHAIN, 0);
        let target = self.table_mut(table);
        if let Some(chain) = target.chains.remove(place) {
            target.chain_names.remove(&chain.name);
        }
        self.free(512);
        self.chain_ids.retain(|_, &mut chain| chain != place);
    }

    fn new_rule(&mut self, family: u8, attrs: &Attrs, flags: u16) -> Result<()> {
        use a::rule::*;
        let table = self.named_table(family, attrs, TABLE)?;
        let chain = if attrs.has(CHAIN) {
            self.named_chain(table, attrs, CHAIN, u16::MAX)?
        } else if let Some(id) = attrs.be32(CHAIN_ID)? {
            match self.chain_ids.get(&(table, id)) {
                Some(&chain) => chain,
                None => return blame(Errno::ENOENT, attrs.get(CHAIN_ID)),
            }
        } else {
            return Err(Errno::EINVAL.into());
        };
        let of_chain = self.table(table).chain(chain).ok_or(Errno::ENOENT)?;
        if of_chain.bound && of_chain.jumps > 0 {
            return Err(Errno::EOPNOTSUPP.into());
        }
        let place_of = |handle: u64| of_chain.rules.iter().position(|r| r.handle == handle);
        // The rule it takes the place of, or goes before or after.
        let mut replaced = None;
        let mut beside = None;
        if let Some(handle) = attrs.be64(HANDLE)? {
            let Some(old) = place_of(handle) else {
                return blame(Errno::ENOENT, attrs.get(HANDLE));
            };
            if flags & nlm::EXCL != 0 {
                return blame(Errno::EEXIST, attrs.get(HANDLE));
            }
            if flags & nlm::REPLACE == 0 {
                return Err(Errno::EOPNOTSUPP.into());
            }
            replaced = Some(old);
        } else if flags & nlm::CREATE == 0 || flags & nlm::REPLACE != 0 {
            return Err(Errno::EINVAL.into());
        } else if let Some(handle) = attrs.be64(POSITION)? {
            beside = place_of(handle);
            if beside.is_none() {
                return blame(Errno::ENOENT, attrs.get(POSITION));
            }
        } else if let Some(id) = attrs.be32(POSITION_ID)? {
            let found = self.rule_ids.get(&(table, id));
            beside = found.and_then(|&(_, handle)| place_of(handle));
            if beside.is_none() {
                return blame(Errno::ENOENT, attrs.get(POSITION_ID));
            }
        }
        let count = of_chain.rules.len();
        let at = match (replaced, beside) {
            (Some(old), _) => old,
            (None, Some(other)) => other + usize::from(flags & nlm::APPEND != 0),
            (None, None) if flags & nlm::APPEND != 0 => count,
            (None, None) => 0,
        };
        let mut rule = self.build_rule(table, family, chain, attrs)?;
        rule.handle = self.table_mut(table).next_handle();
        let rule = Arc::new(rule);
        if let Some(id) = attrs.be32(ID)? {
            self.rule_ids.insert((table, id), (chain, rule.handle));
        }
        if let Some(old) = replaced {
            self.remove_rule(table, chain, old);
        }
        let of_chain = self.chain_mut(table, chain).ok_or(Errno::ENOENT)?;
        of_chain.stale = true;
        of_chain.rules.insert(at, rule.clone());
        self.touched.insert(table);
        let flags = flags & (nlm::APPEND | nlm::REPLACE) | nlm::CREATE;
        self.tell_of(
            Told::Rule(table, chain, rule.clone()),
            kind::NEW_RULE,
            flags,
        );
        Ok(())
    }

    /// Makes the rule that a message describes, still without a handle, and
    /// counts what it uses.
    pub(super) fn build_rule(
        &mut self,
        table: u32,
        family: u8,
        chain: u32,
        attrs: &Attrs,
    ) -> Result<Rule> {
        use a::rule::*;
        let compat = match attrs.nested(COMPAT) {
            Some(compat) => {
                let flags = compat.need32(COMPAT_FLAGS)?;
                if flags & !COMPAT_INVERTED != 0 {
                    return Err(Errno::EINVAL.into());
                }
                let proto = compat.need32(COMPAT_PROTOCOL)?;
                Some((proto as u16, flags & COMPAT_INVERTED != 0))
            }
            None => None,
        };
        let userdata = userdata(attrs, USERDATA)?;
        let list = attrs.get(EXPRESSIONS).unwrap_or_default();
        if list.len() > MOST_EXPRESSIONS {
            return Err(Errno::EOVERFLOW.into());
        }
        let cost = 256 + list.len() * 4 + userdata.len();
        let of_chain = self.table(table).chain(chain);
        let base = of_chain.and_then(|chain| chain.base.as_ref());
        let hooks = base.map_or(0, |base| base.hook.bit());
        let mut build = Build {
            batch: self,
            table,
            legacy: None,
            family,
            stored: Default::default(),
            compat,
            hooks,
            sets: Vec::new(),
        };
        let mut expressions = Vec::new();
        for (kind, one) in Attrs::new(list).iter() {
            if kind != ITEM {
                return Err(Errno::EINVAL.into());
            }
            if expressions.len() == expr::MOST {
                return Err(Errno::EINVAL.into());
            }
            let one = expr::parse(&Attrs::new(one), &mut build)?;
            expressions.push(one);
        }
        self.charge(cost)?;
        let mut uses = Vec::new();
        for expression in &expressions {
            expression.uses(&mut |used| uses.push(used));
        }
        for &used in &uses {
            self.count_use(table, used, true);
            self.may_go_on()?;
        }
        Ok(Rule {
            handle: 0,
            expressions,
            userdata,
            compat,
            uses,
            cost,
        })
    }

    /// Counts one more user of something, or one less.
    fn count_use(&mut self, table: u32, used: Use, more: bool) {
        let count = match used {
            Use::Chain(place) => self.chain_mut(table, place).map(|chain| &mut chain.jumps),
            Use::Set(place) => self.set_mut(table, place).map(|set| &mut set.uses),
            Use::Object(place) => self.object_mut(table, place).map(|object| &mut object.uses),
        };
        if let Some(count) = count {
            *count = match more {
                true => count.saturating_add(1),
                false => count.saturating_sub(1),
            };
        }
    }

    /// A batch may delete bound chains before their depth has been checked.
    /// Visit their rules before removing the chains themselves.
    fn release(&mut self, table: u32, first: Release) {
        let mut work = LinkedList::from([first]);
        while let Some(next) = work.pop_back() {
            if self.ends.is_none() {
                self.ends = self.host.breathe().err();
            }
            if self.may_go_on().is_err() {
                return;
            }
            match next {
                Release::Clear(place) => {
                    let Some(chain) = self.chain_mut(table, place) else {
                        continue;
                    };
                    let rules = core::mem::take(&mut chain.rules);
                    chain.stale = true;
                    work.push_back(Release::Rules(place, rules, 0));
                    self.touched.insert(table);
                }
                Release::Rules(place, rules, at) => {
                    let some: Vec<_> = rules.from(at).take(STEP).cloned().collect();
                    if some.len() == STEP {
                        work.push_back(Release::Rules(place, rules, at + STEP));
                    }
                    let some = some.into_iter().rev();
                    work.extend(some.map(|rule| Release::Rule(place, rule)));
                }
                Release::Elements(set, mut place) => {
                    let some = set.some(&mut place);
                    if !some.is_empty() {
                        work.push_back(Release::Elements(set, place));
                    }
                    work.extend(some.into_iter().rev().map(Release::Element));
                }
                Release::Chain(place) => self.remove_chain(table, place),
                Release::Rule(place, rule) => {
                    self.tell_of(Told::Rule(table, place, rule.clone()), kind::DEL_RULE, 0);
                    self.free(rule.cost);
                    work.extend(rule.uses.iter().rev().copied().map(Release::Use));
                }
                Release::Set(place) => self.remove_set(table, place, &mut work),
                Release::Element(element) => {
                    self.free(element.cost());
                    if let Some(object) = element.object {
                        self.count_use(table, Use::Object(object), false);
                    }
                    if let Some(chain) = element.chain() {
                        work.push_back(Release::Use(Use::Chain(chain)));
                    }
                }
                Release::Use(used) => self.release_use(table, used, &mut work),
            }
        }
    }

    fn release_use(&mut self, table: u32, used: Use, work: &mut LinkedList<Release>) {
        self.count_use(table, used, false);
        match used {
            Use::Set(place) => {
                let set = self.table(table).set(place);
                if set.is_some_and(|set| set.is(flag::ANONYMOUS) && set.uses == 0) {
                    work.push_back(Release::Set(place));
                }
            }
            Use::Chain(place) => {
                let chain = self.table(table).chain(place);
                if chain.is_some_and(|chain| chain.bound && chain.jumps == 0) {
                    work.push_back(Release::Chain(place));
                    work.push_back(Release::Clear(place));
                }
            }
            Use::Object(_) => {}
        }
    }

    fn remove_rule(&mut self, table: u32, chain: u32, at: usize) {
        let Some(of_chain) = self.chain_mut(table, chain) else {
            return;
        };
        of_chain.stale = true;
        let rule = of_chain.rules.remove(at);
        self.release(table, Release::Rule(chain, rule));
        self.touched.insert(table);
    }

    fn delete_rules(&mut self, family: u8, attrs: &Attrs) -> Result<()> {
        use a::rule::*;
        let table = self.named_table(family, attrs, TABLE)?;
        if !attrs.has(CHAIN) {
            let is_free = |chain: &Chain| !chain.bound;
            let mut from = 0;
            while let Some(chain) = self.table(table).chains.next(&mut from, is_free) {
                self.release(table, Release::Clear(chain));
            }
            return Ok(());
        }
        let chain = self.named_chain(table, attrs, CHAIN, u16::MAX)?;
        let of_chain = self.table(table).chain(chain).ok_or(Errno::ENOENT)?;
        if of_chain.bound {
            return Err(Errno::EOPNOTSUPP.into());
        }
        let (handle, blamed) = if let Some(handle) = attrs.be64(HANDLE)? {
            (handle, HANDLE)
        } else if let Some(id) = attrs.be32(ID)? {
            match self.rule_ids.get(&(table, id)) {
                Some(&(_, handle)) => (handle, ID),
                None => return blame(Errno::ENOENT, attrs.get(ID)),
            }
        } else {
            self.release(table, Release::Clear(chain));
            return Ok(());
        };
        let found = of_chain.rules.iter().position(|rule| rule.handle == handle);
        match found {
            Some(at) => {
                self.remove_rule(table, chain, at);
                Ok(())
            }
            None => blame(Errno::ENOENT, attrs.get(blamed)),
        }
    }

    /// The set that a message names.
    fn named_set(&self, table: u32, attrs: &Attrs, name: u16, id: u16) -> Result<u32> {
        let wanted = attrs.string(name, NAME)?;
        let found = self.find_set(table, wanted, attrs.be32(id)?);
        found.map_err(|refused| refused.at(attrs.get(name)))
    }

    fn new_set(&mut self, family: u8, attrs: &Attrs, flags: u16) -> Result<()> {
        use a::set::*;
        let table = self.named_table(family, attrs, TABLE)?;
        let name = attrs.string(NAME, super::NAME)?.ok_or(Errno::EINVAL)?;
        if !attrs.has(ID) {
            return Err(Errno::EINVAL.into());
        }
        let mut set = read_set(attrs, self.secret, &self.ruleset.live)?;
        if let Some(old) = self.table(table).set_names.get(name) {
            if flags & nlm::EXCL != 0 {
                return blame(Errno::EEXIST, attrs.get(NAME));
            }
            if flags & nlm::REPLACE != 0 {
                return Err(Errno::EOPNOTSUPP.into());
            }
            let of_table = self.set_mut(table, old).ok_or(Errno::ENOENT)?;
            let shape = |set: &Set| {
                (
                    (set.flags, set.key_type, set.key_length, set.fields.clone()),
                    (set.data_type, set.data_length, set.object_type),
                )
            };
            if shape(of_table) != shape(&set) {
                return blame(Errno::EEXIST, attrs.get(NAME));
            }
            if attrs.has(TIMEOUT) {
                of_table.timeout = set.timeout;
            }
            if attrs.has(GC_INTERVAL) {
                of_table.gc_interval = set.gc_interval;
            }
            if set.size != 0 {
                of_table.size = set.size;
            }
            if let Some(id) = attrs.be32(ID)? {
                self.set_ids.insert((table, id), old);
            }
            return Ok(());
        }
        if flags & nlm::CREATE == 0 {
            return blame(Errno::ENOENT, attrs.get(NAME));
        }
        set.name = self.free_name(table, name, set.flags)?;
        self.charge(1024)?;
        let target = self.table_mut(table);
        set.handle = target.next_handle();
        let name = set.name.clone();
        let place = target.sets.add(Arc::new(set));
        target.set_names.insert(name, place);
        if let Some(id) = attrs.be32(ID)? {
            self.set_ids.insert((table, id), place);
        }
        self.tell_of(Told::Set(table, place), kind::NEW_SET, self.flags);
        Ok(())
    }

    /// The name of a new set: an anonymous one has a pattern for a number.
    fn free_name(&self, table: u32, name: &[u8], flags: u32) -> Result<Name> {
        let pattern = name.windows(2).position(|pair| pair == b"%d");
        let Some(at) = pattern.filter(|_| flags & flag::ANONYMOUS != 0) else {
            return match name.contains(&b'%') {
                true => Err(Errno::EINVAL.into()),
                false => Ok(name.into()),
            };
        };
        if name[at + 2..].contains(&b'%') || name.len() > 32 {
            return Err(Errno::EINVAL.into());
        }
        let names = &self.table(table).set_names;
        // Most often the number after all those that there are.
        let first = names.len().min(64);
        let near = names.len().saturating_sub(64).max(first);
        for number in (0..first).chain(near..=names.len()).chain(first..near) {
            let digits = format!("{number}");
            let name = [&name[..at], digits.as_bytes(), &name[at + 2..]].concat();
            if names.get(&name[..]).is_none() {
                return Ok(name.into());
            }
        }
        Err(Errno::ENFILE.into())
    }

    fn delete_set(&mut self, family: u8, attrs: &Attrs, _: u16) -> Result<()> {
        use a::set::*;
        let table = self.named_table(family, attrs, TABLE)?;
        let place = match attrs.be64(HANDLE)? {
            Some(handle) => {
                let mut sets = self.table(table).sets.iter();
                match sets.find(|(_, set)| set.handle == handle) {
                    Some((place, _)) => place,
                    None => return blame(Errno::ENOENT, attrs.get(HANDLE)),
                }
            }
            None => self.named_set(table, attrs, NAME, u16::MAX)?,
        };
        if self.set(table, place)?.uses > 0 {
            return blame(Errno::EBUSY, attrs.get(NAME));
        }
        self.release(table, Release::Set(place));
        Ok(())
    }

    fn remove_set(&mut self, table: u32, place: u32, work: &mut LinkedList<Release>) {
        self.tell_of(Told::Set(table, place), kind::DEL_SET, 0);
        let target = self.table_mut(table);
        let Some(set) = target.sets.remove(place) else {
            return;
        };
        target.set_names.remove(&set.name);
        self.free(1024);
        if let Elements::Fixed(_) = &set.elements {
            work.push_back(Release::Elements(set, Default::default()));
        }
        let first = |staged: &Staged| staged_in(staged, table, place).next().map(|(&key, _)| key);
        while let Some(key) = first(&self.staged) {
            if let Some(Some(old)) = self.staged.remove(&key) {
                self.coming_cost -= old.cost();
            }
        }
        self.changes.remove(&(table, place));
        self.set_ids
            .retain(|&(of, _), &mut set| (of, set) != (table, place));
        self.touched.insert(table);
    }

    /// Keeps what becomes of an element of a live set once the batch is
    /// whole.
    fn stage(
        &mut self,
        key: (u32, u32, Value, bool),
        element: Option<Arc<Element>>,
        replaces: bool,
    ) {
        let cost = element.as_ref().map_or(0, |element| element.cost());
        self.takes(STAGED + cost);
        let (count, displaced) = self.changes.entry((key.0, key.1)).or_default();
        if let Some(element) = &element {
            *count += 1;
            self.coming_cost += element.cost();
        }
        match self.staged.insert(key, element) {
            Some(Some(old)) => {
                *count -= 1;
                self.coming_cost -= old.cost();
            }
            None if replaces => *displaced += 1,
            _ => {}
        }
    }

    /// Counts what an element of a fixed set uses.
    pub(super) fn hold(&mut self, table: u32, element: &Element) -> Result<()> {
        self.charge(element.cost())?;
        if let Some(chain) = element.chain() {
            self.count_use(table, Use::Chain(chain), true);
        }
        if let Some(object) = element.object {
            self.count_use(table, Use::Object(object), true);
        }
        Ok(())
    }

    fn new_elements(&mut self, family: u8, attrs: &Attrs, flags: u16) -> Result<()> {
        use a::elements::*;
        let table = self.named_table(family, attrs, TABLE)?;
        let place = self.named_set(table, attrs, SET, SET_ID)?;
        let set = self.set(table, place)?;
        if set.uses > 0 && set.is(flag::CONSTANT) {
            return Err(Errno::EBUSY.into());
        }
        let list = attrs.nested(LIST).ok_or(Errno::EINVAL)?;
        if set.is(flag::TIMEOUT) && set.is(flag::INTERVAL) {
            let (now, mut so_far) = (self.now(), Expiry::default());
            loop {
                self.host.breathe()?;
                let sets = &mut self.table_mut(table).sets;
                let set = sets.get_mut(place).ok_or(Errno::ENOENT)?;
                let Elements::Fixed(fixed) = &mut set.elements else {
                    break;
                };
                let Some(expired) = Arc::make_mut(fixed).expire(now, &mut so_far, STEP) else {
                    break;
                };
                set.stale |= !expired.is_empty();
                for element in expired {
                    self.release(table, Release::Element(element));
                }
            }
        }
        for (_, one) in list.iter() {
            let one = Attrs::new(one);
            let element = self.read_element(table, place, &one, false)?;
            self.host.breathe()?;
            let result = self.add_element(table, place, Arc::new(element), flags);
            result.map_err(|refused| refused.at(one.get(a::element::KEY)))?;
        }
        self.touched.insert(table);
        Ok(())
    }

    fn add_element(
        &mut self,
        table: u32,
        place: u32,
        element: Arc<Element>,
        flags: u16,
    ) -> Result<()> {
        let set = self.set(table, place)?.clone();
        let full = || Refused::from(Errno::ENFILE);
        match &set.elements {
            Elements::Live(live) => {
                let key = (table, place, element.key, element.is_catch_all());
                let now = self.host.now();
                let old = match self.staged.get(&key) {
                    Some(staged) => staged.clone(),
                    None => live.find(&element, now),
                };
                if let Some(old) = old {
                    if old.data != element.data || old.object != element.object {
                        return Err(Errno::EEXIST.into());
                    }
                    if flags & nlm::EXCL != 0 {
                        return Err(Errno::EEXIST.into());
                    }
                    // Only its time is another one.
                    if old.timeout.load(Relaxed) != element.timeout.load(Relaxed) {
                        self.stage(key, Some(element.clone()), true);
                        self.tell_element(table, place, &element, kind::NEW_ELEMENT);
                    }
                    return Ok(());
                }
                let (coming, displaced) = self
                    .changes
                    .get(&(table, place))
                    .copied()
                    .unwrap_or_default();
                if set.size != 0 && live.len() + coming >= set.size as usize + displaced {
                    return Err(full());
                }
                let cost = self.ruleset.live.load(Relaxed) + self.coming_cost + element.cost();
                if cost > self.limits.memory {
                    return Err(Errno::ENOMEM.into());
                }
                self.stage(key, Some(element.clone()), false);
            }
            Elements::Fixed(fixed) => {
                // The ends of intervals have a place of their own.
                let most = match set.is(flag::INTERVAL) && set.fields.len() < 2 {
                    true => set.size as usize * 2 + 1,
                    false => set.size as usize,
                };
                if set.size != 0 && fixed.len() >= most {
                    return Err(full());
                }
                let shape = Shape {
                    flags: set.flags,
                    fields: set.fields.clone(),
                };
                drop(set);
                if self.table(table).sets.is_shared(place) {
                    self.takes(COPIED);
                }
                let target = self.ruleset.tables.get_mut(table).expect("a table");
                let target = target.sets.get_mut(place).ok_or(Errno::ENOENT)?;
                let Elements::Fixed(fixed) = &mut target.elements else {
                    return Err(Errno::EINVAL.into());
                };
                let fixed = Arc::make_mut(fixed);
                match fixed.add(&shape, element.clone(), &self.meter)? {
                    crate::set::Added::New => target.stale = true,
                    crate::set::Added::Same(old) => {
                        if flags & nlm::EXCL != 0 {
                            return Err(Errno::EEXIST.into());
                        }
                        if element.timeout.load(Relaxed) != 0 {
                            fixed.renew(&old, &element, &self.meter)?;
                            target.stale = true;
                        }
                        return Ok(());
                    }
                }
                self.hold(table, &element)?;
            }
        }
        self.tell_element(table, place, &element, kind::NEW_ELEMENT);
        Ok(())
    }

    fn tell_element(&mut self, table: u32, place: u32, element: &Arc<Element>, kind: u8) {
        let flags = match kind {
            kind::NEW_ELEMENT => self.flags,
            _ => 0,
        };
        self.tell(kind, flags, |ruleset, writer, header| {
            let table = ruleset.tables.get(table).expect("a table");
            if let Some(set) = table.set(place) {
                let body = write::body(ruleset, table.family);
                let one = core::slice::from_ref(element);
                write::elements(writer, header, body, table, set, one, false);
            }
        });
    }

    fn delete_elements(&mut self, family: u8, attrs: &Attrs, forgiving: bool) -> Result<()> {
        use a::elements::*;
        let table = self.named_table(family, attrs, TABLE)?;
        let place = match self.named_set(table, attrs, SET, SET_ID) {
            Err(refused) if refused.errno == Errno::ENOENT && forgiving => return Ok(()),
            place => place?,
        };
        let set = self.set(table, place)?;
        if set.uses > 0 && set.is(flag::CONSTANT) {
            return Err(Errno::EBUSY.into());
        }
        let set = set.clone();
        self.touched.insert(table);
        let Some(list) = attrs.nested(LIST) else {
            for element in set.all() {
                self.host.breathe()?;
                self.may_go_on()?;
                if let Elements::Live(_) = &set.elements {
                    let key = (table, place, element.key, element.is_catch_all());
                    if !self.staged.contains_key(&key) {
                        self.stage(key, None, true);
                        if !element.is_expired(self.now()) {
                            self.tell_element(table, place, &element, kind::DEL_ELEMENT);
                        }
                    }
                } else {
                    self.remove_element(table, place, &element)?;
                }
            }
            let mut staged = LinkedList::new();
            for (_, element) in staged_in(&self.staged, table, place) {
                if let Some(element) = element {
                    self.meter.take(TOLD)?;
                    staged.push_back(element.clone());
                }
            }
            for element in staged {
                self.remove_element(table, place, &element)?;
            }
            return Ok(());
        };
        for (_, one) in list.iter() {
            let one = Attrs::new(one);
            let like = self.read_element(table, place, &one, true)?;
            self.host.breathe()?;
            match self.remove_element(table, place, &like) {
                Err(refused) if refused.errno == Errno::ENOENT && forgiving => {}
                Err(refused) => return Err(refused.at(one.get(a::element::KEY))),
                Ok(()) => {}
            }
        }
        Ok(())
    }

    /// Takes the element with the key of `like` out of a set.
    fn remove_element(&mut self, table: u32, place: u32, like: &Element) -> Result<()> {
        let set = self.set(table, place)?;
        if let Elements::Live(live) = &set.elements {
            let key = (table, place, like.key, like.is_catch_all());
            let old = match self.staged.get(&key) {
                Some(staged) => staged.clone(),
                None => live.find(like, self.host.now()),
            };
            let old = old.ok_or(Errno::ENOENT)?;
            self.stage(key, None, true);
            self.tell_element(table, place, &old, kind::DEL_ELEMENT);
            return Ok(());
        }
        let target = self.set_mut(table, place).ok_or(Errno::ENOENT)?;
        let Elements::Fixed(fixed) = &mut target.elements else {
            return Err(Errno::EINVAL.into());
        };
        let old = fixed.find(like).ok_or(Errno::ENOENT)?;
        Arc::make_mut(fixed).remove(like);
        target.stale = true;
        self.tell_element(table, place, &old, kind::DEL_ELEMENT);
        self.release(table, Release::Element(old));
        Ok(())
    }

    fn new_object(&mut self, family: u8, attrs: &Attrs, flags: u16) -> Result<()> {
        use a::object::*;
        let table = self.named_table(family, attrs, TABLE)?;
        let name = attrs.string(NAME, super::NAME)?.ok_or(Errno::EINVAL)?;
        let object_kind = attrs.need32(KIND)?;
        let data = attrs.nested(DATA).ok_or(Errno::EINVAL)?;
        let state: Arc<dyn Expression> = match object_name(object_kind) {
            Some(expression) => expr::state::parse(expression, &data)?,
            None => return blame(Errno::ENOENT, attrs.get(KIND)),
        };
        if let Some(old) = self.table(table).find_object(object_kind, name) {
            if flags & nlm::EXCL != 0 {
                return blame(Errno::EEXIST, attrs.get(NAME));
            }
            if flags & nlm::REPLACE != 0 {
                return Err(Errno::EOPNOTSUPP.into());
            }
            // A quota or limit gets its new numbers; a counter stays.
            const COUNTER: u32 = 1;
            if object_kind != COUNTER {
                if let Some(object) = self.object_mut(table, old) {
                    object.state = state;
                }
            }
            return Ok(());
        }
        self.charge(512)?;
        let target = self.table_mut(table);
        let object = Object {
            name: name.into(),
            kind: object_kind,
            handle: target.next_handle(),
            state,
            userdata: userdata(attrs, USERDATA)?,
            uses: 0,
        };
        let key = (object_kind, object.name.clone());
        let place = target.objects.add(Arc::new(object));
        target.object_names.insert(key, place);
        self.tell_of(Told::Object(table, place), kind::NEW_OBJECT, self.flags);
        Ok(())
    }

    fn delete_object(&mut self, family: u8, attrs: &Attrs) -> Result<()> {
        use a::object::*;
        let table = self.named_table(family, attrs, TABLE)?;
        let object_kind = attrs.need32(KIND)?;
        let (place, blamed) = if let Some(handle) = attrs.be64(HANDLE)? {
            let mut all = self.table(table).objects.iter();
            let is = |object: &Object| object.kind == object_kind && object.handle == handle;
            let found = all.find(|(_, object)| is(object));
            (found.map(|(place, _)| place), HANDLE)
        } else {
            let name = attrs.string(NAME, super::NAME)?.ok_or(Errno::EINVAL)?;
            (self.table(table).find_object(object_kind, name), NAME)
        };
        let Some(place) = place else {
            return blame(Errno::ENOENT, attrs.get(blamed));
        };
        let uses = self
            .table(table)
            .object(place)
            .map_or(0, |object| object.uses);
        if uses > 0 || self.is_in_live(table, Use::Object(place)) {
            return blame(Errno::EBUSY, attrs.get(NAME));
        }
        self.remove_object(table, place);
        Ok(())
    }

    fn remove_object(&mut self, table: u32, place: u32) {
        self.tell_of(Told::Object(table, place), kind::DEL_OBJECT, 0);
        let target = self.table_mut(table);
        if let Some(object) = target.objects.remove(place) {
            target
                .object_names
                .remove(&(object.kind, object.name.clone()));
        }
        self.free(512);
    }

    /// Whether the rules of every table that changed make sense in the
    /// chains that packets come to them from, and no packet can go round in
    /// them or has too long a way.
    pub(super) fn check(&self) -> Result<()> {
        for &place in &self.touched {
            let Some(table) = self.ruleset.tables.get(place) else {
                continue;
            };
            for (_, chain) in table.chains.iter() {
                let Some(base) = &chain.base else {
                    continue;
                };
                let mut walk = Walk {
                    table,
                    staged: &self.staged,
                    meter: &self.meter,
                    place: Place {
                        family: table.family,
                        kind: base.kind,
                        hook: base.hook,
                        priority: base.priority,
                    },
                    of: place,
                    chains: BTreeMap::new(),
                    sets: BTreeMap::new(),
                    pending: LinkedList::new(),
                };
                walk.rules(chain, 1)?;
                while let Some((place, depth)) = walk.pending.pop_back() {
                    if let Some(chain) = table.chain(place) {
                        walk.rules(chain, depth)?;
                    }
                }
                if self.limits.steps != u64::MAX && walk.steps(chain)? > self.limits.steps {
                    return Err(Errno::EMLINK.into());
                }
            }
        }
        Ok(())
    }

    /// Makes the ruleset that [`Batch::seal`] made ready the next one. There is
    /// memory for all of it.
    pub(super) fn commit(self) -> (Ruleset, LinkedList<(Vec<u8>, bool)>, Leaving) {
        (self.ruleset, self.events, Leaving::after(self.changed))
    }

    /// Makes all that the ruleset takes with it, before anything changes that
    /// others see: there may be no memory for it.
    pub(super) fn seal(&mut self) -> Result<()> {
        let mut from = 0;
        while let Some(place) = self.ruleset.tables.next(&mut from, |_| true) {
            self.seal_table(place)?;
        }
        let staged = core::mem::take(&mut self.staged);
        let mut last = None;
        for &(table, place, ..) in staged.keys() {
            if last.replace((table, place)) == Some((table, place)) {
                continue;
            }
            self.meter.take(LISTED)?;
            let of_table = self.ruleset.tables.get_mut(table);
            let set = of_table.and_then(|table| table.sets.get_mut(place));
            let Some(Elements::Live(view)) = set.map(|set| &mut set.elements) else {
                continue;
            };
            let changes = staged_in(&staged, table, place)
                .map(|(&(_, _, key, catch_all), new)| (key, catch_all, new.as_ref()));
            let coming = view.change(changes, &self.meter)?;
            self.changed.insert((table, place), coming);
        }
        let meter = core::mem::replace(&mut self.meter, Meter::without_end());
        self.finish(&meter)
    }

    /// Has the hooks and the events tell what the batch made.
    fn finish(&mut self, meter: &Meter) -> Result<()> {
        let needs_of = |place, set: &Set| match self.changed.get(&place) {
            Some(coming) => set.needs_if(coming.tracks),
            None => set.needs(),
        };
        let hooks = Hooks::build(Hooks::none(), &self.ruleset, needs_of, meter)?;
        self.ruleset.hooks = hooks;
        self.retell(meter)
    }

    /// [`Batch::seal`] for a table, where that changed.
    fn seal_table(&mut self, place: u32) -> Result<()> {
        let secret = self.secret;
        let host = self.host;
        let lacks = |refused: Refused| {
            if refused.errno == Errno::ENOMEM {
                host.lacks_room();
            }
            refused
        };
        let mut from = 0;
        while let Some(at) = self.table(place).sets.next(&mut from, |set| set.stale) {
            if let Some(set) = self.table_mut(place).sets.get_mut(at) {
                set.seal(secret).map_err(lacks)?;
                let some = set.len().min(256);
                self.meter.take(LISTED + some * INDEXED)?;
            }
        }
        from = 0;
        while let Some(at) = self
            .table(place)
            .chains
            .next(&mut from, |chain| chain.stale)
        {
            if let Some(chain) = self.table_mut(place).chains.get_mut(at) {
                let code = crate::hooks::compile(&chain.rules);
                chain.code = Arc::new(code.map_err(|errno| lacks(errno.into()))?);
                chain.stale = false;
                let some = size_of_val(&chain.code[..]).min(PAGE);
                self.meter.take(TOLD + some)?;
            }
        }
        Ok(())
    }
}

/// Nothing to delete is fine for a message that destroys.
fn forgive(result: Result<()>, forgiving: bool) -> Result<()> {
    match result {
        Err(refused) if forgiving && refused.errno == Errno::ENOENT => Ok(()),
        result => result,
    }
}

pub(super) fn object_name(kind: u32) -> Option<&'static [u8]> {
    Some(match kind {
        1 => b"counter",
        2 => b"quota",
        4 => b"limit",
        5 => b"connlimit",
        _ => return None,
    })
}

/// NFTA_HOOK_DEV and NFTA_HOOK_DEVS. Overlapping bindings would run
/// one chain twice on a packet.
fn bindings(name: Option<&[u8]>, list: Option<Attrs>) -> Result<Arc<[Binding]>> {
    let mut devices = Vec::<Binding>::new();
    let mut add = |kind, bytes: &[u8]| -> Result<()> {
        let prefix = match kind {
            a::device::NAME => false,
            a::device::PREFIX => true,
            _ => return Err(Errno::EINVAL.into()),
        };
        let name = bytes.strip_suffix(&[0]).unwrap_or(bytes);
        if name.len() >= 16 || name.contains(&0) || name.is_empty() && !prefix {
            return Err(Errno::EINVAL.into());
        }
        if devices.len() >= 255 {
            return Err(Errno::EFBIG.into());
        }
        let binding = Binding {
            name: name.into(),
            prefix,
        };
        if devices
            .iter()
            .any(|other| other.matches(name) || binding.matches(&other.name))
        {
            return Err(Errno::EEXIST.into());
        }
        devices.push(binding);
        Ok(())
    };
    match (name, list) {
        (Some(name), None) => add(a::device::NAME, name)?,
        (None, Some(list)) => {
            for (kind, bytes) in list.iter() {
                add(kind, bytes)?;
            }
        }
        _ => return Err(Errno::EINVAL.into()),
    }
    if devices.is_empty() {
        return Err(Errno::EINVAL.into());
    }
    Ok(devices.into())
}

/// The hook of a base chain, on the device `name` or those of a list in `hook`.
pub(super) fn read_base(
    family: u8,
    attrs: &Attrs,
    hook: &Attrs,
    name: Option<&[u8]>,
) -> Result<Base> {
    use a::chain::*;
    let kind = match attrs.string(KIND, 32)? {
        None | Some(b"filter") => Kind::Filter,
        Some(b"nat") => Kind::Nat,
        Some(b"route") => Kind::Route,
        Some(_) => return blame(Errno::ENOENT, attrs.get(KIND)),
    };
    let number = hook.need32(NUMBER)?;
    let priority = hook.need32(PRIORITY)? as i32;
    let unsupported = Errno::EOPNOTSUPP;
    let ip = matches!(family, family::INET | family::IPV4 | family::IPV6);
    let point = match (family, number) {
        (family::ARP, 0) => Hook::Input,
        (family::ARP, 1) => Hook::Output,
        (family::NETDEV, 0) | (family::INET, 5) => Hook::Ingress,
        (family::NETDEV, 1) => Hook::Egress,
        (_, 0..=4) if ip || family == family::BRIDGE => {
            Hook::from_number(number).ok_or(unsupported)?
        }
        _ => return Err(unsupported.into()),
    };
    let devices = if matches!(point, Hook::Ingress | Hook::Egress) {
        bindings(name, hook.nested(DEVICES))?
    } else if hook.has(DEVICE) || hook.has(DEVICES) {
        return Err(unsupported.into());
    } else {
        Arc::default()
    };
    let hook = point;
    let fits = match kind {
        Kind::Filter => true,
        Kind::Route => ip && hook == Hook::Output,
        Kind::Nat => ip && !matches!(hook, Hook::Forward | Hook::Ingress),
    };
    /// Connections are known from here on, `NF_IP_PRI_CONNTRACK`.
    const TRACKED: i32 = -200;
    if !fits || kind == Kind::Nat && priority <= TRACKED {
        return Err(unsupported.into());
    }
    Ok(Base {
        kind,
        hook,
        priority,
        devices,
        serial: 0,
        accepts: true,
        counter: None,
    })
}

/// The set that a message describes, still without a name.
pub(super) fn read_set(attrs: &Attrs, secret: Secret, live: &Arc<AtomicUsize>) -> Result<Set> {
    use a::set::*;
    let invalid = || Refused::from(Errno::EINVAL);
    let flags = attrs.be32(FLAGS)?.unwrap_or(0);
    if flags & !flag::ALL != 0 {
        return blame(Errno::EINVAL, attrs.get(FLAGS));
    }
    let has = |both: u32| flags & both == both;
    if has(flag::MAP | flag::OBJECT) || has(flag::EVAL | flag::OBJECT) {
        return Err(Errno::EOPNOTSUPP.into());
    }
    if has(flag::ANONYMOUS) && flags & (flag::TIMEOUT | flag::EVAL) != 0 {
        return Err(Errno::EOPNOTSUPP.into());
    }
    if has(flag::EVAL | flag::INTERVAL) {
        return Err(Errno::EOPNOTSUPP.into());
    }
    let key_length = attrs.need32(KEY_LENGTH)? as usize;
    if key_length == 0 || key_length > MOST_DATA {
        return Err(invalid());
    }
    let is_map = flags & flag::MAP != 0;
    let data_type = attrs.be32(DATA_TYPE)?.unwrap_or(0);
    let data_length = match (is_map, attrs.has(DATA_TYPE)) {
        (false, false) => 0,
        (true, true) if data_type == expr::VERDICT => 16,
        (true, true) if data_type & 0xffff_ff00 == 0xffff_ff00 => return Err(invalid()),
        (true, true) => match attrs.need32(DATA_LENGTH)? as usize {
            length @ 1..=MOST_DATA => length,
            _ => return Err(invalid()),
        },
        _ => return Err(invalid()),
    };
    let is_objects = flags & flag::OBJECT != 0;
    if attrs.has(OBJECT_TYPE) != is_objects {
        return Err(invalid());
    }
    let timeout = attrs.be64(TIMEOUT)?.unwrap_or(0);
    let gc_interval = attrs.be32(GC_INTERVAL)?.unwrap_or(0);
    if flags & flag::TIMEOUT == 0 && (attrs.has(TIMEOUT) || gc_interval != 0) {
        return Err(invalid());
    }
    let policy = attrs.be32(POLICY)?.unwrap_or(0);
    if policy > 1 {
        return Err(invalid());
    }
    let mut size = 0;
    let mut fields = Vec::new();
    if let Some(description) = attrs.nested(DESCRIPTION) {
        size = description.be32(SIZE)?.unwrap_or(0);
        for (_, field) in description.nested(FIELDS).iter().flat_map(Attrs::iter) {
            let length = Attrs::new(field).need32(1)?;
            if length == 0 || length > 16 || fields.len() == 16 {
                return Err(Errno::E2BIG.into());
            }
            fields.push(length as u8);
        }
    }
    if fields.len() > 1 {
        let whole: usize = fields
            .iter()
            .map(|&length| usize::from(length).next_multiple_of(4))
            .sum();
        if whole != key_length {
            return Err(invalid());
        }
    } else {
        fields = alloc::vec![key_length as u8];
    }
    let mut expressions = Vec::new();
    if let Some(one) = attrs.nested(EXPRESSION) {
        expressions.push(expr::stateful(&one)?);
    } else if let Some(several) = attrs.nested(EXPRESSIONS) {
        for (_, one) in several.iter() {
            if expressions.len() == 2 {
                return Err(Errno::E2BIG.into());
            }
            expressions.push(expr::stateful(&Attrs::new(one))?);
        }
    }
    // Rules may not fill the memory with a set that nobody limited.
    const MOST_ADDED: u32 = 65535;
    if size == 0 && flags & flag::EVAL != 0 {
        size = MOST_ADDED;
    }
    let elements = match Set::is_live(flags) {
        true => Elements::Live(View::new(secret, live.clone())),
        false => Elements::Fixed(Arc::new(Fixed::default())),
    };
    Ok(Set {
        name: Name::default(),
        handle: 0,
        flags,
        key_type: attrs.be32(KEY_TYPE)?.unwrap_or(0),
        key_length,
        data_type,
        data_length,
        object_type: attrs.be32(OBJECT_TYPE)?.unwrap_or(0),
        timeout,
        gc_interval,
        policy,
        size,
        fields: fields.into(),
        userdata: userdata(attrs, USERDATA)?,
        expressions: expressions.into(),
        uses: 0,
        elements,
        index: Arc::default(),
        stale: false,
    })
}

/// A walk over every chain that packets of one base chain come to.
struct Walk<'a> {
    table: &'a Table,
    staged: &'a Staged,
    meter: &'a Meter<'a>,
    place: Place,
    of: u32,
    /// How deep each chain and set was come to: the same or less deep there
    /// is nothing new to see.
    chains: BTreeMap<u32, usize>,
    /// With the chains that the elements of each set lead to.
    sets: BTreeMap<u32, (usize, BTreeSet<u32>)>,
    pending: LinkedList<(u32, usize)>,
}

impl Walk<'_> {
    fn rules(&mut self, chain: &Chain, depth: usize) -> Result<()> {
        for rule in chain.rules.iter() {
            for expression in &rule.expressions {
                expression.check(&self.place)?;
            }
            for &used in &rule.uses {
                match used {
                    Use::Chain(place) => self.chain(place, depth)?,
                    Use::Set(place) => self.set(place, depth)?,
                    Use::Object(_) => {}
                }
            }
        }
        Ok(())
    }

    fn chain(&mut self, place: u32, depth: usize) -> Result<()> {
        if depth >= DEEPEST {
            return Err(Errno::EMLINK.into());
        }
        if self.chains.get(&place).is_some_and(|&seen| seen >= depth) {
            return Ok(());
        }
        self.meter.take(TOLD)?;
        self.chains.insert(place, depth);
        self.pending.push_back((place, depth + 1));
        Ok(())
    }

    fn set(&mut self, place: u32, depth: usize) -> Result<()> {
        let Some(set) = self.table.set(place) else {
            return Ok(());
        };
        if set.data_type != expr::VERDICT || !set.is(flag::MAP) {
            return Ok(());
        }
        if self
            .sets
            .get(&place)
            .is_some_and(|(seen, _)| *seen >= depth)
        {
            return Ok(());
        }
        self.meter.take(TOLD)?;
        let elements = left_in(self.staged, self.of, place, set);
        let mut chains = BTreeSet::new();
        for chain in elements.filter_map(|element| element.chain()) {
            if !chains.contains(&chain) {
                self.meter.take(TOLD)?;
                chains.insert(chain);
            }
        }
        for &chain in &chains {
            self.chain(chain, depth)?;
        }
        self.sets.insert(place, (depth, chains));
        Ok(())
    }

    /// The most rules that a packet goes through from the start of `base` on, as
    /// if every rule jumped, once the walk has seen all of them. An element of a
    /// set is one of many, so of those the longest way counts.
    fn steps(&self, base: &Chain) -> Result<u64> {
        let mut known = Steps::default();
        // Who jumps to a chain is less deep than that.
        for depth in (1..DEEPEST).rev() {
            for (&place, _) in self.chains.iter().filter(|(_, seen)| **seen == depth) {
                if let Some(chain) = self.table.chain(place) {
                    let steps = self.steps_of(chain, &mut known)?;
                    self.meter.take(TOLD)?;
                    known.chains.insert(place, steps);
                }
            }
        }
        self.steps_of(base, &mut known)
    }

    /// The same for a chain that leads only to those that are `known`.
    fn steps_of(&self, chain: &Chain, known: &mut Steps) -> Result<u64> {
        let mut steps = chain.rules.len() as u64;
        for used in chain.rules.iter().flat_map(|rule| &rule.uses) {
            let more = match used {
                Use::Chain(place) => known.chains.get(place).copied(),
                Use::Set(place) => match (known.sets.get(place), self.sets.get(place)) {
                    (Some(&longest), _) => Some(longest),
                    (None, Some((_, chains))) => {
                        let ways = chains.iter().filter_map(|chain| known.chains.get(chain));
                        let longest = ways.copied().max().unwrap_or(0);
                        self.meter.take(TOLD)?;
                        known.sets.insert(*place, longest);
                        Some(longest)
                    }
                    (None, None) => None,
                },
                Use::Object(_) => None,
            };
            steps = steps.saturating_add(more.unwrap_or(0));
        }
        Ok(steps)
    }
}

/// How many rules the longest way from a chain or a set on has.
#[derive(Default)]
struct Steps {
    chains: BTreeMap<u32, u64>,
    sets: BTreeMap<u32, u64>,
}

impl Batch<'_> {
    /// The ruleset with the legacy table that `make` gives, in the place of the
    /// one that there may be. `make` gets the serial of that, by which it stays
    /// where it is among the hooks, or a new one. Nobody hears of it, and the
    /// generation stays, as nothing of `nf_tables` changes.
    pub(crate) fn change_legacy(
        ruleset: &Ruleset,
        v6: bool,
        which: Which,
        host: &dyn Host,
        limits: Limits,
        make: impl FnOnce(&mut Batch, u64) -> Result<Box<legacy::Table>>,
    ) -> Result<Ruleset> {
        let mut batch = Batch::of_legacy(ruleset, host, limits);
        let serial = match ruleset.legacy.get(v6, which) {
            Some(old) => {
                batch.free(old.cost);
                old.serial
            }
            None => {
                batch.ruleset.hooked += 1;
                batch.ruleset.hooked
            }
        };
        let table = make(&mut batch, serial)?;
        batch.put_legacy(table);
        batch.end_legacy(ruleset, limits)
    }

    /// A batch that only changes legacy tables. It is on the heap, and neither
    /// this nor its end is ever inlined: nothing of them lies on the stack while
    /// a table is made, which goes deep.
    #[inline(never)]
    pub(crate) fn of_legacy<'a>(
        ruleset: &Ruleset,
        host: &'a dyn Host,
        limits: Limits,
    ) -> Box<Batch<'a>> {
        let asker = Asker {
            port: 0,
            pid: 0,
            name: [0; 16],
        };
        Box::new(Batch::new(ruleset, &asker, host, limits, false))
    }

    pub(crate) fn put_legacy(&mut self, table: Box<legacy::Table>) {
        self.ruleset.legacy.put(table);
    }

    /// The ruleset with the hooks of its new tables, in the place of `old`.
    #[inline(never)]
    pub(crate) fn end_legacy(
        mut self: Box<Self>,
        old: &Ruleset,
        limits: Limits,
    ) -> Result<Ruleset> {
        let meter = core::mem::replace(&mut self.meter, Meter::without_end());
        self.finish(&meter)?;
        let cost = self.ruleset.cost;
        let sets = self.host.ipsets();
        if sets.is_some_and(|sets| !sets.rules(old.cost, cost, limits.memory)) {
            return Err(Errno::ENOMEM.into());
        }
        self.ruleset.generation = old.generation;
        Ok(self.commit().0)
    }
}

impl Build<'_, '_> {
    /// Takes a set for a rule: an anonymous one belongs to the first.
    pub fn bind(&mut self, place: u32, set: &Set) -> Result<()> {
        if set.is(flag::ANONYMOUS) {
            if set.uses > 0 || self.sets.contains(&place) {
                return Err(Errno::EBUSY.into());
            }
            self.sets.push(place);
        }
        Ok(())
    }
}

impl Ruleset {
    /// The ruleset without the tables that belong to the socket with
    /// `port`, which is closed, and the messages that tell of it.
    pub fn without_owner(
        &self,
        port: u32,
        host: &dyn Host,
        listening: bool,
    ) -> (Ruleset, LinkedList<(Vec<u8>, bool)>) {
        let asker = Asker {
            port,
            pid: 0,
            name: [0; 16],
        };
        let limits = Limits::NONE;
        let mut batch = Batch::new(self, &asker, host, limits, listening);
        // The socket is closed, whatever the memory.
        batch.insists = true;
        for (place, table) in self.each_table() {
            if table.owner != Some(port) {
                continue;
            }
            if table.flags & table_flag::PERSIST == 0 {
                batch.delete_table(place);
            } else {
                let table = batch.table_mut(place);
                table.owner = None;
                table.flags &= !table_flag::OWNER;
            }
        }
        if let Some(sets) = host.ipsets() {
            sets.rules(self.cost, batch.ruleset.cost, limits.memory);
        }
        // No set loses elements that keeps others, and what packets run
        // through in the tables that stay is what it was.
        let _ = batch.finish(&Meter::without_end());
        let (ruleset, events, _) = batch.commit();
        (ruleset, events)
    }
}
