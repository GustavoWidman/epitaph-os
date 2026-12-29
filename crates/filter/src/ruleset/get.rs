//! Reading a ruleset: single things by name, and dumps of them all.

use alloc::{boxed::Box, collections::VecDeque, sync::Arc, vec::Vec};

use abi::Errno;
use net::netlink::{flags as nlm, Header, Message, Writer};

use super::{
    element,
    write::{self, attribute as a, kind, Where},
    Chain, Handle, Name, Places, Ruleset, Table, NAME,
};
use crate::{
    lock,
    set::{self, Element, Elements, Set, Shape},
    wire::{blame, Asker, Attrs, Generic, Put, Refused, Result},
};

/// The most that the elements of one message take, about.
const MOST_ELEMENTS: usize = 3000;

type Answer = crate::wire::Answer<Ruleset>;

/// How far a dump got: the handles of the table and of the thing in it that
/// come next, and how much of that thing it had. The ruleset is another one
/// after a batch, so that a dump which nobody reads holds no old one.
#[derive(Default)]
struct Place {
    table: u64,
    thing: u64,
    within: usize,
}

impl Place {
    /// Goes on through the tables of a family, or of all for zero. This ends
    /// before the first that `visit` is false for, and is true after the
    /// last.
    fn tables(
        &mut self,
        ruleset: &Ruleset,
        family: u8,
        mut visit: impl FnMut(&mut Place, &Table) -> bool,
    ) -> bool {
        for (_, table) in ruleset.tables.since(self.table) {
            if table.handle != self.table {
                *self = Place::at(table.handle);
            }
            let is_wanted = family == 0 || table.family == family;
            if is_wanted && !visit(self, table) {
                return false;
            }
            *self = Place::at(table.handle + 1);
        }
        true
    }

    fn at(table: u64) -> Place {
        Place {
            table,
            ..Place::default()
        }
    }

    /// Goes on through the things of a table in the same way. `visit` has how
    /// much of the thing there was before.
    fn things<T: Handle>(
        &mut self,
        things: &Places<T>,
        mut visit: impl FnMut(&T, &mut usize) -> bool,
    ) -> bool {
        let mut rest = things.since(self.thing);
        rest.all(|(_, thing)| self.thing(&**thing, &mut visit))
    }

    /// Goes on in one of them.
    fn thing<T: Handle>(
        &mut self,
        thing: &T,
        mut visit: impl FnMut(&T, &mut usize) -> bool,
    ) -> bool {
        let handle = thing.handle();
        if handle != self.thing {
            self.thing = handle;
            self.within = 0;
        }
        if !visit(thing, &mut self.within) {
            return false;
        }
        self.thing = handle + 1;
        self.within = 0;
        true
    }
}

/// Answers a message that asks for something of `ruleset`.
pub fn request(ruleset: &Ruleset, asker: &Asker, message: &Message) -> Result<Answer> {
    let (body, rest) = message.parse::<Generic>().map_err(|_| Errno::EINVAL)?;
    let get = Get {
        ruleset,
        attrs: Attrs::new(rest),
        family: body.family,
        dump: message.header.flags & nlm::DUMP == nlm::DUMP,
        header: Header {
            kind: 0,
            flags: 0,
            seq: message.header.seq,
            port: asker.port,
        },
    };
    let what = message.header.kind as u8;
    match what {
        kind::GET_GENERATION => Ok(Answer::Reply(generation(ruleset, asker, get.header.seq))),
        kind::GET_TABLE => get.tables(),
        kind::GET_CHAIN => get.chains(),
        kind::GET_RULE | kind::GET_RULE_RESET => get.rules(what == kind::GET_RULE_RESET),
        kind::GET_SET => get.sets(),
        kind::GET_ELEMENT | kind::GET_ELEMENT_RESET => {
            get.elements(what == kind::GET_ELEMENT_RESET)
        }
        kind::GET_OBJECT | kind::GET_OBJECT_RESET => get.objects(what == kind::GET_OBJECT_RESET),
        kind::GET_FLOWTABLE if get.dump => Ok(get.list(kind::NEW_FLOWTABLE, 0, |_, _, _| Ok(true))),
        kind::GET_FLOWTABLE => Err(Errno::ENOENT.into()),
        _ => Err(Errno::EINVAL.into()),
    }
}

/// The message that tells of a new generation.
pub(super) fn generation(ruleset: &Ruleset, asker: &Asker, seq: u32) -> Vec<u8> {
    let mut writer = Writer::new(usize::MAX);
    let header = Header {
        seq,
        port: asker.port,
        ..write::header(Header::default(), kind::NEW_GENERATION)
    };
    writer.message(header, &write::body(ruleset, 0), |out| {
        out.be32(1, ruleset.generation);
        out.be32(2, asker.pid);
        let name = asker.name.split(|&byte| byte == 0).next();
        out.string(3, name.unwrap_or_default());
    });
    writer.into_bytes()
}

struct Get<'a> {
    ruleset: &'a Ruleset,
    attrs: Attrs<'a>,
    /// Zero for all of them.
    family: u8,
    dump: bool,
    header: Header,
}

impl Get<'_> {
    /// A dump. If the ruleset changed since the last part, the messages say
    /// so, and so does the end, for programs to start over.
    fn list(
        &self,
        kind: u8,
        flags: u16,
        mut fill: impl FnMut(&Ruleset, &mut Writer, Header) -> core::result::Result<bool, Errno>
            + Send
            + 'static,
    ) -> Answer {
        let header = Header {
            flags: nlm::MULTI | flags,
            ..write::header(self.header, kind)
        };
        let mut last = None;
        let fill = move |ruleset: &Ruleset, writer: &mut Writer, header: Header| {
            let before = last.replace(ruleset.generation);
            if before.is_some_and(|before| before != ruleset.generation) {
                writer.mark(nlm::DUMP_INTR);
            }
            fill(ruleset, writer, header)
        };
        Answer::Dump(header, Box::new(fill))
    }

    fn one(&self, kind: u8, write: impl FnOnce(&mut Writer, Header)) -> Answer {
        let mut writer = Writer::new(usize::MAX);
        write(&mut writer, write::header(self.header, kind));
        Answer::Reply(writer.into_bytes())
    }

    /// The table that attribute `kind` names.
    fn table(&self, kind: u16) -> Result<Arc<Table>> {
        let name = self.attrs.string(kind, NAME)?.ok_or(Errno::EINVAL)?;
        let place = self.ruleset.find_table(self.family, name);
        match place.and_then(|place| self.ruleset.table(place)) {
            Some(table) => Ok(table.clone()),
            None => blame(Errno::ENOENT, self.attrs.get(kind)),
        }
    }

    /// The name in attribute `kind`, if there is one, for a dump of what
    /// has it.
    fn only(&self, kind: u16) -> Result<Option<Name>> {
        Ok(self.attrs.string(kind, NAME)?.map(Name::from))
    }

    fn tables(&self) -> Result<Answer> {
        if !self.dump {
            let table = self.table(a::table::NAME)?;
            let body = write::body(self.ruleset, table.family);
            return Ok(self.one(kind::NEW_TABLE, |writer, header| {
                write::table(writer, header, body, &table);
            }));
        }
        let (family, mut place) = (self.family, Place::default());
        let fill = move |ruleset: &Ruleset, writer: &mut Writer, header: Header| {
            Ok(place.tables(ruleset, family, |_, table| {
                let body = write::body(ruleset, table.family);
                write::table(writer, header, body, table)
            }))
        };
        Ok(self.list(kind::NEW_TABLE, 0, fill))
    }

    fn chains(&self) -> Result<Answer> {
        if !self.dump {
            let table = self.table(a::chain::TABLE)?;
            let chain = self.chain(&table, a::chain::NAME)?;
            let body = write::body(self.ruleset, table.family);
            return Ok(self.one(kind::NEW_CHAIN, |writer, header| {
                write::chain(writer, header, body, &table, &chain);
            }));
        }
        let (family, mut place) = (self.family, Place::default());
        let fill = move |ruleset: &Ruleset, writer: &mut Writer, header: Header| {
            Ok(place.tables(ruleset, family, |place, table| {
                let body = write::body(ruleset, table.family);
                place.things(&table.chains, |chain, _| {
                    write::chain(writer, header, body, table, chain)
                })
            }))
        };
        Ok(self.list(kind::NEW_CHAIN, 0, fill))
    }

    fn chain(&self, table: &Table, kind: u16) -> Result<Arc<Chain>> {
        let name = self.attrs.string(kind, NAME)?.ok_or(Errno::EINVAL)?;
        let place = table.chain_names.get(name);
        match place.and_then(|place| table.chain(place)) {
            Some(chain) => Ok(chain.clone()),
            None => blame(Errno::ENOENT, self.attrs.get(kind)),
        }
    }

    fn rules(&self, reset: bool) -> Result<Answer> {
        use a::rule::*;
        if !self.dump {
            let table = self.table(TABLE)?;
            let chain = self.chain(&table, CHAIN)?;
            let handle = self.attrs.be64(HANDLE)?.ok_or(Errno::EINVAL)?;
            let at = chain.rules.iter().position(|rule| rule.handle == handle);
            let Some(at) = at else {
                return blame(Errno::ENOENT, self.attrs.get(HANDLE));
            };
            let body = write::body(self.ruleset, table.family);
            return Ok(self.one(kind::NEW_RULE, |writer, header| {
                let place = Where {
                    table: &table,
                    chain: &chain,
                    after: at.checked_sub(1).map(|before| chain.rules[before].handle),
                    reset,
                };
                write::rule(writer, header, body, &place, &chain.rules[at]);
            }));
        }
        let (only_table, only_chain) = (self.only(TABLE)?, self.only(CHAIN)?);
        let (family, mut place) = (self.family, Place::default());
        let fill = move |ruleset: &Ruleset, writer: &mut Writer, header: Header| {
            Ok(place.tables(ruleset, family, |place, table| {
                if only_table.as_ref().is_some_and(|name| *name != table.name) {
                    return true;
                }
                let body = write::body(ruleset, table.family);
                let rules = |chain: &Chain, next: &mut usize| {
                    while let Some(rule) = chain.rules.get(*next) {
                        let place = Where {
                            table,
                            chain,
                            after: next.checked_sub(1).map(|before| chain.rules[before].handle),
                            reset,
                        };
                        if !write::rule(writer, header, body, &place, rule) {
                            return false;
                        }
                        *next += 1;
                    }
                    true
                };
                let Some(name) = &only_chain else {
                    return place.things(&table.chains, rules);
                };
                let chain = table.chain_names.get(name);
                let chain = chain.and_then(|at| table.chain(at));
                chain.is_none_or(|chain| place.thing(&**chain, rules))
            }))
        };
        Ok(self.list(kind::NEW_RULE, nlm::APPEND, fill))
    }

    fn sets(&self) -> Result<Answer> {
        use a::set::*;
        if !self.dump {
            let table = self.table(TABLE)?;
            let set = self.set(&table, NAME)?;
            let body = write::body(self.ruleset, table.family);
            return Ok(self.one(kind::NEW_SET, |writer, header| {
                write::set(writer, header, body, &table, &set, set.count());
            }));
        }
        let only = match self.attrs.has(TABLE) {
            true => Some(self.table(TABLE)?.handle),
            false => None,
        };
        let (family, mut place) = (self.family, Place::default());
        let fill = move |ruleset: &Ruleset, writer: &mut Writer, header: Header| {
            Ok(place.tables(ruleset, family, |place, table| {
                if only.is_some_and(|handle| handle != table.handle) {
                    return true;
                }
                let body = write::body(ruleset, table.family);
                place.things(&table.sets, |set, _| {
                    write::set(writer, header, body, table, set, set.count())
                })
            }))
        };
        Ok(self.list(kind::NEW_SET, 0, fill))
    }

    fn set(&self, table: &Table, kind: u16) -> Result<Arc<Set>> {
        let name = self.attrs.string(kind, NAME)?.ok_or(Errno::EINVAL)?;
        let place = table.set_names.get(name);
        match place.and_then(|place| table.set(place)) {
            Some(set) => Ok(set.clone()),
            None => blame(Errno::ENOENT, self.attrs.get(kind)),
        }
    }

    fn elements(&self, reset: bool) -> Result<Answer> {
        use a::elements::*;
        let table = self.table(TABLE)?;
        let set = self.set(&table, SET)?;
        let body = write::body(self.ruleset, table.family);
        if !self.dump {
            let wanted = self.attrs.nested(LIST).ok_or(Errno::EINVAL)?;
            let mut found = Vec::new();
            for (_, one) in wanted.iter() {
                let one = Attrs::new(one);
                let like = element::read_name(&set, &one)?;
                let one = find(&set, &like)
                    .ok_or_else(|| Refused::from(Errno::ENOENT).at(one.get(a::element::KEY)))?;
                found.push(one);
            }
            return Ok(self.one(kind::NEW_ELEMENT, |writer, header| {
                write::elements(writer, header, body, &table, &set, &found, reset);
            }));
        }
        let (table_handle, set_handle) = (table.handle, set.handle);
        let family = table.family;
        let (table_name, set_name) = (table.name.clone(), set.name.clone());
        let mut some = Gathered::default();
        let fill = move |ruleset: &Ruleset, writer: &mut Writer, header: Header| {
            let place = ruleset.find_table(family, &table_name);
            let table = place.and_then(|place| ruleset.table(place));
            let table = table.filter(|table| table.handle == table_handle);
            let table = table.ok_or(Errno::ENOENT)?;
            let place = table.set_names.get(&set_name);
            let set = place.and_then(|place| table.set(place));
            let set = set.filter(|set| set.handle == set_handle);
            let set = set.ok_or(Errno::ENOENT)?;
            let body = write::body(ruleset, family);
            while !some.is_over {
                some.gather(set);
                let list = &some.message;
                if !write::elements(writer, header, body, table, set, list, reset) {
                    return Ok(false);
                }
                // The last one is without elements.
                some.is_over = some.message.is_empty();
                some.message.clear();
            }
            Ok(true)
        };
        Ok(self.list(kind::NEW_ELEMENT, 0, fill))
    }

    fn objects(&self, reset: bool) -> Result<Answer> {
        use a::object::*;
        if !self.dump {
            let table = self.table(TABLE)?;
            let name = self.attrs.string(NAME, super::NAME)?.ok_or(Errno::EINVAL)?;
            let wanted = self.attrs.need32(KIND)?;
            let place = table.find_object(wanted, name);
            let Some(object) = place.and_then(|place| table.object(place)) else {
                return blame(Errno::ENOENT, self.attrs.get(NAME));
            };
            let body = write::body(self.ruleset, table.family);
            return Ok(self.one(kind::NEW_OBJECT, |writer, header| {
                write::object(writer, header, body, &table, object, reset);
            }));
        }
        let only_table = self.only(TABLE)?;
        let only_kind = self.attrs.be32(KIND)?.filter(|&kind| kind != 0);
        let (family, mut place) = (self.family, Place::default());
        let fill = move |ruleset: &Ruleset, writer: &mut Writer, header: Header| {
            Ok(place.tables(ruleset, family, |place, table| {
                if only_table.as_ref().is_some_and(|name| *name != table.name) {
                    return true;
                }
                let body = write::body(ruleset, table.family);
                place.things(&table.objects, |object, _| {
                    only_kind.is_some_and(|kind| kind != object.kind)
                        || write::object(writer, header, body, table, object, reset)
                })
            }))
        };
        Ok(self.list(kind::NEW_OBJECT, nlm::APPEND, fill))
    }
}

/// The elements of a set on their way into the messages of a dump.
#[derive(Default)]
struct Gathered {
    place: set::Place,
    /// Those that no message has yet.
    next: VecDeque<Arc<Element>>,
    /// Those of the next message.
    message: Vec<Arc<Element>>,
    is_over: bool,
}

impl Gathered {
    /// Fills the next message, unless it waits to be written.
    fn gather(&mut self, set: &Set) {
        if !self.message.is_empty() {
            return;
        }
        let now = lock::now();
        let size = |element: &Element| {
            let keys = 64 + element.key.len() * 2 + set.data_length;
            keys + element.userdata.len() + element.expressions.len() * 96
        };
        let mut room = MOST_ELEMENTS;
        loop {
            if self.next.is_empty() {
                self.next.extend(set.some(&mut self.place));
            }
            let Some(element) = self.next.front() else {
                return;
            };
            if !element.is_expired(now) {
                let size = size(element);
                if size > room && !self.message.is_empty() {
                    return;
                }
                room = room.saturating_sub(size);
                self.message.push(element.clone());
            }
            self.next.pop_front();
        }
    }
}

/// The element that a program asks for by a key of it.
fn find(set: &Set, like: &Element) -> Option<Arc<Element>> {
    let found = match &set.elements {
        Elements::Live(live) => live.find(like, lock::now())?,
        Elements::Fixed(fixed) if set.is(crate::set::flag::INTERVAL) && !like.is_catch_all() => {
            let shape = Shape {
                flags: set.flags,
                fields: set.fields.clone(),
            };
            fixed.around(&shape, like)?
        }
        Elements::Fixed(fixed) => fixed.find(like)?,
    };
    (!found.is_expired(lock::now())).then_some(found)
}
