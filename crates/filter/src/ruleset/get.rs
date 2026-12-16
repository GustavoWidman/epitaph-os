//! Reading a ruleset: single things by name, and dumps of them all.

use alloc::{boxed::Box, sync::Arc, vec, vec::Vec};

use abi::Errno;
use net::netlink::{flags as nlm, Header, Message, Writer};

use super::{
    element,
    write::{self, attribute as a, kind, Where},
    Chain, Ruleset, Table, NAME,
};
use crate::{
    lock,
    set::{Element, Elements, Set, Shape},
    wire::{blame, Answer, Asker, Attrs, Generic, Item, Put, Refused, Result},
};

/// The most that the elements of one message take, about.
const MOST_ELEMENTS: usize = 3000;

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
        kind::GET_GENERATION => {
            let body = Generic {
                family: 0,
                ..write::body(ruleset, 0)
            };
            let mut writer = Writer::new(usize::MAX);
            let header = write::header(get.header, kind::NEW_GENERATION);
            writer.message(header, &body, |out| {
                out.be32(1, ruleset.generation);
                out.be32(2, asker.pid);
                let name = asker.name.split(|&byte| byte == 0).next();
                out.string(3, name.unwrap_or_default());
            });
            Ok(Answer::Reply(writer.into_bytes()))
        }
        kind::GET_TABLE => get.tables(),
        kind::GET_CHAIN => get.chains(),
        kind::GET_RULE | kind::GET_RULE_RESET => get.rules(what == kind::GET_RULE_RESET),
        kind::GET_SET => get.sets(),
        kind::GET_ELEMENT | kind::GET_ELEMENT_RESET => {
            get.elements(what == kind::GET_ELEMENT_RESET)
        }
        kind::GET_OBJECT | kind::GET_OBJECT_RESET => get.objects(what == kind::GET_OBJECT_RESET),
        kind::GET_FLOWTABLE if get.dump => Ok(get.list(kind::NEW_FLOWTABLE, 0, Vec::new())),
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
    fn list(&self, kind: u8, flags: u16, items: Vec<Item>) -> Answer {
        let header = Header {
            flags: nlm::MULTI | flags,
            ..write::header(self.header, kind)
        };
        Answer::Dump(header, items)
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

    fn all_tables(&self) -> impl Iterator<Item = Arc<Table>> {
        let all = self.ruleset.tables(self.family);
        all.into_iter().map(|(_, table)| table)
    }

    fn tables(&self) -> Result<Answer> {
        if !self.dump {
            let table = self.table(a::table::NAME)?;
            let body = write::body(self.ruleset, table.family);
            return Ok(self.one(kind::NEW_TABLE, |writer, header| {
                write::table(writer, header, body, &table);
            }));
        }
        let items = self.all_tables().map(|table| {
            let body = write::body(self.ruleset, table.family);
            Box::new(move |writer: &mut Writer, header: Header| {
                write::table(writer, header, body, &table)
            }) as Item
        });
        Ok(self.list(kind::NEW_TABLE, 0, items.collect()))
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
        let mut items = Vec::new();
        for table in self.all_tables() {
            let body = write::body(self.ruleset, table.family);
            for (_, chain) in table.chains() {
                let table = table.clone();
                items.push(Box::new(move |writer: &mut Writer, header: Header| {
                    write::chain(writer, header, body, &table, &chain)
                }) as Item);
            }
        }
        Ok(self.list(kind::NEW_CHAIN, 0, items))
    }

    fn chain(&self, table: &Table, kind: u16) -> Result<Arc<Chain>> {
        let name = self.attrs.string(kind, NAME)?.ok_or(Errno::EINVAL)?;
        let place = table.chain_names.get(name);
        match place.and_then(|&place| table.chain(place)) {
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
        let only_table = self.attrs.string(TABLE, NAME)?;
        let only_chain = self.attrs.string(CHAIN, NAME)?;
        let mut items = Vec::new();
        for table in self.all_tables() {
            if only_table.is_some_and(|name| *name != *table.name) {
                continue;
            }
            let body = write::body(self.ruleset, table.family);
            for (_, chain) in table.chains() {
                if only_chain.is_some_and(|name| *name != *chain.name) {
                    continue;
                }
                for at in 0..chain.rules.len() {
                    let (table, chain) = (table.clone(), chain.clone());
                    items.push(Box::new(move |writer: &mut Writer, header: Header| {
                        let place = Where {
                            table: &table,
                            chain: &chain,
                            after: at.checked_sub(1).map(|before| chain.rules[before].handle),
                            reset,
                        };
                        write::rule(writer, header, body, &place, &chain.rules[at])
                    }) as Item);
                }
            }
        }
        Ok(self.list(kind::NEW_RULE, nlm::APPEND, items))
    }

    fn sets(&self) -> Result<Answer> {
        use a::set::*;
        if !self.dump {
            let table = self.table(TABLE)?;
            let set = self.set(&table, NAME)?;
            let body = write::body(self.ruleset, table.family);
            return Ok(self.one(kind::NEW_SET, |writer, header| {
                write::set(writer, header, body, &table, &set);
            }));
        }
        let only = match self.attrs.has(TABLE) {
            true => Some(self.table(TABLE)?.handle),
            false => None,
        };
        let mut items = Vec::new();
        for table in self.all_tables() {
            if only.is_some_and(|handle| handle != table.handle) {
                continue;
            }
            let body = write::body(self.ruleset, table.family);
            for (_, set) in table.sets() {
                let table = table.clone();
                items.push(Box::new(move |writer: &mut Writer, header: Header| {
                    write::set(writer, header, body, &table, &set)
                }) as Item);
            }
        }
        Ok(self.list(kind::NEW_SET, 0, items))
    }

    fn set(&self, table: &Table, kind: u16) -> Result<Arc<Set>> {
        let name = self.attrs.string(kind, NAME)?.ok_or(Errno::EINVAL)?;
        let place = table.set_names.get(name);
        match place.and_then(|&place| table.set(place)) {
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
        let now = lock::now();
        let all = set.list();
        let size = |element: &Element| {
            let keys = 64 + element.key.len() * 2 + set.data_length;
            keys + element.userdata.len() + element.expressions.len() * 96
        };
        // The last one is without elements.
        let mut parts = vec![Vec::new()];
        let mut room = MOST_ELEMENTS;
        for element in all.into_iter().filter(|element| !element.is_expired(now)) {
            let size = size(&element);
            if size > room && parts.last().is_some_and(|part| !part.is_empty()) {
                parts.push(Vec::new());
                room = MOST_ELEMENTS;
            }
            room = room.saturating_sub(size);
            if let Some(part) = parts.last_mut() {
                part.push(element);
            }
        }
        if parts.last().is_some_and(|part| !part.is_empty()) {
            parts.push(Vec::new());
        }
        let items = parts.into_iter().map(|part| {
            let (table, set) = (table.clone(), set.clone());
            Box::new(move |writer: &mut Writer, header: Header| {
                write::elements(writer, header, body, &table, &set, &part, reset)
            }) as Item
        });
        Ok(self.list(kind::NEW_ELEMENT, 0, items.collect()))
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
        let only_table = self.attrs.string(TABLE, super::NAME)?;
        let only_kind = self.attrs.be32(KIND)?.filter(|&kind| kind != 0);
        let mut items = Vec::new();
        for table in self.all_tables() {
            if only_table.is_some_and(|name| *name != *table.name) {
                continue;
            }
            let body = write::body(self.ruleset, table.family);
            for (_, object) in table.objects() {
                if only_kind.is_some_and(|kind| kind != object.kind) {
                    continue;
                }
                let table = table.clone();
                items.push(Box::new(move |writer: &mut Writer, header: Header| {
                    write::object(writer, header, body, &table, &object, reset)
                }) as Item);
            }
        }
        Ok(self.list(kind::NEW_OBJECT, nlm::APPEND, items))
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
