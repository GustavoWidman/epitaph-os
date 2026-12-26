//! The ruleset in a [record](crate::record).
//!
//! Of each table come its chains, its sets, its objects, the elements and then
//! the rules, so that whatever a message names is there by then. Chains that are
//! part of a rule and sets without a name have the names that the kernel gave
//! them.

use alloc::{collections::BTreeMap, format, string::String, sync::Arc};
use core::{
    fmt::Display,
    sync::atomic::{AtomicU64, Ordering::Relaxed},
};

use abi::Errno;
use net::{
    hash::Secret,
    netlink::{AttributeWriter, Header, Message},
    pieces::Pieces,
};

use super::{
    batch::{object_name, read_base, read_set, userdata},
    table_flag,
    write::{self, attribute as a, kind, ITEM},
    Base, Batch, Chain, Limits, Object, Places, Rule, Ruleset, Table, NAME, SUBSYSTEM,
};
use crate::{
    context::{family, Host},
    data::{write_value, Value},
    expr::{self, need, Counter, Expression, Keeps},
    record::{attribute, because, text, Out},
    set::{flag, Element, Elements, Fixed, Set},
    wire::{Asker, Attrs, Generic, Put, Result},
};

/// What it takes to make each, over what the things in it count for. The rest is
/// what packets find those by.
const TABLE: usize = 1024;
const CHAIN: usize = 1024;
const SET: usize = 4096;
/// An element in one field of a set of boxes: the bits of two stretches, and
/// where they start.
const BOX: usize = 512;

type Recorded = crate::record::Result<()>;

/// The family of a table as `nft` calls it.
fn family_name(family: u8) -> &'static str {
    match family {
        family::INET => "inet",
        family::IPV4 => "ip",
        family::IPV6 => "ip6",
        family::ARP => "arp",
        family::BRIDGE => "bridge",
        family::NETDEV => "netdev",
        _ => "unknown",
    }
}

/// A table for a person.
fn table_name(family: u8, name: &[u8]) -> String {
    format!("table {} {}", family_name(family), text(name))
}

/// Why no record can have what needs connections that are looked after.
fn needs_connections(needs: u32) -> bool {
    needs & (need::TRACK | need::NAT) != 0
}

/// Fails, and says that it is because of `whose`, if a record can not say all of
/// `expressions`. Counts what it takes to make those anew if it can.
fn check<'a>(
    out: &mut Out,
    whose: &dyn Display,
    expressions: impl IntoIterator<Item = &'a Arc<dyn Expression>>,
) -> Recorded {
    for one in expressions {
        if needs_connections(one.needs()) {
            return because(format!(
                "{whose} needs tracked connections: {}",
                one.title()
            ));
        }
        if one.keeps() == Keeps::Unknown {
            return because(format!(
                "{whose} has what no record can say: {}",
                one.title()
            ));
        }
        if one.name() == "counter" {
            out.need += Counter::size();
        }
    }
    Ok(())
}

impl Ruleset {
    /// What it counts for, but for elements that come and go without a batch.
    pub(crate) fn cost(&self) -> usize {
        self.cost
    }

    /// What the elements that come and go without a batch count for.
    pub(crate) fn live(&self) -> usize {
        self.live.load(Relaxed)
    }

    pub(crate) fn record(&self, out: &mut Out) -> Recorded {
        let Ruleset {
            tables,
            names: _,
            last,
            hooked,
            generation,
            cost: _,
            live: _,
            hooks: _,
        } = self;
        out.message(SUBSYSTEM, kind::NEW_GENERATION, 0, |out| {
            out.be32(attribute::GENERATION, *generation);
            out.be64(attribute::LAST, *last);
            out.be64(attribute::SERIAL, *hooked);
        })?;
        tables.since(0).try_for_each(|(_, table)| table.record(out))
    }

    /// Visits whatever counts connections, in an order that is the same in the
    /// ruleset that a kernel makes of a record of this one.
    pub(crate) fn counting(
        &self,
        visit: &mut dyn FnMut(&Arc<dyn Expression>) -> Recorded,
    ) -> Recorded {
        let mut all = |expressions: &[Arc<dyn Expression>]| {
            let mut counting = expressions.iter().filter(|one| one.counts().is_some());
            counting.try_for_each(&mut *visit)
        };
        for (_, table) in self.tables.since(0) {
            for (_, object) in table.objects.since(0) {
                all(core::slice::from_ref(&object.state))?;
            }
            for (_, set) in table.sets.since(0) {
                let mut place = Default::default();
                while set.needs() & need::TRACK != 0 {
                    let some = set.some(&mut place);
                    if some.is_empty() {
                        break;
                    }
                    some.iter().try_for_each(|one| all(&one.expressions))?;
                }
            }
            for (_, chain) in table.chains.since(0) {
                let mut rules = chain.rules.iter();
                rules.try_for_each(|rule| all(&rule.expressions))?;
            }
        }
        Ok(())
    }
}

impl Table {
    fn record(&self, out: &mut Out) -> Recorded {
        // `describe_table` has the first five and the owner.
        let Table {
            family,
            name,
            handle: _,
            flags: _,
            userdata: _,
            owner: _,
            last,
            chains,
            chain_names: _,
            sets,
            set_names: _,
            objects,
            object_names: _,
        } = self;
        let of = table_name(*family, name);
        let header = Header::default();
        out.message(SUBSYSTEM, kind::NEW_TABLE, *family, |out| {
            write::describe_table(out, header, self);
            out.be64(attribute::LAST, *last);
        })?;
        out.need += TABLE;
        for (_, chain) in chains.since(0) {
            out.need += CHAIN + Counter::size();
            if chain
                .base
                .as_ref()
                .is_some_and(|base| base.kind == expr::Kind::Nat)
            {
                return because(format!(
                    "chain {} of {of} translates addresses",
                    text(&chain.name)
                ));
            }
            out.message(SUBSYSTEM, kind::NEW_CHAIN, *family, |out| {
                write::describe_chain(out, header, self, chain);
                if let Some(base) = &chain.base {
                    out.be64(attribute::SERIAL, base.serial);
                }
            })?;
        }
        for (_, set) in sets.since(0) {
            let whose = format!("set {} of {of}", text(&set.name));
            check(out, &whose, &*set.expressions)?;
            out.need += SET;
            if set.is(flag::INTERVAL) && set.fields.len() > 1 {
                out.need += set.len() * set.fields.len() * BOX;
            }
            if needs_connections(set.needs()) {
                return because(format!(
                    "{whose} has elements that need tracked connections"
                ));
            }
            out.message(SUBSYSTEM, kind::NEW_SET, *family, |out| {
                // Packets may change how many elements there are meanwhile.
                write::describe_set(out, header, self, set, None);
                match &set.elements {
                    Elements::Live(view) => {
                        let [first, second] = view.secret().0;
                        out.words64(attribute::SECRET, &[first, second]);
                    }
                    Elements::Fixed(fixed) => {
                        if let Some(open) = fixed.open() {
                            write_value(out, attribute::OPEN, open.as_slice());
                        }
                    }
                }
            })?;
        }
        for (_, object) in objects.since(0) {
            let whose = format!("object {} of {of}", text(&object.name));
            object.record(self, &whose, out)?;
        }
        for (_, set) in sets.since(0) {
            let whose = format!("an element of set {} of {of}", text(&set.name));
            let mut place = Default::default();
            loop {
                let some = set.some(&mut place);
                if some.is_empty() {
                    break;
                }
                for element in &some {
                    check(out, &whose, &element.expressions)?;
                }
                out.message(SUBSYSTEM, kind::NEW_ELEMENT, *family, |out| {
                    out.string(a::elements::TABLE, name);
                    out.string(a::elements::SET, &set.name);
                    out.nested(a::elements::LIST, |out| {
                        some.iter().for_each(|one| one.record(set, self, out));
                    });
                })?;
            }
        }
        for (_, chain) in chains.since(0) {
            for rule in chain.rules.iter() {
                let whose = format!(
                    "the rule with handle {} in chain {} of {of}",
                    rule.handle,
                    text(&chain.name)
                );
                check(out, &whose, &rule.expressions)?;
                out.message(SUBSYSTEM, kind::NEW_RULE, *family, |out| {
                    out.string(a::rule::TABLE, name);
                    out.string(a::rule::CHAIN, &chain.name);
                    rule.record(self, out);
                })?;
            }
        }
        Ok(())
    }
}

impl Object {
    fn record(&self, table: &Table, whose: &str, out: &mut Out) -> Recorded {
        let Object {
            name,
            kind,
            handle,
            state,
            userdata,
            uses: _,
        } = self;
        check(out, &whose, [state])?;
        out.message(SUBSYSTEM, kind::NEW_OBJECT, table.family, |out| {
            out.string(a::object::TABLE, &table.name);
            out.string(a::object::NAME, name);
            out.be32(a::object::KIND, *kind);
            out.be64(a::object::HANDLE, *handle);
            out.nested(a::object::DATA, |out| state.record(out, table));
            if let Keeps::Number(number) = state.keeps() {
                out.be64(attribute::NUMBER, number);
            }
            if !userdata.is_empty() {
                out.bytes(a::object::USERDATA, userdata);
            }
        })
    }
}

impl Element {
    fn record(&self, set: &Set, table: &Table, out: &mut AttributeWriter) {
        // What is in the set of the last ruleset is so in the first of the next
        // kernel.
        let Element {
            key,
            end,
            flags,
            data,
            object,
            userdata,
            expressions,
            timeout,
            expires,
            since: _,
            until: _,
        } = self;
        out.nested(ITEM, |out| {
            if !self.is_catch_all() {
                write_value(out, a::element::KEY, key.as_slice());
            }
            if let Some(end) = end {
                write_value(out, a::element::KEY_END, end.as_slice());
            }
            if let Some(data) = data {
                data.write(out, a::element::DATA, table);
            }
            if !expressions.is_empty() {
                out.nested(a::element::EXPRESSIONS, |out| {
                    for one in expressions {
                        expr::record(&**one, out, table);
                    }
                });
            }
            if let Some(object) = object.and_then(|place| table.object(place)) {
                out.string(a::element::OBJECT, &object.name);
            }
            if *flags != 0 {
                out.be32(a::element::FLAGS, *flags);
            }
            // Programs only have whole milliseconds of it.
            let timeout = timeout.load(Relaxed) / 1_000_000;
            if timeout != set.timeout && !self.is_end() {
                out.be64(a::element::TIMEOUT, timeout);
            }
            let expires = expires.load(Relaxed);
            if expires != 0 {
                out.be64(attribute::EXPIRES, expires);
            }
            if !userdata.is_empty() {
                out.bytes(a::element::USERDATA, userdata);
            }
        });
    }
}

impl Rule {
    fn record(&self, table: &Table, out: &mut AttributeWriter) {
        let Rule {
            handle,
            expressions,
            userdata,
            compat,
            uses: _,
            cost: _,
        } = self;
        out.be64(a::rule::HANDLE, *handle);
        if let Some((protocol, is_inverted)) = compat {
            out.nested(a::rule::COMPAT, |out| {
                out.be32(a::rule::COMPAT_PROTOCOL, (*protocol).into());
                let flags = if *is_inverted {
                    a::rule::COMPAT_INVERTED
                } else {
                    0
                };
                out.be32(a::rule::COMPAT_FLAGS, flags);
            });
        }
        out.nested(a::rule::EXPRESSIONS, |out| {
            for one in expressions {
                expr::record(&**one, out, table);
            }
        });
        if !userdata.is_empty() {
            out.bytes(a::rule::USERDATA, userdata);
        }
    }
}

/// What a message is about, for a person.
pub(crate) fn name(message: &Message) -> String {
    let Ok((body, rest)) = message.parse::<Generic>() else {
        return "something".into();
    };
    let attrs = Attrs::new(rest);
    let string = |kind| attrs.string(kind, NAME).ok().flatten().unwrap_or_default();
    // The first attribute names the table, whatever the message is about.
    let table = table_name(body.family, string(a::table::NAME));
    let named = |what: &str, kind| format!("{what} {} of {table}", text(string(kind)));
    match message.header.kind as u8 {
        kind::NEW_TABLE => table,
        kind::NEW_CHAIN => named("chain", a::chain::NAME),
        kind::NEW_SET => named("set", a::set::NAME),
        kind::NEW_OBJECT => named("object", a::object::NAME),
        kind::NEW_ELEMENT => named("an element of set", a::elements::SET),
        kind::NEW_RULE => {
            let handle = attrs.be64(a::rule::HANDLE).ok().flatten().unwrap_or(0);
            let chain = named("chain", a::rule::CHAIN);
            format!("the rule with handle {handle} in {chain}")
        }
        _ => "the ruleset".into(),
    }
}

/// Makes a ruleset of the messages of a record.
pub(crate) struct Reader<'a> {
    batch: Batch<'a>,
    generation: Option<u32>,
    last: u64,
    hooked: u64,
    /// The last handles of the tables.
    lasts: BTreeMap<u32, u64>,
}

/// The handle in attribute `kind`, which nothing in `things` has.
fn read_handle<T: super::Handle>(attrs: &Attrs, kind: u16, things: &Places<T>) -> Result<u64> {
    match attrs.be64(kind)?.ok_or(Errno::EINVAL)? {
        handle if things.order.contains_key(&handle) => Err(Errno::EEXIST.into()),
        handle => Ok(handle),
    }
}

/// The name in attribute `kind`.
fn read_name<'m>(attrs: &Attrs<'m>, kind: u16) -> Result<&'m [u8]> {
    Ok(attrs.string(kind, NAME)?.ok_or(Errno::EINVAL)?)
}

impl<'a> Reader<'a> {
    pub fn new(host: &'a dyn Host, limits: Limits) -> Reader<'a> {
        let nobody = Asker {
            port: 0,
            pid: 0,
            name: [0; 16],
        };
        let mut batch = Batch::new(&Ruleset::default(), &nobody, host, limits, false);
        batch.limits.memory = usize::MAX;
        Reader {
            batch,
            generation: None,
            last: 0,
            hooked: 0,
            lasts: BTreeMap::new(),
        }
    }

    pub fn take(&mut self, message: &Message) -> core::result::Result<(), Errno> {
        let (body, rest) = message.parse::<Generic>().map_err(|_| Errno::EINVAL)?;
        let attrs = &Attrs::new(rest);
        let family = body.family;
        let taken = match message.header.kind as u8 {
            kind::NEW_GENERATION => self.ruleset(attrs),
            kind::NEW_TABLE => self.table(family, attrs),
            kind::NEW_CHAIN => self.chain(family, attrs),
            kind::NEW_SET => self.set(family, attrs),
            kind::NEW_OBJECT => self.object(family, attrs),
            kind::NEW_ELEMENT => self.elements(family, attrs),
            kind::NEW_RULE => self.rule(family, attrs),
            _ => Err(Errno::EINVAL.into()),
        };
        taken.map_err(|refused| refused.errno)
    }

    /// The ruleset, once all messages were taken.
    pub fn end(mut self) -> crate::record::Result<Ruleset> {
        let Some(generation) = self.generation else {
            return because("there is no ruleset".into());
        };
        for (&place, &last) in &self.lasts {
            self.batch.table_mut(place).last = last;
            self.batch.touched.insert(place);
        }
        let whole = self.batch.check().and_then(|()| self.batch.seal());
        whole.map_err(|refused| refused.errno)?;
        let (ruleset, ..) = self.batch.commit();
        Ok(Ruleset {
            generation,
            last: self.last,
            hooked: self.hooked,
            ..ruleset
        })
    }

    /// The place of the table that a message names.
    fn of(&self, family: u8, attrs: &Attrs, kind: u16) -> Result<u32> {
        let place = self
            .batch
            .ruleset
            .find_table(family, read_name(attrs, kind)?);
        Ok(place.ok_or(Errno::ENOENT)?)
    }

    fn ruleset(&mut self, attrs: &Attrs) -> Result<()> {
        self.generation = Some(attrs.need32(attribute::GENERATION)?);
        self.last = attrs.be64(attribute::LAST)?.ok_or(Errno::EINVAL)?;
        self.hooked = attrs.be64(attribute::SERIAL)?.ok_or(Errno::EINVAL)?;
        Ok(())
    }

    fn table(&mut self, family: u8, attrs: &Attrs) -> Result<()> {
        use a::table::*;
        let name = read_name(attrs, NAME)?;
        let ruleset = &mut self.batch.ruleset;
        if ruleset.find_table(family, name).is_some() {
            return Err(Errno::EEXIST.into());
        }
        let owner = attrs.be32(OWNER)?;
        let flags = attrs.need32(FLAGS)?;
        if owner.is_some() != (flags & table_flag::OWNER != 0) {
            return Err(Errno::EINVAL.into());
        }
        let table = Table {
            family,
            name: name.into(),
            handle: read_handle(attrs, HANDLE, &ruleset.tables)?,
            flags,
            userdata: userdata(attrs, USERDATA)?,
            owner,
            last: 0,
            chains: Places::default(),
            chain_names: BTreeMap::new(),
            sets: Places::default(),
            set_names: BTreeMap::new(),
            objects: Places::default(),
            object_names: BTreeMap::new(),
        };
        let key = (family, table.name.clone());
        let place = ruleset.tables.add(Arc::new(table));
        ruleset.names.insert(key, place);
        let last = attrs.be64(attribute::LAST)?.ok_or(Errno::EINVAL)?;
        self.lasts.insert(place, last);
        self.batch.charge(512)
    }

    fn chain(&mut self, family: u8, attrs: &Attrs) -> Result<()> {
        use a::chain::*;
        let place = self.of(family, attrs, TABLE)?;
        let base = match attrs.nested(HOOK) {
            None => None,
            Some(hook) => Some(Base {
                accepts: attrs.need32(POLICY)? != 0,
                counter: match attrs.nested(COUNTERS) {
                    Some(counters) => Some(Arc::new(Counter::parse(&counters)?)),
                    None => None,
                },
                serial: attrs.be64(attribute::SERIAL)?.ok_or(Errno::EINVAL)?,
                // One device is in the list as well.
                ..read_base(family, attrs, &hook, None)?
            }),
        };
        self.batch.charge(512)?;
        let table = self.batch.table_mut(place);
        let chain = Chain {
            name: read_name(attrs, NAME)?.into(),
            handle: read_handle(attrs, HANDLE, &table.chains)?,
            base,
            rules: Pieces::new(),
            userdata: userdata(attrs, USERDATA)?,
            bound: attrs.be32(FLAGS)?.unwrap_or(0) & IS_BOUND != 0,
            jumps: 0,
            code: Arc::default(),
            stale: true,
        };
        let name = chain.name.clone();
        let place = table.chains.add(Arc::new(chain));
        match table.chain_names.insert(name, place) {
            None => Ok(()),
            Some(_) => Err(Errno::EEXIST.into()),
        }
    }

    fn set(&mut self, family: u8, attrs: &Attrs) -> Result<()> {
        use a::set::*;
        let place = self.of(family, attrs, TABLE)?;
        let secret = match attrs.words64(attribute::SECRET)? {
            Some(words) => Secret(words),
            None => self.batch.secret,
        };
        let mut set = read_set(attrs, secret, &self.batch.ruleset.live)?;
        if let Elements::Fixed(fixed) = &mut set.elements {
            let open = attrs.nested(attribute::OPEN);
            let open = open.and_then(|open| Value::new(open.get(crate::data::DATA_VALUE)?));
            *fixed = Arc::new(Fixed::recorded(open));
            set.stale = true;
        }
        self.batch.charge(1024)?;
        let table = self.batch.table_mut(place);
        set.name = read_name(attrs, NAME)?.into();
        set.handle = read_handle(attrs, HANDLE, &table.sets)?;
        let name = set.name.clone();
        let place = table.sets.add(Arc::new(set));
        match table.set_names.insert(name, place) {
            None => Ok(()),
            Some(_) => Err(Errno::EEXIST.into()),
        }
    }

    fn object(&mut self, family: u8, attrs: &Attrs) -> Result<()> {
        use a::object::*;
        let place = self.of(family, attrs, TABLE)?;
        let kind = attrs.need32(KIND)?;
        let data = attrs.nested(DATA).ok_or(Errno::EINVAL)?;
        let expression = object_name(kind).ok_or(Errno::ENOENT)?;
        let mut state = expr::state::parse(expression, &data)?;
        if let Some(number) = attrs.be64(attribute::NUMBER)? {
            let state = Arc::get_mut(&mut state);
            state.ok_or(Errno::EINVAL)?.resume(number);
        }
        self.batch.charge(512)?;
        let table = self.batch.table_mut(place);
        let object = Object {
            name: read_name(attrs, NAME)?.into(),
            kind,
            handle: read_handle(attrs, HANDLE, &table.objects)?,
            state,
            userdata: userdata(attrs, USERDATA)?,
            uses: 0,
        };
        let key = (kind, object.name.clone());
        let place = table.objects.add(Arc::new(object));
        match table.object_names.insert(key, place) {
            None => Ok(()),
            Some(_) => Err(Errno::EEXIST.into()),
        }
    }

    fn elements(&mut self, family: u8, attrs: &Attrs) -> Result<()> {
        use a::elements::*;
        let table = self.of(family, attrs, TABLE)?;
        let place = self.batch.find_set(table, attrs.string(SET, NAME)?, None)?;
        for (_, one) in attrs.nested(LIST).ok_or(Errno::EINVAL)?.iter() {
            let one = Attrs::new(one);
            let mut element = self.batch.read_element(table, place, &one, false)?;
            let expires = one.be64(attribute::EXPIRES)?.unwrap_or(0);
            element.expires = AtomicU64::new(expires);
            if let Some(list) = one.nested(a::element::EXPRESSIONS) {
                expr::resume(&mut element.expressions, &list)?;
            }
            let element = Arc::new(element);
            if let Elements::Live(view) = &self.batch.set(table, place)?.elements {
                view.put(element)?;
                continue;
            }
            self.batch.hold(table, &element)?;
            let set = self.batch.table_mut(table).sets.get_mut(place);
            if let Elements::Fixed(fixed) = &mut set.ok_or(Errno::ENOENT)?.elements {
                Arc::make_mut(fixed).put(element)?;
            }
        }
        Ok(())
    }

    fn rule(&mut self, family: u8, attrs: &Attrs) -> Result<()> {
        use a::rule::*;
        let place = self.of(family, attrs, TABLE)?;
        let table = self.batch.table(place);
        let chain = table.chain_names.get(read_name(attrs, CHAIN)?);
        let chain = *chain.ok_or(Errno::ENOENT)?;
        let handle = attrs.be64(HANDLE)?.ok_or(Errno::EINVAL)?;
        let mut rule = self.batch.build_rule(place, family, chain, attrs)?;
        rule.handle = handle;
        if let Some(list) = attrs.nested(EXPRESSIONS) {
            expr::resume(&mut rule.expressions, &list)?;
        }
        let chains = &mut self.batch.table_mut(place).chains;
        let chain = chains.get_mut(chain).ok_or(Errno::ENOENT)?;
        chain.rules.push(Arc::new(rule));
        Ok(())
    }
}
