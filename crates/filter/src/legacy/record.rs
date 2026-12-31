//! The tables in a [record](crate::record): the entries of each as a program
//! would send them, but with their counters, and then what matches keep.
//!
//! The messages come behind all others and are pieces of their own, so that a
//! kernel without legacy tables knows that it lacks something.

use alloc::{boxed::Box, format, string::String, vec::Vec};

use abi::Errno;
use net::netlink::Message;

use super::{
    blob::{self, array, Layout, Request, COUNTERS},
    Action, Table, Which, HOOKS,
};
use crate::{
    context::{family, Host},
    expr::{Expression, Keeps},
    record::{because, text, Out},
    ruleset::{Batch, Limits, Ruleset},
    wire::{Attrs, Generic, Put, Result},
};

/// Of the messages about these tables, a number that no part of netfilter has.
pub(crate) const SUBSYSTEM: u8 = 0xfe;

/// The messages.
const TABLE: u8 = 1;
/// More of the entries of the table before.
const ENTRIES: u8 = 2;
/// What a match of it keeps.
const NUMBER: u8 = 3;

/// The attributes of a table.
const NAME: u16 = 1;
const SERIAL: u16 = 2;
const COUNT: u16 = 3;
const SIZE: u16 = 4;
/// Where the chain and the policy of each hook are.
const PLACES: u16 = 5;
/// The one of entries.
const BYTES: u16 = 1;
/// The attributes of a number: the entry, the match in it and the number.
const ENTRY: u16 = 1;
const MATCH: u16 = 2;
const VALUE: u16 = 3;

/// How many bytes of entries a message has at most.
const PIECE: usize = 32 << 10;

/// What a table is called for a person.
fn title(family: u8, name: &[u8]) -> String {
    let of = match family {
        family::IPV6 => "ip6tables",
        _ => "iptables",
    };
    format!("the legacy table {} of {of}", text(name))
}

/// What a message is about.
pub(crate) fn name(message: &Message) -> String {
    match message.parse::<Generic>() {
        Ok((body, rest)) => match Attrs::new(rest).get(NAME) {
            Some(name) if message.header.kind as u8 == TABLE => title(body.family, name),
            _ => "an entry of a legacy table".into(),
        },
        Err(_) => "a legacy table".into(),
    }
}

impl Table {
    pub(crate) fn record(&self, out: &mut Out) -> crate::record::Result<()> {
        let of = self.layout.family;
        let name = self.which.name().as_bytes();
        out.message(SUBSYSTEM, TABLE, of, |out| {
            out.bytes(NAME, name);
            out.be64(SERIAL, self.serial);
            out.be32(COUNT, self.count() as u32);
            out.be32(SIZE, self.size() as u32);
            let mut places = [0; HOOKS * 2 * 4];
            let all = self.starts.iter().chain(&self.policies);
            for (bytes, place) in places.as_chunks_mut().0.iter_mut().zip(all) {
                *bytes = place.to_be_bytes();
            }
            out.bytes(PLACES, &places);
        })?;
        let blob = self.blob().map_err(|refused| refused.errno)?;
        for bytes in blob.chunks(PIECE) {
            out.message(SUBSYSTEM, ENTRIES, of, |out| out.bytes(BYTES, bytes))?;
        }
        for (number, entry) in self.entries.iter().enumerate() {
            for (at, one) in entry.matches.iter().enumerate() {
                match one.keeps() {
                    Keeps::Nothing | Keeps::Connections => {}
                    Keeps::Number(value) => out.message(SUBSYSTEM, NUMBER, of, |out| {
                        out.be32(ENTRY, number as u32);
                        out.be32(MATCH, at as u32);
                        out.be64(VALUE, value);
                    })?,
                    Keeps::Unknown => return self.refuse(&**one),
                }
            }
            if let Action::Target(target) = &entry.action {
                if target.keeps() != Keeps::Nothing {
                    return self.refuse(&**target);
                }
            }
        }
        Ok(())
    }

    fn refuse(&self, one: &dyn Expression) -> crate::record::Result<()> {
        let whose = title(self.layout.family, self.which.name().as_bytes());
        let title = one.title();
        because(format!("{whose} has what no record can say: {title}"))
    }
}

/// A table of which all messages were taken, or will be.
struct Left {
    v6: bool,
    serial: u64,
    request: Request,
    entries: Vec<u8>,
    numbers: Vec<(u32, u32, u64)>,
}

/// Takes the messages about tables.
#[derive(Default)]
pub(crate) struct Reader(Vec<Left>);

impl Reader {
    pub fn take(&mut self, message: &Message) -> core::result::Result<(), Errno> {
        let (body, rest) = message.parse::<Generic>().map_err(|_| Errno::EINVAL)?;
        let attrs = &Attrs::new(rest);
        let taken = match message.header.kind as u8 {
            TABLE => self.table(body.family, attrs),
            ENTRIES => self.entries(attrs),
            NUMBER => self.number(attrs),
            _ => Err(Errno::EINVAL.into()),
        };
        taken.map_err(|refused| refused.errno)
    }

    fn table(&mut self, of: u8, attrs: &Attrs) -> Result<()> {
        let v6 = match of {
            family::IPV4 => false,
            family::IPV6 => true,
            _ => return Err(Errno::EINVAL.into()),
        };
        let which = Which::named(attrs.get(NAME).ok_or(Errno::EINVAL)?)?;
        let is_there = |left: &Left| left.v6 == v6 && left.request.which == which;
        if self.0.iter().any(is_there) {
            return Err(Errno::EEXIST.into());
        }
        let places = attrs.get(PLACES).ok_or(Errno::EINVAL)?;
        if places.len() != HOOKS * 2 * 4 {
            return Err(Errno::EINVAL.into());
        }
        let of_hooks = |from: usize| {
            core::array::from_fn(|hook| u32::from_be_bytes(array(places, (from + hook) * 4)))
        };
        let size = attrs.need32(SIZE)?;
        let request = Request::again(
            which,
            attrs.need32(COUNT)?,
            size,
            of_hooks(0),
            of_hooks(HOOKS),
        );
        self.0.push(Left {
            v6,
            serial: attrs.be64(SERIAL)?.ok_or(Errno::EINVAL)?,
            request,
            entries: asked::room(size as usize)?,
            numbers: Vec::new(),
        });
        Ok(())
    }

    fn entries(&mut self, attrs: &Attrs) -> Result<()> {
        let left = self.0.last_mut().ok_or(Errno::EINVAL)?;
        let bytes = attrs.get(BYTES).ok_or(Errno::EINVAL)?;
        if left.entries.len() + bytes.len() > left.request.size as usize {
            return Err(Errno::EINVAL.into());
        }
        left.entries.extend(bytes);
        Ok(())
    }

    fn number(&mut self, attrs: &Attrs) -> Result<()> {
        let left = self.0.last_mut().ok_or(Errno::EINVAL)?;
        let value = attrs.be64(VALUE)?.ok_or(Errno::EINVAL)?;
        let number = (attrs.need32(ENTRY)?, attrs.need32(MATCH)?, value);
        Ok(asked::push(&mut left.numbers, number)?)
    }

    /// The ruleset with all of the tables, which have the serials that they had.
    pub fn end(&self, ruleset: Ruleset, host: &dyn Host) -> crate::record::Result<Ruleset> {
        if self.0.is_empty() {
            return Ok(ruleset);
        }
        let mut batch = Batch::of_legacy(&ruleset, host, Limits::NONE);
        for left in &self.0 {
            match left.make(&mut batch).map_err(|refused| refused.errno) {
                Ok(table) => batch.put_legacy(table),
                Err(errno @ (Errno::ENOMEM | Errno::EINTR)) => return Err(errno.into()),
                Err(errno) => return because(left.refuse(errno)),
            }
        }
        let whole = batch.end_legacy(&ruleset, Limits::NONE);
        whole.map_err(|refused| refused.errno.into())
    }
}

impl Left {
    fn refuse(&self, errno: Errno) -> String {
        let name = self.request.which.name().as_bytes();
        let whose = title(Layout::of(self.v6).family, name);
        format!("{whose} cannot be made: {errno:?}")
    }

    fn make(&self, batch: &mut Batch) -> Result<Box<Table>> {
        let layout = Layout::of(self.v6);
        let entries = asked::list(self.entries.len(), self.entries.iter().copied())?;
        let mut table = blob::read(layout, &self.request, entries, batch, self.serial)?;
        let from = layout.counters;
        for (entry, &place) in table.entries.iter().zip(&table.places) {
            let both: [u8; COUNTERS] = array(&self.entries, place as usize + from);
            entry.count(&both);
        }
        for &(entry, at, number) in &self.numbers {
            let entry = table.entries.get_mut(entry as usize);
            let one = entry.and_then(|entry| entry.matches.get_mut(at as usize));
            let one = one.and_then(alloc::sync::Arc::get_mut);
            one.ok_or(Errno::EINVAL)?.resume(number);
        }
        Ok(table)
    }
}
