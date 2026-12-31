//! The filter of a network namespace in a record, with which the next kernel
//! goes on: the sets of ipset, the lists of the match `recent`, the ruleset and
//! the tables of `iptables-legacy`.
//! Its connections have [another form](crate::conntrack::record).
//!
//! The record is made of messages. Those about the ruleset are the ones of a
//! dump, with attributes of their own for what no program sees, such as the last
//! handle, the exact time that an element goes and how full a limit is. The
//! others look like them. [`read`] is the only one who knows any of that: a
//! program that sends such an attribute gets what it gets for every one that
//! nobody knows, and no dump has one.
//!
//! Times are those since the machine started, in nanoseconds, which the next
//! kernel counts on from: what runs out while the machine stands still is over
//! when somebody looks, as if it had not stood still.
//!
//! What there is no form for is refused by name, never left out. As a kernel
//! can not refuse any more once it has the machine, the one before makes sure
//! with [`check`] that what it wrote says everything: it reads that into a filter
//! with nothing in it and writes the result down again.
//!
//! # Limits
//!
//! The kernel before had what its record says, and there is no way back for a
//! kernel that cannot make it. So the [limit](Limits) of memory, which may be
//! lower than it was, does not count for a record. The other bounds do, and none
//! of them may get lower: `MOST_DATA`, `MOST_EXPRESSIONS`, `DEEPEST`, `MOST_TIMES`
//! and those named `MOST` of rules, `dynset`, extensions and `recent`. If one has to, or if [`read`] is to refuse
//! anything else that it took, the section of the record gets another version,
//! by which the kernel before knows and says no itself.

use alloc::{format, string::String, vec::Vec};
use core::net::IpAddr;

use abi::Errno;
use net::{
    ip::Datagram,
    netlink::{messages, AttributeWriter, Header, Message, Writer},
    Instant,
};

use crate::{
    context::{Host, Lookup, Query, Route, Socket},
    ipset::{self, Sets},
    legacy,
    recent::{self, Lists},
    ruleset::{self, Limits, Ruleset},
    wire::{message_type, Generic},
};

/// Attributes that only the messages of a record have.
pub mod attribute {
    /// The last handle that was given: of a table, or in one.
    pub const LAST: u16 = 0x3f00;
    /// Of the ruleset.
    pub const GENERATION: u16 = 0x3f01;
    /// Of a base chain, and the last one of all in the ruleset.
    pub const SERIAL: u16 = 0x3f02;
    /// Of a set, whose elements are in an order that it decides.
    pub const SECRET: u16 = 0x3f03;
    /// The start in a set that waits for its end.
    pub const OPEN: u16 = 0x3f04;
    /// When an element goes.
    pub const EXPIRES: u16 = 0x3f05;
    /// What an expression [keeps](crate::expr::Keeps::Number).
    pub const NUMBER: u16 = 0x3f06;
    pub const ALL: core::ops::RangeInclusive<u16> = LAST..=NUMBER;
}

/// About how long a piece of the record is, and more than any message is.
const PIECE: usize = 256 << 10;
const LONGEST: usize = 96 << 10;

/// Why there is no record, or none to go on with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unfit {
    /// The kernel can't look now.
    Errno(Errno),
    /// What is in the way, as a clause.
    Because(String),
}

impl From<Errno> for Unfit {
    fn from(errno: Errno) -> Unfit {
        Unfit::Errno(errno)
    }
}

pub type Result<T> = core::result::Result<T, Unfit>;

/// Fails because of what `why` says.
pub(crate) fn because<T>(why: String) -> Result<T> {
    Err(Unfit::Because(why))
}

/// Text for a person, whatever bytes a program chose for it.
pub(crate) fn text(bytes: &[u8]) -> impl core::fmt::Display + '_ {
    bytes.escape_ascii()
}

/// Takes messages, and hands them on in pieces of whole ones.
pub(crate) struct Out<'a> {
    host: &'a dyn Host,
    writer: Writer,
    hand_on: &'a mut dyn FnMut(Vec<u8>) -> Result<()>,
    /// About how many bytes it takes to make all of it again.
    pub need: usize,
}

impl Out<'_> {
    /// Adds a message. `fill` may hold a lock, as there is room for all that it
    /// writes.
    pub fn message(
        &mut self,
        subsystem: u8,
        kind: u8,
        family: u8,
        fill: impl FnOnce(&mut AttributeWriter),
    ) -> Result<()> {
        self.host.breathe()?;
        if self.writer.room() < LONGEST {
            self.end()?;
            self.writer = Writer::within(asked::room(PIECE)?);
        }
        let header = Header {
            kind: message_type(subsystem, kind),
            ..Header::default()
        };
        let body = Generic {
            family,
            ..Generic::default()
        };
        match self.writer.message(header, &body, fill) {
            true => Ok(()),
            false => Err(Errno::EMSGSIZE.into()),
        }
    }

    fn end(&mut self) -> Result<()> {
        let writer = core::mem::replace(&mut self.writer, Writer::new(0));
        match writer.is_empty() {
            true => Ok(()),
            false => (self.hand_on)(writer.into_bytes()),
        }
    }
}

/// Writes a filter down, and gives `hand_on` one piece after another. Says about
/// how many bytes a kernel takes to make it, with as many CPUs as this. Nobody
/// changes the rules or the headers of sets meanwhile. Packets may, and if they
/// take something away of which a part is written, it fails with `EAGAIN`.
pub fn write(
    ruleset: &Ruleset,
    sets: &Sets,
    lists: &Lists,
    host: &dyn Host,
    hand_on: &mut dyn FnMut(Vec<u8>) -> Result<()>,
) -> Result<usize> {
    const ONCE: usize = 128 << 10;
    // Things count for what is in them, and lie in larger blocks.
    let counted = sets.used() + ruleset.live();
    let mut out = Out {
        host,
        writer: Writer::new(0),
        hand_on,
        need: ONCE + counted / 2 * 3,
    };
    sets.record(&mut out)?;
    lists.record(&mut out)?;
    ruleset.record(&mut out)?;
    out.end()?;
    Ok(out.need)
}

/// The same for the legacy tables, if there are any. Their pieces go behind all
/// that [`write`] gave.
pub fn write_legacy(
    ruleset: &Ruleset,
    host: &dyn Host,
    hand_on: &mut dyn FnMut(Vec<u8>) -> Result<()>,
) -> Result<()> {
    let mut out = Out {
        host,
        writer: Writer::new(0),
        hand_on,
        need: 0,
    };
    let mut tables = ruleset.legacy.iter();
    tables.try_for_each(|table| table.record(&mut out))?;
    out.end()
}

/// Makes the filter that `pieces` tell of, whose sets and lists go to `sets` and
/// `lists`, where there are none. Asks nobody for memory, as the kernel that
/// wrote them has counted that.
pub fn read<'p>(
    pieces: impl IntoIterator<Item = &'p [u8]>,
    sets: &Sets,
    lists: &Lists,
    host: &dyn Host,
    limits: Limits,
) -> Result<Ruleset> {
    let making = Making {
        host,
        sets,
        lists,
        asks: false,
    };
    make(pieces, &making, limits)
}

/// Never inlined, as a ruleset is written after it is made, and both go deep.
#[inline(never)]
fn make<'p>(
    pieces: impl IntoIterator<Item = &'p [u8]>,
    making: &Making,
    limits: Limits,
) -> Result<Ruleset> {
    let Making { sets, lists, .. } = *making;
    let mut of_sets = ipset::Recorded::new(sets, limits, making);
    let mut of_lists = recent::Recorded::new(lists, sets.allowance(limits.memory), making);
    let mut of_rules = ruleset::Recorded::new(making, limits);
    let mut of_legacy = legacy::Recorded::default();
    for piece in pieces {
        let mut length = 0;
        for message in messages(piece) {
            making.breathe()?;
            length += message.whole.len().next_multiple_of(4);
            let taken = match (message.header.kind >> 8) as u8 {
                ipset::SUBSYSTEM => of_sets.take(&message),
                recent::SUBSYSTEM => of_lists.take(&message),
                ruleset::SUBSYSTEM => of_rules.take(&message),
                legacy::SUBSYSTEM => of_legacy.take(&message),
                _ => Err(Errno::EINVAL),
            };
            taken.or_else(|errno| match errno {
                Errno::ENOMEM | Errno::EINTR => Err(errno.into()),
                _ => because(format!("{} cannot be made: {errno:?}", name(&message))),
            })?;
        }
        if length != piece.len() {
            return because("a message is broken".into());
        }
    }
    of_lists.end()?;
    let ruleset = of_rules.end()?;
    sets.rules(0, ruleset.cost(), usize::MAX);
    // They may ask the sets and lists, as rules do.
    of_legacy.end(ruleset, making)
}

/// Fails unless `pieces` say all of the filter that they were written of.
pub fn check(pieces: &[Vec<u8>], host: &dyn Host, limits: Limits) -> Result<()> {
    let (sets, lists) = (Sets::default(), Lists::default());
    let making = Making {
        host,
        sets: &sets,
        lists: &lists,
        asks: true,
    };
    let again = make(pieces.iter().map(Vec::as_slice), &making, limits)?;
    let mut left = pieces.iter();
    let mut compare = |piece: Vec<u8>| {
        let wanted = left.next().map_or(&[][..], Vec::as_slice);
        if piece == wanted {
            return Ok(());
        }
        let mut pairs = messages(wanted).zip(messages(&piece));
        let other = pairs.find(|(wanted, found)| wanted.whole != found.whole);
        because(match other {
            Some((wanted, _)) => format!("{} would be another one", name(&wanted)),
            None => "something would be missing".into(),
        })
    };
    write(&again, &sets, &lists, host, &mut compare)?;
    write_legacy(&again, host, &mut compare)?;
    match left.next() {
        None => Ok(()),
        Some(_) => because("something would be missing".into()),
    }
}

/// What a message is about, for a person.
fn name(message: &Message) -> String {
    match (message.header.kind >> 8) as u8 {
        ipset::SUBSYSTEM => ipset::name(message),
        recent::SUBSYSTEM => recent::name(message),
        legacy::SUBSYSTEM => legacy::name(message),
        _ => ruleset::name(message),
    }
}

/// A host with the sets and lists of the filter that is being made. Rules get
/// whom they name as they are, as the first user namespace has all the numbers.
struct Making<'a> {
    host: &'a dyn Host,
    sets: &'a Sets,
    lists: &'a Lists,
    /// Whether there may be too little memory.
    asks: bool,
}

impl Host for Making<'_> {
    fn ipsets(&self) -> Option<&Sets> {
        Some(self.sets)
    }

    fn recent(&self) -> Option<&Lists> {
        Some(self.lists)
    }

    fn breathe(&self) -> core::result::Result<(), Errno> {
        self.host.breathe()
    }

    fn room(&self, bytes: usize) -> core::result::Result<(), Errno> {
        match self.asks {
            true => self.host.room(bytes),
            false => Ok(()),
        }
    }

    fn lacks_room(&self) {
        self.host.lacks_room();
    }

    fn now(&self) -> Instant {
        self.host.now()
    }

    fn random(&self) -> u32 {
        self.host.random()
    }

    // No packet comes to the rules while they are made.

    fn most_connections(&self) -> usize {
        0
    }

    fn clock(&self) -> u64 {
        0
    }

    fn cpu(&self) -> u32 {
        0
    }

    fn route(&self, _: &Query) -> Option<Route> {
        None
    }

    fn lookup(&self, _: &Query, _: u32) -> Option<Lookup> {
        None
    }

    fn address_kind(&self, _: IpAddr, _: Option<u32>) -> u8 {
        0
    }

    fn source(&self, _: u32, _: IpAddr) -> Option<IpAddr> {
        None
    }

    fn device_name(&self, _: u32) -> [u8; 16] {
        [0; 16]
    }

    fn sender(&self) -> Option<Socket> {
        None
    }

    fn socket(&self, _: &Datagram, _: u32) -> Option<Socket> {
        None
    }

    fn log(&self, _: u8, _: &[u8]) {}
}
