//! The expressions of rules: each reads its attributes, checks them, writes
//! them back as they were and runs on packets.

use alloc::{sync::Arc, vec::Vec};

use abi::Errno;
use net::netlink::AttributeWriter;

use crate::{
    conntrack::Counts,
    context::{Context, Hook},
    data::{Reg, Registers, Stored, Value, Verdict, DATA_VALUE},
    record::attribute,
    ruleset::{Batch, Table, ITEM},
    wire::{Attrs, Put, Result},
};

mod basic;
mod connection;
mod device;
mod exthdr;
mod lookup;
mod meta;
mod misc;
mod payload;
mod queue;
pub mod route;
pub mod state;
pub mod target;

pub use basic::{Cmp, Compare};
pub use connection::Notrack;
pub use exthdr::Exthdr;
pub use lookup::{stateful, Lookup, VERDICT};
pub use meta::{packet_type, Key as MetaKey};
pub use misc::{jenkins, scale};
pub use payload::{Base, Payload};
pub use state::Counter;

/// What a chain is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Filter,
    /// Its packets get another route when it changes what that depends on.
    Route,
    Nat,
}

/// From where packets come to a rule.
#[derive(Clone, Copy, Debug)]
pub struct Place {
    /// The family of the table, `NFPROTO_*`.
    pub family: u8,
    pub kind: Kind,
    pub hook: Hook,
    pub priority: i32,
}

impl Place {
    /// Fails outside the hooks of `mask`.
    pub fn only(&self, mask: u32) -> Result<()> {
        match self.hook.bit() & mask {
            0 => Err(Errno::EOPNOTSUPP.into()),
            _ => Ok(()),
        }
    }

    /// Fails in a chain of another kind.
    pub fn only_kind(&self, kind: Kind) -> Result<()> {
        match self.kind == kind {
            true => Ok(()),
            false => Err(Errno::EOPNOTSUPP.into()),
        }
    }
}

/// Something of the table that a rule or an element uses, by its place
/// there: it stays as long as that does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Use {
    Chain(u32),
    Set(u32),
    Object(u32),
}

/// What packets need before a rule sees them.
pub mod need {
    /// Their connection.
    pub const TRACK: u32 = 1;
    /// Address translation in every hook of it.
    pub const NAT: u32 = 2;
    /// The packets and bytes of their connection.
    pub const ACCOUNT: u32 = 4;
    /// The supplementary groups of their socket's owner.
    pub const GROUPS: u32 = 8;
}

/// What an expression has besides its attributes, which a
/// [record](crate::record) has to tell the next kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Keeps {
    /// Its attributes say everything, or they say how it finds the rest.
    Nothing,
    /// A number that packets change or that no program sees, as
    /// [`Expression::resume`] takes it. A time is one since the machine
    /// started, in nanoseconds: the next kernel counts on.
    Number(u64),
    /// The [connections that it counts](Expression::counts), which come with all
    /// the others.
    Connections,
    /// Something that no record has a form for.
    Unknown,
}

pub trait Expression: Send + Sync {
    fn name(&self) -> &'static str;
    /// What a person knows it by.
    fn title(&self) -> &'static str {
        self.name()
    }
    fn keeps(&self) -> Keeps;
    /// Goes on with the number that one like it kept.
    fn resume(&mut self, _number: u64) {}
    /// Its lists, if it [keeps](Self::keeps) connections.
    fn counts(&self) -> Option<&dyn Counts> {
        None
    }
    /// Writes the attributes. `reset` makes counters zero once they are
    /// written.
    fn write(&self, out: &mut AttributeWriter, table: &Table, reset: bool);
    /// Writes the attributes for a record, the same whenever it does.
    fn record(&self, out: &mut AttributeWriter, table: &Table) {
        self.write(out, table, false);
    }
    /// Runs on a packet. [`Verdict::Continue`] goes on with the next
    /// expression.
    fn run(&self, registers: &mut Registers, context: &mut Context, table: &Table) -> Verdict;
    /// A faster form of it.
    fn op(&self) -> Option<Op> {
        None
    }
    /// What it uses of its table.
    fn uses(&self, _visit: &mut dyn FnMut(Use)) {}
    /// The chain it hands packets to whatever they are.
    fn verdict(&self) -> Option<Verdict> {
        None
    }
    /// Whether it makes sense where packets come to it from `place`.
    fn check(&self, _place: &Place) -> Result<()> {
        Ok(())
    }
    /// [`need`]
    fn needs(&self) -> u32 {
        0
    }
    /// One like it with a state of its own, for an element of a set; nothing
    /// for an expression that keeps none.
    fn fresh(&self) -> Option<Arc<dyn Expression>> {
        None
    }
}

/// One step of a chain that is ready to run.
#[derive(Clone)]
pub enum Op {
    /// A rule starts, and the next one is here.
    Rule(u32),
    Verdict(Verdict),
    /// Reads up to 16 bytes of a header and compares them.
    Payload(Payload),
    PayloadCompare(Payload, Compare),
    Meta(MetaKey, Reg),
    Compare(Reg, Compare),
    /// `reg = reg & mask ^ xor`, for one word.
    Mask(Reg, Reg, u32, u32),
    Lookup(Lookup),
    Counter(Arc<Counter>),
    Call(Arc<dyn Expression>),
}

/// What a rule is built with.
pub struct Build<'a, 'b> {
    pub batch: &'a mut Batch<'b>,
    /// The place of the table in the ruleset, and its family.
    pub table: u32,
    /// What stands for the table instead, for an entry of a legacy one.
    pub legacy: Option<&'a Table>,
    pub family: u8,
    pub stored: Stored,
    /// The protocol of `NFTA_RULE_COMPAT`, and whether it is inverted.
    pub compat: Option<(u16, bool)>,
    /// The hook of the rule's chain as [`Hook::bit`], none when it hooks
    /// nowhere.
    pub hooks: u32,
    /// The anonymous sets the rule uses: they are its own.
    pub sets: Vec<u32>,
}

impl Build<'_, '_> {
    pub fn table(&self) -> &Table {
        self.legacy.unwrap_or_else(|| self.batch.table(self.table))
    }
}

/// The most expressions of a rule, `NFT_RULE_MAXEXPRS`. It never gets lower,
/// for the sake of [records](crate::record).
pub const MOST: usize = 128;

/// `NFTA_EXPR_*`
const NAME: u16 = 1;
const DATA: u16 = 2;

/// Reads the expression in `attrs`.
pub fn parse(attrs: &Attrs, build: &mut Build) -> Result<Arc<dyn Expression>> {
    let name = attrs.string(NAME, 32)?.ok_or(Errno::EINVAL)?;
    let body = attrs.nested(DATA).unwrap_or(Attrs::new(&[]));
    let body = &body;
    Ok(match name {
        b"immediate" => Arc::new(basic::Immediate::parse(body, build)?),
        b"cmp" => Arc::new(Cmp::parse(body, build)?),
        b"range" => Arc::new(basic::Range::parse(body, build)?),
        b"bitwise" => Arc::new(basic::Bitwise::parse(body, build)?),
        b"byteorder" => Arc::new(basic::ByteOrder::parse(body, build)?),
        b"lookup" => Arc::new(Lookup::parse(body, build)?),
        b"dynset" => Arc::new(lookup::Dynset::parse(body, build)?),
        b"dup" | b"fwd" => Arc::new(device::Send::parse(body, build, name == b"dup")?),
        b"payload" => payload::parse(body, build)?,
        b"exthdr" => Arc::new(exthdr::Exthdr::parse(body, build)?),
        b"meta" => Arc::new(meta::Meta::parse(body, build)?),
        b"rt" => Arc::new(route::Rt::parse(body, build)?),
        b"fib" => Arc::new(route::Fib::parse(body, build)?),
        b"socket" => Arc::new(route::Socket::parse(body, build)?),
        b"hash" => Arc::new(misc::Hash::parse(body, build)?),
        b"numgen" => Arc::new(misc::Numgen::parse(body, build)?),
        b"log" => Arc::new(misc::Log::parse(body)?),
        b"queue" => Arc::new(queue::Queue::parse(body, build)?),
        b"notrack" => Arc::new(connection::Notrack),
        b"ct" => Arc::new(connection::Ct::parse(body, build)?),
        b"masq" => Arc::new(target::Masquerade::parse(body, build)?),
        b"nat" => Arc::new(target::Nat::parse(body, build)?),
        b"redir" => Arc::new(target::Redirect::parse(body, build)?),
        b"reject" => Arc::new(target::Reject::parse(body, build)?),
        b"objref" => Arc::new(state::ObjectRef::parse(body, build)?),
        b"match" => crate::compat::parse_match(body, build)?,
        b"target" => crate::compat::parse_target(body, build)?,
        b"counter" => return state::parse(name, body),
        b"limit" => return state::parse(name, body),
        b"quota" => return state::parse(name, body),
        b"connlimit" => return state::parse(name, body),
        b"last" => return state::parse(name, body),
        // As on Linux without the module of it.
        _ => return crate::wire::blame(Errno::ENOENT, attrs.get(NAME)),
    })
}

/// Writes `expression` as attribute `kind`, whose attributes are its name
/// and data.
pub fn write(
    expression: &dyn Expression,
    out: &mut AttributeWriter,
    kind: u16,
    table: &Table,
    reset: bool,
) {
    out.nested(kind, |out| {
        out.string(NAME, expression.name().as_bytes());
        if expression.name() != Notrack::NAME {
            out.nested(DATA, |out| expression.write(out, table, reset));
        }
    });
}

/// Writes `expression` as [`write`] does, with the number that it keeps.
pub fn record(expression: &dyn Expression, out: &mut AttributeWriter, table: &Table) {
    out.nested(ITEM, |out| {
        out.string(NAME, expression.name().as_bytes());
        if expression.name() != Notrack::NAME {
            out.nested(DATA, |out| expression.record(out, table));
        }
        if let Keeps::Number(number) = expression.keeps() {
            out.be64(attribute::NUMBER, number);
        }
    });
}

/// Has expressions that nobody else has yet go on with the numbers in the list
/// that they were read from.
pub fn resume(expressions: &mut [Arc<dyn Expression>], list: &Attrs) -> Result<()> {
    for (expression, (_, one)) in expressions.iter_mut().zip(list.iter()) {
        if let Some(number) = Attrs::new(one).be64(attribute::NUMBER)? {
            Arc::get_mut(expression)
                .ok_or(Errno::EINVAL)?
                .resume(number);
        }
    }
    Ok(())
}

/// A value of exactly `length` bytes in attribute `kind`.
fn need_value(attrs: &Attrs, kind: u16, length: usize) -> Result<Value> {
    let bytes = attrs.nested(kind).and_then(|data| data.get(DATA_VALUE));
    let bytes = bytes.ok_or(Errno::EINVAL)?;
    if bytes.len() != length {
        return Err(Errno::EINVAL.into());
    }
    Ok(Value::new(bytes).ok_or(Errno::EOVERFLOW)?)
}

/// A length in bytes that fits the registers.
fn need_length(attrs: &Attrs, kind: u16) -> Result<usize> {
    match attrs.need32(kind)? {
        0 => Err(Errno::EINVAL.into()),
        length if length > 255 => crate::wire::blame(Errno::ERANGE, attrs.get(kind)),
        length => Ok(length as usize),
    }
}
