//! Looking a key up in a set or map, and adding one.

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::AtomicU64;

use abi::Errno;
use net::netlink::AttributeWriter;

use super::{Build, Expression, Keeps, Op, Place, Use};
use crate::{
    context::Context,
    data::{Data, Reg, Registers, Verdict},
    ruleset::{Table, NAME},
    set::{flag, Element, Elements},
    wire::{Attrs, Put, Result},
};

/// Where the data of a map goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum To {
    Nowhere,
    Verdict,
    Reg(Reg),
}

#[derive(Clone, Copy, Debug)]
pub struct Lookup {
    set: u32,
    reg: Reg,
    length: usize,
    to: To,
    inverted: bool,
}

/// The data type of verdicts, `NFT_DATA_VERDICT`.
pub const VERDICT: u32 = 0xffff_ff00;

impl Lookup {
    const SET: u16 = 1;
    const REGISTER: u16 = 2;
    const DESTINATION: u16 = 3;
    const SET_ID: u16 = 4;
    const FLAGS: u16 = 5;

    pub fn parse(attrs: &Attrs, build: &mut Build) -> Result<Lookup> {
        let name = attrs.string(Self::SET, NAME)?;
        let place = build
            .batch
            .find_set(build.table, name, attrs.be32(Self::SET_ID)?)?;
        let set = build.batch.set(build.table, place)?.clone();
        let length = set.key_length;
        let reg = build.stored.load(attrs, Self::REGISTER, length)?;
        let inverted = match attrs.be32(Self::FLAGS)?.unwrap_or(0) {
            0 => false,
            1 => true,
            _ => return Err(Errno::EINVAL.into()),
        };
        let to = match attrs.be32(Self::DESTINATION)? {
            Some(_) if inverted || !set.is(flag::MAP) => return Err(Errno::EINVAL.into()),
            Some(0) if set.data_type == VERDICT => To::Verdict,
            Some(_) if set.data_type == VERDICT => return Err(Errno::EINVAL.into()),
            Some(_) => To::Reg(
                build
                    .stored
                    .store(attrs, Self::DESTINATION, set.data_length)?,
            ),
            None if set.is(flag::MAP) => return Err(Errno::EINVAL.into()),
            None => To::Nowhere,
        };
        build.bind(place, &set)?;
        Ok(Lookup {
            set: place,
            reg,
            length,
            to,
            inverted,
        })
    }

    #[inline]
    pub fn find(&self, registers: &mut Registers, context: &mut Context, table: &Table) -> Verdict {
        let Some(set) = table.set(self.set) else {
            return Verdict::Break;
        };
        let key = registers.value(self.reg, self.length);
        let Some(element) = set.get(&key, context.host.now()) else {
            return match self.inverted {
                true => Verdict::Continue,
                false => Verdict::Break,
            };
        };
        if self.inverted {
            return Verdict::Break;
        }
        let mut verdict = Verdict::Continue;
        if let Some(data) = &element.data {
            match (data, self.to) {
                (Data::Verdict(found), To::Verdict) => verdict = *found,
                (Data::Value(value), To::Reg(reg)) => registers.put(reg, value.as_slice()),
                _ => {}
            }
        }
        for expression in &element.expressions {
            match expression.run(registers, context, table) {
                Verdict::Continue => {}
                verdict => return verdict,
            }
        }
        verdict
    }
}

impl Expression for Lookup {
    fn name(&self) -> &'static str {
        "lookup"
    }

    fn keeps(&self) -> Keeps {
        Keeps::Nothing
    }

    fn write(&self, out: &mut AttributeWriter, table: &Table, _: bool) {
        if let Some(set) = table.set(self.set) {
            out.string(Self::SET, &set.name);
        }
        out.be32(Self::REGISTER, self.reg.raw());
        match self.to {
            To::Nowhere => {}
            To::Verdict => out.be32(Self::DESTINATION, 0),
            To::Reg(reg) => out.be32(Self::DESTINATION, reg.raw()),
        }
        out.be32(Self::FLAGS, self.inverted.into());
    }

    fn run(&self, registers: &mut Registers, context: &mut Context, table: &Table) -> Verdict {
        self.find(registers, context, table)
    }

    fn op(&self) -> Option<Op> {
        Some(Op::Lookup(*self))
    }

    fn uses(&self, visit: &mut dyn FnMut(Use)) {
        visit(Use::Set(self.set));
    }
}

/// Adds the key in a register to a set, or takes it out.
pub struct Dynset {
    set: u32,
    operation: u32,
    key: Reg,
    key_length: usize,
    data: Option<(Reg, usize)>,
    /// In milliseconds; nothing for what the set says.
    timeout: Option<u64>,
    inverted: bool,
    /// Expressions of its own, or those of the set.
    expressions: Vec<Arc<dyn Expression>>,
    own: bool,
}

impl Dynset {
    const SET: u16 = 1;
    const SET_ID: u16 = 2;
    const OPERATION: u16 = 3;
    const KEY: u16 = 4;
    const DATA: u16 = 5;
    const TIMEOUT: u16 = 6;
    const EXPRESSION: u16 = 7;
    const FLAGS: u16 = 9;
    const EXPRESSIONS: u16 = 10;
    const UPDATE: u32 = 1;
    const DELETE: u32 = 2;
    const INVERTED: u32 = 1;
    const HAS_EXPRESSION: u32 = 2;
    /// The most of one element, `NFT_SET_EXPR_MAX`. It never gets lower, for
    /// the sake of [records](crate::record).
    const MOST: usize = 2;

    pub fn parse(attrs: &Attrs, build: &mut Build) -> Result<Dynset> {
        let flags = attrs.be32(Self::FLAGS)?.unwrap_or(0);
        if flags & !(Self::INVERTED | Self::HAS_EXPRESSION) != 0 {
            return Err(Errno::EOPNOTSUPP.into());
        }
        let name = attrs.string(Self::SET, NAME)?.ok_or(Errno::EINVAL)?;
        let id = attrs.be32(Self::SET_ID)?;
        let place = build.batch.find_set(build.table, Some(name), id)?;
        let set = build.batch.set(build.table, place)?.clone();
        if !matches!(set.elements, Elements::Live(_)) {
            return Err(Errno::EOPNOTSUPP.into());
        }
        if set.is(flag::CONSTANT) {
            return Err(Errno::EBUSY.into());
        }
        let operation = attrs.need32(Self::OPERATION)?;
        if operation > Self::DELETE {
            return Err(Errno::EOPNOTSUPP.into());
        }
        let timeout = attrs.be64(Self::TIMEOUT)?;
        if timeout.is_some() && !set.is(flag::TIMEOUT) {
            return Err(Errno::EOPNOTSUPP.into());
        }
        let key = build.stored.load(attrs, Self::KEY, set.key_length)?;
        let data = if attrs.has(Self::DATA) {
            if !set.is(flag::MAP) {
                return Err(Errno::EOPNOTSUPP.into());
            }
            if set.data_type == VERDICT {
                return Err(Errno::EOPNOTSUPP.into());
            }
            let reg = build.stored.load(attrs, Self::DATA, set.data_length)?;
            Some((reg, set.data_length))
        } else if set.is(flag::MAP) && operation != Self::DELETE {
            return Err(Errno::EINVAL.into());
        } else {
            None
        };
        let mut expressions = Vec::new();
        if let Some(one) = attrs.nested(Self::EXPRESSION) {
            expressions.push(stateful(&one)?);
        } else if let Some(list) = attrs.nested(Self::EXPRESSIONS) {
            for (_, one) in list.iter() {
                if expressions.len() == Self::MOST {
                    return Err(Errno::E2BIG.into());
                }
                expressions.push(stateful(&Attrs::new(one))?);
            }
        }
        let own = !expressions.is_empty();
        if own && !set.expressions.is_empty() {
            let names = |list: &[Arc<dyn Expression>]| -> Vec<&'static str> {
                list.iter().map(|expression| expression.name()).collect()
            };
            if names(&expressions) != names(&set.expressions) {
                return Err(Errno::EOPNOTSUPP.into());
            }
        }
        if !own {
            expressions.extend(set.expressions.iter().cloned());
        }
        build.bind(place, &set)?;
        Ok(Dynset {
            set: place,
            operation,
            key,
            key_length: set.key_length,
            data,
            timeout,
            inverted: flags & Self::INVERTED != 0,
            expressions,
            own,
        })
    }

    fn describe(
        &self,
        out: &mut AttributeWriter,
        table: &Table,
        timeout: Option<u64>,
        reset: bool,
    ) {
        out.be32(Self::KEY, self.key.raw());
        if let Some((reg, _)) = self.data {
            out.be32(Self::DATA, reg.raw());
        }
        out.be32(Self::OPERATION, self.operation);
        if let Some(set) = table.set(self.set) {
            out.string(Self::SET, &set.name);
        }
        if let Some(timeout) = timeout {
            out.be64(Self::TIMEOUT, timeout);
        }
        if self.own {
            if let [one] = &self.expressions[..] {
                super::write(&**one, out, Self::EXPRESSION, table, reset);
            } else {
                out.nested(Self::EXPRESSIONS, |out| {
                    for one in &self.expressions {
                        super::write(&**one, out, 1, table, reset);
                    }
                });
            }
        }
        out.be32(Self::FLAGS, u32::from(self.inverted));
    }

    fn make(&self, registers: &Registers, now: net::Instant, timeout: u64) -> Arc<Element> {
        let element = Element {
            data: self
                .data
                .map(|(reg, length)| Data::Value(registers.value(reg, length))),
            expressions: self
                .expressions
                .iter()
                .filter_map(|expression| expression.fresh())
                .collect(),
            timeout: AtomicU64::new(timeout),
            ..Element::new(registers.value(self.key, self.key_length))
        };
        element.renew(now);
        Arc::new(element)
    }
}

/// Reads an expression that keeps a state.
pub fn stateful(attrs: &Attrs) -> Result<Arc<dyn Expression>> {
    let name = attrs.string(super::NAME, 32)?.ok_or(Errno::EINVAL)?;
    let data = attrs.nested(super::DATA).unwrap_or(Attrs::new(&[]));
    super::state::parse(name, &data)
}

impl Expression for Dynset {
    fn name(&self) -> &'static str {
        "dynset"
    }

    /// What it gives to elements starts anew in each.
    fn keeps(&self) -> Keeps {
        let is_known = |one: &Arc<dyn Expression>| !matches!(one.keeps(), Keeps::Unknown);
        match self.expressions.iter().all(is_known) {
            true => Keeps::Nothing,
            false => Keeps::Unknown,
        }
    }

    fn write(&self, out: &mut AttributeWriter, table: &Table, reset: bool) {
        let timeout = self.timeout.unwrap_or(0);
        self.describe(out, table, Some(timeout), reset);
    }

    /// A set without timeouts takes none, not even zero.
    fn record(&self, out: &mut AttributeWriter, table: &Table) {
        self.describe(out, table, self.timeout, false);
    }

    fn run(&self, registers: &mut Registers, context: &mut Context, table: &Table) -> Verdict {
        let Some(set) = table.set(self.set) else {
            return Verdict::Break;
        };
        let Elements::Live(live) = &set.elements else {
            return Verdict::Break;
        };
        let now = context.host.now();
        let key = registers.value(self.key, self.key_length);
        if self.operation == Self::DELETE {
            live.remove(&Element::new(key));
            return Verdict::Continue;
        }
        let most = match set.size {
            0 => usize::MAX,
            size => size as usize,
        };
        let timeout = self
            .timeout
            .filter(|&time| time != 0)
            .unwrap_or(set.timeout);
        let timeout = timeout.saturating_mul(1_000_000);
        let made = live.get_or_add(&key, now, most, context.host, || {
            self.make(registers, now, timeout)
        });
        let Some((element, old)) = made else {
            return match self.inverted {
                true => Verdict::Continue,
                false => Verdict::Break,
            };
        };
        if old && self.operation == Self::UPDATE {
            element.extend(now, timeout);
        }
        for expression in &element.expressions {
            match expression.run(registers, context, table) {
                Verdict::Continue => {}
                verdict => return verdict,
            }
        }
        match self.inverted {
            true => Verdict::Break,
            false => Verdict::Continue,
        }
    }

    fn uses(&self, visit: &mut dyn FnMut(Use)) {
        visit(Use::Set(self.set));
    }

    fn needs(&self) -> u32 {
        self.expressions
            .iter()
            .fold(0, |all, one| all | one.needs())
    }

    fn check(&self, place: &Place) -> Result<()> {
        self.expressions.iter().try_for_each(|one| one.check(place))
    }
}
