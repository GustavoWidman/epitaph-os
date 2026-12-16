//! The elements of sets in messages.

use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::sync::atomic::AtomicU64;

use abi::Errno;

use super::{batch::Batch, write::attribute::element::*};
use crate::{
    data::{Data, Value, Verdict},
    expr::{self, Expression},
    set::{element as bits, flag, Element, Set},
    wire::{blame, Attrs, Refused, Result},
};

/// The key in attribute `kind`, as long as the set has them.
fn read_key(attrs: &Attrs, kind: u16, length: usize) -> Result<Option<Value>> {
    let Some(key) = attrs.nested(kind) else {
        return Ok(None);
    };
    let value = Data::value(Some(key), length);
    value
        .map(Some)
        .map_err(|refused| refused.at(attrs.get(kind)))
}

/// What names an element: its key, and what is special about it.
pub fn read_name(set: &Set, attrs: &Attrs) -> Result<Element> {
    let flags = attrs.be32(FLAGS)?.unwrap_or(0);
    if flags & !(bits::END | bits::CATCH_ALL) != 0 || flags == bits::END | bits::CATCH_ALL {
        return Err(Errno::EINVAL.into());
    }
    if flags & bits::END != 0 && (!set.is(flag::INTERVAL) || set.fields.len() > 1) {
        return Err(Errno::EINVAL.into());
    }
    let key = read_key(attrs, KEY, set.key_length)?;
    let key = match (key, flags & bits::CATCH_ALL != 0) {
        (Some(key), false) => key,
        (None, true) => Value::zero(set.key_length),
        _ => return Err(Errno::EINVAL.into()),
    };
    let mut element = Element::new(key);
    element.flags = flags;
    element.end = read_key(attrs, KEY_END, set.key_length)?;
    let boxes = set.is(flag::INTERVAL) && set.fields.len() > 1;
    if element.end.is_some() && !boxes {
        return Err(Errno::EINVAL.into());
    }
    Ok(element)
}

impl Batch<'_> {
    /// Reads an element; only what names it, for one to delete.
    pub(super) fn read_element(
        &self,
        table: u32,
        place: u32,
        attrs: &Attrs,
        name_only: bool,
    ) -> Result<Element> {
        let set = self.set(table, place)?;
        let mut element = read_name(set, attrs)?;
        if name_only {
            return Ok(element);
        }
        let invalid = || Refused::from(Errno::EINVAL);
        let milliseconds = |kind: u16| -> Result<Option<u64>> {
            let Some(value) = attrs.be64(kind)? else {
                return Ok(None);
            };
            match value.checked_mul(1_000_000) {
                Some(nanos) if set.is(flag::TIMEOUT) && !element.is_end() => Ok(Some(nanos)),
                Some(_) => Err(Errno::EINVAL.into()),
                None => Err(Errno::ERANGE.into()),
            }
        };
        let timeout = match milliseconds(TIMEOUT)? {
            Some(timeout) => timeout,
            None if element.is_end() => 0,
            None => set.timeout.saturating_mul(1_000_000),
        };
        let now = self.now().nanos();
        let expires = match milliseconds(EXPIRATION)? {
            Some(left) if timeout == 0 || left > timeout => return Err(invalid()),
            Some(left) => now.saturating_add(left),
            None if timeout != 0 => now.saturating_add(timeout),
            None => 0,
        };
        element.timeout = AtomicU64::new(timeout);
        element.expires = AtomicU64::new(expires);

        let is_end = element.is_end();
        match attrs.nested(DATA) {
            Some(data) if set.is(flag::MAP) && !is_end => {
                let data = Data::parse(&data, &self.chains(table))
                    .map_err(|refused| refused.at(attrs.get(DATA)))?;
                let fits = match data {
                    Data::Verdict(verdict) => {
                        let known = !matches!(verdict, Verdict::Break);
                        set.data_type == expr::VERDICT && known
                    }
                    Data::Value(value) => {
                        set.data_type != expr::VERDICT && value.len() == set.data_length
                    }
                };
                if !fits {
                    return Err(invalid());
                }
                element.data = Some(data);
            }
            Some(_) => return Err(invalid()),
            None if set.is(flag::MAP) && !is_end => return Err(invalid()),
            None => {}
        }
        match attrs.string(OBJECT, super::NAME)? {
            Some(name) if set.is(flag::OBJECT) && !is_end => {
                let object = self.table(table).find_object(set.object_type, name);
                let Some(object) = object else {
                    return blame(Errno::ENOENT, attrs.get(OBJECT));
                };
                element.object = Some(object);
            }
            Some(_) => return Err(invalid()),
            None if set.is(flag::OBJECT) && !is_end => return Err(invalid()),
            None => {}
        }
        element.userdata = super::batch::userdata(attrs, USERDATA)?;
        element.expressions = read_expressions(set, attrs)?;
        Ok(element)
    }
}

/// The expressions an element comes with, or new ones like those of the
/// set.
fn read_expressions(set: &Set, attrs: &Attrs) -> Result<Box<[Arc<dyn Expression>]>> {
    let mut given = Vec::new();
    if let Some(one) = attrs.nested(EXPRESSION) {
        given.push(expr::stateful(&one)?);
    } else if let Some(several) = attrs.nested(EXPRESSIONS) {
        for (_, one) in several.iter() {
            if given.len() == 2 {
                return Err(Errno::E2BIG.into());
            }
            given.push(expr::stateful(&Attrs::new(one))?);
        }
    } else {
        let own = set.expressions.iter().filter_map(|one| one.fresh());
        return Ok(own.collect());
    }
    let names = |list: &[Arc<dyn Expression>]| -> Vec<&'static str> {
        list.iter().map(|one| one.name()).collect()
    };
    if !set.expressions.is_empty() && names(&given) != names(&set.expressions) {
        return Err(Errno::EOPNOTSUPP.into());
    }
    Ok(given.into())
}
