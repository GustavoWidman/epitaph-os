//! The messages that say what a table, chain, rule, set or object is.

use alloc::sync::Arc;
use core::sync::atomic::Ordering::Relaxed;

use net::{
    netlink::{AttributeWriter, Header, Writer},
    Instant,
};

use super::{table_flag, Chain, Object, Rule, Ruleset, Table, SUBSYSTEM};
use crate::{
    data::write_value,
    expr::{self, Counter, Kind},
    set::{flag, Element, Set},
    wire::{message_type, Generic, Put},
};

/// `NFT_MSG_*`
pub mod kind {
    pub const NEW_TABLE: u8 = 0;
    pub const GET_TABLE: u8 = 1;
    pub const DEL_TABLE: u8 = 2;
    pub const NEW_CHAIN: u8 = 3;
    pub const GET_CHAIN: u8 = 4;
    pub const DEL_CHAIN: u8 = 5;
    pub const NEW_RULE: u8 = 6;
    pub const GET_RULE: u8 = 7;
    pub const DEL_RULE: u8 = 8;
    pub const NEW_SET: u8 = 9;
    pub const GET_SET: u8 = 10;
    pub const DEL_SET: u8 = 11;
    pub const NEW_ELEMENT: u8 = 12;
    pub const GET_ELEMENT: u8 = 13;
    pub const DEL_ELEMENT: u8 = 14;
    pub const NEW_GENERATION: u8 = 15;
    pub const GET_GENERATION: u8 = 16;
    pub const NEW_OBJECT: u8 = 18;
    pub const GET_OBJECT: u8 = 19;
    pub const DEL_OBJECT: u8 = 20;
    pub const GET_OBJECT_RESET: u8 = 21;
    pub const NEW_FLOWTABLE: u8 = 22;
    pub const GET_FLOWTABLE: u8 = 23;
    pub const GET_RULE_RESET: u8 = 25;
    pub const DESTROY_TABLE: u8 = 26;
    pub const DESTROY_CHAIN: u8 = 27;
    pub const DESTROY_RULE: u8 = 28;
    pub const DESTROY_SET: u8 = 29;
    pub const DESTROY_ELEMENT: u8 = 30;
    pub const DESTROY_OBJECT: u8 = 31;
    pub const GET_ELEMENT_RESET: u8 = 33;
}

/// `NFTA_TABLE_*`, `NFTA_CHAIN_*` and so on.
pub mod attribute {
    pub mod table {
        pub const NAME: u16 = 1;
        pub const FLAGS: u16 = 2;
        pub const USE: u16 = 3;
        pub const HANDLE: u16 = 4;
        pub const USERDATA: u16 = 6;
        pub const OWNER: u16 = 7;
    }
    /// Attributes in an NFTA_HOOK_DEVS list.
    pub mod device {
        /// NFTA_DEVICE_NAME selects one interface.
        pub const NAME: u16 = 1;
        /// NFTA_DEVICE_PREFIX selects all names with this prefix.
        pub const PREFIX: u16 = 2;
    }
    pub mod chain {
        pub const TABLE: u16 = 1;
        pub const HANDLE: u16 = 2;
        pub const NAME: u16 = 3;
        pub const HOOK: u16 = 4;
        pub const POLICY: u16 = 5;
        pub const USE: u16 = 6;
        pub const KIND: u16 = 7;
        pub const COUNTERS: u16 = 8;
        pub const FLAGS: u16 = 10;
        pub const ID: u16 = 11;
        pub const USERDATA: u16 = 12;
        /// In `HOOK`.
        pub const NUMBER: u16 = 1;
        pub const PRIORITY: u16 = 2;
        pub const DEVICE: u16 = 3;
        pub const DEVICES: u16 = 4;
        /// Of `FLAGS`.
        pub const IS_BASE: u32 = 1;
        pub const IS_BOUND: u32 = 4;
    }
    pub mod rule {
        pub const TABLE: u16 = 1;
        pub const CHAIN: u16 = 2;
        pub const HANDLE: u16 = 3;
        pub const EXPRESSIONS: u16 = 4;
        pub const COMPAT: u16 = 5;
        pub const POSITION: u16 = 6;
        pub const USERDATA: u16 = 7;
        pub const ID: u16 = 9;
        pub const POSITION_ID: u16 = 10;
        pub const CHAIN_ID: u16 = 11;
        /// In `COMPAT`.
        pub const COMPAT_PROTOCOL: u16 = 1;
        pub const COMPAT_FLAGS: u16 = 2;
        /// Of `COMPAT_FLAGS`.
        pub const COMPAT_INVERTED: u32 = 2;
    }
    pub mod set {
        pub const TABLE: u16 = 1;
        pub const NAME: u16 = 2;
        pub const FLAGS: u16 = 3;
        pub const KEY_TYPE: u16 = 4;
        pub const KEY_LENGTH: u16 = 5;
        pub const DATA_TYPE: u16 = 6;
        pub const DATA_LENGTH: u16 = 7;
        pub const POLICY: u16 = 8;
        pub const DESCRIPTION: u16 = 9;
        pub const ID: u16 = 10;
        pub const TIMEOUT: u16 = 11;
        pub const GC_INTERVAL: u16 = 12;
        pub const USERDATA: u16 = 13;
        pub const OBJECT_TYPE: u16 = 15;
        pub const HANDLE: u16 = 16;
        pub const EXPRESSION: u16 = 17;
        pub const EXPRESSIONS: u16 = 18;
        pub const BACKEND: u16 = 19;
        pub const COUNT: u16 = 20;
        /// In `DESCRIPTION`.
        pub const SIZE: u16 = 1;
        pub const FIELDS: u16 = 2;
    }
    pub mod elements {
        pub const TABLE: u16 = 1;
        pub const SET: u16 = 2;
        pub const LIST: u16 = 3;
        pub const SET_ID: u16 = 4;
    }
    pub mod element {
        pub const KEY: u16 = 1;
        pub const DATA: u16 = 2;
        pub const FLAGS: u16 = 3;
        pub const TIMEOUT: u16 = 4;
        pub const EXPIRATION: u16 = 5;
        pub const USERDATA: u16 = 6;
        pub const EXPRESSION: u16 = 7;
        pub const OBJECT: u16 = 9;
        pub const KEY_END: u16 = 10;
        pub const EXPRESSIONS: u16 = 11;
    }
    pub mod object {
        pub const TABLE: u16 = 1;
        pub const NAME: u16 = 2;
        pub const KIND: u16 = 3;
        pub const DATA: u16 = 4;
        pub const USE: u16 = 5;
        pub const HANDLE: u16 = 6;
        pub const USERDATA: u16 = 8;
    }
}
use attribute as a;

/// An item of a list, `NFTA_LIST_ELEM`.
pub const ITEM: u16 = 1;

pub fn kind_name(kind: Kind) -> &'static str {
    match kind {
        Kind::Filter => "filter",
        Kind::Route => "route",
        Kind::Nat => "nat",
    }
}

/// `struct nfgenmsg` of a message about something in `family`.
pub fn body(ruleset: &Ruleset, family: u8) -> Generic {
    Generic {
        family,
        version: 0,
        resource: ruleset.generation as u16,
    }
}

/// Whether a message tells that something is gone, and only names it.
fn is_farewell(header: Header) -> bool {
    matches!(
        header.kind as u8,
        kind::DEL_TABLE | kind::DEL_CHAIN | kind::DEL_SET | kind::DEL_OBJECT
    )
}

/// The type of a message of this kind.
pub fn header(header: Header, kind: u8) -> Header {
    Header {
        kind: message_type(SUBSYSTEM, kind),
        ..header
    }
}

pub fn table(writer: &mut Writer, header: Header, body: Generic, table: &Table) -> bool {
    writer.message(header, &body, |out| describe_table(out, header, table))
}

pub(super) fn describe_table(out: &mut AttributeWriter, header: Header, table: &Table) {
    out.string(a::table::NAME, &table.name);
    out.be32(a::table::USE, table.uses());
    out.be64(a::table::HANDLE, table.handle);
    if is_farewell(header) {
        return;
    }
    out.be32(a::table::FLAGS, table.flags & table_flag::ALL);
    if let Some(owner) = table.owner {
        out.be32(a::table::OWNER, owner);
    }
    if !table.userdata.is_empty() {
        out.bytes(a::table::USERDATA, &table.userdata);
    }
}

fn counters(out: &mut AttributeWriter, counter: &Counter) {
    out.nested(a::chain::COUNTERS, |out| counter.write(out, false));
}

pub fn chain(
    writer: &mut Writer,
    header: Header,
    body: Generic,
    table: &Table,
    chain: &Chain,
) -> bool {
    writer.message(header, &body, |out| {
        describe_chain(out, header, table, chain)
    })
}

pub(super) fn describe_chain(
    out: &mut AttributeWriter,
    header: Header,
    table: &Table,
    chain: &Chain,
) {
    out.string(a::chain::TABLE, &table.name);
    out.string(a::chain::NAME, &chain.name);
    out.be64(a::chain::HANDLE, chain.handle);
    if is_farewell(header) {
        return;
    }
    let mut flags = 0;
    if chain.bound {
        flags |= a::chain::IS_BOUND;
    }
    if let Some(base) = &chain.base {
        flags |= a::chain::IS_BASE;
        out.nested(a::chain::HOOK, |out| {
            out.be32(a::chain::NUMBER, base.hook.number(table.family));
            out.be32(a::chain::PRIORITY, base.priority as u32);
            if !base.devices.is_empty() {
                out.nested(a::chain::DEVICES, |out| {
                    for device in &*base.devices {
                        out.string(
                            if device.prefix {
                                a::device::PREFIX
                            } else {
                                a::device::NAME
                            },
                            &device.name,
                        );
                    }
                });
                if let [device] = &*base.devices {
                    if !device.prefix {
                        out.string(a::chain::DEVICE, &device.name);
                    }
                }
            }
        });
        out.be32(a::chain::POLICY, base.accepts.into());
        out.string(a::chain::KIND, kind_name(base.kind).as_bytes());
        if let Some(counter) = &base.counter {
            counters(out, counter);
        }
    }
    if flags != 0 {
        out.be32(a::chain::FLAGS, flags);
    }
    out.be32(a::chain::USE, chain.uses());
    if !chain.userdata.is_empty() {
        out.bytes(a::chain::USERDATA, &chain.userdata);
    }
}

/// What a message about a rule names besides it.
pub struct Where<'a> {
    pub table: &'a Table,
    pub chain: &'a Chain,
    /// The handle of the rule before it.
    pub after: Option<u64>,
    pub reset: bool,
}

pub fn rule(
    writer: &mut Writer,
    header: Header,
    body: Generic,
    place: &Where,
    rule: &Rule,
) -> bool {
    writer.message(header, &body, |out| {
        out.string(a::rule::TABLE, &place.table.name);
        out.string(a::rule::CHAIN, &place.chain.name);
        out.be64(a::rule::HANDLE, rule.handle);
        if let Some(after) = place.after {
            out.be64(a::rule::POSITION, after);
        }
        out.nested(a::rule::EXPRESSIONS, |out| {
            for expression in &rule.expressions {
                expr::write(&**expression, out, ITEM, place.table, place.reset);
            }
        });
        if !rule.userdata.is_empty() {
            out.bytes(a::rule::USERDATA, &rule.userdata);
        }
    })
}

/// Writes a set that has `count` elements.
pub fn set(
    writer: &mut Writer,
    header: Header,
    body: Generic,
    table: &Table,
    set: &Set,
    count: usize,
) -> bool {
    writer.message(header, &body, |out| {
        describe_set(out, header, table, set, Some(count));
    })
}

/// Writes what a set is, without the elements in it.
pub(super) fn describe_set(
    out: &mut AttributeWriter,
    header: Header,
    table: &Table,
    set: &Set,
    count: Option<usize>,
) {
    out.string(a::set::TABLE, &table.name);
    out.string(a::set::NAME, &set.name);
    out.be64(a::set::HANDLE, set.handle);
    if is_farewell(header) {
        return;
    }
    if set.flags != 0 {
        out.be32(a::set::FLAGS, set.flags);
    }
    out.be32(a::set::KEY_TYPE, set.key_type);
    out.be32(a::set::KEY_LENGTH, set.key_length as u32);
    if set.is(flag::MAP) {
        out.be32(a::set::DATA_TYPE, set.data_type);
        out.be32(a::set::DATA_LENGTH, set.data_length as u32);
    }
    if set.is(flag::OBJECT) {
        out.be32(a::set::OBJECT_TYPE, set.object_type);
    }
    if set.timeout != 0 {
        out.be64(a::set::TIMEOUT, set.timeout);
    }
    if set.gc_interval != 0 {
        out.be32(a::set::GC_INTERVAL, set.gc_interval);
    }
    if set.policy != 0 {
        out.be32(a::set::POLICY, set.policy);
    }
    if !set.userdata.is_empty() {
        out.bytes(a::set::USERDATA, &set.userdata);
    }
    out.nested(a::set::DESCRIPTION, |out| {
        if set.size != 0 {
            out.be32(a::set::SIZE, set.size);
        }
        if set.fields.len() > 1 {
            out.nested(a::set::FIELDS, |out| {
                for &length in &*set.fields {
                    out.nested(ITEM, |out| out.be32(1, length.into()));
                }
            });
        }
    });
    out.string(a::set::BACKEND, set.backend().as_bytes());
    if let Some(count) = count {
        out.be32(a::set::COUNT, count as u32);
    }
    match &*set.expressions {
        [] => {}
        [one] => expr::write(&**one, out, a::set::EXPRESSION, table, false),
        several => out.nested(a::set::EXPRESSIONS, |out| {
            for one in several {
                expr::write(&**one, out, ITEM, table, false);
            }
        }),
    }
}

fn element(
    out: &mut AttributeWriter,
    table: &Table,
    set: &Set,
    element: &Element,
    now: Instant,
    reset: bool,
) {
    out.nested(ITEM, |out| {
        if !element.is_catch_all() {
            write_value(out, a::element::KEY, element.key.as_slice());
        }
        if let Some(end) = &element.end {
            write_value(out, a::element::KEY_END, end.as_slice());
        }
        if let Some(data) = &element.data {
            data.write(out, a::element::DATA, table);
        }
        match &element.expressions[..] {
            [] => {}
            [one] => expr::write(&**one, out, a::element::EXPRESSION, table, reset),
            several => out.nested(a::element::EXPRESSIONS, |out| {
                for one in several {
                    expr::write(&**one, out, ITEM, table, reset);
                }
            }),
        }
        if let Some(object) = element.object.and_then(|place| table.object(place)) {
            out.string(a::element::OBJECT, &object.name);
        }
        if element.flags != 0 {
            out.be32(a::element::FLAGS, element.flags);
        }
        let timeout = element.timeout.load(Relaxed) / 1_000_000;
        if timeout != set.timeout && !element.is_end() {
            out.be64(a::element::TIMEOUT, timeout);
        }
        let expires = element.expires.load(Relaxed);
        if expires != 0 {
            let left = Instant(expires).since(now).as_millis() as u64;
            out.be64(a::element::EXPIRATION, left);
        }
        if !element.userdata.is_empty() {
            out.bytes(a::element::USERDATA, &element.userdata);
        }
    });
}

pub fn elements(
    writer: &mut Writer,
    header: Header,
    body: Generic,
    table: &Table,
    set: &Set,
    list: &[Arc<Element>],
    reset: bool,
) -> bool {
    let now = crate::lock::now();
    writer.message(header, &body, |out| {
        out.string(a::elements::TABLE, &table.name);
        out.string(a::elements::SET, &set.name);
        out.nested(a::elements::LIST, |out| {
            for one in list {
                element(out, table, set, one, now, reset);
            }
        });
    })
}

pub fn object(
    writer: &mut Writer,
    header: Header,
    body: Generic,
    table: &Table,
    object: &Object,
    reset: bool,
) -> bool {
    writer.message(header, &body, |out| {
        out.string(a::object::TABLE, &table.name);
        out.string(a::object::NAME, &object.name);
        out.be32(a::object::KIND, object.kind);
        out.be64(a::object::HANDLE, object.handle);
        if is_farewell(header) {
            return;
        }
        out.be32(a::object::USE, object.uses);
        out.nested(a::object::DATA, |out| object.state.write(out, table, reset));
        if !object.userdata.is_empty() {
            out.bytes(a::object::USERDATA, &object.userdata);
        }
    })
}
