//! The sets of ipset in a [record](crate::record): each with its elements, and
//! those that list others after all the rest.

use alloc::{format, string::String, sync::Arc};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};

use abi::Errno;
use net::{
    hash::Secret,
    netlink::{AttributeWriter, Message},
};

use super::{
    netlink::SUBSYSTEM, Config, Element, Extension, Key, Local, Named, Prefix, Set, Sets, Skb,
    Slot, KINDS,
};
use crate::{
    context::Host,
    lock::{Lock, PerCpu},
    meter::Meter,
    record::{text, Out},
    ruleset::{Limits, ITEM},
    wire::{Attrs, Generic, Put, Refused, Result},
};

/// The messages.
const SET: u8 = 1;
const ELEMENTS: u8 = 2;

/// The attributes of a set. The index is in both messages.
const INDEX: u16 = 1;
const NAME: u16 = 2;
const KIND: u16 = 3;
const FAMILY: u16 = 4;
const REVISION: u16 = 5;
const FLAGS: u16 = 6;
const TIMEOUT: u16 = 7;
const MOST: u16 = 8;
const HASHSIZE: u16 = 9;
const BUCKETSIZE: u16 = 10;
const INITVAL: u16 = 11;
const NETMASK: u16 = 12;
const MASK: u16 = 13;
const MARKMASK: u16 = 14;
const FIRST: u16 = 15;
const LAST: u16 = 16;
const SECRET: u16 = 17;
const LIST: u16 = 18;

/// The attributes of an element.
mod element {
    /// The two addresses, the mark, the port, the protocol and the lengths of
    /// the prefixes, unless the element is a set.
    pub const KEY: u16 = 1;
    /// The index and the name of that set.
    pub const MEMBER: u16 = 2;
    pub const MEMBER_NAME: u16 = 3;
    pub const FLAGS: u16 = 4;
    /// Nanoseconds since the machine started.
    pub const EXPIRES: u16 = 5;
    pub const MAC: u16 = 6;
    /// Packets and bytes, and the others only with them.
    pub const COUNTS: u16 = 7;
    pub const COMMENT: u16 = 8;
    pub const MARK: u16 = 9;
    pub const PRIORITY: u16 = 10;
    pub const QUEUE: u16 = 11;
}

/// How many elements there are in a message, so that the list is no longer than
/// an attribute can be.
const SOME: usize = 64;

/// The bytes of a [`Key`].
const KEY: usize = 42;

impl Key {
    fn to_bytes(self) -> [u8; KEY] {
        let Key {
            ip: [first, second],
            mark,
            port,
            proto,
            prefix: Prefix([x, y], z),
        } = self;
        let mut bytes = [0; KEY];
        bytes[..16].copy_from_slice(&first.to_be_bytes());
        bytes[16..32].copy_from_slice(&second.to_be_bytes());
        bytes[32..36].copy_from_slice(&mark.to_be_bytes());
        bytes[36..38].copy_from_slice(&port.to_be_bytes());
        bytes[38..].copy_from_slice(&[proto, x, y, z]);
        bytes
    }

    fn from_bytes(bytes: &[u8; KEY]) -> Option<Key> {
        let (first, rest) = bytes.split_first_chunk()?;
        let (second, rest) = rest.split_first_chunk()?;
        let (mark, rest) = rest.split_first_chunk()?;
        let (port, &[proto, x, y, z]) = rest.split_first_chunk()? else {
            return None;
        };
        Some(Key {
            ip: [u128::from_be_bytes(*first), u128::from_be_bytes(*second)],
            mark: u32::from_be_bytes(*mark),
            port: u16::from_be_bytes(*port),
            proto,
            prefix: Prefix([x, y], z),
        })
    }
}

impl Sets {
    pub(crate) fn record(&self, out: &mut Out) -> crate::record::Result<()> {
        for lists in [false, true] {
            let count = self.slots.lock().len();
            for at in 0..count {
                let named = self.slots.lock().get(at).and_then(Clone::clone);
                let Some(Named { name, slot }) = named else {
                    continue;
                };
                let set = slot.get();
                if set.config.list() == lists {
                    set.record(&name, slot.index, out)?;
                }
            }
        }
        Ok(())
    }
}

impl Set {
    fn record(&self, name: &[u8], index: u16, out: &mut Out) -> crate::record::Result<()> {
        let Config {
            kind,
            family,
            revision,
            flags,
            timeout,
            max,
            hashsize,
            bucketsize,
            initval,
            netmask,
            mask,
            markmask,
            range,
        } = &self.config;
        out.message(SUBSYSTEM, SET, 0, |out| {
            out.be16(INDEX, index);
            out.bytes(NAME, name);
            out.bytes(KIND, kind.name);
            out.u8(FAMILY, *family);
            out.u8(REVISION, *revision);
            out.be32(FLAGS, *flags);
            if let Some(timeout) = timeout {
                out.be32(TIMEOUT, *timeout);
            }
            out.be32(MOST, *max);
            out.be32(HASHSIZE, *hashsize);
            out.u8(BUCKETSIZE, *bucketsize);
            out.be32(INITVAL, *initval);
            out.u8(NETMASK, *netmask);
            out.bytes(MASK, &mask.to_be_bytes());
            out.be32(MARKMASK, *markmask);
            if let Some((first, last)) = range {
                out.be32(FIRST, *first);
                out.be32(LAST, *last);
            }
            out.words64(SECRET, &self.secret.0);
        })?;
        let mut done = 0;
        let mut is_over = !self.config.list();
        while !is_over {
            let members = |out: &mut AttributeWriter| {
                let state = self.state.lock();
                let some = state.members.from(done).take(SOME);
                for member in some {
                    let (Named { name, slot }, element) = &**member;
                    element.record(out, |out| {
                        out.be16(element::MEMBER, slot.index);
                        out.bytes(element::MEMBER_NAME, name);
                    });
                    done += 1;
                }
                is_over = done >= state.members.len();
            };
            out.message(SUBSYSTEM, ELEMENTS, 0, |out| {
                out.be16(INDEX, index);
                out.nested(LIST, members);
            })?;
        }
        for part in &self.parts {
            let mut from = 0;
            let mut is_over = part.lock().is_empty();
            while !is_over {
                let mut left = SOME;
                out.message(SUBSYSTEM, ELEMENTS, 0, |out| {
                    out.be16(INDEX, index);
                    out.nested(LIST, |out| {
                        let visit = |_, one: &Element| {
                            one.record(out, |out| out.bytes(element::KEY, &one.key.to_bytes()));
                        };
                        is_over = part.lock().page(&mut from, &mut left, visit);
                    });
                })?;
            }
        }
        Ok(())
    }
}

impl Element {
    fn record(&self, out: &mut AttributeWriter, name: impl FnOnce(&mut AttributeWriter)) {
        let Element {
            key: _,
            expires,
            flags,
            extra,
            mac,
        } = self;
        out.nested(ITEM, |out| {
            name(out);
            if *flags != 0 {
                out.be32(element::FLAGS, *flags);
            }
            if *expires != 0 {
                out.be64(element::EXPIRES, *expires);
            }
            let mac = mac.load(Relaxed);
            if mac != 0 {
                out.be64(element::MAC, mac);
            }
            let Some(extra) = extra else {
                return;
            };
            let Extension {
                packets,
                bytes,
                comment,
                skb:
                    Skb {
                        mark,
                        priority,
                        queue,
                    },
            } = &**extra;
            let counts = [packets, bytes].map(|count| count.load(Relaxed));
            out.words64(element::COUNTS, &counts);
            if !comment.is_empty() {
                out.bytes(element::COMMENT, comment);
            }
            if *mark != 0 {
                out.be64(element::MARK, *mark);
            }
            if *priority != 0 {
                out.be32(element::PRIORITY, *priority);
            }
            if *queue != 0 {
                out.be16(element::QUEUE, *queue);
            }
        });
    }
}

/// What a message is about, for a person.
pub(crate) fn name(message: &Message) -> String {
    let rest = message.parse::<Generic>().map_or(&[][..], |(_, rest)| rest);
    let attrs = Attrs::new(rest);
    match message.header.kind as u8 {
        SET => format!("ipset {}", text(attrs.get(NAME).unwrap_or_default())),
        _ => {
            let index = attrs.be16(INDEX).ok().flatten().unwrap_or(u16::MAX);
            format!("an element of ipset {index}")
        }
    }
}

/// Makes sets of the messages of a record.
pub(crate) struct Reader<'a> {
    sets: &'a Sets,
    limits: Limits,
    meter: Meter<'a>,
}

/// About how many bytes a set takes without its elements, but for what each CPU
/// has of it, and an element without its comment and the name of its set.
const OF_SET: usize = 4096;
const OF_ELEMENT: usize = 512;

fn invalid() -> Refused {
    Errno::EINVAL.into()
}

impl<'a> Reader<'a> {
    pub fn new(sets: &'a Sets, limits: Limits, host: &'a dyn Host) -> Reader<'a> {
        Reader {
            sets,
            limits,
            meter: Meter::new(host),
        }
    }

    pub fn take(&mut self, message: &Message) -> core::result::Result<(), Errno> {
        let (_, rest) = message.parse::<Generic>().map_err(|_| Errno::EINVAL)?;
        let attrs = &Attrs::new(rest);
        let taken = match message.header.kind as u8 {
            SET => self.set(attrs),
            ELEMENTS => self.elements(attrs),
            _ => Err(invalid()),
        };
        taken.map_err(|refused| refused.errno)
    }

    fn set(&mut self, attrs: &Attrs) -> Result<()> {
        let name = attrs.get(NAME).ok_or_else(invalid)?;
        let index = attrs.be16(INDEX)?.ok_or_else(invalid)?;
        if index == u16::MAX || self.sets.at(index).is_some() || self.sets.find(name).is_some() {
            return Err(Errno::EEXIST.into());
        }
        let secret = Secret(attrs.words64(SECRET)?.ok_or_else(invalid)?);
        self.meter.take(OF_SET + PerCpu::<Lock<Local>>::size())?;
        let local = PerCpu::default();
        let (budget, cpus) = (self.sets.budget.clone(), local.iter().count());
        // What the kernel before had is no more than there may be.
        let set = Set::new(Config::recorded(attrs)?, secret, budget, usize::MAX, cpus);
        let mut set = set.map_err(|_| Errno::ENOMEM)?;
        Arc::get_mut(&mut set).ok_or_else(invalid)?.limit = self.limits.memory;
        let slot = Slot {
            local,
            dumps: AtomicUsize::new(0),
            index,
        };
        slot.publish(&set);
        let mut slots = self.sets.slots.lock();
        while slots.len() <= index.into() {
            slots.push(None);
        }
        slots[index.into()] = Some(Named {
            name: name.into(),
            slot: Arc::new(slot),
        });
        Ok(())
    }

    fn elements(&mut self, attrs: &Attrs) -> Result<()> {
        let index = attrs.be16(INDEX)?.ok_or_else(invalid)?;
        let set = self.sets.at(index).ok_or(Errno::ENOENT)?.get();
        for (_, one) in attrs.nested(LIST).ok_or_else(invalid)?.iter() {
            self.meter.take(OF_ELEMENT + one.len())?;
            let one = Attrs::new(one);
            let mut element = Element::recorded(&one)?;
            if set.config.list() {
                let member = one.be16(element::MEMBER)?.ok_or_else(invalid)?;
                let slot = self.sets.at(member).ok_or(Errno::ENOENT)?;
                if slot.get().config.list() {
                    return Err(invalid());
                }
                let named = Named {
                    name: one.get(element::MEMBER_NAME).ok_or_else(invalid)?.into(),
                    slot,
                };
                let mut state = set.state.lock();
                set.hold(&mut state, &element);
                state.members.push(Arc::new((named, element)));
                continue;
            }
            let key = one.get(element::KEY).and_then(|key| key.try_into().ok());
            element.key = key.and_then(Key::from_bytes).ok_or_else(invalid)?;
            let Prefix([x, y], z) = element.key.prefix;
            if x.max(y) > set.config.width() + 1 || z > 128 {
                return Err(invalid());
            }
            set.put(element).map_err(|_| Errno::EEXIST)?;
        }
        Ok(())
    }
}

impl Config {
    fn recorded(attrs: &Attrs) -> Result<Config> {
        let byte = |kind| attrs.u8(kind)?.ok_or_else(invalid);
        let name = attrs.get(KIND).ok_or_else(invalid)?;
        let kind = KINDS.iter().find(|kind| kind.name == name);
        let mask = attrs.get(MASK).and_then(|mask| mask.try_into().ok());
        let config = Config {
            kind: kind.ok_or(Errno::ENOENT)?,
            family: byte(FAMILY)?,
            revision: byte(REVISION)?,
            flags: attrs.need32(FLAGS)?,
            timeout: attrs.be32(TIMEOUT)?,
            max: attrs.need32(MOST)?,
            hashsize: attrs.need32(HASHSIZE)?,
            bucketsize: byte(BUCKETSIZE)?,
            initval: attrs.need32(INITVAL)?,
            netmask: byte(NETMASK)?,
            mask: u128::from_be_bytes(mask.ok_or_else(invalid)?),
            markmask: attrs.need32(MARKMASK)?,
            range: attrs.be32(FIRST)?.zip(attrs.be32(LAST)?),
        };
        let has_range = config.kind.name.starts_with(b"bitmap:");
        let fits = config.netmask <= config.width()
            // What a program may ask for.
            && (2..=12).contains(&config.bucketsize)
            && config.hashsize != 0
            && config.range.is_some() == has_range;
        match fits {
            true => Ok(config),
            false => Err(invalid()),
        }
    }
}

impl Element {
    /// All of one but its key.
    fn recorded(attrs: &Attrs) -> Result<Element> {
        let extra = match attrs.words64(element::COUNTS)? {
            Some([packets, bytes]) => Some(alloc::boxed::Box::new(Extension {
                packets: packets.into(),
                bytes: bytes.into(),
                comment: attrs.get(element::COMMENT).unwrap_or_default().into(),
                skb: Skb {
                    mark: attrs.be64(element::MARK)?.unwrap_or(0),
                    priority: attrs.be32(element::PRIORITY)?.unwrap_or(0),
                    queue: attrs.be16(element::QUEUE)?.unwrap_or(0),
                },
            })),
            None => None,
        };
        Ok(Element {
            key: Key::default(),
            expires: attrs.be64(element::EXPIRES)?.unwrap_or(0),
            flags: attrs.be32(element::FLAGS)?.unwrap_or(0),
            extra,
            mac: AtomicU64::new(attrs.be64(element::MAC)?.unwrap_or(0)),
        })
    }
}
