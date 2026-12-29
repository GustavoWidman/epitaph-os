//! Protocols 6 and 7 of NFNL_SUBSYS_IPSET. ipset's own errors are above
//! the range of system call error numbers and travel in NLMSG_ERROR.

use super::*;
use crate::{
    context::Host,
    meter::Meter,
    ruleset::Limits,
    wire::{message_type, Generic, Put, NESTED},
};
use net::netlink::{flags, AttributeWriter, Header, Message, Writer, HEADER};

mod dump;
mod element;
pub use dump::Dump;

pub const SUBSYSTEM: u8 = 6;

mod command {
    pub const PROTOCOL: u8 = 1;
    pub const CREATE: u8 = 2;
    pub const DESTROY: u8 = 3;
    pub const FLUSH: u8 = 4;
    pub const RENAME: u8 = 5;
    pub const SWAP: u8 = 6;
    pub const LIST: u8 = 7;
    pub const SAVE: u8 = 8;
    pub const ADD: u8 = 9;
    pub const DEL: u8 = 10;
    pub const TEST: u8 = 11;
    pub const HEADER: u8 = 12;
    pub const TYPE: u8 = 13;
    pub const GET_BYNAME: u8 = 14;
    pub const GET_BYINDEX: u8 = 15;
}

/// The operations of `SO_IP_SET`.
mod option {
    pub const GET_BYNAME: u32 = 6;
    pub const GET_BYINDEX: u32 = 7;
    pub const GET_FNAME: u32 = 8;
    pub const VERSION: u32 = 0x100;
}

/// The versions of the protocol.
const OLDEST: u8 = 6;
const NEWEST: u8 = 7;

/// In an attribute's kind: the value is in network byte order.
const ORDER: u16 = 0x4000;
const VERSION: u16 = 1;
const FAMILY: u16 = 5;
const LISTED: u16 = 6;
const TYPE: u16 = 3;
const SETNAME: u16 = 2;
const REVISION: u16 = 4;
const DATA: u16 = 7;
const ADT: u16 = 8;
const LINE: u16 = 9;
const OLDEST_VERSION: u16 = 10;
const INDEX: u16 = 11;

// The numbers of create and element attributes overlap above 16.
const IP: u16 = 1;
const IP_TO: u16 = 2;
const CIDR: u16 = 3;
const PORT: u16 = 4;
const PORT_TO: u16 = 5;
const TIMEOUT: u16 = 6;
const PROTO: u16 = 7;
const FLAGS: u16 = 8;
const MARK: u16 = 10;
const MARKMASK: u16 = 11;
const BITMASK: u16 = 12;
const INITVAL: u16 = 17;
const HASHSIZE: u16 = 18;
const MAXELEM: u16 = 19;
const NETMASK: u16 = 20;
const BUCKETSIZE: u16 = 21;
const SIZE: u16 = 23;
const ETHER: u16 = 17;
const NAME: u16 = 18;
const REF: u16 = 19;
const IP2: u16 = 20;
const CIDR2: u16 = 21;
const IP2_TO: u16 = 22;
const IFACE: u16 = 23;
const BYTES: u16 = 24;
const PACKETS: u16 = 25;
const TEXT: u16 = 26;
const SKBMARK: u16 = 27;
const PRIORITY: u16 = 28;
const QUEUE: u16 = 29;

const NOENT: i32 = Errno::ENOENT as i32;
const INVALID: i32 = Errno::EINVAL as i32;

pub enum Reply {
    Done,
    Message(Vec<u8>),
    Error(Vec<u8>),
    Dump(Dump),
}

fn attributes<'a>(
    mut bytes: &'a [u8],
    mut visit: impl FnMut(u16, &'a [u8]) -> Result<()>,
) -> Result<()> {
    while !bytes.is_empty() {
        let &[a, b, c, d] = bytes.first_chunk().ok_or(PROTOCOL)?;
        let len = u16::from_ne_bytes([a, b]) as usize;
        visit(
            u16::from_ne_bytes([c, d]),
            bytes.get(4..len).ok_or(PROTOCOL)?,
        )?;
        bytes = bytes.get(len.next_multiple_of(4)..).unwrap_or_default();
    }
    Ok(())
}

/// Index an attribute stream once, including the flags on each attribute.
struct Attrs<'a>([Option<(u16, &'a [u8])>; 31]);
impl<'a> Attrs<'a> {
    fn parse(bytes: &'a [u8]) -> Result<Self> {
        let mut a = Self([None; 31]);
        attributes(bytes, |kind, data| {
            let index = kind & 0x3fff;
            if let Some(slot) = a.0.get_mut(index as usize) {
                *slot = Some((kind ^ index, data));
            }
            Ok(())
        })?;
        Ok(a)
    }
    fn has(&self, k: u16) -> bool {
        self.0[k as usize].is_some()
    }
    fn raw(&self, k: u16) -> Result<&'a [u8]> {
        Ok(self.0[k as usize].ok_or(PROTOCOL)?.1)
    }
    fn array<const N: usize>(&self, k: u16) -> Result<[u8; N]> {
        self.raw(k)?.try_into().map_err(|_| PROTOCOL)
    }
    fn nested(&self, k: u16) -> Result<&'a [u8]> {
        match self.0[k as usize] {
            Some((NESTED, d)) => Ok(d),
            _ => Err(PROTOCOL),
        }
    }
    fn string(&self, k: u16, max: usize) -> Result<&'a [u8]> {
        let raw = self.raw(k)?;
        let end = raw.iter().position(|&n| n == 0).ok_or(PROTOCOL)?;
        if end > max {
            return Err(PROTOCOL);
        }
        Ok(&raw[..end])
    }
    fn name(&self, k: u16) -> Result<&'a [u8]> {
        self.string(k, 31)
    }
    fn byte(&self, k: u16) -> Result<u8> {
        Ok(self.array::<1>(k)?[0])
    }
    fn number(&self, k: u16, default: u32) -> Result<u32> {
        match self.0[k as usize] {
            None => Ok(default),
            Some((ORDER, _)) => Ok(u32::from_be_bytes(self.array(k)?)),
            _ => Err(PROTOCOL),
        }
    }
    fn small(&self, k: u16) -> Result<u16> {
        if !matches!(self.0[k as usize], Some((ORDER, _))) {
            return Err(PROTOCOL);
        }
        Ok(u16::from_be_bytes(self.array(k)?))
    }
    fn large(&self, k: u16, default: u64) -> Result<u64> {
        match self.0[k as usize] {
            None => Ok(default),
            Some((ORDER, _)) => Ok(u64::from_be_bytes(self.array(k)?)),
            _ => Err(PROTOCOL),
        }
    }
    fn address(&self, k: u16, width: u8) -> Result<u128> {
        let mut address = None;
        attributes(self.nested(k)?, |kind, bytes| {
            if width == 32 && kind == 1 | ORDER {
                address = Some(u128::from(u32::from_be_bytes(
                    bytes.try_into().map_err(|_| error::IPADDR_IPV4)?,
                )))
            }
            if width == 128 && kind == 2 | ORDER {
                address = Some(u128::from_be_bytes(
                    bytes.try_into().map_err(|_| error::IPADDR_IPV6)?,
                ))
            }
            Ok(())
        })?;
        address.ok_or(if width == 32 {
            error::IPADDR_IPV4
        } else {
            error::IPADDR_IPV6
        })
    }
}

fn header(h: Header, proto: u8, fill: impl FnOnce(&mut AttributeWriter)) -> Reply {
    let mut writer = Writer::new(usize::MAX);
    writer.message(
        h,
        &Generic {
            family: 2,
            ..Generic::default()
        },
        |out| {
            out.u8(VERSION, proto);
            fill(out);
        },
    );
    Reply::Message(writer.into_bytes())
}

fn kind_of(a: &Attrs) -> Result<&'static Kind> {
    let name = a.name(TYPE)?;
    KINDS
        .iter()
        .find(|k| k.name == name)
        .ok_or(error::FIND_TYPE)
}

impl Sets {
    pub fn request(&self, port: u32, message: &Message, host: &dyn Host, limits: Limits) -> Reply {
        let mut line = None;
        match self.handle(port, message, host, limits, &mut line) {
            Ok(answer) => answer,
            Err(code) => {
                let mut w = Writer::new(usize::MAX);
                w.acknowledge(port, message, code, None, None, false);
                let mut data = w.into_bytes();
                if let Some((at, n)) = line {
                    data[HEADER + 4 + at..HEADER + 8 + at].copy_from_slice(&n);
                }
                Reply::Error(data)
            }
        }
    }

    fn handle(
        &self,
        port: u32,
        message: &Message,
        host: &dyn Host,
        limits: Limits,
        line: &mut Option<(usize, [u8; 4])>,
    ) -> Result<Reply> {
        let (_, body) = message.parse::<Generic>().map_err(|_| PROTOCOL)?;
        let a = Attrs::parse(body)?;
        let cmd = message.header.kind as u8;
        let proto = a.byte(VERSION)?;
        let h = Header {
            port,
            flags: 0,
            ..message.header
        };
        if cmd == command::PROTOCOL {
            return Ok(header(h, NEWEST, |o| o.u8(OLDEST_VERSION, OLDEST)));
        }
        if proto < OLDEST || (cmd >= command::GET_BYNAME && proto != NEWEST) {
            return Err(PROTOCOL);
        }
        let exist = message.header.flags & flags::EXCL == 0;
        let name = if a.has(SETNAME) {
            Some(a.name(SETNAME)?)
        } else {
            None
        };
        let get = || self.find(name.ok_or(PROTOCOL)?).ok_or(NOENT);
        match cmd {
            command::CREATE => {
                let name = name.ok_or(PROTOCOL)?;
                let c = Config::parse(&a, host)?;
                if let Some(slot) = self.find(name) {
                    let set = slot.get();
                    let old = &set.config;
                    if exist
                        && c.kind.name == old.kind.name
                        && c.family == old.family
                        && c.max == old.max
                        && c.range == old.range
                        && c.flags == old.flags
                        && c.timeout == old.timeout
                        && c.mask == old.mask
                        && c.markmask == old.markmask
                    {
                        return Ok(Reply::Done);
                    }
                    return Err(Errno::EEXIST as i32);
                }
                let word = || u64::from(host.random()) << 32 | u64::from(host.random());
                let local = PerCpu::default();
                let secret = Secret([word() ^ u64::from(c.initval), word()]);
                let set = Set::new(
                    c,
                    secret,
                    self.budget.clone(),
                    limits.memory,
                    local.iter().count(),
                )?;
                let mut slots = self.slots.lock();
                let at = slots
                    .iter()
                    .position(Option::is_none)
                    .unwrap_or(slots.len());
                if at >= u16::MAX as usize {
                    return Err(error::MAX_SETS);
                }
                let slot = Arc::new(Slot {
                    local,
                    dumps: AtomicUsize::new(0),
                    index: at as u16,
                });
                slot.publish(&set);
                if at == slots.len() {
                    slots.push(None)
                }
                slots[at] = Some(Named {
                    name: name.into(),
                    slot,
                });
            }
            command::DESTROY => {
                self.expire_lists(host.now().0);
                let mut slots = self.slots.lock();
                if let Some(name) = name {
                    let Some(entry) = slots
                        .iter_mut()
                        .find(|e| e.as_ref().is_some_and(|e| e.name.as_ref() == name))
                    else {
                        return if exist { Ok(Reply::Done) } else { Err(NOENT) };
                    };
                    if entry
                        .as_ref()
                        .is_some_and(|e| Arc::strong_count(&e.slot) > 1)
                    {
                        return Err(error::BUSY);
                    }
                    let removed = entry.take();
                    drop(slots);
                    drop(removed);
                } else {
                    if slots
                        .iter()
                        .flatten()
                        .any(|e| Arc::strong_count(&e.slot) > 1)
                    {
                        return Err(error::BUSY);
                    }
                    drop(slots);
                    self.clear();
                }
            }
            command::FLUSH => {
                self.each(name, host, |e| {
                    e.slot.get().purge(0, true);
                    Ok(())
                })?;
            }
            command::RENAME => {
                self.expire_lists(host.now().0);
                let from = get()?;
                let to = a.name(TYPE)?;
                if Arc::strong_count(&from) > 2 {
                    return Err(error::REFERENCED);
                }
                if self.find(to).is_some() {
                    return Err(error::EXIST_SETNAME2);
                }
                if let Some(Some(entry)) = self.slots.lock().get_mut(from.index as usize) {
                    entry.name = to.into();
                }
            }
            command::SWAP => {
                let from = get()?;
                let to = self.find(a.name(TYPE)?).ok_or(error::EXIST_SETNAME2)?;
                let (left, right) = (from.get(), to.get());
                if left.config.fields() != right.config.fields()
                    || left.config.family != right.config.family
                {
                    return Err(error::TYPE_MISMATCH);
                }
                if from.dumps.load(Relaxed) != 0 || to.dumps.load(Relaxed) != 0 {
                    return Err(Errno::EBUSY as i32);
                }
                from.publish(&right);
                to.publish(&left);
            }
            command::LIST | command::SAVE => {
                let mut dump = Dump::new(h, proto, a.number(LISTED, 0)?, host.now().0);
                let meter = Meter::new(host);
                for lists in [false, true] {
                    self.each(name, host, |e| match e.slot.get().config.list() == lists {
                        true => dump.add(e, &meter),
                        false => Ok(()),
                    })?;
                }
                return Ok(Reply::Dump(dump));
            }
            command::ADD | command::DEL | command::TEST => {
                let set = get()?.get();
                let now = host.now().0;
                let mut work = 0;
                let mut apply = |bytes: &[u8]| {
                    let d = Attrs::parse(bytes)?;
                    if a.has(LINE) && d.has(LINE) {
                        let at = a.raw(LINE)?.as_ptr() as usize - message.whole.as_ptr() as usize;
                        a.array::<4>(LINE)?;
                        *line = Some((at, d.array(LINE)?));
                    }
                    set.apply(self, &d, cmd, exist, now, host, &mut work)
                };
                if a.has(ADT) {
                    if a.has(DATA) || !a.has(LINE) || cmd == command::TEST {
                        return Err(PROTOCOL);
                    }
                    attributes(a.nested(ADT)?, |k, d| {
                        if k == DATA | NESTED {
                            apply(d)
                        } else {
                            Err(PROTOCOL)
                        }
                    })?;
                } else {
                    apply(a.nested(DATA)?)?;
                }
            }
            command::HEADER => {
                let set = get()?.get();
                let name = name.ok_or(PROTOCOL)?;
                return Ok(header(h, proto, |o| {
                    o.string(SETNAME, name);
                    set.config.describe(o);
                }));
            }
            command::TYPE => {
                let kind = kind_of(&a)?;
                let family = a.byte(FAMILY)?;
                return Ok(header(h, proto, |o| {
                    o.string(TYPE, kind.name);
                    o.u8(FAMILY, family);
                    o.u8(REVISION, kind.revision);
                    o.u8(OLDEST_VERSION, 0);
                }));
            }
            command::GET_BYNAME => {
                let slot = get()?;
                return Ok(header(h, proto, |o| {
                    o.u8(FAMILY, slot.get().config.family);
                    o.be16(INDEX | ORDER, slot.index);
                }));
            }
            command::GET_BYINDEX => {
                let slots = self.slots.lock();
                let entry = slots
                    .get(a.small(INDEX)? as usize)
                    .and_then(Option::as_ref)
                    .ok_or(NOENT)?;
                return Ok(header(h, proto, |o| o.string(SETNAME, &entry.name)));
            }
            _ => return Err(INVALID),
        }
        Ok(Reply::Done)
    }

    /// Visits the set with `name`, or all of them. Nobody adds or removes one
    /// meanwhile.
    fn each(
        &self,
        name: Option<&[u8]>,
        host: &dyn Host,
        mut visit: impl FnMut(Named) -> Result<()>,
    ) -> Result<()> {
        /// How many sets go at a time.
        const SOME: usize = 64;
        let mut some = Vec::with_capacity(SOME);
        let (mut at, mut found) = (0, false);
        loop {
            let slots = self.slots.lock();
            let mut left = slots.from(at).peekable();
            if left.peek().is_none() {
                break;
            }
            let is_meant = |e: &&Named| name.is_none_or(|n| n == e.name.as_ref());
            some.extend(left.take(SOME).flatten().filter(is_meant).cloned());
            drop(slots);
            at += SOME;
            for e in some.drain(..) {
                found = true;
                visit(e)?;
                host.breathe().map_err(|errno| errno as i32)?;
            }
        }
        match found || name.is_none() {
            true => Ok(()),
            false => Err(NOENT),
        }
    }
    fn expire_lists(&self, now: u64) {
        for entry in self.slots.lock().iter().flatten() {
            let set = entry.slot.get();
            if set.config.list() && set.config.timeout.is_some() {
                set.purge(now, false);
            }
        }
    }

    /// SO_IP_SET uses native byte order and an in/out union of name and index.
    pub fn sockopt(&self, data: &mut [u8]) -> core::result::Result<(), Errno> {
        let &[a, b, c, d, e, f, g, h] = data.first_chunk().ok_or(Errno::EINVAL)?;
        let op = u32::from_ne_bytes([a, b, c, d]);
        if op < option::VERSION && u32::from_ne_bytes([e, f, g, h]) < OLDEST.into() {
            return Err(Errno::EPROTO);
        }
        match (op, data.len()) {
            (option::VERSION, 8) => data[4..8].copy_from_slice(&u32::from(NEWEST).to_ne_bytes()),
            (option::GET_BYNAME, 40) | (option::GET_FNAME, 44) => {
                let at = data.len() - 32;
                data[at + 31] = 0;
                let name = data[at..].split(|&b| b == 0).next().unwrap_or_default();
                let slot = self.find(name);
                let index = slot.as_ref().map_or(u16::MAX, |s| s.index);
                data[at..at + 2].copy_from_slice(&index.to_ne_bytes());
                if op == option::GET_FNAME {
                    if let Some(slot) = slot {
                        data[8..12]
                            .copy_from_slice(&u32::from(slot.get().config.family).to_ne_bytes());
                    }
                }
            }
            (option::GET_BYINDEX, 40) => {
                let index = u16::from_ne_bytes([data[8], data[9]]) as usize;
                let slots = self.slots.lock();
                if index >= slots.len().max(64) {
                    return Err(Errno::EINVAL);
                }
                data[8..].fill(0);
                if let Some(Some(e)) = slots.get(index) {
                    data[8..8 + e.name.len()].copy_from_slice(&e.name);
                }
            }
            _ => return Err(Errno::EINVAL),
        }
        Ok(())
    }
}

impl Config {
    fn parse(a: &Attrs, host: &dyn Host) -> Result<Self> {
        let kind = kind_of(a)?;
        let revision = a.byte(REVISION)?;
        if revision > kind.revision {
            return Err(error::FIND_TYPE);
        }
        let mut family = a.byte(FAMILY)?;
        if matches!(kind.fields, [Port] | [Mac] | [Name]) {
            family = 0
        } else if !matches!(family, 2 | 10) || (family == 10 && kind.name.starts_with(b"bitmap:")) {
            return Err(error::INVALID_FAMILY);
        }
        let d = Attrs::parse(if a.has(DATA) { a.nested(DATA)? } else { &[] })?;
        let width = if family == 10 { 128 } else { 32 };
        let netmask = if d.has(NETMASK) {
            d.byte(NETMASK)?
        } else {
            width
        };
        if netmask == 0 || netmask > width {
            return Err(error::INVALID_NETMASK);
        }
        let mask = if d.has(BITMASK) {
            if d.has(NETMASK) {
                return Err(error::BITMASK_NETMASK_EXCL);
            }
            let mask = d.address(BITMASK, width)?;
            if mask == 0 {
                return Err(error::INVALID_NETMASK);
            }
            mask
        } else {
            mask(netmask, width)
        };
        let markmask = d.number(MARKMASK, u32::MAX)?;
        if markmask == 0 {
            return Err(error::INVALID_MARKMASK);
        }
        let mut max = d.number(MAXELEM, 65536)?;
        let range = if kind.name.starts_with(b"bitmap:") {
            let (mut first, mut last) = if kind.fields == [Port] {
                (d.small(PORT)? as u32, d.small(PORT_TO)? as u32)
            } else {
                let mut lo = d.address(IP, 32)? as u32;
                let hi = if d.has(IP_TO) {
                    d.address(IP_TO, 32)? as u32
                } else {
                    let bits = d.byte(CIDR)?;
                    if bits > 32 {
                        return Err(error::INVALID_CIDR);
                    }
                    let m = super::mask(bits, 32) as u32;
                    lo &= m;
                    lo | !m
                };
                (lo, hi)
            };
            if last < first {
                core::mem::swap(&mut first, &mut last);
            }
            first &= mask as u32;
            last |= !(mask as u32);
            let count = (u64::from(last - first) >> (32 - netmask)) + 1;
            if count > 65536 {
                return Err(error::BITMAP_RANGE_SIZE);
            }
            max = count as u32;
            Some((first, last))
        } else {
            None
        };
        if kind.fields == [Name] {
            max = d.number(SIZE, 8)?.max(4);
        }
        let hashsize = d
            .number(HASHSIZE, 1024)?
            .max(64)
            .checked_next_power_of_two()
            .ok_or(MEMORY)?;
        let bucketsize = if d.has(BUCKETSIZE) {
            d.byte(BUCKETSIZE)?.clamp(2, 12).next_multiple_of(2)
        } else {
            12
        };
        Ok(Config {
            kind,
            family,
            revision,
            flags: d.number(FLAGS, 0)?,
            timeout: d.has(TIMEOUT).then(|| d.number(TIMEOUT, 0)).transpose()?,
            max: max.max(1),
            hashsize,
            bucketsize,
            initval: d.number(INITVAL, host.random())?,
            netmask,
            mask,
            markmask,
            range,
        })
    }
    fn describe(&self, o: &mut AttributeWriter) {
        o.string(TYPE, self.kind.name);
        o.u8(FAMILY, self.family);
        o.u8(REVISION, self.revision);
    }
}
