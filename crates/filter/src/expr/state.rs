//! Expressions that remember: counters, limits, quotas and the number of
//! connections. They are in rules, in the elements of sets, or objects of
//! their own with a name.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

use abi::Errno;
use net::netlink::AttributeWriter;

use super::{need, Build, Expression, Keeps, Op, Use};
use crate::{
    conntrack::{self, Conn, Counts, List, Whose},
    context::{Context, State},
    data::{Reg, Registers, Verdict},
    lock::{self, Lock, PerCpu},
    ruleset::Table,
    wire::{Attrs, Put, Result},
};

/// Reads the expression `name` with a new state.
pub fn parse(name: &[u8], attrs: &Attrs) -> Result<Arc<dyn Expression>> {
    Ok(match name {
        b"counter" => Arc::new(Counted(Arc::new(Counter::parse(attrs)?))),
        b"limit" => Arc::new(Limit::parse(attrs)?),
        b"quota" => Arc::new(Quota::parse(attrs)?),
        b"connlimit" => Arc::new(Connections::parse(attrs)?),
        b"last" => Arc::new(Last::parse(attrs)?),
        _ => return Err(Errno::EOPNOTSUPP.into()),
    })
}

fn verdict(goes_on: bool) -> Verdict {
    match goes_on {
        true => Verdict::Continue,
        false => Verdict::Break,
    }
}

/// Packets and their bytes, which every CPU counts on its own.
#[derive(Default)]
pub struct Counter(PerCpu<(AtomicU64, AtomicU64)>);

impl Counter {
    const BYTES: u16 = 1;
    const PACKETS: u16 = 2;

    /// How many bytes one takes.
    pub fn size() -> usize {
        PerCpu::<(AtomicU64, AtomicU64)>::size()
    }

    pub fn parse(attrs: &Attrs) -> Result<Counter> {
        let counter = Counter::default();
        let packets = attrs.be64(Self::PACKETS)?.unwrap_or(0);
        counter.add(packets, attrs.be64(Self::BYTES)?.unwrap_or(0));
        Ok(counter)
    }

    #[inline]
    pub fn add(&self, packets: u64, bytes: u64) {
        let own = self.0.own();
        own.0.fetch_add(packets, Relaxed);
        own.1.fetch_add(bytes, Relaxed);
    }

    #[inline]
    pub fn count(&self, context: &Context) {
        self.add(1, context.datagram.packet.len() as u64);
    }

    /// How many packets and bytes there were, taken off again if `reset`.
    pub fn read(&self, reset: bool) -> (u64, u64) {
        let take = |value: &AtomicU64| match reset {
            true => value.swap(0, Relaxed),
            false => value.load(Relaxed),
        };
        self.0.iter().fold((0, 0), |(packets, bytes), cell| {
            (
                packets.wrapping_add(take(&cell.0)),
                bytes.wrapping_add(take(&cell.1)),
            )
        })
    }

    pub fn write(&self, out: &mut AttributeWriter, reset: bool) {
        let (packets, bytes) = self.read(reset);
        out.be64(Self::BYTES, bytes);
        out.be64(Self::PACKETS, packets);
    }
}

/// A counter that a rule and the steps of its chain share.
struct Counted(Arc<Counter>);

impl Expression for Counted {
    fn name(&self) -> &'static str {
        "counter"
    }

    fn keeps(&self) -> Keeps {
        Keeps::Nothing
    }

    fn write(&self, out: &mut AttributeWriter, _: &Table, reset: bool) {
        self.0.write(out, reset);
    }

    fn run(&self, _: &mut Registers, context: &mut Context, _: &Table) -> Verdict {
        self.0.count(context);
        Verdict::Continue
    }

    fn op(&self) -> Option<Op> {
        Some(Op::Counter(self.0.clone()))
    }

    fn fresh(&self) -> Option<Arc<dyn Expression>> {
        Some(Arc::new(Counted(Arc::default())))
    }
}

/// A bucket of time that packets take from and that fills as time goes by.
#[derive(Default)]
pub struct Bucket {
    /// When it is full again, in nanoseconds.
    full: AtomicU64,
}

impl Bucket {
    /// Takes `cost` at time `now`, if that much is left of `size`.
    pub fn take(&self, now: u64, cost: u64, size: u64) -> bool {
        self.full
            .try_update(Relaxed, Relaxed, |full| {
                let full = full.max(now).checked_add(cost)?;
                (full - now <= size).then_some(full)
            })
            .is_ok()
    }

    pub fn keeps(&self) -> Keeps {
        Keeps::Number(self.full.load(Relaxed))
    }

    pub fn resume(&mut self, full: u64) {
        self.full = AtomicU64::new(full);
    }
}

/// So many packets or bytes in a time, and some at once.
pub struct Limit {
    rate: u64,
    /// In seconds.
    unit: u64,
    burst: u32,
    /// `NFT_LIMIT_PKT_BYTES`
    of_bytes: bool,
    inverted: bool,
    bucket: Bucket,
}

impl Limit {
    const RATE: u16 = 1;
    const UNIT: u16 = 2;
    const BURST: u16 = 3;
    const KIND: u16 = 4;
    const FLAGS: u16 = 5;
    const BURST_OF_PACKETS: u32 = 5;

    fn parse(attrs: &Attrs) -> Result<Limit> {
        let (Some(rate), Some(unit)) = (attrs.be64(Self::RATE)?, attrs.be64(Self::UNIT)?) else {
            return Err(Errno::EINVAL.into());
        };
        let of_bytes = match attrs.be32(Self::KIND)?.unwrap_or(0) {
            0 => false,
            1 => true,
            _ => return Err(Errno::EOPNOTSUPP.into()),
        };
        let mut burst = attrs.be32(Self::BURST)?.unwrap_or(0);
        if !of_bytes && burst == 0 {
            burst = Self::BURST_OF_PACKETS;
        }
        let flags = attrs.be32(Self::FLAGS)?.unwrap_or(0);
        if rate == 0 || unit == 0 {
            return Err(Errno::EINVAL.into());
        }
        let limit = Limit {
            rate,
            unit,
            burst,
            of_bytes,
            inverted: flags & 1 != 0,
            bucket: Bucket::default(),
        };
        // Its numbers have to fit those the packets are counted with.
        let nanos = unit.checked_mul(1_000_000_000).ok_or(Errno::EOVERFLOW)?;
        match of_bytes {
            true => {
                let most = rate.checked_add(burst.into()).ok_or(Errno::EOVERFLOW)?;
                nanos.checked_mul(most).ok_or(Errno::EOVERFLOW)?;
            }
            false => {
                let cost = nanos / rate;
                cost.checked_mul(burst.into()).ok_or(Errno::EOVERFLOW)?;
            }
        }
        Ok(limit)
    }

    fn nanos(&self) -> u64 {
        self.unit * 1_000_000_000
    }

    fn passes(&self, context: &Context) -> bool {
        let now = context.host.now().nanos();
        if !self.of_bytes {
            let cost = self.nanos() / self.rate;
            return self.bucket.take(now, cost, cost * u64::from(self.burst));
        }
        let length = context.datagram.packet.len() as u64;
        let cost = u128::from(self.nanos()) * u128::from(length) / u128::from(self.rate);
        let size = self.nanos() * (self.rate + u64::from(self.burst)) / self.rate;
        let cost = u64::try_from(cost).unwrap_or(u64::MAX);
        self.bucket.take(now, cost, size)
    }
}

impl Expression for Limit {
    fn name(&self) -> &'static str {
        "limit"
    }

    fn keeps(&self) -> Keeps {
        self.bucket.keeps()
    }

    fn resume(&mut self, number: u64) {
        self.bucket.resume(number);
    }

    fn write(&self, out: &mut AttributeWriter, _: &Table, _: bool) {
        out.be64(Self::RATE, self.rate);
        out.be64(Self::UNIT, self.unit);
        out.be32(Self::BURST, self.burst);
        out.be32(Self::KIND, self.of_bytes.into());
        out.be32(Self::FLAGS, self.inverted.into());
    }

    fn run(&self, _: &mut Registers, context: &mut Context, _: &Table) -> Verdict {
        verdict(self.passes(context) != self.inverted)
    }

    fn fresh(&self) -> Option<Arc<dyn Expression>> {
        Some(Arc::new(Limit {
            bucket: Bucket::default(),
            ..*self
        }))
    }
}

/// A number of bytes, and whether they are used up.
pub struct Quota {
    bytes: u64,
    inverted: bool,
    used: AtomicU64,
}

impl Quota {
    const BYTES: u16 = 1;
    const FLAGS: u16 = 2;
    const USED: u16 = 4;
    const INVERTED: u32 = 1;
    const DEPLETED: u32 = 2;

    fn parse(attrs: &Attrs) -> Result<Quota> {
        let bytes = attrs.be64(Self::BYTES)?.ok_or(Errno::EINVAL)?;
        if bytes > i64::MAX as u64 {
            return Err(Errno::EOVERFLOW.into());
        }
        let flags = attrs.be32(Self::FLAGS)?.unwrap_or(0);
        if flags & !(Self::INVERTED | Self::DEPLETED) != 0 {
            return Err(Errno::EOPNOTSUPP.into());
        }
        let used = attrs.be64(Self::USED)?.unwrap_or(0);
        if used > bytes {
            return Err(Errno::EINVAL.into());
        }
        Ok(Quota {
            bytes,
            inverted: flags & Self::INVERTED != 0,
            used: AtomicU64::new(used),
        })
    }
}

impl Expression for Quota {
    fn name(&self) -> &'static str {
        "quota"
    }

    fn keeps(&self) -> Keeps {
        Keeps::Number(self.used.load(Relaxed))
    }

    fn resume(&mut self, number: u64) {
        self.used = AtomicU64::new(number);
    }

    fn write(&self, out: &mut AttributeWriter, _: &Table, reset: bool) {
        let used = match reset {
            true => self.used.swap(0, Relaxed),
            false => self.used.load(Relaxed),
        };
        let shown = used.min(self.bytes);
        let mut flags = u32::from(self.inverted);
        if used >= self.bytes {
            flags |= Self::DEPLETED;
        }
        out.be64(Self::BYTES, self.bytes);
        out.be64(Self::USED, shown);
        out.be32(Self::FLAGS, flags);
    }

    fn run(&self, _: &mut Registers, context: &mut Context, _: &Table) -> Verdict {
        let length = context.datagram.packet.len() as u64;
        let used = self.used.fetch_add(length, Relaxed).wrapping_add(length);
        verdict((used > self.bytes) == self.inverted)
    }

    fn fresh(&self) -> Option<Arc<dyn Expression>> {
        Some(Arc::new(Quota {
            used: AtomicU64::new(0),
            ..*self
        }))
    }
}

/// How many connections a list of them holds.
#[derive(Default)]
pub struct Counting(Lock<List>);

impl Counting {
    /// The most that one list keeps: past it there are too many anyway.
    const MOST: usize = 65536;

    /// Adds the connection of a packet, and says how many there are.
    pub fn add(&self, context: &Context) -> Option<u32> {
        let own = context.meta.track.conn.as_ref()?;
        let now = context.host.now();
        let mut from = None;
        loop {
            let mut list = self.0.lock();
            from = list.review(from, now);
            if from.is_some() {
                continue;
            }
            if list.len() < Self::MOST && list.lacks(own) {
                list.add(own.clone());
            }
            return Some(list.len() as u32);
        }
    }
}

/// So many connections at a time.
struct Connections {
    most: u32,
    inverted: bool,
    list: Counting,
}

impl Connections {
    const COUNT: u16 = 1;
    const FLAGS: u16 = 2;

    fn parse(attrs: &Attrs) -> Result<Connections> {
        let flags = attrs.be32(Self::FLAGS)?.unwrap_or(0);
        if flags & !1 != 0 {
            return Err(Errno::EOPNOTSUPP.into());
        }
        Ok(Connections {
            most: attrs.need32(Self::COUNT)?,
            inverted: flags != 0,
            list: Counting::default(),
        })
    }
}

impl Counts for Connections {
    fn some(&self, last: Option<conntrack::Counted>, some: &mut [conntrack::Counted]) -> usize {
        let Some(from) = last.map_or(Some(0), |last| last.id.checked_add(1)) else {
            return 0;
        };
        let list = self.list.0.lock();
        let mut count = 0;
        for (place, conn) in some.iter_mut().zip(list.since(from)) {
            *place = conntrack::Counted::of((None, 0), conn);
            count += 1;
        }
        count
    }

    fn count_again(&self, _: Whose, conn: Arc<Conn>) {
        self.list.0.lock().add(conn);
    }
}

impl Expression for Connections {
    fn name(&self) -> &'static str {
        "connlimit"
    }

    fn keeps(&self) -> Keeps {
        Keeps::Connections
    }

    fn counts(&self) -> Option<&dyn Counts> {
        Some(self)
    }

    fn write(&self, out: &mut AttributeWriter, _: &Table, _: bool) {
        out.be32(Self::COUNT, self.most);
        out.be32(Self::FLAGS, self.inverted.into());
    }

    fn run(&self, _: &mut Registers, context: &mut Context, _: &Table) -> Verdict {
        let state = context.meta.track.state;
        if matches!(state, State::Invalid | State::Untracked | State::Unknown) {
            return Verdict::Break;
        }
        match self.list.add(context) {
            Some(count) => verdict((count > self.most) == self.inverted),
            None => Verdict::Break,
        }
    }

    fn needs(&self) -> u32 {
        need::TRACK
    }

    fn fresh(&self) -> Option<Arc<dyn Expression>> {
        Some(Arc::new(Connections {
            list: Counting::default(),
            ..*self
        }))
    }
}

/// When a packet came by last.
struct Last {
    /// In nanoseconds, or zero for never.
    at: AtomicU64,
    /// How long ago it was when the rule was made.
    before: Option<u64>,
}

impl Last {
    const SET: u16 = 1;
    const MILLISECONDS: u16 = 2;

    fn parse(attrs: &Attrs) -> Result<Last> {
        let set = attrs.be32(Self::SET)?.unwrap_or(0) != 0;
        let before = attrs.be64(Self::MILLISECONDS)?.filter(|_| set);
        Ok(Last {
            at: AtomicU64::new(0),
            before,
        })
    }
}

impl Expression for Last {
    fn name(&self) -> &'static str {
        "last"
    }

    fn keeps(&self) -> Keeps {
        Keeps::Number(self.at.load(Relaxed))
    }

    fn resume(&mut self, number: u64) {
        self.at = AtomicU64::new(number);
    }

    /// Without how long ago the last packet was, which grows: the time of it
    /// says that as well.
    fn record(&self, out: &mut AttributeWriter, _: &Table) {
        let before = self.before.filter(|_| self.at.load(Relaxed) == 0);
        out.be32(Self::SET, before.is_some().into());
        out.be64(Self::MILLISECONDS, before.unwrap_or(0));
    }

    fn write(&self, out: &mut AttributeWriter, _: &Table, _: bool) {
        let at = self.at.load(Relaxed);
        let ago = match at {
            0 => self.before,
            at => Some(lock::now().nanos().saturating_sub(at) / 1_000_000),
        };
        out.be32(Self::SET, ago.is_some().into());
        out.be64(Self::MILLISECONDS, ago.unwrap_or(0));
    }

    fn run(&self, _: &mut Registers, context: &mut Context, _: &Table) -> Verdict {
        self.at.store(context.host.now().nanos(), Relaxed);
        Verdict::Continue
    }

    fn fresh(&self) -> Option<Arc<dyn Expression>> {
        Some(Arc::new(Last {
            at: AtomicU64::new(0),
            before: None,
        }))
    }
}

/// Runs an object of the table, by its name or as a map says.
pub enum ObjectRef {
    Named(u32),
    Map { set: u32, reg: Reg, length: usize },
}

impl ObjectRef {
    const KIND: u16 = 1;
    const NAME: u16 = 2;
    const REGISTER: u16 = 3;
    const SET: u16 = 4;
    const SET_ID: u16 = 5;

    pub fn parse(attrs: &Attrs, build: &mut Build) -> Result<ObjectRef> {
        if attrs.has(Self::REGISTER) && (attrs.has(Self::SET) || attrs.has(Self::SET_ID)) {
            let name = attrs.string(Self::SET, crate::ruleset::NAME)?;
            let id = attrs.be32(Self::SET_ID)?;
            let place = build.batch.find_set(build.table, name, id)?;
            let set = build.batch.set(build.table, place)?.clone();
            if set.flags & crate::set::flag::OBJECT == 0 {
                return Err(Errno::EINVAL.into());
            }
            build.bind(place, &set)?;
            let length = set.key_length;
            return Ok(ObjectRef::Map {
                set: place,
                reg: build.stored.load(attrs, Self::REGISTER, length)?,
                length,
            });
        }
        let (Some(name), Some(kind)) = (
            attrs.string(Self::NAME, crate::ruleset::NAME)?,
            attrs.be32(Self::KIND)?,
        ) else {
            return Err(Errno::EINVAL.into());
        };
        let place = build.table().find_object(kind, name);
        Ok(ObjectRef::Named(place.ok_or(Errno::ENOENT)?))
    }
}

impl Expression for ObjectRef {
    fn name(&self) -> &'static str {
        "objref"
    }

    fn keeps(&self) -> Keeps {
        Keeps::Nothing
    }

    fn write(&self, out: &mut AttributeWriter, table: &Table, _: bool) {
        match self {
            ObjectRef::Named(place) => {
                if let Some(object) = table.object(*place) {
                    out.string(Self::NAME, &object.name);
                    out.be32(Self::KIND, object.kind);
                }
            }
            ObjectRef::Map { set, reg, .. } => {
                out.be32(Self::REGISTER, reg.raw());
                if let Some(set) = table.set(*set) {
                    out.string(Self::SET, &set.name);
                }
            }
        }
    }

    fn run(&self, registers: &mut Registers, context: &mut Context, table: &Table) -> Verdict {
        let place = match self {
            ObjectRef::Named(place) => Some(*place),
            ObjectRef::Map { set, reg, length } => table.set(*set).and_then(|set| {
                let key = registers.value(*reg, *length);
                set.get(&key, context.host.now())?.object
            }),
        };
        match place.and_then(|place| table.object(place)) {
            Some(object) => object.state.run(registers, context, table),
            None => Verdict::Break,
        }
    }

    fn uses(&self, visit: &mut dyn FnMut(Use)) {
        visit(match self {
            ObjectRef::Named(place) => Use::Object(*place),
            ObjectRef::Map { set, .. } => Use::Set(*set),
        });
    }
}
