//! The connections of a network namespace in a [record](crate::record).
//!
//! They may change until the last packet, so all of it is written while the
//! machine stands still, and nothing here takes longer than it must: a
//! connection is numbers in one order, without names. Whatever a connection has
//! there is a form for, so none is ever in the way of a start. Those that nobody
//! has confirmed are not in the table. Their first packet is still on its way
//! and gets lost, and the next one begins the connection again, by the rules.
//!
//! A connection that is past its time stays in the table until somebody looks,
//! and is written like the others: the next kernel forgets it and tells of it.
//!
//! The lists of who [counts connections](Counts) come last. What counts has no
//! name, so the place among all of the ruleset tells which one it is, and both
//! kernels go through that in the same order.
//!
//! There is no way back for a kernel that cannot read an item, so with any item
//! that is written in another way the section of the record gets another
//! version.

use alloc::{collections::BTreeMap, format, sync::Arc, vec::Vec};
use core::{
    hint::black_box,
    sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed},
};

use abi::Errno;
use net::{hash::Secret, Instant};

use super::{
    conn::Counter,
    status,
    tcp::{End, Last, State, Tcp},
    tuple::Tuple,
    zone::Zone,
    Conn, Counted, Counts, Space, Statistics,
};
use crate::{
    expr::Expression,
    recent::Key,
    record::{because, Result, Unfit},
    ruleset::Ruleset,
};

/// How long a piece of the record is at most.
const PIECE: usize = 256 << 10;
/// The tables get their size at once for at most so many connections. More make
/// them grow.
const MOST_AT_ONCE: usize = 1 << 20;
/// More than any item takes.
const LONGEST: usize = 256;

/// What the next kernel takes for the table without anything in it, for a
/// connection with its two places in there, for one in the list by numbers that
/// it has for a while, and for one that somebody counts, all in bytes.
const TABLE: usize = 64 << 10;
const CONNECTION: usize = 512;
const NUMBERED: usize = 48;
const COUNTED: usize = 384;

/// What an item is, its first byte.
mod item {
    /// What the namespace has beside its connections.
    pub const SPACE: u8 = 1;
    pub const STATISTICS: u8 = 2;
    pub const CONNECTION: u8 = 3;
    /// Somebody counts one.
    pub const COUNTED: u8 = 4;
}

/// What a connection has, in the byte after that.
mod has {
    pub const V6: u8 = 1;
    /// The answers have other addresses than the turned ones of the rest.
    pub const REPLY: u8 = 2;
    pub const COUNTERS: u8 = 4;
    pub const TCP: u8 = 8;
    /// The zone is that of one direction, and which.
    pub const ONE_ZONE: u8 = 16;
    pub const ZONE_OF_REPLY: u8 = 32;
    pub const ALL: u8 = 63;
}

/// Writes numbers where there is room for all of them.
struct Put<'a>(&'a mut Vec<u8>);

impl Put<'_> {
    #[inline]
    fn bytes<const N: usize>(&mut self, bytes: [u8; N]) {
        self.0.extend_from_slice(&bytes);
    }

    fn u8(&mut self, number: u8) {
        self.bytes([number]);
    }

    fn u16(&mut self, number: u16) {
        self.bytes(number.to_le_bytes());
    }

    fn u32(&mut self, number: u32) {
        self.bytes(number.to_le_bytes());
    }

    fn u64(&mut self, number: u64) {
        self.bytes(number.to_le_bytes());
    }

    fn tuple(&mut self, tuple: &Tuple) {
        let Tuple {
            src,
            dst,
            sport,
            dport,
            protocol: _,
            v6,
        } = *tuple;
        for address in [src, dst] {
            match v6 {
                true => self.bytes(address.to_le_bytes()),
                false => self.u32(address as u32),
            }
        }
        self.u16(sport);
        self.u16(dport);
    }

    fn tcp(&mut self, tcp: &Tcp) {
        let Tcp {
            state,
            ends,
            last,
            retransmitted,
            simultaneous,
        } = *tcp;
        self.u8(state as u8);
        for end in ends {
            let End {
                sent,
                allowed,
                window,
                acknowledged,
                scale,
                flags,
            } = end;
            for number in [sent, allowed, window, acknowledged] {
                self.u32(number);
            }
            self.bytes([scale, flags]);
        }
        let Last {
            reply,
            flags,
            seq,
            ack,
            end,
            window,
            scale,
            offers,
        } = last;
        self.bytes([reply.into(), flags]);
        for number in [seq, ack, end] {
            self.u32(number);
        }
        self.u16(window);
        self.bytes([scale, offers, retransmitted, simultaneous.into()]);
    }

    fn conn(&mut self, conn: &Conn) {
        let Conn {
            original,
            reply,
            id,
            zone: Zone { id: zone, only },
            events,
            start,
            born,
            // It is in the table.
            died: _,
            status,
            mark,
            expires,
            counters,
            tcp,
            masquerade,
        } = conn;
        let is_turned = original.invert().as_ref() == Some(reply);
        let numbers = counters.each_ref().map(|counter| {
            let Counter { packets, bytes } = counter;
            [packets, bytes].map(|number| number.load(Relaxed))
        });
        let has_counters = numbers != [[0; 2]; 2];
        let tcp = *tcp.lock();
        let has_tcp = tcp != Tcp::default();
        let mut bits = 0;
        for (is_so, bit) in [
            (original.v6, has::V6),
            (!is_turned, has::REPLY),
            (has_counters, has::COUNTERS),
            (has_tcp, has::TCP),
            (only.is_some(), has::ONE_ZONE),
            (*only == Some(true), has::ZONE_OF_REPLY),
        ] {
            bits |= if is_so { bit } else { 0 };
        }
        self.bytes([item::CONNECTION, bits, original.protocol]);
        self.tuple(original);
        if !is_turned {
            self.tuple(reply);
        }
        self.u32(*id);
        self.u16(*zone);
        self.u16(*events);
        for number in [status, mark, masquerade] {
            self.u32(number.load(Relaxed));
        }
        for number in [start.nanos(), *born, expires.load(Relaxed)] {
            self.u64(number);
        }
        if has_counters {
            numbers.into_iter().flatten().for_each(|one| self.u64(one));
        }
        if has_tcp {
            self.tcp(&tcp);
        }
    }
}

/// What the pieces of a record are made of.
// Nearly all are connections, and a box would cost each an allocation.
#[allow(clippy::large_enum_variant)]
enum Item {
    Space {
        secret: Secret,
        next: u32,
        count: u32,
    },
    Statistics([u32; 8]),
    Connection(Conn),
    /// The one at `place` among all that count has the connection `id` for
    /// `whose`.
    Counted {
        place: u32,
        whose: (Option<Key>, u16),
        id: u32,
    },
}

/// Reads them again. What [`Put`] can't have written is refused.
struct Take<'a>(&'a [u8]);

type Taken<T> = core::result::Result<T, Errno>;

impl Take<'_> {
    /// The next item, unless this was the last one of the piece.
    fn item(&mut self) -> Taken<Option<Item>> {
        if self.0.is_empty() {
            return Ok(None);
        }
        let taken = match self.u8()? {
            item::SPACE => self.space(),
            item::STATISTICS => self.statistics(),
            item::CONNECTION => self.conn().map(Item::Connection),
            item::COUNTED => self.counted(),
            _ => Err(Errno::EINVAL),
        };
        taken.map(Some)
    }

    #[inline]
    fn bytes<const N: usize>(&mut self) -> Taken<[u8; N]> {
        let (bytes, rest) = self.0.split_first_chunk().ok_or(Errno::EINVAL)?;
        self.0 = rest;
        Ok(*bytes)
    }

    fn u8(&mut self) -> Taken<u8> {
        self.bytes().map(|[number]| number)
    }

    fn u16(&mut self) -> Taken<u16> {
        self.bytes().map(u16::from_le_bytes)
    }

    fn u32(&mut self) -> Taken<u32> {
        self.bytes().map(u32::from_le_bytes)
    }

    fn u64(&mut self) -> Taken<u64> {
        self.bytes().map(u64::from_le_bytes)
    }

    fn is_so(&mut self) -> Taken<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Errno::EINVAL),
        }
    }

    fn tuple(&mut self, protocol: u8, v6: bool) -> Taken<Tuple> {
        let mut address = || match v6 {
            true => self.bytes().map(u128::from_le_bytes),
            false => self.u32().map(u128::from),
        };
        let (src, dst) = (address()?, address()?);
        Ok(Tuple {
            src,
            dst,
            sport: self.u16()?,
            dport: self.u16()?,
            protocol,
            v6,
        })
    }

    fn end(&mut self) -> Taken<End> {
        Ok(End {
            sent: self.u32()?,
            allowed: self.u32()?,
            window: self.u32()?,
            acknowledged: self.u32()?,
            scale: self.u8()?,
            flags: self.u8()?,
        })
    }

    fn tcp(&mut self) -> Taken<Tcp> {
        Ok(Tcp {
            state: State::from_number(self.u8()?).ok_or(Errno::EINVAL)?,
            ends: [self.end()?, self.end()?],
            last: Last {
                reply: self.is_so()?,
                flags: self.u8()?,
                seq: self.u32()?,
                ack: self.u32()?,
                end: self.u32()?,
                window: self.u16()?,
                scale: self.u8()?,
                offers: self.u8()?,
            },
            retransmitted: self.u8()?,
            simultaneous: self.is_so()?,
        })
    }

    fn conn(&mut self) -> Taken<Conn> {
        let [bits, protocol] = self.bytes()?;
        let has = |bit: u8| bits & bit != 0;
        if bits & !has::ALL != 0 || has(has::ZONE_OF_REPLY) && !has(has::ONE_ZONE) {
            return Err(Errno::EINVAL);
        }
        let v6 = has(has::V6);
        let original = self.tuple(protocol, v6)?;
        let reply = match has(has::REPLY) {
            true => self.tuple(protocol, v6)?,
            false => original.invert().ok_or(Errno::EINVAL)?,
        };
        let id = self.u32()?;
        let zone = Zone {
            id: self.u16()?,
            only: has(has::ONE_ZONE).then_some(has(has::ZONE_OF_REPLY)),
        };
        let events = self.u16()?;
        let status = self.u32()?;
        if status & status::DYING != 0 || status & status::CONFIRMED == 0 {
            return Err(Errno::EINVAL);
        }
        let (mark, masquerade) = (self.u32()?, self.u32()?);
        let (start, born, expires) = (self.u64()?, self.u64()?, self.u64()?);
        let mut counters = [Counter::default(), Counter::default()];
        if has(has::COUNTERS) {
            for counter in &mut counters {
                counter.packets = AtomicU64::new(self.u64()?);
                counter.bytes = AtomicU64::new(self.u64()?);
            }
        }
        let tcp = match has(has::TCP) {
            true => self.tcp()?,
            false => Tcp::default(),
        };
        Ok(Conn {
            original,
            reply,
            id,
            zone,
            events,
            start: Instant(start),
            born,
            died: AtomicU64::new(0),
            status: AtomicU32::new(status),
            mark: AtomicU32::new(mark),
            expires: AtomicU64::new(expires),
            counters,
            tcp: crate::lock::Lock::new(tcp),
            masquerade: AtomicU32::new(masquerade),
        })
    }

    fn space(&mut self) -> Taken<Item> {
        Ok(Item::Space {
            secret: Secret([self.u64()?, self.u64()?]),
            next: self.u32()?,
            count: self.u32()?,
        })
    }

    fn statistics(&mut self) -> Taken<Item> {
        let mut numbers = [0; 8];
        for number in &mut numbers {
            *number = self.u32()?;
        }
        Ok(Item::Statistics(numbers))
    }

    fn counted(&mut self) -> Taken<Item> {
        let place = self.u32()?;
        let (kind, bytes) = (self.u8()?, self.bytes()?);
        let address = match kind {
            0 => None,
            1 | 2 => Some(Key::of_parts(bytes, kind == 2)),
            _ => return Err(Errno::EINVAL),
        };
        Ok(Item::Counted {
            place,
            whose: (address, self.u16()?),
            id: self.u32()?,
        })
    }
}

fn unfit<T>(errno: Errno) -> Result<T> {
    because(format!("a connection cannot be made: {errno:?}"))
}

/// Hands whole items on in pieces.
struct Pieces<'a> {
    piece: Vec<u8>,
    room: &'a mut dyn FnMut(usize) -> Result<Vec<u8>>,
    hand_on: &'a mut dyn FnMut(Vec<u8>) -> Result<()>,
}

impl Pieces<'_> {
    /// A piece with room for so many items.
    fn room(&mut self, items: usize) -> Result<&mut Vec<u8>> {
        if self.piece.capacity() - self.piece.len() < items * LONGEST {
            self.end()?;
            self.piece = (self.room)(PIECE)?;
        }
        Ok(&mut self.piece)
    }

    fn end(&mut self) -> Result<()> {
        match core::mem::take(&mut self.piece) {
            piece if piece.is_empty() => Ok(()),
            piece => (self.hand_on)(piece),
        }
    }
}

impl Statistics {
    fn numbers(&self) -> [&AtomicU32; 8] {
        let Statistics {
            found,
            invalid,
            insert,
            insert_failed,
            dropped,
            early_drop,
            errors,
            clash,
        } = self;
        [
            found,
            invalid,
            insert,
            insert_failed,
            dropped,
            early_drop,
            errors,
            clash,
        ]
    }

    fn add(&self, more: [u32; 8]) {
        for (number, more) in self.numbers().into_iter().zip(more) {
            number.fetch_add(more, Relaxed);
        }
    }
}

/// Writes the connections down and who of `ruleset` counts them, while no packet
/// comes, and gives `hand_on` one piece after another: none if there never were
/// any. `room` makes a vector with room for so many bytes. Says about how many
/// bytes a kernel takes to make them.
pub fn write(
    space: &Space,
    ruleset: &Ruleset,
    room: &mut dyn FnMut(usize) -> Result<Vec<u8>>,
    hand_on: &mut dyn FnMut(Vec<u8>) -> Result<()>,
) -> Result<usize> {
    /// How many of them to look at under one lock.
    const SOME: usize = 64;
    let Some(table) = space.table.get() else {
        return Ok(0);
    };
    let mut pieces = Pieces {
        piece: Vec::new(),
        room,
        hand_on,
    };
    let mut out = Put(pieces.room(1)?);
    out.u8(item::SPACE);
    table.secret.0.into_iter().for_each(|half| out.u64(half));
    out.u32(space.next.load(Relaxed));
    out.u32(space.count() as u32);
    for own in space.statistics.iter() {
        let mut out = Put(pieces.room(1)?);
        out.u8(item::STATISTICS);
        for number in own.numbers() {
            out.u32(number.load(Relaxed));
        }
    }
    for part in &table.parts {
        let (mut from, mut is_last) = (0, false);
        while !is_last {
            // More may come with one hash than were asked for.
            let mut out = Put(pieces.room(2 * SOME)?);
            // Whoever starts another kernel has little stack left for it.
            let mut some: Vec<&Conn> = asked::room(2 * SOME)?;
            let mut left = SOME;
            let part = part.lock();
            is_last = part.page(&mut from, &mut left, |_, entry| {
                if entry.reply {
                    return;
                }
                match some.len() < some.capacity() {
                    true => some.push(&entry.conn),
                    false => out.conn(&entry.conn),
                }
            });
            some.iter().for_each(|conn| conn.touch());
            some.iter().for_each(|conn| out.conn(conn));
        }
    }
    let (mut place, mut counted) = (0, 0);
    let mut some = asked::filled(Counted::NONE, SOME)?;
    ruleset.counting::<Unfit>(&mut |expression| {
        counted += write_counted(expression.counts(), place, &mut some, &mut pieces)?;
        place += 1;
        Ok(())
    })?;
    pieces.end()?;
    let of_lists = match counted {
        0 => 0,
        _ => place as usize * size_of::<Arc<dyn Expression>>() * 2 + space.count() * NUMBERED,
    };
    Ok(TABLE + space.count() * CONNECTION + of_lists + counted * COUNTED)
}

impl Conn {
    /// Has the memory of it come while that of others does. Most of the time that
    /// a connection takes is waiting for it, as each is somewhere else.
    #[inline]
    fn touch(&self) {
        let counted = &self.counters[1].bytes;
        for number in [&self.status, &self.mark, &self.masquerade] {
            black_box(number.load(Relaxed));
        }
        black_box((self.id, self.original.sport, self.reply.sport));
        black_box((counted.load(Relaxed), self.expires.load(Relaxed)));
    }
}

/// Writes whom the one at `place` among all that count has, as many at a time
/// as fit into `some`, and says how many.
fn write_counted(
    counts: Option<&dyn Counts>,
    place: u32,
    some: &mut [Counted],
    pieces: &mut Pieces,
) -> Result<usize> {
    let mut last = None;
    let mut all = 0;
    while let Some(counts) = counts {
        let count = counts.some(last, some);
        for one in some[..count].iter().filter(|one| one.is_there) {
            let (address, zone) = one.whose;
            let (bytes, kind) = match address.map(Key::parts) {
                None => ([0; 16], 0),
                Some((bytes, v6)) => (bytes, 1 + u8::from(v6)),
            };
            let mut out = Put(pieces.room(1)?);
            out.u8(item::COUNTED);
            out.u32(place);
            out.u8(kind);
            out.bytes(bytes);
            out.u16(zone);
            out.u32(one.id);
            all += 1;
        }
        if count < some.len() {
            break;
        }
        last = some.last().copied();
    }
    Ok(all)
}

/// Fails with the error for which [`read`] would not take `pieces` with this
/// `ruleset`, or with `ENOMEM` if there is no memory to look. No connection is
/// made. Whether there is one for each that somebody counts it does not say.
pub fn check<'p>(
    pieces: impl IntoIterator<Item = &'p [u8]>,
    ruleset: &Ruleset,
) -> core::result::Result<(), Errno> {
    let mut counting = 0;
    ruleset.counting(&mut |_| {
        counting += 1;
        Ok(())
    })?;
    let mut has_space = false;
    for piece in pieces {
        let mut from = Take(piece);
        while let Some(item) = from.item()? {
            match item {
                Item::Space { .. } if has_space => return Err(Errno::EEXIST),
                Item::Connection(_) if !has_space => return Err(Errno::EINVAL),
                Item::Counted { place, .. } if place >= counting => return Err(Errno::ENOENT),
                Item::Space { .. } => has_space = true,
                Item::Statistics(_) | Item::Connection(_) | Item::Counted { .. } => {}
            }
        }
    }
    Ok(())
}

/// Has `space`, where there are none, go on with the connections in `pieces`, and
/// what counts them in the `ruleset` of the same record.
pub fn read<'p>(
    pieces: impl IntoIterator<Item = &'p [u8]>,
    space: &Space,
    ruleset: &Ruleset,
) -> Result<()> {
    let mut counting = None;
    let mut statistics = space.statistics.iter().cycle();
    for piece in pieces {
        let mut from = Take(piece);
        while let Some(item) = from.item().or_else(unfit)? {
            let made = match item {
                Item::Space {
                    secret,
                    next,
                    count,
                } => space.begin_again(secret, next, count),
                // Adds up what several CPUs counted if there are fewer of them.
                Item::Statistics(numbers) => statistics
                    .next()
                    .map(|own| own.add(numbers))
                    .ok_or(Errno::EINVAL),
                Item::Connection(conn) => space.put_again(&Arc::new(conn)),
                Item::Counted { place, whose, id } => {
                    if counting.is_none() {
                        counting = Some(Counting::of(space, ruleset)?);
                    }
                    let all = counting.as_ref();
                    all.map_or(Ok(()), |all| all.count(place, whose, id))
                }
            };
            made.or_else(unfit)?;
        }
    }
    Ok(())
}

/// What counts connections, and those by their numbers.
struct Counting {
    expressions: Vec<Arc<dyn Expression>>,
    conns: BTreeMap<u32, Arc<Conn>>,
}

impl Counting {
    fn of(space: &Space, ruleset: &Ruleset) -> Result<Counting> {
        let mut expressions = Vec::new();
        ruleset.counting::<Unfit>(&mut |expression| {
            expressions.push(expression.clone());
            Ok(())
        })?;
        let mut conns = BTreeMap::new();
        // One by one: `collect` would sort them with 4 KiB on the stack.
        for conn in space.all() {
            conns.insert(conn.id, conn);
        }
        Ok(Counting { expressions, conns })
    }

    fn count(&self, place: u32, whose: (Option<Key>, u16), id: u32) -> Taken<()> {
        let expression = self.expressions.get(place as usize).ok_or(Errno::ENOENT)?;
        let conn = self.conns.get(&id).ok_or(Errno::ENOENT)?;
        let counts = expression.counts().ok_or(Errno::EINVAL)?;
        counts.count_again(whose, conn.clone());
        Ok(())
    }
}

impl Space {
    /// Makes the table that another kernel had, with as many places.
    fn begin_again(&self, secret: Secret, next: u32, count: u32) -> Taken<()> {
        if self.table.get().is_some() {
            return Err(Errno::EEXIST);
        }
        // No number that somebody spoiled takes all memory.
        self.make((count as usize).min(MOST_AT_ONCE), || secret);
        self.next.store(next, Relaxed);
        Ok(())
    }
}
