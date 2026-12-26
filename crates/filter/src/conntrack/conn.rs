//! One connection.

use alloc::sync::Arc;
use core::{
    sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed},
    time::Duration,
};

use net::Instant;

use super::{
    tcp::Tcp,
    tuple::Tuple,
    zone::{change, Zone},
};
use crate::lock::Lock;

/// `IPS_*`, what is true of a connection.
pub mod status {
    pub const EXPECTED: u32 = 1 << 0;
    /// Packets went both ways.
    pub const SEEN_REPLY: u32 = 1 << 1;
    /// It is not the first to go when there are too many.
    pub const ASSURED: u32 = 1 << 2;
    /// It is in the table.
    pub const CONFIRMED: u32 = 1 << 3;
    /// The source of the one who asks is translated, or its destination.
    pub const SOURCE_NAT: u32 = 1 << 4;
    pub const DESTINATION_NAT: u32 = 1 << 5;
    /// Somebody decided whether it is.
    pub const SOURCE_DONE: u32 = 1 << 7;
    pub const DESTINATION_DONE: u32 = 1 << 8;
    pub const NAT: u32 = SOURCE_NAT | DESTINATION_NAT;
    pub const NAT_DONE: u32 = SOURCE_DONE | DESTINATION_DONE;
    /// It is out of the table.
    pub const DYING: u32 = 1 << 9;
    pub const FIXED_TIMEOUT: u32 = 1 << 10;
    /// What a program may not change.
    pub const KEPT: u32 = EXPECTED | CONFIRMED | DYING | NAT | NAT_DONE | 0xffff_f800;
}

#[derive(Default)]
pub struct Counter {
    pub packets: AtomicU64,
    pub bytes: AtomicU64,
}

pub struct Conn {
    pub original: Tuple,
    /// What the answers look like as they come: not the turned original when
    /// addresses are translated. It changes only while nobody but the packet
    /// that began the connection knows of it.
    pub reply: Tuple,
    pub id: u32,
    pub zone: Zone,
    /// The changes that listeners hear of, bits of [`change`].
    pub events: u16,
    pub start: Instant,
    /// When it was made, on the clock on the wall.
    pub born: u64,
    /// When it ended on it, or zero.
    pub died: AtomicU64,
    pub(super) status: AtomicU32,
    pub mark: AtomicU32,
    /// When it is forgotten, unless another packet comes.
    pub(super) expires: AtomicU64,
    /// Packets and bytes of both directions, while anyone wants them.
    pub counters: [Counter; 2],
    pub tcp: Lock<Tcp>,
    /// The interface whose address it goes out with.
    pub masquerade: AtomicU32,
}

impl Conn {
    pub(super) fn new(original: Tuple, reply: Tuple, id: u32, now: Instant, clock: u64) -> Conn {
        Conn {
            original,
            reply,
            id,
            zone: Zone::default(),
            events: change::ALL,
            start: now,
            born: clock,
            died: AtomicU64::new(0),
            status: AtomicU32::new(0),
            mark: AtomicU32::new(0),
            expires: AtomicU64::new(now.nanos()),
            counters: Default::default(),
            tcp: Lock::new(Tcp::default()),
            masquerade: AtomicU32::new(0),
        }
    }

    /// The same one for a new reply tuple.
    fn with_reply(&self, reply: Tuple) -> Conn {
        let copy = |from: &AtomicU64| AtomicU64::new(from.load(Relaxed));
        let counter = |from: &Counter| Counter {
            packets: copy(&from.packets),
            bytes: copy(&from.bytes),
        };
        Conn {
            original: self.original,
            reply,
            id: self.id,
            zone: self.zone,
            events: self.events,
            start: self.start,
            born: self.born,
            died: copy(&self.died),
            status: AtomicU32::new(self.status()),
            mark: AtomicU32::new(self.mark.load(Relaxed)),
            expires: copy(&self.expires),
            counters: [counter(&self.counters[0]), counter(&self.counters[1])],
            tcp: Lock::new(*self.tcp.lock()),
            masquerade: AtomicU32::new(self.masquerade.load(Relaxed)),
        }
    }

    /// Gives a connection that is not in the table another reply tuple.
    pub(super) fn set_reply(conn: &mut Arc<Conn>, reply: Tuple) {
        match Arc::get_mut(conn) {
            Some(conn) => conn.reply = reply,
            None => *conn = Arc::new(conn.with_reply(reply)),
        }
    }

    /// The tuple of the packets of one direction.
    pub fn tuple(&self, reply: bool) -> &Tuple {
        match reply {
            false => &self.original,
            true => &self.reply,
        }
    }

    #[inline]
    pub fn status(&self) -> u32 {
        self.status.load(Relaxed)
    }

    pub fn has(&self, bits: u32) -> bool {
        self.status() & bits != 0
    }

    /// Sets bits of the status; whether one of them is new.
    pub fn mark_status(&self, bits: u32) -> bool {
        if self.status() & bits == bits {
            return false;
        }
        self.status.fetch_or(bits, Relaxed) & bits != bits
    }

    pub fn expires(&self) -> Instant {
        Instant(self.expires.load(Relaxed))
    }

    pub fn is_expired(&self, now: Instant) -> bool {
        self.expires() < now
    }

    /// How much longer it is remembered.
    pub fn left(&self, now: Instant) -> Duration {
        self.expires().since(now)
    }

    /// Remembers it for `time` from `now` on. Packets that follow closely
    /// do not all write that down.
    #[inline]
    pub fn keep(&self, now: Instant, time: Duration) {
        const CLOSE: u64 = 1_000_000;
        if self.status() & status::FIXED_TIMEOUT != 0 {
            return;
        }
        let expires = (now + time).nanos();
        let old = self.expires.load(Relaxed);
        if expires.wrapping_sub(old) >= CLOSE {
            self.expires.store(expires, Relaxed);
        }
    }

    pub fn set_expires(&self, expires: Instant) {
        self.expires.store(expires.nanos(), Relaxed);
    }

    pub fn count(&self, reply: bool, bytes: usize) {
        let counter = &self.counters[usize::from(reply)];
        counter.packets.fetch_add(1, Relaxed);
        counter.bytes.fetch_add(bytes as u64, Relaxed);
    }
}
