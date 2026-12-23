//! The order in which the packets of a connection leave.
//!
//! Packets are built with the socket locked and delivered after that, as
//! delivery over loopback runs the other end, which locks sockets itself. An
//! acknowledgment that comes in between, on another CPU or as an interrupt of
//! the delivery, would send what it makes room for ahead of segments built
//! earlier, and the other end would ask again for what is only late.
//!
//! So who sends first has the [`Turn`] until its last packet is delivered.
//! Others leave it their packets and go on: nobody waits, and no lock is held
//! during a delivery. Who has the turn delivers only so much for others, and
//! then puts the turn off to the CPU's [`backlog`], which goes on with it.
//!
//! What is left is data in flight, by reference, so the windows and the send
//! buffer bound it. A segment that waits is sent again only by a timeout, as no
//! acknowledgment can be of anything sent after it. No window bounds
//! acknowledgments without data. They are left while less waits than a CPU's
//! backlog takes, `net.core.netdev_max_backlog`.

use alloc::{boxed::Box, collections::VecDeque, sync::Arc};
use core::sync::atomic::{AtomicU8, Ordering};

use net::{
    tcp::{Counter, Output, Seq},
    wire::{ipv4, ipv6, tcp},
    Packet,
};

use super::TcpSocket;
use crate::{
    inet::{From, Queue, Sender},
    irq,
    netdev::{backlog, qdisc},
};

/// How much one delivers for others before it puts off the turn: packets and
/// bytes. The first is Linux's `dev_tx_weight`, which bounds who empties a
/// queueing discipline for others.
const TASK: (usize, usize) = (64, 256 << 10);
/// The same for an interrupt, and for each hop of the backlog. An interrupt
/// seldom finds more than eight, of up to 64 KiB each. With a turn that is put
/// off the backlog's thread may have to send for the connection for long, which
/// costs more than the packets.
const INTERRUPT: (usize, usize) = (16, usize::MAX);

/// From how many packets on that wait an acknowledgment takes the place of the
/// one before it.
const MANY: usize = 64;

/// Nobody has packets to deliver.
const NOBODY: u8 = 0;
/// Somebody delivers.
const ONE: u8 = 1;
/// Somebody delivers, and others left it packets.
const OTHERS_WAIT: u8 = 2;

/// Which of these it is. Who has the socket locked may change it from
/// [`NOBODY`] and to [`OTHERS_WAIT`], and who has the turn from [`ONE`].
#[derive(Default)]
pub(super) struct Order(AtomicU8);

/// What others left to who delivers. It is part of the socket's state.
pub(super) type Waiting = Option<Box<VecDeque<(Packet, Sender)>>>;

impl Order {
    /// Takes the turn if nobody has it, for who has the socket locked, as
    /// nobody else changes it then.
    #[inline]
    fn begins(&self) -> bool {
        let begins = self.0.load(Ordering::Acquire) == NOBODY;
        if begins {
            self.0.store(ONE, Ordering::Relaxed);
        }
        begins
    }

    /// Ends the turn unless others wait.
    #[inline]
    fn ends(&self) -> bool {
        let turn = &self.0;
        turn.compare_exchange(ONE, NOBODY, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    /// Announces a packet to who delivers. False if nobody does any more, and
    /// the turn is the caller's.
    fn waits(&self) -> bool {
        let is_left = self.0.swap(OTHERS_WAIT, Ordering::AcqRel) != NOBODY;
        if !is_left {
            self.0.store(ONE, Ordering::Release);
        }
        is_left
    }
}

/// The turn to deliver for a socket. It is an entry of its own in a [`Queue`],
/// so it stays whatever becomes of the packets before it. Dropped, it ends, or
/// is put off if others wait.
pub struct Turn {
    /// None once it ended.
    socket: Option<Arc<TcpSocket>>,
    /// What it delivered for others.
    packets: usize,
    bytes: usize,
}

impl Turn {
    fn at(socket: Arc<TcpSocket>) -> Turn {
        Turn {
            socket: Some(socket),
            packets: 0,
            bytes: 0,
        }
    }

    /// Ends the turn, or puts what others left in `out` with the turn after it.
    #[inline]
    pub fn pass(mut self, out: &mut Queue) {
        if self
            .socket
            .as_ref()
            .is_some_and(|socket| socket.order.ends())
        {
            self.socket = None;
            return;
        }
        self.go_on(out);
    }

    #[cold]
    fn go_on(mut self, out: &mut Queue) {
        let most = match irq::on_stack() {
            true => INTERRUPT,
            false => TASK,
        };
        if self.has_room(most) {
            self.take(most, out);
            out.ends_with(self);
        }
    }

    fn has_room(&self, (packets, bytes): (usize, usize)) -> bool {
        self.packets < packets && self.bytes < bytes
    }

    /// Puts what others left in `out`, until it was so much.
    fn take(&mut self, most: (usize, usize), out: &mut Queue) {
        let Some(socket) = self.socket.clone() else {
            return;
        };
        let mut state = socket.state.lock();
        while self.has_room(most) {
            let next = state
                .waiting
                .as_mut()
                .and_then(|waiting| waiting.pop_front());
            let Some((packet, sender)) = next else {
                break;
            };
            self.packets += 1;
            self.bytes += packet.len();
            out.send_from(packet, sender);
        }
        if state
            .waiting
            .as_ref()
            .is_none_or(|waiting| waiting.is_empty())
        {
            state.waiting = None;
            socket.order.0.store(ONE, Ordering::Release);
        }
    }

    /// Delivers some of what others left, for the backlog. Returns how many
    /// packets, and the turn if others still wait.
    pub fn hop(mut self) -> (usize, Option<Turn>) {
        let Some(socket) = self.socket.clone() else {
            return (0, None);
        };
        (self.packets, self.bytes) = (0, 0);
        let mut out = Queue::new(&socket.net);
        self.take(INTERRUPT, &mut out);
        out.flush();
        let has_ended = socket.order.ends();
        if has_ended {
            self.socket = None;
        }
        (self.packets, (!has_ended).then_some(self))
    }
}

impl Drop for Turn {
    #[inline]
    fn drop(&mut self) {
        if let Some(socket) = self.socket.take() {
            if !socket.order.ends() {
                backlog::go_on_with(Turn::at(socket));
            }
        }
    }
}

/// The output of a connection whose socket is locked.
pub struct Ordered<'a, 'net> {
    socket: &'a TcpSocket,
    waiting: &'a mut Waiting,
    out: From<'a, 'net>,
    /// The turn is ours.
    delivers: bool,
}

impl TcpSocket {
    /// `out` for the connection, for who has the socket locked. `waiting` is
    /// that of its state.
    #[inline]
    pub(super) fn ordered<'a, 'net>(
        &'a self,
        waiting: &'a mut Waiting,
        out: &'a mut Queue<'net>,
        sender: Sender,
    ) -> Ordered<'a, 'net> {
        Ordered {
            socket: self,
            waiting,
            out: self.through(out, sender),
            delivers: false,
        }
    }
}

impl Ordered<'_, '_> {
    /// Leaves `packet` to who delivers, unless the turn just ended. If there is
    /// no memory or no more room for it, it is lost as on the way.
    #[cold]
    fn leave(&mut self, packet: Packet) {
        let waiting = self.waiting.get_or_insert_default();
        let is_full = packet.payload.is_empty()
            && waiting.len() >= qdisc::BACKLOG.load(Ordering::Relaxed) as usize;
        if waiting.try_reserve(1).is_err() || is_full {
            return;
        }
        if !self.socket.order.waits() {
            *self.waiting = None;
            self.delivers = true;
            return self.out.push(packet);
        }
        let last = waiting.back().filter(|_| waiting.len() >= MANY);
        if last.is_some_and(|(last, _)| tells_all_of(&packet, last)) {
            waiting.pop_back();
        }
        waiting.push_back((packet, self.out.sender().clone()));
    }
}

/// Whether the peer learns from `newer` all that `older` would tell it. Both
/// were built from the state of one connection, `newer` later, so it has the
/// window as it is after any update in `older`. What acknowledges nothing more
/// is one of the duplicates that a peer counts, or answers a probe. A SACK may
/// be the only report of a duplicate, and an echo of congestion has to arrive.
fn tells_all_of(newer: &Packet, older: &Packet) -> bool {
    let bare = |packet: &Packet| {
        let front = packet.front();
        let upper = match front.first()? >> 4 {
            6 => ipv6::HEADER,
            _ => ipv4::HEADER,
        };
        let header = tcp::Header::parse(front.get(upper..)?, front.len() - upper).ok()?;
        let is_bare = packet.payload.is_empty() && header.flags == tcp::Flags::ACK;
        is_bare.then_some(header)
    };
    let (Some(newer), Some(older)) = (bare(newer), bare(older)) else {
        return false;
    };
    older.options.sack_count == 0 && newer.seq == older.seq && Seq(older.ack) < Seq(newer.ack)
}

impl Output for Ordered<'_, '_> {
    #[inline]
    fn send(&mut self, mut packet: Packet) {
        self.out.count_out(&mut packet);
        if self.delivers || self.socket.order.begins() {
            self.delivers = true;
            self.out.push(packet);
        } else {
            self.leave(packet);
        }
    }

    fn count(&mut self, event: Counter) {
        self.out.count(event);
    }

    fn resent(&mut self, segments: u32) {
        self.out.resent(segments);
    }

    fn has_room(&mut self, limit: impl FnOnce() -> usize) -> bool {
        self.out.has_room(limit)
    }
}

impl Drop for Ordered<'_, '_> {
    #[inline]
    fn drop(&mut self) {
        if self.delivers {
            self.out.ends_with(Turn::at(self.socket.this()));
        }
    }
}
