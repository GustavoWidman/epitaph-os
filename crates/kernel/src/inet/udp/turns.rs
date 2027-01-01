//! Datagram sockets that the queue of a native program serves: all that arrived
//! is taken at once, what is sent goes out in runs, and nothing waits.

use alloc::{sync::Arc, vec::Vec};
use core::{
    mem,
    net::{IpAddr, SocketAddr},
    sync::atomic::Ordering,
};

use abi::{
    native::{LONGEST_RUN, MOST_RUN},
    Errno,
};
use buffer::Buffer;
use net::{gso, ip, run::Run, wire::udp, Payload};
use vfs::PollEvents;

use super::{max_payload, Left, Message, Row, State, UdpSocket, READABLE, WRITABLE};
use crate::{
    inet::{scoped, stats::Stat, Asked, Queue},
    poll::Head,
};

/// What a queue took out of a socket and has not told its program of.
#[derive(Default)]
pub struct Taken {
    row: Row,
    /// What an ICMP message said, after all of these had come.
    trouble: Option<Errno>,
}

/// What [`UdpSocket::own_end`] found last.
#[derive(Clone, Copy)]
pub struct OwnEnd {
    to: SocketAddr,
    local: SocketAddr,
    /// That of the network's configuration.
    generation: u64,
}

/// The datagrams that come next, as far as they are one run.
pub struct Next {
    pub from: SocketAddr,
    pub to: SocketAddr,
    pub ecn: u8,
    pub run: Run,
    /// How many the socket had dropped before them.
    pub drops: u32,
    /// How many messages they came as.
    messages: usize,
}

impl Message {
    /// Whether it has the same ends as `other` and nothing came to be between
    /// them that a program hears of.
    #[inline]
    fn goes_with(&self, other: &Message) -> bool {
        let of = |message: &Message| {
            let arrival = &message.arrival;
            (
                arrival.port,
                arrival.tos & 3,
                arrival.drops,
                arrival.index,
                arrival.to,
            )
        };
        self.from == other.from && of(self) == of(other)
    }
}

impl Taken {
    pub fn is_empty(&self) -> bool {
        self.row.messages.is_empty()
    }

    /// The next run, and how many datagrams were in front of it that are too
    /// long for one, which are gone.
    pub fn next_run(&mut self) -> (Option<Next>, u32) {
        let most = MOST_RUN as usize;
        let mut lost = 0;
        while let Some(first) = self.row.messages.front() {
            let run = first.run();
            match run.start(LONGEST_RUN, most) {
                Some(all) if all == run.len => return (self.joined(run), lost),
                Some(some) => {
                    let start = self.row.split(some);
                    self.row.push_front(start.expect("it was there"));
                }
                None => {
                    lost += run.count as u32;
                    self.row.pop();
                }
            }
        }
        (None, lost)
    }

    /// `run`, which is what the first message has, with what follows.
    fn joined(&self, mut run: Run) -> Option<Next> {
        let mut messages = self.row.messages.iter();
        let first = messages.next()?;
        let others = messages.take_while(|next| {
            next.goes_with(first) && run.join(next.run(), LONGEST_RUN, MOST_RUN as usize)
        });
        let others = others.count();
        let arrival = &first.arrival;
        let to = SocketAddr::new(arrival.to, arrival.port);
        Some(Next {
            from: first.from,
            to: scoped(to, arrival.index),
            ecn: arrival.tos & 3,
            run,
            drops: arrival.drops,
            messages: 1 + others,
        })
    }

    /// What the socket heard of what it sent, once there is nothing before it.
    pub fn trouble(&mut self) -> Option<Errno> {
        match self.is_empty() {
            true => self.trouble.take(),
            false => None,
        }
    }
}

impl Row {
    fn push_front(&mut self, message: Message) {
        self.bytes += message.data.len() + super::OVERHEAD;
        self.messages.push_front(message);
    }
}

impl State {
    /// Whether an error that waits is for the queue. One without a peer may be
    /// of any of those that the socket sent to.
    fn has_trouble(&self) -> bool {
        self.remote.is_some() && self.errors.pending.is_some()
    }
}

impl UdpSocket {
    /// The events of [`Self::head`] that a queue wants to hear of.
    pub const NEWS: PollEvents = PollEvents(READABLE.0 | WRITABLE.0 | PollEvents::ERR.0);

    pub fn head(&self) -> &Arc<Head> {
        &self.head
    }

    /// A socket has one queue at most, which says with this that it is the one,
    /// or `false` that it no longer is. Returns what was said before.
    pub fn is_served_from_now(&self, is_served: bool) -> bool {
        let was_served = self.is_served.swap(is_served, Ordering::AcqRel);
        if !is_served && !self.state.lock().inbox.is_empty() {
            // Others may have looked while the queue had taken these.
            self.head.notify(READABLE);
        }
        was_served
    }

    /// Whether a queue serves it.
    #[inline]
    pub fn is_served(&self) -> bool {
        self.is_served.load(Ordering::Acquire)
    }

    /// Whether it sends to one peer only.
    pub fn is_connected(&self) -> bool {
        self.state.lock().remote.is_some()
    }

    /// The address here of a datagram to `to`, which an answer can come from:
    /// that of nobody if it went to a group or to everybody on a network. Most
    /// go to the same one, which `last` is for.
    #[inline]
    pub fn own_end(&self, to: SocketAddr, last: &mut Option<OwnEnd>) -> SocketAddr {
        let generation = self.net.generation();
        match last {
            Some(last) if last.to == to && last.generation == generation => last.local,
            _ => {
                let local = self.find_own_end(to);
                *last = Some(OwnEnd {
                    to,
                    local,
                    generation,
                });
                local
            }
        }
    }

    #[inline(never)]
    fn find_own_end(&self, to: SocketAddr) -> SocketAddr {
        let (ip, port) = (to.ip(), to.port());
        if !ip.is_multicast() && !self.net.is_broadcast(ip) {
            return to;
        }
        let nobody = match ip {
            IpAddr::V4(_) => super::Family::V4.any(),
            IpAddr::V6(_) => super::Family::V6.any(),
        };
        SocketAddr::new(nobody, port)
    }

    /// Takes what arrived into `taken`, where nothing is, and says whether
    /// there is more. Nothing announces that again.
    pub fn take_all(&self, taken: &mut Taken) -> bool {
        let mut state = self.state.lock();
        let state = &mut *state;
        let inbox = &mut state.inbox;
        if !inbox.first.messages.is_empty() {
            mem::swap(&mut inbox.first, &mut taken.row);
            return !inbox.others.messages.is_empty() || state.has_trouble();
        }
        mem::swap(&mut inbox.others, &mut taken.row);
        if state.has_trouble() {
            taken.trouble = state.errors.pending.take();
        }
        false
    }

    /// Puts back what is left in `taken`, before all that arrived since.
    pub fn put_back(&self, taken: &mut Taken) {
        let mut state = self.state.lock();
        // Only a queue puts something there, and it took that out first.
        debug_assert!(state.inbox.first.messages.is_empty());
        mem::swap(&mut state.inbox.first, &mut taken.row);
        if let Some(error) = taken.trouble.take() {
            state.errors.pending.get_or_insert(error);
        }
    }

    /// Moves the bytes of `next`, which are the next of `taken`, to `room`.
    pub fn hand_out(&self, taken: &mut Taken, next: &Next, room: &mut Buffer) {
        for _ in 0..next.messages {
            let Some(message) = taken.row.pop() else {
                break;
            };
            for piece in message.data.pieces() {
                room.extend(piece);
            }
        }
        let stats = &self.net.inet.stats;
        stats.add(next.to.is_ipv6(), Stat::UdpIn, next.run.count);
    }

    /// Sends the run `data`, whose datagrams have the length that `asked` says,
    /// to `to` or the connected peer. Either all of it goes out, whether or not
    /// there is room for it, or it fails and nothing does. Returns whether there
    /// is room for more, which is announced if not. Fails with `ENOBUFS` for who
    /// goes on without.
    pub fn send_run(
        &self,
        data: Payload,
        to: Option<SocketAddr>,
        asked: &Asked,
    ) -> Result<bool, Errno> {
        let mut out = Queue::new(&self.net);
        let mut left = Vec::new();
        let room = self.build_run(&mut out, &data, to, asked, &mut left)?;
        // The packets have shares of their own.
        drop(data);
        out.send()?;
        for Left { data, at, stamps } in left {
            self.sent(data, at, stamps);
        }
        Ok(room.is_none_or(|room| self.buffer.has_room(room)))
    }

    /// Puts the packets of a run in `out`. Returns how much the send buffer has
    /// room for if they take some of that.
    #[inline(never)]
    fn build_run(
        &self,
        out: &mut Queue,
        data: &Payload,
        to: Option<SocketAddr>,
        asked: &Asked,
        left: &mut Vec<Left>,
    ) -> Result<Option<usize>, Errno> {
        let mut state = self.autobound()?;
        if state.write_shut {
            return Err(Errno::EPIPE);
        }
        let mut way = self.way(&mut state, to, asked)?;
        let run = Run::of(data.len(), Some(way.segment.into()));
        if run.count > MOST_RUN as usize {
            return Err(Errno::EINVAL);
        }
        let most = max_payload(way.dst.ip());
        if run.each > most {
            let too_long = way.options.no_packet(&way.path, true);
            return Err(self.too_long(state, way.dst, too_long));
        }
        let room = state.options.send_space();
        let may_wait = self.net.may_wait(&way.path);
        if may_wait && self.buffer.taken() >= room.saturating_mul(2) {
            return Err(Errno::ENOBUFS);
        }
        // What a card can cut goes to it in packets of many datagrams. Others
        // that are too long for the path are cut in another way, each by itself.
        let header = if way.dst.is_ipv4() { 20 } else { 40 } + udp::HEADER;
        let is_whole = header + run.each <= way.options.mtu(&way.path);
        let no_check = state.options.no_check && way.dst.is_ipv4();
        let size = match is_whole && !no_check {
            true => run.start(most, gso::MOST_DATAGRAMS),
            false => None,
        };
        let size = size.unwrap_or(run.each);
        if size == run.each {
            way.segment = 0;
        }
        if size == run.len {
            left.extend(self.build_in(out, &way, data.clone(), state)?);
            return Ok(may_wait.then_some(room));
        }
        for start in (0..run.len).step_by(size) {
            let part = data.part(start..run.len.min(start + size));
            left.extend(self.build_in(out, &way, part, state)?);
            state = self.state.lock();
        }
        Ok(may_wait.then_some(room))
    }

    /// Whether so much of the send buffer is free that `poll` says that the
    /// socket is writable. It is announced if not.
    pub fn is_caught_up(&self) -> bool {
        let room = self.state.lock().options.send_space();
        self.buffer.is_half_free(room)
    }

    /// The longest packet to `to`, or to the connected peer, that goes whole: as
    /// routers said, and as the socket minds it.
    pub fn longest_packet(&self, to: Option<SocketAddr>) -> Option<[usize; 2]> {
        let (options, local, remote) = {
            let state = self.state.lock();
            (state.options, state.local, state.remote)
        };
        let to = to.or(remote)?;
        let any = SocketAddr::new(self.family.any(), 0);
        let mut local = local.unwrap_or(any);
        if local.is_ipv4() != to.is_ipv4() {
            let any = match to.ip() {
                IpAddr::V4(_) => super::Family::V4.any(),
                IpAddr::V6(_) => super::Family::V6.any(),
            };
            local.set_ip(any);
        }
        let flow = options.flow(ip::UDP, local, to);
        let path = options.path(&self.net, flow).ok()?;
        Some([path.mtu, options.mtu(&path)])
    }
}
