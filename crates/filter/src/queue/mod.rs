//! Queues of packets that programs decide about, `nfnetlink_queue`.
//!
//! A program binds a number of its network namespace to its netlink socket. A
//! packet that a rule [sends there](crate::data::Verdict::Queue) waits with all
//! that it needs to go on, and the program gets a message about it. What it
//! answers takes the packet on from behind the chain that sent it here, through
//! that chain once more, or to another queue.
//!
//! How much waits is limited by the number of packets, as a program may say,
//! and by the memory they take, in one queue and in all of a namespace. So a
//! program that is slow, or has stopped, holds no more than that. What does not
//! fit is dropped, or goes on as if nobody listened if the program wants that.
//!
//! A lock around what waits is held for a few steps only, and nobody allocates
//! or drops a packet under it. A message goes to the socket under it as well, so
//! that a program hears of the packets in the order of their ids.

use alloc::{
    boxed::Box,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    fmt,
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
};

use abi::Errno;
use net::{
    bytes::{Bytes, Checksum, Packet, Payload},
    charge, gso,
    ip::Datagram,
    netlink::Message,
    wire::ethernet::Header,
};

use crate::{
    context::{Context, Hook, Meta, Query},
    hooks::{Hooks, Outcome, Queued},
    listener::{self, Copies, Step},
    lock::Lock,
    wire::{Answer, Attrs, Generic, Result},
};

mod balance;
mod line;
mod message;
mod numbers;
mod verdict;

pub use balance::Balance;
pub use verdict::Decision;

use line::{Line, Longer, Seat};
use numbers::{Numbers, Space};
use verdict::Changes;

/// `NFNL_SUBSYS_QUEUE`
pub const SUBSYSTEM: u8 = 3;

/// `NFQNL_MSG_*`
mod kind {
    pub const PACKET: u8 = 0;
    pub const VERDICT: u8 = 1;
    pub const CONFIG: u8 = 2;
    pub const VERDICT_BATCH: u8 = 3;
}

/// `NFQA_CFG_*`
mod config {
    pub const COMMAND: u16 = 1;
    pub const PARAMETERS: u16 = 2;
    pub const MAX_LENGTH: u16 = 3;
    pub const MASK: u16 = 4;
    pub const FLAGS: u16 = 5;
}

/// `NFQA_CFG_F_*`
mod flag {
    /// What does not fit goes on.
    pub const FAIL_OPEN: u32 = 1;
    pub const CONNTRACK: u32 = 2;
    /// The program takes super-segments, and checksums that are missing.
    pub const GSO: u32 = 4;
    pub const UID_GID: u32 = 8;
    /// No packet here has a label.
    pub const SECCTX: u32 = 16;
    pub const END: u32 = 32;
}

/// `NFQNL_QMAX_DEFAULT`
const MOST: u32 = 1024;
/// How many packets leave under one lock at most.
const AT_ONCE: usize = 64;

/// The socket that a program listens with.
pub trait Listener: Sized {
    /// Itself as others hold it, unless it is closing.
    fn shared(&self) -> Option<Arc<Self>>;
    /// Takes a message unless it is full, of which its program then hears.
    /// Whoever calls this holds a lock.
    fn take(&self, message: Bytes) -> bool;
    /// Wakes who waits for either, without that lock.
    fn wake(&self);
}

/// How much memory what waits may take, in bytes.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub queue: usize,
    pub namespace: usize,
}

/// Where in the hooks a packet waits.
#[derive(Clone, Copy, Debug)]
pub struct Spot {
    /// `NFPROTO_*` of the hook.
    pub family: u8,
    pub hook: Hook,
    pub queued: Queued,
    /// What the route of a packet that this machine sends depended on.
    before: Option<Query>,
}

impl Spot {
    fn of(context: &Context, queued: Queued) -> Spot {
        let is_routed = context.hook == Hook::Output && context.is_ip();
        Spot {
            family: listener::family_of(context),
            hook: context.hook,
            queued,
            before: is_routed.then(|| Query::of(context)),
        }
    }

    /// Takes a packet on from there as the program decided.
    pub fn go_on(&self, hooks: &Hooks, context: &mut Context, decision: Decision) -> Outcome {
        let queued = self.queued;
        let again = match decision {
            Decision::Drop => return Outcome::Drop,
            Decision::Stop if queued.reroute => return Outcome::Reroute,
            Decision::Stop => return Outcome::Accept,
            Decision::Queue { number, bypass } => {
                return Outcome::Queue(Queued {
                    number,
                    bypass,
                    reroute: queued.reroute | self.leads_away(context),
                    ..queued
                });
            }
            Decision::Accept => false,
            Decision::Again => true,
        };
        let queued = Queued {
            reroute: queued.reroute | self.leads_away(context),
            ..queued
        };
        match hooks.resume(self.family, context, queued, again) {
            Outcome::Accept if self.leads_away(context) => Outcome::Reroute,
            outcome => outcome,
        }
    }

    /// Whether what the program changed may lead the packet elsewhere.
    fn leads_away(&self, context: &Context) -> bool {
        let before = self.before.as_ref();
        before.is_some_and(|before| !before.leads_like(&Query::of(context)))
    }
}

/// A packet that waits, and what it needs to go on: `next` is what comes behind
/// the hook, which only who took it there knows.
pub struct Waiting<N> {
    pub datagram: Datagram,
    pub meta: Meta,
    pub spot: Spot,
    /// The interfaces that it came by and leaves by, or zero.
    pub devices: [u32; 2],
    /// The header of its frame, if it has one.
    pub ethernet: Option<Header>,
    pub next: N,
}

impl<N> Waiting<N> {
    fn is_of(&self, device: u32) -> bool {
        let ports = [self.meta.physical_in, self.meta.physical_out];
        self.devices.contains(&device) || ports.contains(&device)
    }
}

/// A packet that is to go on, and how.
pub type Released<N> = (Box<Waiting<N>>, Decision);

/// What a program wants of its queue, and how that is.
#[derive(Clone, Copy, Debug)]
struct Settings {
    copies: Copies,
    flags: u32,
    /// How many packets wait at most.
    most: u32,
}

impl Settings {
    fn has(&self, flag: u32) -> bool {
        self.flags & flag != 0
    }
}

struct State<N> {
    settings: Settings,
    line: Line<Box<Waiting<N>>>,
    /// Packets that did not fit here, and that the socket did not take.
    dropped: u32,
    missed: u32,
    /// Nobody listens any more.
    is_over: bool,
}

struct Queue<S, N> {
    number: u16,
    socket: Weak<S>,
    port: u32,
    state: Lock<State<N>>,
}

/// What became of a packet that was to wait.
enum Put<N> {
    Waits,
    /// It goes on as if nobody listened.
    Open(Box<Waiting<N>>),
    Dropped,
}

/// What came of a queue that a rule named.
enum Found {
    Nobody,
    /// Nothing is left to say of the packet.
    Taken,
    /// There is no room, and the packet is to go on then.
    Open,
}

impl<S, N> Queue<S, N> {
    fn new(number: u16, socket: &Arc<S>, port: u32) -> Queue<S, N> {
        Queue {
            number,
            socket: Arc::downgrade(socket),
            port,
            state: Lock::new(State {
                settings: Settings {
                    copies: Copies::Nothing,
                    flags: 0,
                    most: MOST,
                },
                line: Line::new(),
                dropped: 0,
                missed: 0,
                is_over: false,
            }),
        }
    }

    fn is_of(&self, socket: &S) -> bool {
        core::ptr::eq(self.socket.as_ptr(), socket)
    }
}

/// The queues of a network namespace, whose packets go on with an `N` and whose
/// programs listen with an `S`.
pub struct Queues<S, N> {
    numbers: Lock<Numbers<Queue<S, N>>>,
    /// What all that waits takes.
    bytes: AtomicUsize,
}

impl<S, N> Default for Queues<S, N> {
    fn default() -> Queues<S, N> {
        Queues {
            numbers: Lock::default(),
            bytes: AtomicUsize::new(0),
        }
    }
}

impl<S: Listener, N> Queues<S, N> {
    fn find(&self, number: u16) -> Option<Arc<Queue<S, N>>> {
        self.numbers.lock().get(number).cloned()
    }

    fn next(&self, from: u16) -> Option<Arc<Queue<S, N>>> {
        let numbers = self.numbers.lock();
        numbers.next(from).map(|(_, queue)| queue.clone())
    }

    /// Calls `visit` with each queue that is there from the start to the end.
    fn each(&self, mut visit: impl FnMut(&Arc<Queue<S, N>>)) {
        let mut from = Some(0);
        while let Some(queue) = from.and_then(|from| self.next(from)) {
            visit(&queue);
            from = queue.number.checked_add(1);
        }
    }

    /// Goes on with a packet that came out of a hook with `outcome`. Nothing is
    /// left to say of it if it waits, or was to and could not. Of one that is
    /// cut into its segments, those that go on because a queue is full come to
    /// `open`.
    pub fn settle(
        &self,
        hooks: &Hooks,
        context: &mut Context,
        mut outcome: Outcome,
        limits: Limits,
        next: &mut dyn FnMut() -> N,
        open: &mut dyn FnMut(Box<Waiting<N>>),
    ) -> Option<Outcome> {
        while let Outcome::Queue(queued) = outcome {
            match self.put(context, queued, limits, next, open) {
                Found::Open => {}
                Found::Nobody if queued.bypass => {}
                Found::Nobody | Found::Taken => return None,
            }
            let family = listener::family_of(context);
            outcome = hooks.resume(family, context, queued, false);
        }
        Some(outcome)
    }

    /// Has a packet wait for the verdict of who listens to the queue that a rule
    /// named.
    fn put(
        &self,
        context: &mut Context,
        queued: Queued,
        limits: Limits,
        next: &mut dyn FnMut() -> N,
        open: &mut dyn FnMut(Box<Waiting<N>>),
    ) -> Found {
        let Some(queue) = self.find(queued.number) else {
            return Found::Nobody;
        };
        let settings = queue.state.lock().settings;
        if settings.copies == Copies::Nothing {
            return Found::Taken;
        }
        let packet = &context.datagram.packet;
        // Nobody could put a changed one in its tunnel again.
        let takes_long = settings.has(flag::GSO) && packet.inner() == 0;
        let spot = Spot::of(context, queued);
        let Some(mss) = packet.gso.filter(|_| !takes_long) else {
            let packet = &mut context.datagram.packet;
            let is_ready = match takes_long {
                true if packet.checksum == Checksum::Missing => {
                    gso::partial_checksum(packet).is_ok()
                }
                true => true,
                false => gso::finish_checksum(packet).is_ok(),
            };
            if !is_ready {
                return Found::Taken;
            }
            return match self.put_one(&queue, context, spot, limits, next()) {
                Put::Waits | Put::Dropped => Found::Taken,
                Put::Open(waiting) => {
                    *context.datagram = waiting.datagram;
                    Found::Open
                }
            };
        };
        let mut whole = take(context.datagram);
        let mut pieces = gso::segment(&whole.packet, mss.into()).unwrap_or_default();
        whole.packet.leave_charge_to(&mut pieces);
        for mut packet in pieces {
            if gso::finish_checksum(&mut packet).is_err() {
                continue;
            }
            *context.datagram = Datagram {
                end: packet.len(),
                packet,
                ..whole
            };
            if let Put::Open(waiting) = self.put_one(&queue, context, spot, limits, next()) {
                open(waiting);
            }
        }
        Found::Taken
    }

    fn put_one(
        &self,
        queue: &Arc<Queue<S, N>>,
        context: &mut Context,
        spot: Spot,
        limits: Limits,
        next: N,
    ) -> Put<N> {
        let settings = queue.state.lock().settings;
        let bytes = slim(&mut context.datagram.packet) + size_of::<Waiting<N>>();
        let message = message::write(context, queue.number, &settings);
        let waiting = Box::new(Waiting {
            devices: [context.iif, context.oif].map(|link| link.map_or(0, |link| link.index())),
            datagram: take(context.datagram),
            ethernet: context
                .ethernet
                .as_deref()
                .and_then(|bytes| Header::parse(bytes).ok()),
            meta: context.meta.clone(),
            spot,
            next,
        });
        let Some(mut message) = message else {
            return Put::Dropped;
        };
        let Some(socket) = queue.socket.upgrade() else {
            return Put::Dropped;
        };
        let seat = Seat::new(waiting, bytes);
        let mut state = queue.state.lock();
        let is_open = state.settings.has(flag::FAIL_OPEN);
        if state.is_over {
            return Put::Dropped;
        }
        let is_full = state.line.len() >= state.settings.most as usize
            || state.line.bytes().saturating_add(bytes) > limits.queue;
        if is_full || !self.charge(bytes, limits.namespace) {
            state.dropped = state.dropped.wrapping_add(u32::from(!is_open));
            return turn_away(state, seat, is_open);
        }
        let id = state.line.next_id();
        message::set_id(&mut message, id);
        if !socket.take(message) {
            state.missed = state.missed.wrapping_add(u32::from(!is_open));
            self.bytes.fetch_sub(bytes, Relaxed);
            let put = turn_away(state, seat, is_open);
            socket.wake();
            return put;
        }
        state.line.add(id, seat);
        let wants = state.line.wants();
        drop(state);
        socket.wake();
        if let Some(longer) = wants.and_then(Longer::new) {
            let old = queue.state.lock().line.grow(longer);
            drop(old);
        }
        Put::Waits
    }

    /// Counts `bytes` more, if all that waits takes no more than `most` then.
    fn charge(&self, bytes: usize, most: usize) -> bool {
        let more = |all: usize| all.checked_add(bytes).filter(|&all| all <= most);
        self.bytes.try_update(Relaxed, Relaxed, more).is_ok()
    }

    /// Whether some packet waits.
    pub fn has_waiting(&self) -> bool {
        self.bytes.load(Relaxed) != 0
    }

    /// Does what a message of a program says, which gives packets other bytes if
    /// `may_write`. The packets that it lets go come to `release`, with how they
    /// go on.
    pub fn request(
        &self,
        socket: &S,
        port: u32,
        message: &Message,
        now: net::Instant,
        may_write: bool,
        release: &mut dyn FnMut(Released<N>),
    ) -> Result<Answer> {
        let (body, rest) = message.parse::<Generic>().map_err(|_| Errno::EINVAL)?;
        let attrs = Attrs::new(rest);
        match message.header.kind as u8 {
            kind::PACKET => return Err(Errno::EOPNOTSUPP.into()),
            kind::CONFIG => self.configure(body.resource, socket, port, &attrs)?,
            kind::VERDICT => {
                let changes = Changes::parse(&attrs)?;
                let queue = self.find_own(body.resource, socket)?;
                let (decision, id) = verdict::parse(&attrs)?;
                let (mut waiting, bytes) = queue.state.lock().line.take(id).ok_or(Errno::ENOENT)?;
                self.bytes.fetch_sub(bytes, Relaxed);
                let decision = match changes.apply(&mut waiting, now, may_write)? {
                    true => decision,
                    false => Decision::Drop,
                };
                release((waiting, decision));
            }
            kind::VERDICT_BATCH => {
                let changes = Changes::parse_batch(&attrs)?;
                let queue = self.find_own(body.resource, socket)?;
                let (decision, last) = verdict::parse(&attrs)?;
                let mut count = 0;
                self.take_until(&queue, last, &mut |mut waiting| {
                    changes.apply_batch(&mut waiting);
                    release((waiting, decision));
                    count += 1;
                });
                if count == 0 {
                    return Err(Errno::ENOENT.into());
                }
            }
            _ => return Err(Errno::EINVAL.into()),
        }
        Ok(Answer::Done)
    }

    fn find_own(&self, number: u16, socket: &S) -> Result<Arc<Queue<S, N>>> {
        let queue = self.find(number).ok_or(Errno::ENODEV)?;
        match queue.is_of(socket) {
            true => Ok(queue),
            false => Err(Errno::EPERM.into()),
        }
    }

    /// Binds or unbinds a queue, or changes what its program gets.
    fn configure(&self, number: u16, socket: &S, port: u32, attrs: &Attrs) -> Result<()> {
        // `struct nfqnl_msg_config_cmd`
        if attrs.get(config::COMMAND).is_some_and(|raw| raw.len() < 4) {
            return Err(Errno::ERANGE.into());
        }
        let command = attrs.u8(config::COMMAND)?;
        if Step::of(command, None) == Ok(Step::Nothing) {
            return Ok(());
        }
        let copies = attrs.get(config::PARAMETERS).map(Copies::parse);
        let copies = copies.transpose()?.flatten();
        let most = attrs.be32(config::MAX_LENGTH)?;
        let mask = attrs.be32(config::MASK)?;
        let flags = attrs.be32(config::FLAGS)?;
        let flags = flags.map(|flags| Ok::<_, Errno>((flags, mask.ok_or(Errno::EINVAL)?)));
        let flags = flags.transpose()?;
        if flags.is_some_and(|(flags, mask)| flags >= flag::END || flags & mask & flag::SECCTX != 0)
        {
            return Err(Errno::EOPNOTSUPP.into());
        }
        let shared = socket.shared().ok_or(Errno::EBADF)?;
        let (new, space) = (Arc::new(Queue::new(number, &shared, port)), Space::new()?);
        let mut numbers = self.numbers.lock();
        let found = numbers.get(number).cloned();
        let is_own = found.as_ref().map(|queue| queue.is_of(socket));
        let queue = match (Step::of(command, is_own)?, found) {
            (Step::Bind, _) => {
                let spare = numbers.put(number, new.clone(), space);
                drop(numbers);
                drop(spare);
                new
            }
            (Step::Unbind, _) => {
                let queue = numbers.take(number);
                drop(numbers);
                if let Some(queue) = queue {
                    self.finish(&queue);
                }
                return Ok(());
            }
            (Step::Change, Some(queue)) => queue,
            _ => return Ok(()),
        };
        let mut state = queue.state.lock();
        let settings = &mut state.settings;
        settings.copies = copies.unwrap_or(settings.copies);
        settings.most = most.unwrap_or(settings.most);
        if let Some((flags, mask)) = flags {
            settings.flags = settings.flags & !mask | flags & mask;
        }
        Ok(())
    }

    /// Takes the packets with ids up to `last` out of a queue, in order.
    fn take_until(&self, queue: &Queue<S, N>, last: u32, visit: &mut dyn FnMut(Box<Waiting<N>>)) {
        loop {
            let mut some = [const { None }; AT_ONCE];
            let mut bytes = 0;
            {
                let mut state = queue.state.lock();
                for place in &mut some {
                    let Some((waiting, taken)) = state.line.take_first(last) else {
                        break;
                    };
                    bytes += taken;
                    *place = Some(waiting);
                }
            }
            self.bytes.fetch_sub(bytes, Relaxed);
            let is_last = some[AT_ONCE - 1].is_none();
            some.into_iter().flatten().for_each(&mut *visit);
            if is_last {
                return;
            }
        }
    }

    /// Drops what waits in a queue by now.
    fn flush(&self, queue: &Queue<S, N>) {
        let newest = queue.state.lock().line.newest();
        self.take_until(queue, newest, &mut drop);
    }

    /// Ends a queue that no rule finds any more.
    fn finish(&self, queue: &Queue<S, N>) {
        queue.state.lock().is_over = true;
        self.flush(queue);
    }

    /// Whether a queue is bound by `socket`.
    pub fn is_bound(&self, socket: &S) -> bool {
        let mut is_bound = false;
        self.each(|queue| is_bound |= queue.is_of(socket));
        is_bound
    }

    /// Ends the queues of a socket that closes, or all for none.
    pub fn close(&self, socket: Option<&S>) {
        self.each(|queue| {
            if socket.is_some_and(|socket| !queue.is_of(socket)) {
                return;
            }
            let taken = {
                let mut numbers = self.numbers.lock();
                let is_it = numbers
                    .get(queue.number)
                    .is_some_and(|it| Arc::ptr_eq(it, queue));
                is_it.then(|| numbers.take(queue.number))
            };
            if taken.is_some() {
                self.finish(queue);
            }
        });
    }

    /// Drops all that waits by now, as something is gone that packets went
    /// through.
    pub fn drop_all(&self) {
        if self.has_waiting() {
            self.each(|queue| self.flush(queue));
        }
    }

    /// Drops what came by an interface or leaves by it, when that goes down.
    pub fn drop_of(&self, device: u32) {
        if self.has_waiting() {
            self.each(|queue| self.drop_some(queue, device));
        }
    }

    fn drop_some(&self, queue: &Queue<S, N>, device: u32) {
        let mut from = 0;
        let mut found = Vec::with_capacity(AT_ONCE);
        loop {
            let mut some = [const { None }; AT_ONCE];
            let mut bytes = 0;
            let is_done = {
                let mut state = queue.state.lock();
                let is_done = state.line.find(&mut from, AT_ONCE, &mut found, |waiting| {
                    waiting.is_of(device)
                });
                for (place, id) in some.iter_mut().zip(found.drain(..)) {
                    *place = state.line.take(id).map(|(waiting, taken)| {
                        bytes += taken;
                        waiting
                    });
                }
                is_done
            };
            self.bytes.fetch_sub(bytes, Relaxed);
            drop(some);
            if is_done {
                return;
            }
        }
    }

    /// The lines of `/proc/net/netfilter/nfnetlink_queue` for the queues from
    /// the number `from` on, up to `most` of them.
    pub fn list(&self, from: u16, most: usize) -> Vec<Shown> {
        let mut shown = Vec::new();
        let mut from = Some(from);
        while let Some(queue) = from.and_then(|from| self.next(from)) {
            if shown.len() == most {
                break;
            }
            shown.push(queue.show());
            from = queue.number.checked_add(1);
        }
        shown
    }
}

impl<S, N> Queue<S, N> {
    fn show(&self) -> Shown {
        let state = self.state.lock();
        Shown {
            number: self.number,
            port: self.port,
            waiting: state.line.len(),
            copies: state.settings.copies,
            dropped: state.dropped,
            missed: state.missed,
            newest: state.line.newest(),
        }
    }
}

/// How a queue is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shown {
    pub number: u16,
    port: u32,
    waiting: usize,
    copies: Copies,
    dropped: u32,
    missed: u32,
    newest: u32,
}

impl fmt::Display for Shown {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "{:5} {:6} {:5} {} {:5} {:5} {:5} {:8} {:2}",
            self.number,
            self.port,
            self.waiting,
            self.copies.mode(),
            self.copies.range(),
            self.dropped,
            self.missed,
            self.newest,
            1
        )
    }
}

/// Lets go of the lock before a packet that does not wait is dropped or goes on.
fn turn_away<N>(
    state: crate::lock::Guard<State<N>>,
    seat: Seat<Box<Waiting<N>>>,
    is_open: bool,
) -> Put<N> {
    drop(state);
    match is_open {
        true => Put::Open(seat.into_value()),
        false => Put::Dropped,
    }
}

/// Takes the packet out of the hands of who has it.
fn take(datagram: &mut Datagram) -> Datagram {
    let nothing = Datagram {
        packet: Packet::new(&[], Payload::new(), Checksum::Valid),
        ..*datagram
    };
    core::mem::replace(datagram, nothing)
}

/// Has a small packet let go of a big buffer that it came in, as it may wait for
/// long, and says how much memory it takes.
fn slim(packet: &mut Packet) -> usize {
    /// So many times what is in it is too much.
    const TOO_MUCH: usize = 4;
    let held = |payload: &Payload| payload.pieces().iter().map(|piece| piece.capacity()).sum();
    let mut bytes: usize = held(&packet.payload);
    let length = packet.payload.len();
    if bytes > TOO_MUCH * length.max(256) {
        if let Ok(mut copy) = asked::filled(0, length) {
            packet.payload.copy_to(&mut copy);
            packet.payload = Payload::from_bytes(Bytes::from_vec(copy));
            bytes = held(&packet.payload);
        }
    }
    bytes.max(charge::size_of(packet.len()))
}
