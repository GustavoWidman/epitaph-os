//! Transmit disciplines. Cards keep one in each transmit ring's lock.
//! A software link takes its own lock only when a discipline is attached.
//! Never call another device or the input path with that lock held.
//!
//! One CPU at a time takes the frames from a software link's discipline, a
//! few at a time as hops of its [`backlog`], so that no sender does so for
//! as long as others, or a loop of links, bring more.

pub mod record;

use super::{backlog, Count, Frame, Interface, Port};
use crate::{
    inet,
    sched::timer::{self, Expiry, TimerKey},
    sync::IrqSpinLock,
    time,
};
use abi::Errno;
use alloc::{
    boxed::Box,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    mem,
    sync::atomic::{AtomicBool, AtomicU32, Ordering},
};
use filter::context::Meta;
use net::wire::ethernet::ethertype;
use queue::{Kind, Packet, Queue};

pub static BACKLOG: AtomicU32 = AtomicU32::new(1000);
pub static WEIGHT: AtomicU32 = AtomicU32::new(64);

pub fn budget(capacity: usize) -> usize {
    (WEIGHT.load(Ordering::Relaxed) as usize).clamp(1, capacity)
}

pub static DEFAULT: IrqSpinLock<Kind> = IrqSpinLock::new(Kind::FqCodel(queue::Fair::DEFAULT));

pub fn default_queue(length: u32) -> Queue<Pending> {
    let kind = *DEFAULT.lock();
    Queue::new(
        kind,
        match kind {
            Kind::FqCodel(_) => queue::Fair::LIMIT,
            Kind::Fq(_) => queue::Pacing::LIMIT,
            Kind::Codel(_) => queue::Codel::LIMIT,
            Kind::Bfifo => length.saturating_mul(queue::Codel::DEFAULT.mtu),
            _ => length,
        },
    )
}

/// Loopback retains the filter's connection reference across a delay.
pub struct Local {
    pub meta: Meta,
    pub local: bool,
    pub direct: bool,
}

pub struct Outgoing {
    pub frame: Frame,
    pub local: Option<Local>,
}
/// Queued frames own either a software delivery context or the prepared
/// device slot. Direct sends need no allocation for the software context.
pub enum Pending {
    Software(Box<Outgoing>),
    Virtio(Box<super::virtio_net::TxSlot>),
    Intel(Box<super::intel::Slot>),
}

impl Pending {
    fn frame(&self) -> &Frame {
        match self {
            Self::Software(out) => &out.frame,
            Self::Virtio(slot) => &slot.frame,
            Self::Intel(slot) => &slot.frame,
        }
    }
}

impl Packet for Pending {
    fn bytes(&self) -> u32 {
        self.frame().bytes()
    }
    fn memory(&self) -> u32 {
        let storage = match self {
            Self::Software(out) => mem::size_of_val(&**out),
            Self::Virtio(slot) => mem::size_of_val(&**slot),
            Self::Intel(slot) => mem::size_of_val(&**slot),
        };
        self.bytes() + (size_of::<Self>() + storage) as u32
    }
    fn flow(&self) -> u32 {
        self.frame().flow()
    }
    fn departure(&self) -> u64 {
        self.frame().departure()
    }
    fn priority(&self) -> u32 {
        self.frame().priority()
    }
    fn rate(&self) -> u64 {
        self.frame().rate()
    }
    fn ecn(&self) -> u8 {
        self.frame().ecn()
    }
    fn mark_ce(&mut self) {
        match self {
            Self::Software(out) => out.frame.mark_ce(),
            Self::Virtio(slot) => slot.frame.mark_ce(),
            Self::Intel(slot) => slot.frame.mark_ce(),
        }
    }
}

impl Packet for Frame {
    fn bytes(&self) -> u32 {
        self.len() as u32
    }
    fn flow(&self) -> u32 {
        let Some(mut flow) = net::ip::flow(&self.packet) else {
            return 0;
        };
        flow.spread(inet::secret(), true);
        flow.hash
    }
    fn departure(&self) -> u64 {
        self.packet.transmit.departure
    }
    fn priority(&self) -> u32 {
        self.packet.transmit.priority
    }
    fn rate(&self) -> u64 {
        self.packet.transmit.rate
    }
    fn ecn(&self) -> u8 {
        let head = self.packet.front();
        match self.header.ethertype {
            ethertype::IPV4
                if head.len() >= 20
                    && head[0] >> 4 == 4
                    && head[0] & 15 >= 5
                    && (head[0] & 15) as usize * 4 <= head.len() =>
            {
                head[1] & 3
            }
            ethertype::IPV6 if head.len() >= 40 && head[0] >> 4 == 6 => (head[1] >> 4) & 3,
            _ => 0,
        }
    }
    fn mark_ce(&mut self) {
        let packet = &mut self.packet;
        if self.header.ethertype == ethertype::IPV4 {
            let len = usize::from(packet.front()[0] & 15) * 4;
            let bytes = packet.front_mut(len);
            bytes[1] |= 3;
            bytes[10..12].fill(0);
            let sum = net::checksum::of(&bytes[..len]);
            bytes[10..12].copy_from_slice(&sum.to_be_bytes());
        } else {
            packet.front_mut(40)[1] |= 0x30;
        }
    }
}

pub struct Discipline {
    pub queue: Queue<Pending>,
    timer: Option<TimerKey>,
    /// Somebody takes the frames of a software link out, or its drain waits
    /// in the backlog of a CPU.
    running: bool,
}
impl Discipline {
    pub fn new(queue: Queue<Pending>) -> Self {
        Self {
            queue,
            timer: None,
            running: false,
        }
    }
    pub fn cancel(&mut self) {
        if let Some(key) = self.timer.take() {
            timer::cancel(key);
        }
    }
    /// A changed rate or child may make the head eligible immediately.
    /// Resume outside the device lock, even for an immediate departure.
    pub fn restart(&mut self, port: &Arc<Port>, index: usize) {
        self.cancel();
        if !self.queue.empty() {
            self.timer = Some(timer::arm(
                time::now(),
                Arc::new(Wake(Arc::downgrade(port), index)),
            ));
        }
    }
    pub fn arm(&mut self, port: &Arc<Port>, index: usize) {
        let Some(at) = self.queue.deadline() else {
            return;
        };
        let at = time::Instant::from_nanos(at);
        if self.timer.is_some_and(|key| key.deadline() <= at) {
            return;
        }
        self.cancel();
        self.timer = Some(timer::arm(at, Arc::new(Wake(Arc::downgrade(port), index))));
    }
    pub fn expired(&mut self, key: TimerKey) -> bool {
        if self.timer != Some(key) {
            return false;
        }
        self.timer = None;
        true
    }
}
struct Wake(Weak<Port>, usize);
impl Expiry for Wake {
    fn expire(self: Arc<Self>, key: TimerKey) {
        let Some(port) = self.0.upgrade() else {
            return;
        };
        if let Some(device) = port.device().filter(|d| d.hardware().is_some()) {
            device.resume(self.1, key);
        } else if port
            .traffic
            .state
            .lock()
            .as_mut()
            .is_some_and(|q| q.expired(key))
        {
            resume(&port);
        }
    }
}

#[derive(Default)]
pub struct Traffic {
    pub mq: AtomicU32,
    /// Whether the queues of a card are there. As on Linux, `default_qdisc`
    /// makes them when the card first comes up, unless somebody chose some
    /// before that. Whoever changes them holds this.
    pub(super) attached: IrqSpinLock<bool>,
    active: AtomicBool,
    state: IrqSpinLock<Option<Box<Discipline>>>,
}
impl Traffic {
    pub fn active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }
}
impl Interface {
    pub fn multiqueue(&self) -> bool {
        self.tx_queues() > 1 && self.device().is_some_and(|d| d.hardware().is_some())
    }
    pub fn tx_queues(&self) -> usize {
        self.device().map_or(1, |d| d.queue_pairs().max(1))
    }
    pub fn discipline(&self, index: usize, mut visit: impl FnMut(&mut Discipline)) {
        if let Some(device) = self.device().filter(|d| d.hardware().is_some()) {
            device.discipline(index, &mut visit);
            return;
        }
        let mut state = self.traffic.state.lock();
        let q =
            state.get_or_insert_with(|| Box::new(Discipline::new(Queue::new(Kind::Noqueue, 0))));
        visit(q);
        let active = !matches!(q.queue.kind, Kind::Noqueue);
        self.traffic.active.store(active, Ordering::Release);
        if self.kind == super::Kind::Loopback {
            self.net.inet.shaped.store(active, Ordering::Release);
        }
    }
    pub(in crate::netdev) fn is_card(&self) -> bool {
        self.device().is_some_and(|d| d.hardware().is_some())
    }
    /// Whether this is a card whose queues are made when it comes up.
    pub fn awaits_queues(&self, is_up: bool) -> bool {
        !is_up && self.is_card() && !*self.traffic.attached.lock()
    }
    /// Gives a card that comes up its queues, for `length` packets where that
    /// limits them, if it has none yet.
    pub fn attach_queues(&self, length: u32) -> Result<(), Errno> {
        if !self.is_card() || *self.traffic.attached.lock() {
            return Ok(());
        }
        let mut queues = self.make_queues(length)?;
        let mut attached = self.traffic.attached.lock();
        if !mem::replace(&mut *attached, true) {
            self.put_queues(&mut queues);
        }
        Ok(())
    }
    /// The queue that `default_qdisc` names for each ring of a card. The
    /// caller holds none of the locks of its queues.
    pub(super) fn make_queues(&self, length: u32) -> Result<Vec<Queue<Pending>>, Errno> {
        let count = self.tx_queues();
        let mut queues = Vec::new();
        let room = queues.try_reserve_exact(count);
        room.map_err(|_| Errno::ENOMEM)?;
        queues.extend((0..count).map(|_| default_queue(length.max(1))));
        Ok(queues)
    }
    /// Gives each ring of a card one of `queues`, which has those that were
    /// there after this.
    pub(super) fn put_queues(&self, queues: &mut [Queue<Pending>]) {
        for (index, queue) in queues.iter_mut().enumerate() {
            self.discipline(index, |d| {
                d.cancel();
                mem::swap(&mut d.queue, queue);
            });
        }
    }
    pub fn qdisc_name(&self, is_up: bool) -> &'static str {
        if self.awaits_queues(is_up) {
            return "noop";
        }
        if self.multiqueue() {
            return "mq";
        }
        if !self.traffic.active() && !self.is_card() {
            return "noqueue";
        }
        let mut name = "noqueue";
        self.discipline(0, |q| name = q.queue.kind.name());
        name
    }
}

/// Run a configured software link. Packets sent in answer to one of
/// these join the same queue and are taken by whoever drains it.
pub fn send(interface: &Interface, p: Outgoing) {
    let port = &interface.port;
    let mut state = port.traffic.state.lock();
    let Some(q) = state.as_mut() else {
        return;
    };
    if matches!(q.queue.kind, Kind::Noqueue) {
        drop(state);
        return deliver(interface, p);
    }
    if !q.running && q.queue.bypass(&p.frame) {
        q.running = true;
        q.queue.sent_direct(&p.frame);
        drop(state);
        deliver(interface, p);
        state = port.traffic.state.lock();
        let Some(q) = state.as_mut() else {
            return;
        };
        if q.queue.empty() {
            q.running = false;
            return;
        }
    } else {
        let before = q.queue.stats.drops;
        q.queue
            .enqueue(Pending::Software(Box::new(p)), time::now().as_nanos());
        for _ in before..q.queue.stats.drops {
            interface.count(Count::SendDropped);
        }
        if mem::replace(&mut q.running, true) {
            return;
        }
    }
    drop(state);
    backlog::drain(port);
}

/// Goes on with the discipline of a software link whose time to wait is over.
fn resume(port: &Arc<Port>) {
    let was_running = match port.traffic.state.lock().as_mut() {
        Some(q) => mem::replace(&mut q.running, true),
        None => return,
    };
    if !was_running {
        backlog::drain(port);
    }
}

/// Delivers up to `most` packets of a software link for who set `running`.
/// Returns how many, and whether to go on: nobody runs the link if not.
pub(super) fn drain(port: &Arc<Port>, most: usize) -> (usize, bool) {
    let interface = port.interface();
    for sent in 0..most {
        let mut state = port.traffic.state.lock();
        let Some(q) = state.as_mut() else {
            return (sent, false);
        };
        let Some(interface) = &interface else {
            q.running = false;
            return (sent, false);
        };
        let before = q.queue.stats.drops;
        let p = q.queue.dequeue(time::now().as_nanos());
        for _ in before..q.queue.stats.drops {
            port.count(Count::SendDropped);
        }
        let Some(p) = p else {
            q.running = false;
            q.arm(port, 0);
            return (sent, false);
        };
        let Pending::Software(p) = p else {
            unreachable!("hardware slot on a software link");
        };
        drop(state);
        deliver(interface, *p);
    }
    (most, true)
}

fn deliver(interface: &Interface, p: Outgoing) {
    if let Some(local) = p.local {
        inet::resume_loopback(&interface.net, p.frame.packet, local);
    } else if let Some(device) = interface.device() {
        interface.count_frame(Count::Sent(interface.length_of(&p.frame)));
        device.transmit(p.frame);
    } else {
        backlog::receive(&interface.port, p.frame);
    }
}
