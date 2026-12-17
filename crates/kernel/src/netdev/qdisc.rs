//! Transmit disciplines. Cards keep one in each transmit ring's lock.
//! A software link takes its own lock only when a discipline is attached.
//! Never call another device or the input path with that lock held.

use super::{Count, Frame, Interface, Port};
use crate::{
    inet,
    sched::timer::{self, Expiry, TimerKey},
    sync::IrqSpinLock,
    time,
};
use alloc::{
    boxed::Box,
    sync::{Arc, Weak},
};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use filter::context::Meta;
use net::wire::ethernet::ethertype;
use queue::{Kind, Packet, Queue};

pub static BACKLOG: AtomicU32 = AtomicU32::new(1000);
pub static WEIGHT: AtomicU32 = AtomicU32::new(64);
pub static DEFAULT: IrqSpinLock<Kind> = IrqSpinLock::new(Kind::FqCodel(queue::Fair {
    flows: 1024,
    quantum: 1514,
    memory: 32 << 20,
    batch: 64,
    codel: queue::Codel {
        target: 5_000_000,
        interval: 100_000_000,
        mtu: 1514,
        ecn: true,
        ce_threshold: u64::MAX,
    },
}));

pub fn default_queue(length: u32) -> Queue<Pending> {
    let kind = *DEFAULT.lock();
    Queue::new(
        kind,
        match kind {
            Kind::FqCodel(_) => 10240,
            Kind::Fq(_) | Kind::Codel(_) => 10000,
            Kind::Bfifo => length.saturating_mul(1514),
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

pub struct Pending {
    pub frame: Frame,
    pub local: Option<Local>,
}
impl Packet for Pending {
    fn bytes(&self) -> u32 {
        self.frame.len() as u32
    }
    fn memory(&self) -> u32 {
        self.bytes() + size_of::<Self>() as u32
    }
    fn flow(&self) -> u32 {
        let Some(mut flow) = net::ip::flow(&self.frame.packet) else {
            return 0;
        };
        flow.spread(inet::secret(), true);
        flow.hash
    }
    fn departure(&self) -> u64 {
        self.frame.packet.transmit.departure
    }
    fn priority(&self) -> u32 {
        self.frame.packet.transmit.priority
    }
    fn rate(&self) -> u64 {
        self.frame.packet.transmit.rate
    }
    fn ecn(&self) -> u8 {
        let head = self.frame.packet.front();
        match self.frame.header.ethertype {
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
        let packet = &mut self.frame.packet;
        if self.frame.header.ethertype == ethertype::IPV4 {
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
            if let Some(interface) = port.interface() {
                run(&interface, None);
            }
        }
    }
}

#[derive(Default)]
pub struct Traffic {
    pub mq: AtomicU32,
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
    pub fn qdisc_name(&self) -> &'static str {
        if self.multiqueue() {
            return "mq";
        }
        if !self.traffic.active() && self.device().is_none_or(|d| d.hardware().is_none()) {
            return "noqueue";
        }
        let mut name = "noqueue";
        self.discipline(0, |q| name = q.queue.kind.name());
        name
    }
}

/// Run a configured software link. Packets sent in answer to one of
/// these join the same queue and are taken by the outermost drain.
pub fn send(interface: &Interface, p: Pending) {
    run(interface, Some(p));
}

fn run(interface: &Interface, incoming: Option<Pending>) {
    let port = &interface.port;
    let mut state = port.traffic.state.lock();
    let Some(q) = state.as_mut() else {
        return;
    };
    if let Some(p) = incoming {
        if matches!(q.queue.kind, Kind::Noqueue) {
            drop(state);
            deliver(interface, p);
            return;
        }
        if !q.running && q.queue.bypass(&p) {
            q.running = true;
            q.queue.sent_direct(&p);
            drop(state);
            deliver(interface, p);
            state = port.traffic.state.lock();
        } else {
            let before = q.queue.stats.drops;
            q.queue.enqueue(p, time::now().as_nanos());
            for _ in before..q.queue.stats.drops {
                interface.count(Count::SendDropped);
            }
            if q.running {
                return;
            }
            q.running = true;
        }
    } else if q.running {
        return;
    } else {
        q.running = true;
    }
    loop {
        let Some(q) = state.as_mut() else {
            return;
        };
        let before = q.queue.stats.drops;
        let p = q.queue.dequeue(time::now().as_nanos());
        for _ in before..q.queue.stats.drops {
            port.count(Count::SendDropped);
        }
        let Some(p) = p else {
            q.running = false;
            q.arm(port, 0);
            return;
        };
        drop(state);
        deliver(interface, p);
        state = port.traffic.state.lock();
    }
}

fn deliver(interface: &Interface, p: Pending) {
    if let Some(local) = p.local {
        inet::resume_loopback(&interface.net, p.frame.packet, local);
    } else if let Some(device) = interface.device() {
        interface.count(Count::Sent(interface.length_of(&p.frame)));
        device.transmit(p.frame);
    } else {
        super::backlog::receive(&interface.port, p.frame);
    }
}
