//! A hardware transmit queue. The driver owns descriptors and DMA storage.
//! The discipline, pacing timer and byte limit all follow the same ring.
use super::{
    doorbell::Bell,
    qdisc::{self, Discipline, Pending},
    Count, Device, Frame, Port,
};
use crate::{percpu, sched::timer::TimerKey, sync::IrqSpinLock, time};
use alloc::{boxed::Box, sync::Arc};

const MOST_UNTOLD: u16 = 32;

pub trait Card: Device {
    type Ring: Ring;
    /// Return the queue and its lock for a valid ring index.
    fn tx(&self, index: usize) -> Option<&IrqSpinLock<Transmit<Self::Ring>>>;
    /// Return the network port once it has been registered.
    fn port(&self) -> Option<Arc<Port>>;
    /// Return the handle that defers doorbells on the sending CPU.
    fn bell(&self) -> Option<Bell>;
}

pub trait Ring {
    type Slot;
    /// Prepare DMA storage before locking the ring, rejecting invalid offload requests.
    fn prepare(frame: Frame) -> Option<Box<Self::Slot>>;
    /// Borrow the frame for accounting and classification.
    fn frame(slot: &Self::Slot) -> &Frame;
    fn frame_mut(slot: &mut Self::Slot) -> &mut Frame;
    /// Wrap a prepared slot for the queueing discipline.
    fn queue(slot: Box<Self::Slot>) -> Pending;
    /// Recover a slot queued by this driver.
    fn take(p: Pending) -> Box<Self::Slot>;
    /// Whether a sender can try to submit a frame.
    fn room(&self) -> bool;
    /// Whether all submitted frames have been reclaimed.
    fn empty(&self) -> bool;
    /// Submit the whole chain or return its slot intact if it does not fit.
    fn add(&mut self, slot: Box<Self::Slot>) -> Result<(), Box<Self::Slot>>;
    /// Number of frames added since the last doorbell.
    fn waiting(&self) -> u16;
    /// Make descriptors visible to a polling device without ringing its doorbell.
    fn expose(&mut self) {}
    /// Publish pending descriptors and notify the card if necessary.
    fn kick(&mut self);
    /// Bytes completed since the last call.
    fn reclaim(&mut self) -> usize;
    /// Has the card interrupt once there is room for a good part of what waits,
    /// or not at all. True if there was before it knew.
    fn interrupts(&mut self, enable: bool) -> bool;
}

pub struct Transmit<R: Ring> {
    pub ring: R,
    pub discipline: Discipline,
    pub limit: queue::ByteLimit,
    retry: Option<Box<R::Slot>>,
}

fn count(card: &impl Card, event: Count) {
    if let Some(port) = card.port() {
        port.count(event);
    }
}

impl<R: Ring> Transmit<R> {
    pub fn new(ring: R) -> Self {
        Self {
            ring,
            discipline: Discipline::new(qdisc::default_queue(super::config::QUEUE_LEN)),
            limit: queue::ByteLimit::default(),
            retry: None,
        }
    }

    /// Goes on with `ring` in place of the last one. What waited is dropped,
    /// and the discipline that somebody chose stays.
    pub fn restart(&mut self, ring: R) {
        self.ring = ring;
        self.discipline.cancel();
        self.discipline.queue.reset();
        self.limit.reset();
        self.retry = None;
    }

    /// Puts `slot` on the ring, where its packet no longer takes anything of
    /// its socket's send buffer. A ring that is not full gives finished frames
    /// back only with the next send, so a socket that waited for that might
    /// wait for ever, and an interrupt for each frame would cost more than the
    /// exact count is worth. What bounds a socket here is the ring's byte
    /// limit: behind it frames wait in the discipline, with their charge.
    fn add(&mut self, mut slot: Box<R::Slot>) -> Result<(), Box<R::Slot>> {
        let frame = R::frame_mut(&mut slot);
        let len = frame.len();
        let charge = frame.packet.charge.take();
        if let Err(mut slot) = self.ring.add(slot) {
            R::frame_mut(&mut slot).packet.charge = charge;
            return Err(slot);
        }
        self.limit.sent(len);
        Ok(())
    }

    fn reclaim(&mut self) {
        let bytes = self.ring.reclaim();
        if bytes != 0 {
            self.limit.completed(bytes, time::now().as_nanos());
        }
    }

    fn flush(&mut self) {
        if self.ring.waiting() != 0 {
            self.ring.kick();
        }
    }

    /// Fill a ring until a byte or descriptor limit stops us, or the
    /// discipline asks to wait for its clock. Check again after enabling
    /// interrupts so a completion during the handoff cannot be lost.
    fn drain(&mut self, card: &impl Card<Ring = R>, index: usize) {
        loop {
            self.reclaim();
            let mut blocked = false;
            while self.retry.is_some() || !self.discipline.queue.empty() {
                if !self.limit.available() || !self.ring.room() {
                    blocked = true;
                    break;
                }
                let slot = if let Some(slot) = self.retry.take() {
                    slot
                } else {
                    let queue = &mut self.discipline.queue;
                    let before = queue.stats.drops;
                    let pending = queue.dequeue(time::now().as_nanos());
                    for _ in before..queue.stats.drops {
                        count(card, Count::SendDropped);
                    }
                    let Some(pending) = pending else {
                        if let Some(port) = card.port() {
                            self.discipline.arm(&port, index);
                        }
                        break;
                    };
                    R::take(pending)
                };
                if let Err(slot) = self.add(slot) {
                    if self.ring.empty() {
                        count(card, Count::SendError);
                        continue;
                    }
                    self.retry = Some(slot);
                    blocked = true;
                    break;
                }
            }
            self.flush();
            if !self.ring.interrupts(blocked) {
                return;
            }
        }
    }
}

pub fn send<C: Card>(card: &C, frame: Frame) {
    let pairs = card.queue_pairs();
    if pairs == 0 {
        return count(card, Count::SendDropped);
    }
    let packet = &frame.packet;
    let chosen = packet.tx_queue.map(usize::from);
    let index = chosen.filter(|&ring| ring < pairs).unwrap_or_else(|| {
        let cpu = packet.transmit.cpu.map(usize::from);
        cpu.unwrap_or_else(|| percpu::this().id) % pairs
    });
    let Some(slot) = C::Ring::prepare(frame) else {
        return count(card, Count::SendError);
    };
    let mut tx = card.tx(index).expect("selected ring").lock();
    if tx.retry.is_none() && tx.discipline.queue.bypass(C::Ring::frame(&slot)) {
        tx.reclaim();
        if tx.limit.available() && tx.ring.room() {
            tx.discipline.queue.sent_direct(C::Ring::frame(&slot));
            match tx.add(slot) {
                Ok(()) => {
                    let waits = || card.bell().is_some_and(|bell| bell.waits(index));
                    if tx.ring.waiting() < MOST_UNTOLD && waits() {
                        tx.ring.expose();
                    } else {
                        tx.ring.kick();
                    }
                }
                Err(slot) => {
                    tx.retry = Some(slot);
                    tx.drain(card, index);
                }
            }
            return;
        }
    }
    let queue = &mut tx.discipline.queue;
    let before = queue.stats.drops;
    queue.enqueue(C::Ring::queue(slot), time::now().as_nanos());
    for _ in before..queue.stats.drops {
        count(card, Count::SendDropped);
    }
    tx.drain(card, index);
}

pub fn interrupt(card: &impl Card, index: usize) {
    if let Some(tx) = card.tx(index) {
        tx.lock().drain(card, index);
    }
}

pub fn resume(card: &impl Card, index: usize, key: TimerKey) {
    if let Some(tx) = card.tx(index) {
        let mut tx = tx.lock();
        if tx.discipline.expired(key) {
            tx.drain(card, index);
        }
    }
}

pub fn ring(card: &impl Card, index: usize) {
    if let Some(tx) = card.tx(index) {
        tx.lock().flush();
    }
}
