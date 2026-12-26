//! Extended and advanced descriptors have the same write-back layout.
//! Keep the tag in the frame for the bridge and packet sockets.
use super::{Net, Pair};
use crate::{
    dma::{self, Shared},
    irq, mm,
    netdev::{doorbell, ethernet, qdisc, Count},
    sched,
};
use alloc::vec::Vec;
use buffer::Buffer;
use core::sync::atomic::{fence, Ordering};
use intel_net::{
    descriptor::Receive,
    registers::{BUFFER, INTERVAL, TAIL},
    Io, BYTES, COUNT, STRIDE,
};
use net::{vnet, Payload};

/// What takes less than this part of its buffer is copied out of it, as a
/// socket would otherwise hold much more memory than data.
const COPIED_PART: usize = 8;

pub(super) struct Rx {
    descriptors: Shared,
    buffers: Vec<Buffer>,
    next: usize,
    interval: u32,
    partial: Payload,
    lost: bool,
    pub active: bool,
}

fn buffer() -> Option<Buffer> {
    let b = Buffer::try_new(BUFFER)?;
    if mm::is_scattered(&b) {
        return None;
    }
    Some(b)
}

impl Rx {
    pub fn new() -> Result<Self, &'static str> {
        let buffers = (0..COUNT)
            .map(|_| buffer().ok_or("no receive buffer"))
            .collect::<Result<_, _>>()?;
        Ok(Self {
            descriptors: Shared::new(BYTES)?,
            buffers,
            next: 0,
            interval: INTERVAL,
            partial: Payload::new(),
            lost: false,
            active: false,
        })
    }

    fn post(&mut self, index: usize) {
        let at = index * STRIDE;
        let address = mm::PhysAddr::from_direct(self.buffers[index].end() as u64);
        self.descriptors.store(at, address.as_u64());
        self.descriptors.store(at + 8, 0u64);
    }

    pub fn reset(&mut self) -> u64 {
        self.next = 0;
        self.interval = INTERVAL;
        self.partial = Payload::new();
        self.lost = false;
        for index in 0..COUNT {
            self.post(index);
        }
        self.descriptors.address(0)
    }

    fn ready(&self) -> Option<Receive> {
        let at = self.next * STRIDE;
        let status = self.descriptors.load(at + 8);
        Receive::read(status, self.descriptors.load(at + 12), BUFFER)
    }

    /// Adds the first `length` bytes of buffer `at` to the frame. Returns
    /// false if there is no memory for another buffer or no room for a piece.
    fn gather(&mut self, at: usize, length: usize) -> bool {
        let used = &mut self.buffers[at];
        if dma::received(used, length).is_err() {
            return false;
        }
        let small = length < BUFFER / COPIED_PART;
        if let Some(mut copy) = small.then(|| Buffer::try_new(length)).flatten() {
            copy.extend(used);
            used.clear();
            return self.partial.push(copy.freeze());
        }
        let Some(fresh) = buffer() else {
            used.clear();
            return false;
        };
        let used = core::mem::replace(used, fresh);
        self.partial.push(used.freeze())
    }

    fn take(&mut self, info: Receive, net: &Net, frames: &mut Vec<(Payload, vnet::Header)>) {
        let at = self.next;
        self.lost = self.lost || !info.valid || !self.gather(at, info.length);
        self.post(at);
        self.next = (at + 1) % COUNT;
        if info.end {
            let frame = core::mem::take(&mut self.partial);
            if self.lost || frame.len() > net.model.mtu + 18 {
                net.count(Count::ReceiveError);
            } else {
                let flags = if info.checked { vnet::DATA_VALID } else { 0 };
                frames.push((
                    frame,
                    vnet::Header {
                        flags,
                        ..vnet::Header::default()
                    },
                ));
            }
            self.lost = false;
        }
    }
}

impl Net {
    pub(super) fn receive(&self, index: usize) {
        let pair = &self.pairs[index];
        if !self.running.load(Ordering::Acquire) || pair.polling.swap(true, Ordering::AcqRel) {
            return;
        }
        // MSI-X masks on delivery. The single MSI source needs an explicit mask.
        if !self.irq.msix {
            self.irq.receive(&self.io, index, false);
        }
        // Beside the thread a task gets its share of the CPU.
        if irq::time::starve_a_task() || self.poll(pair, index) {
            pair.scheduled.store(true, Ordering::Release);
            if let Some(task) = pair.worker.get() {
                sched::wake(task);
            }
        }
    }

    fn poll(&self, pair: &Pair, index: usize) -> bool {
        irq::count::receive();
        let budget = qdisc::budget(COUNT);
        let mut frames = Vec::with_capacity(budget);
        let mut taken = 0;
        let mut bytes = 0;
        {
            let mut ring = pair.rx.lock();
            if ring.active {
                while taken < budget {
                    let Some(info) = ring.ready() else { break };
                    bytes += info.length;
                    ring.take(info, self, &mut frames);
                    taken += 1;
                }
                if taken != 0 {
                    let ticks = intel_net::interval(ring.interval, taken, bytes);
                    if ticks != ring.interval {
                        self.irq.moderate(&self.io, index, ticks);
                        ring.interval = ticks;
                    }
                    fence(Ordering::Release);
                    self.io.write(
                        self.model.rx(index) + TAIL,
                        ((ring.next + COUNT - 1) % COUNT) as u32,
                    );
                }
            }
        }
        if let Some(port) = self.port.get() {
            let _hold = doorbell::hold();
            ethernet::receive_all(port, frames.into_iter());
        }
        let ring = pair.rx.lock();
        if ring.active && ring.ready().is_some() {
            crate::percpu::this().backlog.squeezed();
            return true;
        }
        pair.polling.store(false, Ordering::Release);
        if ring.active {
            self.irq.receive(&self.io, index, true);
        }
        false
    }

    /// The receive thread of pair `index`: polls a budget at a time while
    /// frames keep coming. Between budgets others run once its slice is over.
    /// To give way after each would leave it one budget for every slice of a
    /// program that never rests.
    pub(super) fn worker(&self, index: usize) {
        let pair = &self.pairs[index];
        sched::current().count_as_deferred();
        let frames = || pair.scheduled.load(Ordering::Acquire);
        sched::serve(
            || sched::sleep_until_woken(None, frames).then_some(()),
            |()| {
                pair.scheduled.store(false, Ordering::Release);
                loop {
                    let has_more = self.poll(pair, index);
                    #[cfg(feature = "ktest")]
                    let has_more = crate::test::sched::flood(has_more);
                    if !has_more {
                        break;
                    }
                    sched::reschedule_if_needed();
                }
            },
        );
    }
}
