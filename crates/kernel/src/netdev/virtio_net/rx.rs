//! Merge receive buffers and hand the frames to the stack in ring order.
use super::{
    bus_address, Count, Net, Pair, Queue, AVERAGE_OVER, COPIED_PART, FIRST_BUFFERS, F_GUEST_CSUM,
    F_MRG_RXBUF, LARGE_FROM, NET_HEADER, QUEUE_SIZE, RX_LARGE,
};
use crate::{
    dma, irq, mm,
    netdev::{doorbell, qdisc},
    sched,
};
use alloc::vec::Vec;
use buffer::Buffer;
use core::{sync::atomic::Ordering, time::Duration};
use net::{bytes::PIECES, vnet, wire::ethernet, Payload};
use virtio::Segment;

/// How long the thread leaves a card that there is no memory for alone, so
/// that others have the CPU to free some.
const RETRY: Duration = Duration::from_millis(20);

/// What is left to do after a poll.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Left {
    /// Nothing: the queue's interrupts are back on.
    Nothing,
    /// More frames may wait.
    Frames,
    /// The device has too few buffers, and there is no memory for more.
    Buffers,
}

/// A frame that some of its buffers came of.
struct Merge {
    pieces: Payload,
    /// All of it, if there are more buffers than a packet has pieces.
    whole: Option<Buffer>,
    /// Buffers still to come.
    left: u16,
    offload: vnet::Header,
    /// There was no memory for it, or it is longer than it may be.
    is_lost: bool,
}

pub(super) struct Rx {
    queue: Queue,
    /// The buffer of each descriptor chain the device holds, by head.
    buffers: Vec<Option<Buffer>>,
    /// How many of them there are to be: more once a burst took half.
    wanted: u16,
    merge: Option<Merge>,
    /// How long frames were lately.
    average: usize,
    /// Buffers that frames were copied out of.
    spare: Vec<Buffer>,
}

impl Merge {
    /// Adds what `buffer` has behind its first `skip` bytes.
    fn add(&mut self, rx: &mut Rx, buffer: Buffer, skip: usize) {
        self.left -= 1;
        let data = &buffer[skip..];
        match &mut self.whole {
            _ if self.is_lost => {}
            Some(whole) if data.len() <= whole.room() => whole.extend(data),
            Some(_) => self.is_lost = true,
            None => {
                let few = buffer.len() < (buffer.len() + buffer.room()) / COPIED_PART;
                let copy = few.then(|| Buffer::try_new(data.len())).flatten();
                let piece = match copy {
                    Some(mut copy) => {
                        copy.extend(data);
                        rx.spare.push(buffer);
                        copy.freeze()
                    }
                    None => {
                        let mut piece = buffer.freeze();
                        piece.advance(skip);
                        piece
                    }
                };
                self.is_lost |= !self.pieces.push(piece);
            }
        }
    }
}

impl Rx {
    pub(super) fn new(rx: Queue, least_buffers: u16) -> Self {
        Self {
            buffers: (0..rx.ring.size()).map(|_| None).collect(),
            wanted: FIRST_BUFFERS.max(2 * least_buffers).min(rx.ring.size()),
            queue: rx,
            merge: None,
            average: 0,
            spare: Vec::new(),
        }
    }

    /// How many buffers the device holds.
    pub(super) fn held(&self) -> u16 {
        self.queue.ring.size() - self.queue.ring.free()
    }

    /// Counts a frame of `len` bytes in how long they are.
    fn saw(&mut self, len: usize) {
        self.average += len;
        self.average -= self.average / AVERAGE_OVER;
    }

    fn has_long_frames(&self) -> bool {
        self.average / AVERAGE_OVER >= LARGE_FROM
    }
}

impl Net {
    /// A buffer for the device to receive into; `None` without memory for
    /// one in a single piece.
    fn receive_buffer(&self, rx: &mut Rx) -> Option<Buffer> {
        #[cfg(feature = "ktest")]
        if super::test::NO_MEMORY.load(Ordering::Relaxed) {
            return None;
        }
        if let Some(mut spare) = rx.spare.pop() {
            spare.clear();
            return Some(spare);
        }
        let new = |size: usize| Buffer::try_new(size).filter(|buffer| !mm::is_scattered(buffer));
        let large = rx.has_long_frames().then(|| new(RX_LARGE)).flatten();
        large.or_else(|| new(self.buffer_size))
    }

    /// Gives the device fresh buffers up to the number wanted, as far as
    /// there is memory. Returns whether the device has enough of them for any
    /// frame.
    pub(super) fn refill(&self, rx: &mut Rx) -> bool {
        let mut added = false;
        while rx.held() < rx.wanted {
            let Some(mut buffer) = self.receive_buffer(rx) else {
                break;
            };
            let segment = Segment {
                addr: bus_address(buffer.end()),
                len: buffer.room() as u32,
                device_writes: true,
            };
            let Some(head) = rx.queue.ring.add(&[segment]) else {
                break;
            };
            rx.buffers[usize::from(head)] = Some(buffer);
            added = true;
        }
        if added {
            rx.queue.kick();
        }
        rx.held() >= self.least_buffers
    }

    /// Takes one used receive buffer of `len` bytes: a whole frame, the
    /// start of one, or the next part of one.
    fn take(&self, rx: &mut Rx, head: u16, len: u32, frames: &mut Vec<(Payload, vnet::Header)>) {
        let Some(mut buffer) = rx.buffers.get_mut(usize::from(head)).and_then(Option::take) else {
            return self.count(Count::ReceiveError);
        };
        if dma::received(&mut buffer, len as usize).is_err() {
            rx.merge = None;
            return self.count(Count::ReceiveError);
        }
        let (mut merge, skip) = match rx.merge.take() {
            Some(merge) => (merge, 0),
            None => match self.start(&buffer) {
                Some(merge) => (merge, NET_HEADER),
                None => return self.count(Count::ReceiveError),
            },
        };
        merge.add(rx, buffer, skip);
        if merge.left > 0 {
            rx.merge = Some(merge);
            return;
        }
        let frame = match merge.whole {
            Some(whole) => Payload::from_bytes(whole.freeze()),
            None => merge.pieces,
        };
        if merge.is_lost || frame.len() > self.max_frame {
            return self.count(Count::ReceiveError);
        }
        rx.saw(frame.len());
        frames.push((frame, merge.offload));
    }

    /// What a frame is made of whose first buffer is `buffer`.
    fn start(&self, buffer: &Buffer) -> Option<Merge> {
        let header = buffer.first_chunk()?;
        if buffer.len() < NET_HEADER + ethernet::HEADER {
            return None;
        }
        // The device checked the transport checksum, or the frame comes
        // from this host with the checksum left for a card to finish.
        let offload = match self.features & F_GUEST_CSUM != 0 {
            true => vnet::Header::parse(header),
            false => vnet::Header::default(),
        };
        let left = match self.features & F_MRG_RXBUF != 0 {
            true => u16::from_le_bytes([buffer[10], buffer[11]]),
            false => 1,
        };
        if left == 0 {
            return None;
        }
        let whole = (usize::from(left) > PIECES).then(|| Buffer::try_new(self.max_frame));
        Some(Merge {
            pieces: Payload::new(),
            is_lost: matches!(whole, Some(None)),
            whole: whole.flatten(),
            left,
            offload,
        })
    }

    /// Takes up to `budget` frames off the receive queue of `pair` and
    /// hands them to the stack. The queue's interrupts stay off if anything
    /// is left to do; else they are back on, and the poller, when
    /// `poller` says it is the caller, has stopped. Interrupts come back
    /// only once every frame taken has been handed on, so one cannot hand
    /// on a newer frame first.
    fn poll(&self, pair: &Pair, budget: usize, poller: bool) -> Left {
        irq::count::receive();
        let mut frames = Vec::with_capacity(budget);
        let mut left = budget;
        while left > 0 {
            let mut taken = 0;
            {
                let mut rx = pair.rx.lock();
                rx.queue.ring.disable_interrupts();
                while taken < left {
                    let Some((head, len)) = rx.queue.ring.pop_used() else {
                        break;
                    };
                    self.take(&mut rx, head, len, &mut frames);
                    taken += 1;
                }
                if taken >= usize::from(rx.wanted / 2) {
                    rx.wanted = (rx.wanted * 2).min(rx.queue.ring.size());
                }
                // Without buffers there no interrupt would come.
                let receives = self.refill(&mut rx);
                if taken == 0 && !receives {
                    return Left::Buffers;
                }
                if taken == 0 && !rx.queue.ring.enable_interrupts() {
                    if poller {
                        pair.polling.store(false, Ordering::Release);
                    }
                    return Left::Nothing;
                }
            }
            left -= taken;
            let _held = doorbell::hold();
            let found = frames.drain(..);
            if let Some(port) = self.port.get() {
                crate::netdev::ethernet::receive_all(port, found);
            }
        }
        crate::percpu::this().backlog.squeezed();
        Left::Frames
    }

    /// A receive interrupt: polls once, and leaves the rest to the thread. It
    /// leaves all to it when a task there has to get its share of the CPU.
    pub(super) fn rx_interrupt(&self, index: usize) {
        let Some(pair) = self.pairs().get(index) else {
            return;
        };
        {
            let mut rx = pair.rx.lock();
            rx.queue.ring.disable_interrupts();
            if pair.polling.load(Ordering::Acquire) {
                return;
            }
        }
        let budget = qdisc::budget(usize::from(QUEUE_SIZE));
        if irq::time::starve_a_task() || self.poll(pair, budget, false) != Left::Nothing {
            pair.polling.store(true, Ordering::Release);
            if let Some(task) = pair.poller.get() {
                sched::wake(task);
            }
        }
    }

    /// The receive thread of pair `index`, on its CPU: polls while frames
    /// keep coming, a budget at a time, then sleeps until the interrupt
    /// finds more than one budget, no memory for buffers or a task that has to
    /// get its share. Between budgets others run once its slice is over. To give
    /// way after each would leave it one budget for every slice of a program
    /// that never rests.
    pub(super) fn poll_forever(&self, index: usize) {
        let pair = &self.pairs()[index];
        sched::current().count_as_deferred();
        let frames = || pair.polling.load(Ordering::Acquire);
        sched::serve(
            || sched::sleep_until_woken(None, frames).then_some(()),
            |()| loop {
                let left = self.poll(pair, qdisc::budget(usize::from(QUEUE_SIZE)), true);
                #[cfg(feature = "ktest")]
                let left = super::test::flood(left);
                match left {
                    Left::Nothing => break,
                    Left::Frames => sched::reschedule_if_needed(),
                    Left::Buffers => sched::sleep(RETRY),
                }
            },
        );
    }
}
