//! The virtio network card over PCI.
//!
//! The card gets one queue pair per CPU, up to what it offers and its
//! MSI-X table holds, each queue with a vector of its own delivered to the
//! CPU the pair belongs to.
//!
//! Receiving works as Linux's NAPI does. A receive interrupt turns the
//! queue's interrupts off and takes up to [`BUDGET`] frames; when more
//! wait, a thread pinned to the queue's CPU goes on polling, a budget at a
//! time, and turns the interrupts back on once the queue is empty. Each
//! buffer is a heap allocation the frame keeps, so that it reaches the stack
//! without a copy. Only what fills little of its buffer is copied out of it,
//! as a socket would otherwise hold much more memory than data.
//!
//! A frame leaves through the ring of the CPU that sends it, unless a
//! firewall rule names another, and its slot is prepared before that ring
//! is locked. It goes out as the virtio header and the Ethernet header in
//! one buffer, then the packet's headers and its payload slices, through an
//! indirect table when the card takes one, so a frame uses one ring entry
//! and its payload is never copied. Finished frames are reclaimed when the
//! next one is sent. When the ring reaches its descriptor or byte limit, the
//! discipline holds frames until the completion interrupt. A timer wakes a
//! shaped queue.
//!
//! With checksum offload the card finishes TCP and UDP checksums, and with
//! segmentation offload it cuts TCP super-segments; without, the output
//! path segments them first. A checksum the sender left for a card to
//! finish, as another machine on the same host does, stays missing until the
//! packet leaves.
//!
//! With receive segmentation offload the card delivers the segments of a TCP
//! stream as one super-segment of up to 64 KiB, as it got them or as it put
//! them together, and spreads it over several buffers, which takes
//! `VIRTIO_NET_F_MRG_RXBUF`. The buffers are large while such frames come and
//! small otherwise. The pieces stay where they are, unless there are more of
//! them than a packet has room for.

use alloc::{boxed::Box, string::String, sync::Arc, vec, vec::Vec};
use core::{
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use buffer::Buffer;
use net::{
    bytes::{Checksum, PIECES},
    vnet,
    wire::ethernet::{self, Mac},
    Payload,
};
use spin::Once;
use virtio::{fill_indirect, Descriptor, Segment};

use super::{
    doorbell::{self, Bell},
    qdisc::{self, Discipline, Pending},
    Count, Device, Frame, Offloads, Port, ETHERNET_MTU, MIN_MTU,
};
use crate::{
    device, dma,
    irq::Handler,
    kprintln, log, mm,
    pci::Function,
    percpu::{self, CpuSet},
    random,
    sched::{self, Task},
    sync::IrqSpinLock,
    time,
    virtio_pci::{self, bus_address, Queue, Transport, NO_VECTOR},
};

const F_CSUM: u64 = 1 << 0;
const F_GUEST_CSUM: u64 = 1 << 1;
const F_MTU: u64 = 1 << 3;
const F_MAC: u64 = 1 << 5;
const F_GUEST_TSO4: u64 = 1 << 7;
const F_GUEST_TSO6: u64 = 1 << 8;
const F_GUEST_ECN: u64 = 1 << 9;
const F_HOST_TSO4: u64 = 1 << 11;
const F_HOST_TSO6: u64 = 1 << 12;
const F_MRG_RXBUF: u64 = 1 << 15;
const F_STATUS: u64 = 1 << 16;
const F_CTRL_VQ: u64 = 1 << 17;
const F_CTRL_RX: u64 = 1 << 18;
const F_MQ: u64 = 1 << 22;
/// Frames past the MTU, which it takes a lot of small buffers to receive.
const LARGE_RECEIVE: u64 = F_GUEST_TSO4 | F_GUEST_TSO6 | F_GUEST_ECN;

/// The features the boot line names, in bit order.
const FEATURE_NAMES: [(u64, &str); 17] = [
    (F_CSUM, "csum"),
    (F_GUEST_CSUM, "guest_csum"),
    (F_MTU, "mtu"),
    (F_MAC, "mac"),
    (F_GUEST_TSO4, "guest_tso4"),
    (F_GUEST_TSO6, "guest_tso6"),
    (F_GUEST_ECN, "guest_ecn"),
    (F_HOST_TSO4, "host_tso4"),
    (F_HOST_TSO6, "host_tso6"),
    (F_MRG_RXBUF, "mrg_rxbuf"),
    (F_STATUS, "status"),
    (F_CTRL_VQ, "ctrl_vq"),
    (F_CTRL_RX, "ctrl_rx"),
    (F_MQ, "mq"),
    (virtio_pci::F_INDIRECT_DESC, "indirect_desc"),
    (virtio_pci::F_EVENT_IDX, "event_idx"),
    (virtio_pci::F_VERSION_1, "version_1"),
];

// The device configuration structure.
const CONFIG_MAC: usize = 0x00;
const CONFIG_STATUS: usize = 0x06;
const CONFIG_MAX_PAIRS: usize = 0x08;
const CONFIG_MTU: usize = 0x0a;
const STATUS_LINK_UP: u16 = 1;

/// `struct virtio_net_hdr` with `num_buffers`, as version 1 always has it.
const NET_HEADER: usize = 12;

const CTRL_RX: u8 = 0;
const CTRL_RX_PROMISC: u8 = 0;
const CTRL_RX_ALLMULTI: u8 = 1;
const CTRL_MAC: u8 = 1;
const CTRL_MAC_TABLE_SET: u8 = 0;
const MAX_FILTERS: usize = 64;
const COMMAND_BYTES: usize = 2 + 8 + 6 * MAX_FILTERS;
const CTRL_MQ: u8 = 4;
const CTRL_MQ_VQ_PAIRS_SET: u8 = 0;
const CTRL_OK: u8 = 0;
/// An answer the device never writes, to tell a command it never finished.
const CTRL_PENDING: u8 = 0xff;
/// How long a control command may take.
const CTRL_TIMEOUT: Duration = Duration::from_secs(1);

/// The most entries a data queue gets, and the control queue.
const QUEUE_SIZE: u16 = 256;
const CTRL_QUEUE_SIZE: u16 = 16;
/// How many receive buffers the device has until more come at once.
const FIRST_BUFFERS: u16 = 32;
/// The bytes of one receive buffer with mergeable buffers, for frames within
/// the MTU and for longer ones, of which a packet has the longest in pieces.
const RX_BUFFER: usize = 2048;
const RX_LARGE: usize = 16 << 10;
/// The bytes of frames that are on average this long go into large buffers.
const LARGE_FROM: usize = 4096;
/// The frames that the average is taken over.
const AVERAGE_OVER: usize = 64;
/// The longest IP packet, which a super-segment is as well.
const LONGEST: usize = 65_535;
/// A frame that takes less than this part of its buffer is copied out of it.
const COPIED_PART: usize = 8;
/// The frames a receive poll takes before it lets others run.
pub const BUDGET: usize = 64;
fn budget() -> usize {
    (qdisc::WEIGHT.load(Ordering::Relaxed) as usize).clamp(1, usize::from(QUEUE_SIZE))
}
/// How many frames the card is not told of while their sender holds its
/// doorbell.
const MOST_UNTOLD: u16 = 32;
/// A frame's buffers: the headers for the device, the packet's headers,
/// and its payload slices.
const TX_SEGMENTS: usize = 2 + net::bytes::PIECES;
/// A VLAN tag's bytes, which a received frame may carry past the MTU.
const VLAN_TAG: usize = 4;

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

struct Rx {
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
    /// How many buffers the device holds.
    fn held(&self) -> u16 {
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

/// One frame the device reads, kept at a fixed address until it is done.
pub struct TxSlot {
    /// The virtio header, then the Ethernet header, with a tag or without.
    header: [u8; NET_HEADER + ethernet::HEADER + ethernet::TAG],
    pub(super) frame: Frame,
    table: [Descriptor; TX_SEGMENTS],
    /// Stands in for `table` when the frame's data is in more pieces.
    long_table: Vec<Descriptor>,
}

impl TxSlot {
    fn header(&self) -> &[u8] {
        &self.header[..NET_HEADER + self.frame.header.len()]
    }
}

struct Tx {
    queue: Queue,
    /// The frame of each chain in flight, by head.
    inflight: Vec<Option<Box<TxSlot>>>,
    discipline: Discipline,
    limit: queue::ByteLimit,
    /// A chain that needed more descriptors than the ring had free.
    retry: Option<Box<TxSlot>>,
}

/// One receive and one send queue, and the thread that polls the former.
struct Pair {
    cpu: usize,
    rx: IrqSpinLock<Rx>,
    tx: IrqSpinLock<Tx>,
    /// The thread polls the receive queue, whose interrupts are off.
    polling: AtomicBool,
    poller: Once<Arc<Task>>,
}

/// A control command and the device's answer.
struct Command {
    request: [u8; COMMAND_BYTES],
    ack: u8,
}

struct Net {
    /// What programs know the card by.
    on: Arc<device::Device>,
    transport: Transport,
    features: u64,
    offloads: Offloads,
    indirect: bool,
    /// The bytes of each receive buffer, unless it is a large one.
    buffer_size: usize,
    /// The buffers that the longest frame takes, without which the device
    /// waits for more before it says anything.
    least_buffers: u16,
    /// The longest frame the card may deliver.
    max_frame: usize,
    pairs: Once<Vec<Pair>>,
    ctrl: Once<IrqSpinLock<Queue>>,
    /// Its end of the interface, once there is one.
    port: Once<Arc<Port>>,
    bell: Once<Bell>,
}

/// Brings up the virtio network card `function` and adds its interface.
pub fn probe(on: &Arc<device::Device>, function: Function) -> Result<(), &'static str> {
    let transport = Transport::new(function)?;
    let wanted = virtio_pci::F_VERSION_1
        | virtio_pci::F_INDIRECT_DESC
        | virtio_pci::F_EVENT_IDX
        | F_CSUM
        | F_GUEST_CSUM
        | LARGE_RECEIVE
        | F_MTU
        | F_MAC
        | F_HOST_TSO4
        | F_HOST_TSO6
        | F_MRG_RXBUF
        | F_STATUS
        | F_CTRL_VQ
        | F_CTRL_RX
        | F_MQ;
    let mut features = transport.negotiate(wanted)?;
    if features & LARGE_RECEIVE != 0 && features & F_MRG_RXBUF == 0 {
        // Every buffer would have to have room for the longest frame.
        features = transport.negotiate(wanted & !LARGE_RECEIVE)?;
    }
    let has = |bit: u64| features & bit != 0;
    let (mac, status, max_pairs, device_mtu) = transport.config(|c| {
        let mut mac = [0u8; 6];
        for (offset, byte) in mac.iter_mut().enumerate() {
            *byte = c.u8(CONFIG_MAC + offset);
        }
        (
            mac,
            c.u16(CONFIG_STATUS),
            c.u16(CONFIG_MAX_PAIRS),
            c.u16(CONFIG_MTU),
        )
    });
    let mac = if has(F_MAC) {
        Mac(mac)
    } else {
        // A random address, locally administered and unicast.
        let mut mac = [0u8; 6];
        random::fill(&mut mac);
        mac[0] = (mac[0] | 0x02) & !0x01;
        Mac(mac)
    };
    let max_mtu = match has(F_MTU) {
        true => usize::from(device_mtu).max(MIN_MTU),
        false => ETHERNET_MTU,
    };
    let longest = if has(LARGE_RECEIVE) { LONGEST } else { max_mtu };
    let max_frame = longest + ethernet::HEADER + VLAN_TAG;
    let buffer_size = match has(F_MRG_RXBUF) {
        true => RX_BUFFER,
        false => (NET_HEADER + max_frame).max(RX_BUFFER),
    };
    let least_buffers = (NET_HEADER + max_frame).div_ceil(buffer_size) as u16;

    let cpus: Vec<usize> = percpu::online().iter().collect();
    let offered = if has(F_MQ) { max_pairs.max(1) } else { 1 };
    let entries = transport.function.vectors();
    if entries < 3 {
        return Err("too few MSI-X vectors");
    }
    let count = usize::from(offered)
        .min(cpus.len())
        .min((entries - 1) / 2)
        .max(1);
    let checksum = has(F_CSUM);
    let net = Arc::new(Net {
        on: on.clone(),
        offloads: Offloads {
            checksum,
            tso4: checksum && has(F_HOST_TSO4),
            tso6: checksum && has(F_HOST_TSO6),
            uso: false,
        },
        indirect: has(virtio_pci::F_INDIRECT_DESC),
        buffer_size,
        least_buffers,
        max_frame,
        pairs: Once::new(),
        ctrl: Once::new(),
        port: Once::new(),
        bell: Once::new(),
        features,
        transport,
    });
    let mut targets: Vec<(usize, Handler)> = Vec::with_capacity(2 * count + 1);
    for (pair, &cpu) in cpus.iter().enumerate().take(count) {
        let receive = net.clone();
        targets.push((cpu, Box::new(move || receive.rx_interrupt(pair))));
        let send = net.clone();
        targets.push((cpu, Box::new(move || send.tx_interrupt(pair))));
    }
    let changed = net.clone();
    targets.push((cpus[0], Box::new(move || changed.config_interrupt())));
    net.transport.function.interrupt(targets)?;
    net.transport.set_config_vector(2 * count as u16)?;

    let event_index = has(virtio_pci::F_EVENT_IDX);
    let mut pairs = Vec::with_capacity(count);
    for (pair, &cpu) in cpus.iter().enumerate().take(count) {
        let rx_index = 2 * pair as u16;
        let rx = net
            .transport
            .setup_queue(rx_index, QUEUE_SIZE, rx_index, event_index)?;
        let tx = net
            .transport
            .setup_queue(rx_index + 1, QUEUE_SIZE, rx_index + 1, event_index)?;
        let rx = Rx {
            buffers: (0..rx.ring.size()).map(|_| None).collect(),
            wanted: FIRST_BUFFERS.max(2 * least_buffers).min(rx.ring.size()),
            queue: rx,
            merge: None,
            average: 0,
            spare: Vec::new(),
        };
        let mut tx = Tx {
            inflight: (0..tx.ring.size()).map(|_| None).collect(),
            queue: tx,
            discipline: Discipline::new(qdisc::default_queue(super::config::QUEUE_LEN)),
            limit: queue::ByteLimit::default(),
            retry: None,
        };
        tx.queue.ring.disable_interrupts();
        pairs.push(Pair {
            cpu,
            rx: IrqSpinLock::new(rx),
            tx: IrqSpinLock::new(tx),
            polling: AtomicBool::new(false),
            poller: Once::new(),
        });
    }
    if has(F_CTRL_VQ) {
        let index = if has(F_MQ) { 2 * max_pairs } else { 2 };
        let queue = net
            .transport
            .setup_queue(index, CTRL_QUEUE_SIZE, NO_VECTOR, event_index)?;
        net.ctrl.call_once(|| IrqSpinLock::new(queue));
    }
    net.pairs.call_once(|| pairs);
    net.transport.driver_ok();
    // The device may be told of buffers only once it is running.
    for pair in net.pairs() {
        net.refill(&mut pair.rx.lock());
    }

    if has(F_MQ) && count > 1 {
        net.command(CTRL_MQ, CTRL_MQ_VQ_PAIRS_SET, &(count as u16).to_le_bytes())?;
    }
    net.set_receive_mode(false, false);
    if let Some(bell) = Bell::of(net.clone()) {
        net.bell.call_once(|| bell);
    }
    let interface = super::add_ethernet(net.clone(), mac, max_mtu, max_mtu);
    net.port.call_once(|| interface.port.clone());
    interface.set_carrier(!has(F_STATUS) || status & STATUS_LINK_UP != 0);
    for (index, pair) in net.pairs().iter().enumerate() {
        let poller = net.clone();
        let task = sched::spawn_on("virtio-net", CpuSet(1 << pair.cpu), move || {
            poller.poll_forever(index)
        })
        .map_err(|_| "cannot start a receive thread")?;
        pair.poller.call_once(|| task);
        // Frames that came before the thread did.
        net.rx_interrupt(index);
    }
    let mut names = String::new();
    for (bit, name) in FEATURE_NAMES {
        if has(bit) {
            if !names.is_empty() {
                names.push(',');
            }
            names.push_str(name);
        }
    }
    kprintln!(
        "Epitaph virtio-net {} {} mac={} queues={} features={}",
        net.transport.function.address,
        interface.name,
        mac,
        count,
        names,
    );
    Ok(())
}

impl Net {
    fn pairs(&self) -> &[Pair] {
        self.pairs.get().map_or(&[], Vec::as_slice)
    }

    fn count(&self, count: Count) {
        if let Some(port) = self.port.get() {
            port.count(count);
        }
    }

    /// A buffer for the device to receive into; `None` without memory for
    /// one in a single piece.
    fn receive_buffer(&self, rx: &mut Rx) -> Option<Buffer> {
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
    fn refill(&self, rx: &mut Rx) -> bool {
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
    /// hands them to the stack. Returns whether more may wait, leaving the
    /// queue's interrupts off; else they are back on, and the poller, when
    /// `poller` says it is the caller, has stopped. Interrupts come back
    /// only once every frame taken has been handed on, so one cannot hand
    /// on a newer frame first.
    fn poll(&self, pair: &Pair, budget: usize, poller: bool) -> bool {
        crate::irq::count::receive();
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
                    return true;
                }
                if taken == 0 && !rx.queue.ring.enable_interrupts() {
                    if poller {
                        pair.polling.store(false, Ordering::Release);
                    }
                    return false;
                }
            }
            left -= taken;
            let _held = doorbell::hold();
            for (frame, offload) in frames.drain(..) {
                if let Some(port) = self.port.get() {
                    super::ethernet::receive(port, frame, &offload);
                }
            }
        }
        crate::percpu::this().backlog.squeezed();
        true
    }

    /// A receive interrupt: polls once, and leaves the rest to the thread.
    fn rx_interrupt(&self, index: usize) {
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
        if self.poll(pair, budget(), false) {
            pair.polling.store(true, Ordering::Release);
            if let Some(task) = pair.poller.get() {
                sched::wake(task);
            }
        }
    }

    /// The receive thread of pair `index`, on its CPU: polls while frames
    /// keep coming, a budget at a time, then sleeps until the interrupt
    /// finds more than one budget.
    fn poll_forever(&self, index: usize) {
        let pair = &self.pairs()[index];
        loop {
            sched::sleep_until_woken(None, || pair.polling.load(Ordering::Acquire));
            while self.poll(pair, budget(), true) {
                sched::yield_now();
            }
        }
    }

    /// Takes the frames the device finished sending off `tx`.
    fn reclaim(tx: &mut Tx) {
        let mut bytes = 0;
        while let Some((head, _)) = tx.queue.ring.pop_used() {
            if let Some(slot) = tx
                .inflight
                .get_mut(usize::from(head))
                .and_then(Option::take)
            {
                bytes += slot.frame.len();
            }
        }
        if bytes != 0 {
            tx.limit.completed(bytes, time::now().as_nanos());
        }
    }

    /// Fill a ring until a byte or descriptor limit stops us, or the
    /// discipline asks to wait for its clock. Check again after enabling
    /// interrupts so a completion during the handoff cannot be lost.
    fn drain(&self, tx: &mut Tx, index: usize) {
        loop {
            Self::reclaim(tx);
            let mut blocked = false;
            while tx.retry.is_some() || !tx.discipline.queue.empty() {
                if !tx.limit.available() || tx.queue.ring.free() == 0 {
                    blocked = true;
                    break;
                }
                let slot = if let Some(slot) = tx.retry.take() {
                    slot
                } else {
                    let queue = &mut tx.discipline.queue;
                    let before = queue.stats.drops;
                    let pending = queue.dequeue(time::now().as_nanos());
                    for _ in before..queue.stats.drops {
                        self.count(Count::SendDropped);
                    }
                    let Some(pending) = pending else {
                        if let Some(port) = self.port.get() {
                            tx.discipline.arm(port, index);
                        }
                        break;
                    };
                    let Pending::Hardware(slot) = pending else {
                        unreachable!("software frame in a hardware queue");
                    };
                    slot
                };
                if let Err(slot) = self.add(tx, slot) {
                    if tx.queue.ring.free() == tx.queue.ring.size() {
                        self.count(Count::SendError);
                        continue;
                    }
                    tx.retry = Some(slot);
                    blocked = true;
                    break;
                }
            }
            if tx.queue.ring.unpublished() != 0 {
                tx.queue.kick();
            }
            if !blocked {
                tx.queue.ring.disable_interrupts();
                return;
            }
            if !tx.queue.ring.enable_interrupts() {
                return;
            }
        }
    }

    fn tx_interrupt(&self, index: usize) {
        if let Some(pair) = self.pairs().get(index) {
            self.drain(&mut pair.tx.lock(), index);
        }
    }

    /// A configuration change: the link may have come or gone.
    fn config_interrupt(&self) {
        if self.features & F_STATUS == 0 {
            return;
        }
        let status = self.transport.config(|c| c.u16(CONFIG_STATUS));
        if let Some(port) = self.port.get() {
            port.set_carrier(status & STATUS_LINK_UP != 0);
        }
    }

    /// The frame `frame` as the device reads it, with its headers for
    /// the device; `None` when its checksum is missing and is none the card
    /// can do.
    fn prepare(&self, frame: Frame) -> Option<Box<TxSlot>> {
        let mut slot = Box::new(TxSlot {
            header: [0; NET_HEADER + ethernet::HEADER + ethernet::TAG],
            frame,
            table: [Descriptor::default(); TX_SEGMENTS],
            long_table: Vec::new(),
        });
        if slot.frame.packet.checksum == Checksum::Missing {
            let link = slot.frame.header.len();
            let offload = vnet::Header::describe(link, &mut slot.frame.packet).ok()?;
            slot.header[..vnet::LEN].copy_from_slice(&offload.emit());
        }
        let header = slot.frame.header;
        header.emit(&mut slot.header[NET_HEADER..]);
        Some(slot)
    }

    /// Puts `slot` on the ring of `tx`, or gives it back when the ring is
    /// full.
    fn add(&self, tx: &mut Tx, mut slot: Box<TxSlot>) -> Result<(), Box<TxSlot>> {
        let mut segments = [Segment {
            addr: 0,
            len: 0,
            device_writes: false,
        }; TX_SEGMENTS];
        let payload = slot.frame.packet.payload.pieces();
        if payload
            .iter()
            .any(|piece| mm::is_scattered(piece.as_slice()))
        {
            return self.add_scattered(tx, slot);
        }
        let mut count = 0;
        let mut push = |addr: *const u8, len: usize| {
            if len > 0 {
                segments[count] = Segment {
                    addr: bus_address(addr),
                    len: len as u32,
                    device_writes: false,
                };
                count += 1;
            }
        };
        push(slot.header.as_ptr(), slot.header().len());
        let packet = &slot.frame.packet;
        push(packet.head().as_ptr(), packet.head().len());
        for piece in packet.payload.pieces() {
            push(piece.as_slice().as_ptr(), piece.len());
        }
        let head = if self.indirect {
            let len = fill_indirect(&mut slot.table[..count], &segments[..count]);
            tx.queue
                .ring
                .add_indirect(bus_address(slot.table.as_ptr()), len)
        } else {
            tx.queue.ring.add(&segments[..count])
        };
        match head {
            Some(head) => {
                tx.limit.sent(slot.frame.len());
                tx.inflight[usize::from(head)] = Some(slot);
                Ok(())
            }
            None => Err(slot),
        }
    }

    /// [`Net::add`] for a frame whose data the device cannot reach in one
    /// piece for each slice.
    #[cold]
    fn add_scattered(&self, tx: &mut Tx, mut slot: Box<TxSlot>) -> Result<(), Box<TxSlot>> {
        let packet = &slot.frame.packet;
        let headers = [slot.header(), packet.head()];
        let payload = packet.payload.pieces().iter().map(|piece| piece.as_slice());
        let segments: Vec<Segment> = headers
            .into_iter()
            .chain(payload)
            .flat_map(mm::physical_runs)
            .map(|(addr, len)| Segment {
                addr: addr.as_u64(),
                len: len as u32,
                device_writes: false,
            })
            .collect();
        let head = if self.indirect {
            slot.long_table = vec![Descriptor::default(); segments.len()];
            let len = fill_indirect(&mut slot.long_table, &segments);
            tx.queue
                .ring
                .add_indirect(bus_address(slot.long_table.as_ptr()), len)
        } else {
            tx.queue.ring.add(&segments)
        };
        match head {
            Some(head) => {
                tx.limit.sent(slot.frame.len());
                tx.inflight[usize::from(head)] = Some(slot);
                Ok(())
            }
            None => Err(slot),
        }
    }

    /// Sends a control command and waits for the device's answer.
    fn command(&self, class: u8, command: u8, data: &[u8]) -> Result<(), &'static str> {
        let ctrl = self.ctrl.get().ok_or("no control queue")?;
        let mut queue = ctrl.lock();
        let mut message = Box::new(Command {
            request: [0; COMMAND_BYTES],
            ack: CTRL_PENDING,
        });
        message.request[0] = class;
        message.request[1] = command;
        message.request[2..2 + data.len()].copy_from_slice(data);
        let segments = [
            Segment {
                addr: bus_address(message.request.as_ptr()),
                len: (2 + data.len()) as u32,
                device_writes: false,
            },
            Segment {
                addr: bus_address(&message.ack),
                len: 1,
                device_writes: true,
            },
        ];
        let head = queue
            .ring
            .add(&segments)
            .ok_or("the control queue is full")?;
        queue.kick();
        let deadline = time::now() + CTRL_TIMEOUT;
        loop {
            match queue.ring.pop_used() {
                Some((done, _)) if done == head => break,
                Some(_) => {}
                None if time::now() >= deadline => {
                    // The device may still write the answer.
                    Box::leak(message);
                    return Err("a control command timed out");
                }
                None => core::hint::spin_loop(),
            }
        }
        // SAFETY: the device is done with the answer.
        let ack = unsafe { core::ptr::read_volatile(&message.ack) };
        match ack {
            CTRL_OK => Ok(()),
            _ => Err("the device refused a control command"),
        }
    }
}

impl Device for Net {
    fn queue_pairs(&self) -> usize {
        self.pairs().len()
    }

    fn byte_limit(&self, index: usize, visit: &mut dyn FnMut(&mut queue::ByteLimit)) {
        if let Some(pair) = self.pairs().get(index) {
            visit(&mut pair.tx.lock().limit);
        }
    }

    fn hardware(&self) -> Option<&Arc<device::Device>> {
        Some(&self.on)
    }

    fn discipline(&self, index: usize, visit: &mut dyn FnMut(&mut Discipline)) {
        if let Some(pair) = self.pairs().get(index) {
            visit(&mut pair.tx.lock().discipline);
        }
    }
    fn resume(&self, index: usize, key: crate::sched::timer::TimerKey) {
        if let Some(pair) = self.pairs().get(index) {
            let mut tx = pair.tx.lock();
            if tx.discipline.expired(key) {
                self.drain(&mut tx, index);
            }
        }
    }

    fn transmit(&self, frame: Frame) {
        let pairs = self.pairs();
        if pairs.is_empty() {
            return self.count(Count::SendDropped);
        }
        let own = percpu::this().id % pairs.len();
        let index = frame
            .packet
            .tx_queue
            .map(usize::from)
            .filter(|&ring| ring < pairs.len())
            .unwrap_or(own);
        let Some(slot) = self.prepare(frame) else {
            return self.count(Count::SendError);
        };
        let mut tx = pairs[index].tx.lock();
        if tx.retry.is_none() && tx.discipline.queue.bypass(&slot.frame) {
            Self::reclaim(&mut tx);
            if tx.limit.available() && tx.queue.ring.free() != 0 {
                tx.discipline.queue.sent_direct(&slot.frame);
                match self.add(&mut tx, slot) {
                    Ok(()) => {
                        // A deferred doorbell rings only the local queue.
                        let waits =
                            || index == own && self.bell.get().is_some_and(|bell| bell.waits());
                        if tx.queue.ring.unpublished() < MOST_UNTOLD && waits() {
                            tx.queue.ring.expose();
                        } else {
                            tx.queue.kick();
                        }
                    }
                    Err(slot) => {
                        tx.retry = Some(slot);
                        self.drain(&mut tx, index);
                    }
                }
                return;
            }
        }
        let queue = &mut tx.discipline.queue;
        let before = queue.stats.drops;
        queue.enqueue(Pending::Hardware(slot), time::now().as_nanos());
        for _ in before..queue.stats.drops {
            self.count(Count::SendDropped);
        }
        self.drain(&mut tx, index);
    }

    fn ring(&self) {
        let pairs = self.pairs();
        let mut tx = pairs[percpu::this().id % pairs.len()].tx.lock();
        if tx.queue.ring.unpublished() > 0 {
            tx.queue.kick();
        }
    }

    fn offloads(&self) -> Offloads {
        self.offloads
    }

    /// CTRL_RX includes the MAC tables. Before the port exists, when
    /// upper devices share this card, or when a table cannot be installed,
    /// take all multicast so that neighbor discovery still works.
    fn set_receive_mode(&self, promiscuous: bool, all_multicast: bool) {
        if self.features & F_CTRL_RX == 0 {
            return;
        }
        let promisc = self.command(CTRL_RX, CTRL_RX_PROMISC, &[u8::from(promiscuous)]);
        let filtered = !all_multicast
            && self
                .port
                .get()
                .and_then(|port| port.link())
                .is_some_and(|link| {
                    let net = &link.interface.net;
                    let groups = super::proc::hardware_groups(net, &net.config(), &link);
                    if groups.len() > MAX_FILTERS {
                        return false;
                    }
                    // No extra unicast addresses, then the multicast count and MACs.
                    let mut table = vec![0; 4];
                    table.extend((groups.len() as u32).to_le_bytes());
                    for mac in groups.keys() {
                        table.extend(mac.0);
                    }
                    self.command(CTRL_MAC, CTRL_MAC_TABLE_SET, &table).is_ok()
                });
        let allmulti = self.command(CTRL_RX, CTRL_RX_ALLMULTI, &[u8::from(!filtered)]);
        if let Err(err) = promisc.and(allmulti) {
            log!(
                Warning,
                "Epitaph virtio-net {}: {err}",
                self.transport.function.address
            );
        }
    }
}
