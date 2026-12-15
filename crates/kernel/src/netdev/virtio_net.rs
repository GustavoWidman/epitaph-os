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
//! buffer is a heap allocation the frame keeps: a frame in one buffer
//! reaches the stack without a copy. A frame the card spreads over several
//! buffers, with `VIRTIO_NET_F_MRG_RXBUF`, is copied into one.
//!
//! Sending takes the calling CPU's queue lock. A frame goes out as the
//! virtio header and the Ethernet header in one buffer, then the packet's
//! headers and its payload slices, through an indirect table when the card
//! takes one, so a frame uses one ring entry and its payload is never
//! copied. Finished frames are reclaimed when the next one is sent. When
//! the ring is full, frames wait in a bounded backlog that the queue's
//! interrupt drains; past the bound they are dropped and counted.
//!
//! With checksum offload the card finishes TCP and UDP checksums, and with
//! segmentation offload it cuts TCP super-segments; without, the output
//! path segments them first. Receive segmentation offload is not taken: a
//! frame stays within the MTU, so the receive path needs no buffers past
//! one frame and the stack never sees an unfinished checksum.

use alloc::{boxed::Box, collections::VecDeque, string::String, sync::Arc, vec, vec::Vec};
use core::{
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use net::{
    gso,
    wire::ethernet::{self, ethertype, Mac},
    Bytes,
};
use spin::Once;
use virtio::{fill_indirect, Descriptor, Segment};

use super::{Count, Device, Frame, Offloads, Port, ETHERNET_MTU, MIN_MTU};
use crate::{
    irq::{self, Handler},
    kprintln, log, mm,
    pci::Function,
    percpu::{self, CpuSet},
    random,
    sched::{self, Task},
    sync::IrqSpinLock,
    time,
    virtio_pci::{self, bus_address, Queue, Transport, NO_VECTOR},
};

const DEVICE_LEGACY: u16 = 0x1000;
const DEVICE_MODERN: u16 = 0x1041;

const F_CSUM: u64 = 1 << 0;
const F_GUEST_CSUM: u64 = 1 << 1;
const F_MTU: u64 = 1 << 3;
const F_MAC: u64 = 1 << 5;
const F_HOST_TSO4: u64 = 1 << 11;
const F_HOST_TSO6: u64 = 1 << 12;
const F_MRG_RXBUF: u64 = 1 << 15;
const F_STATUS: u64 = 1 << 16;
const F_CTRL_VQ: u64 = 1 << 17;
const F_CTRL_RX: u64 = 1 << 18;
const F_MQ: u64 = 1 << 22;

/// The features the boot line names, in bit order.
const FEATURE_NAMES: [(u64, &str); 14] = [
    (F_CSUM, "csum"),
    (F_GUEST_CSUM, "guest_csum"),
    (F_MTU, "mtu"),
    (F_MAC, "mac"),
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
const HEADER_F_NEEDS_CSUM: u8 = 1;
const HEADER_F_DATA_VALID: u8 = 2;
const GSO_TCPV4: u8 = 1;
const GSO_TCPV6: u8 = 4;

const CTRL_RX: u8 = 0;
const CTRL_RX_PROMISC: u8 = 0;
const CTRL_RX_ALLMULTI: u8 = 1;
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
/// The bytes of one receive buffer with mergeable buffers.
const RX_BUFFER: usize = 2048;
/// The frames a receive poll takes before it lets others run.
pub const BUDGET: usize = 64;
/// The frames that may wait for a full send ring.
const BACKLOG: usize = 1024;
/// A frame's buffers: the headers for the device, the packet's headers,
/// and its payload slices.
const TX_SEGMENTS: usize = 2 + net::bytes::PIECES;
/// A VLAN tag's bytes, which a received frame may carry past the MTU.
const VLAN_TAG: usize = 4;

/// Whether `function` is a virtio network card.
pub fn matches(function: &Function) -> bool {
    function.vendor == virtio_pci::VENDOR
        && matches!(function.device, DEVICE_LEGACY | DEVICE_MODERN)
}

/// A frame a receive buffer started, waiting for the rest of its buffers.
struct Merge {
    frame: Vec<u8>,
    /// Buffers still to come.
    left: u16,
    trusted: bool,
}

struct Rx {
    queue: Queue,
    /// The buffer of each descriptor chain the device holds, by head.
    buffers: Vec<Option<Vec<u8>>>,
    merge: Option<Merge>,
}

/// One frame the device reads, kept at a fixed address until it is done.
struct TxSlot {
    /// The virtio header, then the Ethernet header.
    header: [u8; NET_HEADER + ethernet::HEADER],
    frame: Frame,
    table: [Descriptor; TX_SEGMENTS],
    /// Stands in for `table` when the frame's data is in more pieces.
    long_table: Vec<Descriptor>,
}

struct Tx {
    queue: Queue,
    /// The frame of each chain in flight, by head.
    inflight: Vec<Option<Box<TxSlot>>>,
    /// Frames that found the ring full.
    backlog: VecDeque<Box<TxSlot>>,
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
    request: [u8; 4],
    ack: u8,
}

struct Net {
    transport: Transport,
    features: u64,
    offloads: Offloads,
    indirect: bool,
    /// The bytes of each receive buffer.
    buffer_size: usize,
    /// The longest frame the card may deliver.
    max_frame: usize,
    pairs: Once<Vec<Pair>>,
    ctrl: Once<IrqSpinLock<Queue>>,
    /// Its end of the interface, once there is one.
    port: Once<Arc<Port>>,
}

/// Brings up the virtio network card `function` and adds its interface.
/// A card the driver cannot use is logged and left alone.
pub fn probe(function: Function) {
    let address = function.address;
    if let Err(err) = setup(function) {
        log!(Error, "Epitaph virtio-net {address}: {err}");
    }
}

fn setup(function: Function) -> Result<(), &'static str> {
    let transport = Transport::new(function)?;
    let wanted = virtio_pci::F_VERSION_1
        | virtio_pci::F_INDIRECT_DESC
        | virtio_pci::F_EVENT_IDX
        | F_CSUM
        | F_GUEST_CSUM
        | F_MTU
        | F_MAC
        | F_HOST_TSO4
        | F_HOST_TSO6
        | F_MRG_RXBUF
        | F_STATUS
        | F_CTRL_VQ
        | F_CTRL_RX
        | F_MQ;
    let features = transport.negotiate(wanted)?;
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
    let max_frame = max_mtu + ethernet::HEADER + VLAN_TAG;
    let buffer_size = match has(F_MRG_RXBUF) {
        true => RX_BUFFER,
        false => (NET_HEADER + max_frame).max(RX_BUFFER),
    };

    let cpus: Vec<usize> = percpu::online().iter().collect();
    let offered = if has(F_MQ) { max_pairs.max(1) } else { 1 };
    let entries = transport.function.msix_entries();
    if entries < 3 {
        return Err("too few MSI-X vectors");
    }
    let count = usize::from(offered)
        .min(cpus.len())
        .min((entries - 1) / 2)
        .max(1);
    let checksum = has(F_CSUM);
    let net = Arc::new(Net {
        offloads: Offloads {
            checksum,
            tso4: checksum && has(F_HOST_TSO4),
            tso6: checksum && has(F_HOST_TSO6),
        },
        indirect: has(virtio_pci::F_INDIRECT_DESC),
        buffer_size,
        max_frame,
        pairs: Once::new(),
        ctrl: Once::new(),
        port: Once::new(),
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
    let requester_id = net.transport.function.requester_id();
    let messages = irq::allocate_msi(requester_id, targets)?;
    net.transport.function.enable_msix(&messages)?;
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
            queue: rx,
            merge: None,
        };
        let mut tx = Tx {
            inflight: (0..tx.ring.size()).map(|_| None).collect(),
            queue: tx,
            backlog: VecDeque::new(),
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
    fn receive_buffer(&self) -> Option<Vec<u8>> {
        let mut buffer = Vec::new();
        buffer.try_reserve_exact(self.buffer_size).ok()?;
        buffer.resize(self.buffer_size, 0);
        (!mm::is_scattered(&buffer)).then_some(buffer)
    }

    /// Gives the device a fresh buffer for every free descriptor, as far as
    /// there is memory. Returns whether the device has any.
    fn refill(&self, rx: &mut Rx) -> bool {
        let mut added = false;
        while rx.queue.ring.free() > 0 {
            let Some(buffer) = self.receive_buffer() else {
                break;
            };
            let segment = Segment {
                addr: bus_address(buffer.as_ptr()),
                len: buffer.len() as u32,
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
        added || rx.buffers.iter().any(Option::is_some)
    }

    /// Takes one used receive buffer of `len` bytes: a whole frame, the
    /// start of one, or the next part of one.
    fn take(&self, rx: &mut Rx, head: u16, len: u32, frames: &mut Vec<(Bytes, bool)>) {
        let Some(mut buffer) = rx.buffers.get_mut(usize::from(head)).and_then(Option::take) else {
            return self.count(Count::ReceiveError);
        };
        let len = len as usize;
        if len > buffer.len() {
            rx.merge = None;
            return self.count(Count::ReceiveError);
        }
        if let Some(merge) = &mut rx.merge {
            merge.frame.extend_from_slice(&buffer[..len]);
            merge.left -= 1;
            if merge.left > 0 {
                return;
            }
            let merge = rx.merge.take().expect("a merge in progress");
            if merge.frame.len() > self.max_frame {
                return self.count(Count::ReceiveError);
            }
            frames.push((Bytes::from_vec(merge.frame), merge.trusted));
            return;
        }
        if len < NET_HEADER + ethernet::HEADER {
            return self.count(Count::ReceiveError);
        }
        // The device checked the transport checksum, or the frame comes
        // from this host with the checksum left for a card to finish.
        let trusted = self.features & F_GUEST_CSUM != 0
            && buffer[0] & (HEADER_F_NEEDS_CSUM | HEADER_F_DATA_VALID) != 0;
        let buffers = match self.features & F_MRG_RXBUF != 0 {
            true => u16::from_le_bytes([buffer[10], buffer[11]]),
            false => 1,
        };
        let most = self.max_frame.div_ceil(self.buffer_size - NET_HEADER) + 1;
        if buffers == 0 || usize::from(buffers) > most {
            return self.count(Count::ReceiveError);
        }
        if buffers > 1 {
            let mut frame = Vec::with_capacity(usize::from(buffers) * self.buffer_size);
            frame.extend_from_slice(&buffer[NET_HEADER..len]);
            rx.merge = Some(Merge {
                frame,
                left: buffers - 1,
                trusted,
            });
            return;
        }
        if len - NET_HEADER > self.max_frame {
            return self.count(Count::ReceiveError);
        }
        buffer.truncate(len);
        frames.push((Bytes::from_vec(buffer).slice(NET_HEADER..len), trusted));
    }

    /// Takes up to `budget` frames off the receive queue of `pair` and
    /// hands them to the stack. Returns whether more may wait, leaving the
    /// queue's interrupts off; else they are back on, and the poller, when
    /// `poller` says it is the caller, has stopped. Interrupts come back
    /// only once every frame taken has been handed on, so one cannot hand
    /// on a newer frame first.
    fn poll(&self, pair: &Pair, budget: usize, poller: bool) -> bool {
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
                // Without a buffer there no interrupt would come.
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
            for (frame, trusted) in frames.drain(..) {
                if let Some(port) = self.port.get() {
                    super::ethernet::receive(port, frame, trusted);
                }
            }
        }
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
        if self.poll(pair, BUDGET, false) {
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
            while self.poll(pair, BUDGET, true) {
                sched::yield_now();
            }
        }
    }

    /// Takes the frames the device finished sending off `tx`.
    fn reclaim(tx: &mut Tx) {
        while let Some((head, _)) = tx.queue.ring.pop_used() {
            if let Some(slot) = tx.inflight.get_mut(usize::from(head)) {
                slot.take();
            }
        }
    }

    /// Moves backlogged frames onto the ring while it has room. Returns
    /// whether some still wait.
    fn drain(&self, tx: &mut Tx) -> bool {
        Self::reclaim(tx);
        let mut added = false;
        while let Some(slot) = tx.backlog.pop_front() {
            match self.add(tx, slot) {
                Ok(()) => added = true,
                Err(slot) => {
                    tx.backlog.push_front(slot);
                    break;
                }
            }
        }
        if added {
            tx.queue.kick();
        }
        !tx.backlog.is_empty()
    }

    /// A send interrupt, asked for while frames wait: moves them on.
    fn tx_interrupt(&self, index: usize) {
        let Some(pair) = self.pairs().get(index) else {
            return;
        };
        let mut tx = pair.tx.lock();
        while self.drain(&mut tx) {
            if !tx.queue.ring.enable_interrupts() {
                return;
            }
        }
        tx.queue.ring.disable_interrupts();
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

    /// Fills the virtio header of `slot` for the offloads its frame uses.
    /// False when the frame needs one the card does not do.
    fn offload(&self, slot: &mut TxSlot) -> bool {
        let packet = &mut slot.frame.packet;
        if !self.offloads.checksum {
            return packet.gso.is_none();
        }
        let Ok(offload) = gso::partial_checksum(packet) else {
            return packet.gso.is_none();
        };
        let header = &mut slot.header;
        header[0] = HEADER_F_NEEDS_CSUM;
        let field = |at: usize, value: usize, header: &mut [u8]| {
            header[at..at + 2].copy_from_slice(&(value as u16).to_le_bytes());
        };
        field(6, ethernet::HEADER + offload.csum_start, header);
        field(8, offload.csum_offset, header);
        if let Some(mss) = packet.gso {
            let (kind, able) = match slot.frame.header.ethertype {
                ethertype::IPV6 => (GSO_TCPV6, self.offloads.tso6),
                _ => (GSO_TCPV4, self.offloads.tso4),
            };
            if !able {
                return false;
            }
            header[1] = kind;
            field(2, ethernet::HEADER + offload.header_len, header);
            field(4, usize::from(mss), header);
        }
        true
    }

    /// The frame `frame` as the device reads it, with its headers for
    /// the device; `None` when it needs an offload the card does not do.
    fn prepare(&self, frame: Frame) -> Option<Box<TxSlot>> {
        let mut slot = Box::new(TxSlot {
            header: [0; NET_HEADER + ethernet::HEADER],
            frame,
            table: [Descriptor::default(); TX_SEGMENTS],
            long_table: Vec::new(),
        });
        if !self.offload(&mut slot) {
            return None;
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
        push(slot.header.as_ptr(), slot.header.len());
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
        let headers = [&slot.header[..], packet.head()];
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
            request: [0; 4],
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
    fn transmit(&self, frame: Frame) {
        let pairs = self.pairs();
        if pairs.is_empty() {
            return self.count(Count::SendDropped);
        }
        let Some(slot) = self.prepare(frame) else {
            return self.count(Count::SendError);
        };
        let pair = &pairs[percpu::this().id % pairs.len()];
        let mut tx = pair.tx.lock();
        let slot = match tx.backlog.is_empty() {
            true => {
                Self::reclaim(&mut tx);
                match self.add(&mut tx, slot) {
                    Ok(()) => {
                        tx.queue.kick();
                        return;
                    }
                    Err(slot) => slot,
                }
            }
            false => slot,
        };
        if tx.backlog.len() >= BACKLOG {
            drop(tx);
            return self.count(Count::SendDropped);
        }
        tx.backlog.push_back(slot);
        // The interrupt drains the backlog once the device frees room.
        while tx.queue.ring.enable_interrupts() {
            if !self.drain(&mut tx) {
                tx.queue.ring.disable_interrupts();
                break;
            }
        }
    }

    fn offloads(&self) -> Offloads {
        self.offloads
    }

    /// Promiscuous as packet sockets ask. The card takes every multicast
    /// frame: the stack does not program its multicast filter, and IPv6
    /// neighbor discovery needs the solicited-node and all-nodes groups.
    fn set_receive_mode(&self, promiscuous: bool, _all_multicast: bool) {
        if self.features & F_CTRL_RX == 0 {
            return;
        }
        let promisc = self.command(CTRL_RX, CTRL_RX_PROMISC, &[u8::from(promiscuous)]);
        let allmulti = self.command(CTRL_RX, CTRL_RX_ALLMULTI, &[1]);
        if let Err(err) = promisc.and(allmulti) {
            log!(
                Warning,
                "Epitaph virtio-net {}: {err}",
                self.transport.function.address
            );
        }
    }
}
