//! The virtio network card over PCI.
//!
//! The card gets one queue pair per CPU, up to what it offers and its
//! MSI-X table holds, each queue with a vector of its own delivered to the
//! CPU the pair belongs to. With fewer than three vectors it gets one pair,
//! whose queues share a vector, with changes of the configuration if there is
//! no second. Without any the card raises its interrupt pin.
//!
//! Receiving works as Linux's NAPI does. A receive interrupt turns the
//! queue's interrupts off and takes a budget of frames. When more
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
    ops::Bound,
    sync::atomic::{AtomicBool, AtomicU8, Ordering},
    time::Duration,
};

use abi::Errno;
use net::wire::ethernet::{self, Mac};
use spin::Once;
use virtio::Segment;
mod rx;
#[cfg(feature = "ktest")]
pub(crate) mod test;
mod tx;
use rx::Rx;
use tx::Tx;
pub(super) use tx::TxSlot;

use super::{
    doorbell::Bell,
    qdisc::Discipline,
    transmit::{self, Transmit},
    Count, Device, Frame, Offloads, Port, ETHERNET_MTU, MIN_MTU,
};
use crate::{
    device::{self, poll},
    irq::Handler,
    kprintln, log, mm,
    pci::Function,
    percpu::{self, CpuSet},
    random,
    sched::{self, Task, WaitQueue},
    sync::{IrqSpinLock, Mutex},
    virtio_pci::{self, bus_address, Queue, Transport, ISR_CONFIG, ISR_QUEUE, NO_VECTOR},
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
const F_CTRL_MAC_ADDR: u64 = 1 << 23;
/// Frames past the MTU, which it takes a lot of small buffers to receive.
const LARGE_RECEIVE: u64 = F_GUEST_TSO4 | F_GUEST_TSO6 | F_GUEST_ECN;

/// The features the boot line names, in bit order.
const FEATURE_NAMES: [(u64, &str); 18] = [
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
    (F_CTRL_MAC_ADDR, "ctrl_mac_addr"),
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
const CTRL_MAC_ADDR_SET: u8 = 1;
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
/// A VLAN tag's bytes, which a received frame may carry past the MTU.
const VLAN_TAG: usize = 4;

/// One receive and one send queue, and the thread that polls the former.
struct Pair {
    cpu: usize,
    rx: IrqSpinLock<Rx>,
    tx: IrqSpinLock<Transmit<Tx>>,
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
    /// The address the device was made with, if it has one.
    permanent: Option<Mac>,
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
    ctrl: Once<Mutex<Queue>>,
    filter: Filter,
    /// Its end of the interface, once there is one.
    port: Once<Arc<Port>>,
    bell: Once<Bell>,
}

/// What the card is to receive, which a thread tells the device: that may take
/// its time to answer, and those who ask hold locks or are interrupts. Of
/// what they ask for only the last counts.
#[derive(Default)]
struct Filter {
    /// [`PROMISCUOUS`] and [`ALL_MULTICAST`].
    mode: AtomicU8,
    /// The device was not told of the mode, or of the groups that count with
    /// it.
    is_new: AtomicBool,
    asked: WaitQueue,
    /// The log has it that the device does not do as told.
    is_logged: AtomicBool,
    /// The mode the device took last, or [`test::REFUSED`].
    #[cfg(feature = "ktest")]
    told: AtomicU8,
}

const PROMISCUOUS: u8 = 1;
const ALL_MULTICAST: u8 = 2;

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
        | F_MQ
        | F_CTRL_MAC_ADDR;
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
    let entries = transport.function.msix_entries();
    let count = usize::from(offered)
        .min(cpus.len())
        .min(entries.saturating_sub(1) / 2)
        .max(1);
    let checksum = has(F_CSUM);
    let net = Arc::new(Net {
        on: on.clone(),
        offloads: Offloads {
            checksum,
            tso4: checksum && has(F_HOST_TSO4),
            tso6: checksum && has(F_HOST_TSO6),
            uso: false,
            long: false,
            inner_checksum: checksum,
            tunnel: false,
        },
        indirect: has(virtio_pci::F_INDIRECT_DESC),
        buffer_size,
        least_buffers,
        max_frame,
        pairs: Once::new(),
        ctrl: Once::new(),
        filter: Filter::default(),
        port: Once::new(),
        bell: Once::new(),
        features,
        permanent: has(F_MAC).then_some(mac),
        transport,
    });
    let vectors = net.take_interrupts(entries, &cpus[..count])?;

    let event_index = has(virtio_pci::F_EVENT_IDX);
    let mut pairs = Vec::with_capacity(count);
    for (pair, &cpu) in cpus.iter().enumerate().take(count) {
        let rx_index = 2 * pair as u16;
        let rx =
            net.transport
                .setup_queue(rx_index, QUEUE_SIZE, vectors.of(rx_index), event_index)?;
        let tx_index = rx_index + 1;
        let tx =
            net.transport
                .setup_queue(tx_index, QUEUE_SIZE, vectors.of(tx_index), event_index)?;
        let rx = Rx::new(rx, least_buffers);
        let tx = Transmit::new(Tx::new(tx, net.indirect));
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
        net.ctrl.call_once(|| Mutex::new(queue));
    }
    net.pairs.call_once(|| pairs);
    // Before the first frame can come: an interrupt leaves what it does not get
    // done to the thread, and would find nobody to wake.
    for (index, pair) in net.pairs().iter().enumerate() {
        let poller = net.clone();
        let task = sched::spawn_on("virtio-net", CpuSet(1 << pair.cpu), move || {
            poller.poll_forever(index)
        })
        .map_err(|_| "cannot start a receive thread")?;
        pair.poller.call_once(|| task);
    }
    net.transport.driver_ok();
    // The device may be told of buffers only once it is running. Without memory
    // for them no interrupt would come, so this leaves it to the thread then.
    for index in 0..net.pairs().len() {
        net.rx_interrupt(index);
    }

    if has(F_MQ) && count > 1 {
        net.command(CTRL_MQ, CTRL_MQ_VQ_PAIRS_SET, &(count as u16).to_le_bytes())?;
    }
    if !has(F_MAC) && has(F_CTRL_MAC_ADDR) {
        net.command(CTRL_MAC, CTRL_MAC_ADDR_SET, &mac.0)?;
    }
    if has(F_CTRL_RX) {
        // Every group, until the thread has looked for those of the interface.
        net.tell_filter(ALL_MULTICAST);
        let keeper = net.clone();
        sched::spawn("virtio-net-rx", move || keeper.keep_filter())
            .map_err(|_| "cannot start a thread for the receive filter")?;
    }
    if let Some(bell) = Bell::of(net.clone()) {
        net.bell.call_once(|| bell);
    }
    let interface = super::add_ethernet(net.clone(), mac, max_mtu, max_mtu);
    net.port.call_once(|| interface.port.clone());
    interface.set_carrier(!has(F_STATUS) || status & STATUS_LINK_UP != 0);
    #[cfg(feature = "ktest")]
    match entries {
        0 => test::WITHOUT_VECTORS.call_once(|| net.clone()),
        _ => test::CARD.call_once(|| net.clone()),
    };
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

/// The vectors of the data queues.
enum Vectors {
    /// One for each.
    Own,
    /// The same for all, or [`NO_VECTOR`].
    Shared(u16),
}

impl Vectors {
    fn of(&self, queue: u16) -> u16 {
        match *self {
            Vectors::Own => queue,
            Vectors::Shared(vector) => vector,
        }
    }
}

impl Net {
    /// Has the card interrupt `cpus`, each of which gets a pair of queues, by
    /// as many of its `entries` vectors as there is use for, or else by its
    /// pin.
    fn take_interrupts(
        self: &Arc<Self>,
        entries: usize,
        cpus: &[usize],
    ) -> Result<Vectors, &'static str> {
        let net = || self.clone();
        let on = |net: Arc<Self>, run: fn(&Self)| -> (usize, Handler) {
            (cpus[0], Box::new(move || run(&net)))
        };
        let (targets, vectors) = match entries {
            0 => {
                let net = net();
                let handler = move |why| {
                    if why & ISR_CONFIG != 0 {
                        net.config_interrupt();
                    }
                    if why & ISR_QUEUE != 0 {
                        net.shared_interrupt();
                    }
                };
                self.transport.interrupt_by_pin("virtio-net", handler)?;
                return Ok(Vectors::Shared(NO_VECTOR));
            }
            1 => {
                let both = |net: &Self| {
                    net.config_interrupt();
                    net.shared_interrupt();
                };
                (vec![on(net(), both)], Vectors::Shared(0))
            }
            2 => {
                let queues = on(net(), Self::shared_interrupt);
                let config = on(net(), Self::config_interrupt);
                (vec![queues, config], Vectors::Shared(0))
            }
            _ => {
                let mut targets: Vec<(usize, Handler)> = Vec::with_capacity(2 * cpus.len() + 1);
                for (pair, &cpu) in cpus.iter().enumerate() {
                    let receive = net();
                    targets.push((cpu, Box::new(move || receive.rx_interrupt(pair))));
                    let send = net();
                    targets.push((cpu, Box::new(move || transmit::interrupt(&*send, pair))));
                }
                targets.push(on(net(), Self::config_interrupt));
                (targets, Vectors::Own)
            }
        };
        let last = targets.len() as u16 - 1;
        self.transport.function.interrupt(targets)?;
        self.transport.set_config_vector(last)?;
        Ok(vectors)
    }

    /// An interrupt that the only pair's queues share.
    fn shared_interrupt(&self) {
        self.rx_interrupt(0);
        transmit::interrupt(self, 0);
    }

    fn pairs(&self) -> &[Pair] {
        self.pairs.get().map_or(&[], Vec::as_slice)
    }

    fn count(&self, count: Count) {
        if let Some(port) = self.port.get() {
            port.count(count);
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

    /// Sends a control command and sleeps until the device has answered.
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
        let is_answered = || {
            #[cfg(feature = "ktest")]
            if test::SILENT.load(Ordering::Relaxed) {
                return false;
            }
            core::iter::from_fn(|| queue.ring.pop_used()).any(|(done, _)| done == head)
        };
        if !poll(CTRL_TIMEOUT, is_answered) {
            // The device may still write the answer.
            Box::leak(message);
            return Err("a control command timed out");
        }
        // SAFETY: the device is done with the answer.
        let ack = unsafe { core::ptr::read_volatile(&message.ack) };
        match ack {
            CTRL_OK => Ok(()),
            _ => Err("the device refused a control command"),
        }
    }

    /// Tells the device what to receive each time that changes.
    fn keep_filter(&self) {
        let filter = &self.filter;
        loop {
            filter.asked.wait_until(|| {
                let is_new = filter.is_new.swap(false, Ordering::AcqRel);
                is_new.then_some(())
            });
            self.tell_filter(filter.mode.load(Ordering::Acquire));
        }
    }

    /// Tells the device to receive as `mode` says: more of it first and less
    /// last, so that it misses nothing it is to receive before and after. It
    /// takes every group when it has no table for those of the interface.
    fn tell_filter(&self, mode: u8) {
        let set = |command, on| self.command(CTRL_RX, command, &[u8::from(on)]);
        let promiscuous = mode & PROMISCUOUS != 0;
        let more = match promiscuous {
            true => set(CTRL_RX_PROMISC, true),
            false => Ok(()),
        };
        let filtered = mode & ALL_MULTICAST == 0 && self.tell_groups();
        let groups = set(CTRL_RX_ALLMULTI, !filtered);
        let less = match promiscuous {
            true => Ok(()),
            false => set(CTRL_RX_PROMISC, false),
        };
        let told = more.and(groups).and(less);
        #[cfg(feature = "ktest")]
        {
            let mode = told.map_or(test::REFUSED, |()| mode);
            self.filter.told.store(mode, Ordering::Release);
        }
        if let Err(err) = told {
            self.log_once(err);
        }
    }

    /// Logs that the device does not do as told, unless the log has that.
    fn log_once(&self, err: &str) {
        if !self.filter.is_logged.swap(true, Ordering::Relaxed) {
            let address = self.transport.function.address;
            log!(Warning, "Epitaph virtio-net {address}: {err}");
        }
    }

    /// Gives the device the table of the groups of the interface, whether it
    /// has them all.
    fn tell_groups(&self) -> bool {
        let link = self.port.get().and_then(|port| port.link());
        let Some(link) = link else {
            return false;
        };
        let net = &link.interface.net;
        // Any program can join thousands.
        if net.inet.groups.exceeds(link.index(), MAX_FILTERS) {
            return false;
        }
        // Nothing of the configuration is held while the device is waited for:
        // the network could not come to rest for the next kernel.
        let groups = super::proc::hardware_groups(net, &net.config(), &link, Bound::Unbounded);
        let Some(groups) = groups.ok().filter(|all| all.len() <= MAX_FILTERS) else {
            return false;
        };
        // No extra unicast addresses, then the multicast count and MACs.
        let mut table = vec![0; 4];
        table.extend((groups.len() as u32).to_le_bytes());
        for (mac, _) in &groups {
            table.extend(mac.0);
        }
        self.command(CTRL_MAC, CTRL_MAC_TABLE_SET, &table).is_ok()
    }
}

impl transmit::Card for Net {
    type Ring = Tx;
    fn tx(&self, index: usize) -> Option<&IrqSpinLock<Transmit<Tx>>> {
        Some(&self.pairs().get(index)?.tx)
    }
    fn port(&self) -> Option<Arc<Port>> {
        self.port.get().cloned()
    }
    fn bell(&self) -> Option<Bell> {
        self.bell.get().copied()
    }
}

impl Device for Net {
    #[cfg(feature = "ktest")]
    fn receive_buffers(&self) -> Option<usize> {
        let held = |pair: &Pair| usize::from(pair.rx.lock().held());
        Some(self.pairs().iter().map(held).sum())
    }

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
        transmit::resume(self, index, key);
    }

    fn transmit(&self, frame: Frame) {
        transmit::send(self, frame);
    }

    fn ring(&self, queue: usize) {
        transmit::ring(self, queue);
    }

    fn rx_checksum(&self) -> bool {
        self.features & F_GUEST_CSUM != 0
    }
    fn offloads(&self) -> Offloads {
        self.offloads
    }

    fn permanent_mac(&self) -> Option<Mac> {
        self.permanent
    }

    /// A device of version 1 has no other way than the command, as its
    /// configuration is read-only. One without it is not told, as on Linux:
    /// most of these deliver every frame of their wire.
    fn set_mac(&self, mac: Mac) -> Result<(), Errno> {
        if self.features & F_CTRL_MAC_ADDR == 0 {
            return Ok(());
        }
        self.command(CTRL_MAC, CTRL_MAC_ADDR_SET, &mac.0)
            .map_err(|err| {
                self.log_once(err);
                Errno::EINVAL
            })
    }

    /// Leaves it to the thread, which knows the groups itself. The upper
    /// devices that share this card have some of their own.
    fn set_receive_mode(&self, promiscuous: bool, all_multicast: bool) {
        let mode = [(promiscuous, PROMISCUOUS), (all_multicast, ALL_MULTICAST)];
        let mode = mode.map(|(on, flag)| if on { flag } else { 0 });
        let filter = &self.filter;
        filter.mode.store(mode[0] | mode[1], Ordering::Release);
        filter.is_new.store(true, Ordering::Release);
        filter.asked.wake_one();
    }
}
