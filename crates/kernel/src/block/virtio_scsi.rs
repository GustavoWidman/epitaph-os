//! The virtio SCSI host over PCI, and the disks its targets have.
//!
//! The host gets one request queue per CPU, up to what the device offers,
//! each interrupting the CPU that submits on it. A command goes out as its
//! header, its data and the memory for its response, through an indirect
//! table, with the caller's pages as the data. The control and event
//! queues stay off: the driver takes no hotplug, and it recovers from a
//! command that never ends by resetting the device, which stops every
//! command at once, and sending them again.

use alloc::{boxed::Box, format, string::String, sync::Arc, vec, vec::Vec};
use core::sync::atomic::{AtomicBool, Ordering};

use ::paged::Row;
use scsi::{Addressing, Cdb, Outcome, Unmap};
use spin::Once;
use virtio::{fill_indirect, Descriptor, Segment as Buffer};

use super::{
    watchdog::{self, Watched},
    Completion, Disk, Driver, Features, Kind, Limits, Op, Request, Segment, MAX_LOGICAL_BLOCK,
    SECTOR_SIZE,
};
use crate::{
    device::{self, Device, What},
    irq::Handler,
    log,
    mm::{physical_runs, PAGE_SIZE},
    pci::Function,
    percpu,
    sync::IrqSpinLock,
    virtio_pci::{self, bus_address, Queue, Transport},
};

const FEATURES: u64 =
    virtio_pci::F_VERSION_1 | virtio_pci::F_INDIRECT_DESC | virtio_pci::F_EVENT_IDX;

// The device configuration structure.
const NUM_QUEUES: usize = 0;
const SEG_MAX: usize = 4;
const MAX_SECTORS: usize = 8;
const CMD_PER_LUN: usize = 12;
const MAX_TARGET: usize = 30;
const MAX_LUN: usize = 32;

/// The device's queue that the first request queue is, after the control
/// and event queues.
const FIRST_REQUEST_QUEUE: u16 = 2;
/// The bytes of a command and of its sense data, which the device starts
/// with.
const CDB_SIZE: usize = 32;
const SENSE_SIZE: usize = 96;

const RESPONSE_OK: u8 = 0;
const RESPONSE_ABORTED: u8 = 2;
const RESPONSE_RESET: u8 = 4;
const RESPONSE_BUSY: u8 = 5;
const RESPONSE_TRANSPORT_FAILURE: u8 = 6;
/// A response the device never writes, to tell a command it never ended.
const RESPONSE_PENDING: u8 = 0xff;

/// The most entries a queue gets, and the most segments a request carries.
const QUEUE_SIZE: u16 = 256;
const MAX_SEGMENTS: usize = 128;
/// The largest read or write, in sectors: 512 KiB.
const MAX_REQUEST_SECTORS: u64 = 1024;
/// How often a command that failed or timed out is sent again.
const RETRIES: u8 = 5;
/// The bytes of standard inquiry data every target has.
const INQUIRY_LEN: u16 = 36;
/// The bytes asked for of every other answer.
const ANSWER_LEN: usize = PAGE_SIZE;

/// How a command names its logical unit.
type Address = [u8; 8];

fn address(target: u8, lun: u16) -> Address {
    let [high, low] = lun.to_be_bytes();
    [1, target, 0x40 | high, low, 0, 0, 0, 0]
}

#[repr(C, packed)]
struct Header {
    unit: Address,
    tag: u64,
    attribute: u8,
    priority: u8,
    reference: u8,
    cdb: [u8; CDB_SIZE],
}

#[repr(C)]
struct Response {
    sense_len: u32,
    residual: u32,
    status_qualifier: u16,
    status: u8,
    response: u8,
    sense: [u8; SENSE_SIZE],
}

/// A command on its way to a logical unit.
struct Command {
    unit: Address,
    cdb: Cdb,
    /// Its memory, which the device writes if `reads`.
    data: Data,
    reads: bool,
    owner: Owner,
    tries: u8,
    /// When it was last sent, as the watchdog counts.
    sent: u32,
}

enum Data {
    /// The caller's, which outlives the command.
    Borrowed(Vec<Segment>),
    /// The command's own.
    Owned(Segment, #[allow(dead_code)] Vec<u8>),
}

/// Who waits for a command.
enum Owner {
    Request {
        op: Op,
        done: super::stats::Ticket,
        /// Whether the disk lost a write that had ended well since its
        /// last flush.
        lost_write: Arc<AtomicBool>,
    },
    Probe {
        answer: Arc<Once<Answer>>,
        done: Arc<Completion>,
    },
}

/// How a command ended, with the bytes of data that were not moved.
#[derive(Clone, Copy)]
struct Answer {
    outcome: Outcome,
    residual: u32,
}

/// What the device reads and writes for one command besides its data, at a
/// fixed address until the command comes back.
struct InFlight {
    header: Header,
    response: Response,
    table: Vec<Descriptor>,
    table_len: u32,
    command: Command,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Live,
    /// Commands wait while the device is reset.
    Stopped,
    /// The device is gone: commands fail.
    Dead,
}

struct HwQueue {
    queue: Queue,
    /// Commands by the head of their chain, and how many there are.
    in_flight: Vec<Option<Box<InFlight>>>,
    in_flight_count: usize,
    waiting: Row<Command>,
    /// Whether a unit had no room for a command: nothing is sent until
    /// another one ends or the watchdog looks.
    held: bool,
    state: State,
}

struct Host {
    transport: Transport,
    event_index: bool,
    /// The commands a queue may have in flight, so that all of them
    /// together keep to what one unit takes.
    per_queue: usize,
    queues: Once<Vec<IrqSpinLock<HwQueue>>>,
}

/// The disk driver of one logical unit.
struct Unit {
    host: Arc<Host>,
    address: Address,
    addressing: Addressing,
    /// The logical block is `SECTOR_SIZE << block_shift` bytes.
    block_shift: u32,
    unmap: Option<Unmap>,
    lost_write: Arc<AtomicBool>,
}

struct Config {
    num_queues: u32,
    seg_max: u32,
    max_sectors: u32,
    cmd_per_lun: u32,
    max_target: u16,
    max_lun: u32,
}

#[cfg(feature = "ktest")]
static FIRST: Once<Arc<Host>> = Once::new();

/// The units that the first target of the first host lists in an answer of
/// up to `len` bytes.
#[cfg(feature = "ktest")]
pub(crate) fn units_listed_in(len: usize) -> Option<Vec<u16>> {
    let command = scsi::report_luns(len as u32);
    let listed = FIRST.get()?.run(address(0, 0), command, len).ok()?;
    Some(scsi::luns(&listed))
}

/// Brings up the virtio SCSI host `function` and adds its disks.
pub fn probe(device: &Arc<Device>, function: Function) -> Result<(), &'static str> {
    let transport = Transport::new(function)?;
    let features = transport.negotiate(FEATURES)?;
    if features & virtio_pci::F_INDIRECT_DESC == 0 {
        return Err("the device does not take indirect descriptors");
    }
    let config = transport.config(|c| Config {
        num_queues: c.u32(NUM_QUEUES),
        seg_max: c.u32(SEG_MAX),
        max_sectors: c.u32(MAX_SECTORS),
        cmd_per_lun: c.u32(CMD_PER_LUN),
        max_target: c.u16(MAX_TARGET),
        max_lun: c.u32(MAX_LUN),
    });
    let cpus: Vec<usize> = percpu::online().iter().collect();
    let depth = config.cmd_per_lun.max(1) as usize;
    let count = cpus
        .len()
        .min(config.num_queues as usize)
        .min(depth)
        .min(transport.function.vectors());
    if count == 0 {
        return Err("no request queues");
    }
    let host = Arc::new(Host {
        transport,
        event_index: features & virtio_pci::F_EVENT_IDX != 0,
        per_queue: depth / count,
        queues: Once::new(),
    });
    let targets = (0..count)
        .map(|queue| {
            let host = host.clone();
            let handler: Handler = Box::new(move || host.interrupt(queue));
            (cpus[queue], handler)
        })
        .collect();
    host.transport.function.interrupt(targets)?;
    let queues = (0..count)
        .map(|index| {
            let queue = host.set_up_queue(index)?;
            let size = usize::from(queue.ring.size());
            Ok(IrqSpinLock::new(HwQueue {
                queue,
                in_flight: (0..size).map(|_| None).collect(),
                in_flight_count: 0,
                waiting: Row::new(),
                held: false,
                state: State::Live,
            }))
        })
        .collect::<Result<Vec<_>, &'static str>>()?;
    host.queues.call_once(|| queues);
    #[cfg(feature = "ktest")]
    FIRST.call_once(|| host.clone());
    host.transport.driver_ok();
    watchdog::watch(host.clone());
    let number = super::next_host();
    let on = device::add(Some(device), format!("host{number}"), What::ScsiHost);
    host.scan(&on, number, &config);
    Ok(())
}

/// A command whose answer lands in its own buffer.
struct Probe {
    buffer: Vec<u8>,
    answer: Arc<Once<Answer>>,
    done: Arc<Completion>,
}

impl Probe {
    /// Sends `cdb`, which returns up to `len` bytes, to `unit`.
    fn send(host: &Host, unit: Address, cdb: Cdb, len: usize) -> Probe {
        let buffer = vec![0u8; len];
        let answer = Arc::new(Once::new());
        let done = Completion::new();
        let segments = physical_runs(&buffer).map(|(phys, len)| Segment {
            phys: phys.as_u64(),
            len: len as u32,
        });
        host.submit(vec![Command {
            unit,
            cdb,
            data: Data::Borrowed(segments.collect()),
            reads: true,
            owner: Owner::Probe {
                answer: answer.clone(),
                done: done.clone(),
            },
            tries: 0,
            sent: 0,
        }]);
        Probe {
            buffer,
            answer,
            done,
        }
    }

    /// The bytes the unit returned, or how the command failed.
    fn wait(mut self) -> Result<Vec<u8>, Outcome> {
        // The command's end is in its answer.
        let _ = self.done.wait();
        match self.answer.get() {
            Some(answer) if answer.outcome == Outcome::Done => {
                let moved = self.buffer.len().saturating_sub(answer.residual as usize);
                self.buffer.truncate(moved);
                Ok(core::mem::take(&mut self.buffer))
            }
            Some(answer) => Err(answer.outcome),
            None => Err(Outcome::Failed),
        }
    }
}

impl Drop for Probe {
    fn drop(&mut self) {
        // The device may write to the buffer until the command ends.
        let _ = self.done.wait();
    }
}

impl Host {
    fn set_up_queue(&self, index: usize) -> Result<Queue, &'static str> {
        self.transport.setup_queue(
            index as u16 + FIRST_REQUEST_QUEUE,
            QUEUE_SIZE,
            index as u16,
            self.event_index,
        )
    }

    fn run(&self, unit: Address, cdb: Cdb, len: usize) -> Result<Vec<u8>, Outcome> {
        Probe::send(self, unit, cdb, len).wait()
    }

    /// Adds the disks of every target there is of this host, which is host
    /// `number` of the machine. Any unit of a target that exists answers an
    /// inquiry, so all targets are asked at once first.
    fn scan(self: &Arc<Self>, on: &Arc<Device>, number: u32, config: &Config) {
        let last = config.max_target.min(u16::from(u8::MAX)) as u8;
        let asked: Vec<(u8, Probe)> = (0..=last)
            .map(|target| {
                let cdb = scsi::inquiry(INQUIRY_LEN);
                let unit = address(target, 0);
                (
                    target,
                    Probe::send(self, unit, cdb, usize::from(INQUIRY_LEN)),
                )
            })
            .collect();
        let present: Vec<u8> = asked
            .into_iter()
            .filter_map(|(target, probe)| probe.wait().is_ok().then_some(target))
            .collect();
        for target in present {
            let place = format!("{number}:0:{target}");
            let on = device::add(Some(on), format!("target{place}"), What::ScsiTarget);
            for lun in self.luns(target) {
                if u32::from(lun) > config.max_lun {
                    continue;
                }
                let name = format!("{place}:{lun}");
                if let Err(why) = self.add_unit(&on, name, address(target, lun), config) {
                    log!(Warning, "Epitaph scsi target {target} unit {lun}: {why}");
                }
            }
        }
    }

    fn luns(&self, target: u8) -> Vec<u16> {
        let ask = |len: usize| self.run(address(target, 0), scsi::report_luns(len as u32), len);
        let Ok(mut listed) = ask(ANSWER_LEN) else {
            // A target with one unit need not know the command.
            return vec![0];
        };
        let whole = scsi::luns_len(&listed).map_or(0, |len| len as usize);
        if whole > ANSWER_LEN {
            // As many as a target has that numbers its units flat.
            let most = 8 + 8 * (1 << 14);
            listed = ask(whole.min(most)).unwrap_or(listed);
        }
        scsi::luns(&listed)
    }

    /// Adds the unit `unit` of the target `on` as `name` if it is a disk.
    fn add_unit(
        self: &Arc<Self>,
        on: &Arc<Device>,
        name: String,
        unit: Address,
        config: &Config,
    ) -> Result<(), &'static str> {
        let inquiry = self.run(unit, scsi::inquiry(INQUIRY_LEN), usize::from(INQUIRY_LEN));
        let Some(inquiry) = inquiry.ok().filter(|data| scsi::is_disk(data)) else {
            return Ok(());
        };
        // Also takes the attention the unit has to tell of after a reset.
        self.run(unit, scsi::test_unit_ready(), 0)
            .map_err(|_| "the disk is not ready")?;
        let answer = |cdb| self.run(unit, cdb, ANSWER_LEN).ok();
        let sixteen = answer(scsi::read_capacity_16(ANSWER_LEN as u32))
            .and_then(|data| scsi::capacity_16(&data));
        let (addressing, capacity) = match sixteen {
            Some(capacity) => (Addressing::Sixteen, capacity),
            None => {
                let ten =
                    answer(scsi::read_capacity_10()).and_then(|data| scsi::capacity_10(&data));
                (Addressing::Ten, ten.ok_or("the disk gives no capacity")?)
            }
        };
        let block = capacity.block_size;
        if !block.is_power_of_two() || !(SECTOR_SIZE as u32..=MAX_LOGICAL_BLOCK).contains(&block) {
            return Err("a logical block that is not 512 to 4096 bytes");
        }
        let block_shift = block.trailing_zeros() - SECTOR_SIZE.trailing_zeros();
        let sectors = capacity
            .blocks
            .checked_mul(1 << block_shift)
            .ok_or("a capacity past 64 bits")?;

        let page = |page| answer(scsi::vital_product_data(page, ANSWER_LEN as u16));
        let pages = page(scsi::VPD_SUPPORTED).unwrap_or_default();
        let offered = |wanted| {
            scsi::vpd_has(&pages, wanted)
                .then(|| page(wanted))
                .flatten()
                .unwrap_or_default()
        };
        let limits = scsi::block_limits(&offered(scsi::VPD_BLOCK_LIMITS));
        let unmap = match capacity.provisioning {
            true => scsi::provisioning(&offered(scsi::VPD_PROVISIONING)),
            false => None,
        };
        let max_unmap = match unmap {
            Some(Unmap::List) if limits.max_unmap_ranges > 0 => u64::from(limits.max_unmap),
            Some(Unmap::WriteSame) if limits.max_write_same > 0 => limits.max_write_same,
            // No limit given: one every disk with the command takes.
            Some(Unmap::WriteSame) => 0xffff,
            _ => 0,
        };
        let caching = answer(scsi::mode_sense_caching(ANSWER_LEN as u16))
            .and_then(|data| scsi::caching(&data));
        // A disk that does not say may well have a cache.
        let write_cache = caching.and_then(|c| c.write_cache).unwrap_or(true);

        let mut max_sectors = MAX_REQUEST_SECTORS;
        if limits.max_transfer > 0 {
            max_sectors = max_sectors.min(u64::from(limits.max_transfer) << block_shift);
        }
        if config.max_sectors > 0 {
            max_sectors = max_sectors.min(u64::from(config.max_sectors));
        }
        let mut max_segments = MAX_SEGMENTS;
        if config.seg_max > 0 {
            max_segments = max_segments.min(config.seg_max as usize);
        }
        let disk = Disk {
            name: Default::default(),
            sectors,
            sector_size: block,
            physical_sector_size: capacity.physical_block_size,
            features: Features {
                read_only: caching.is_some_and(|c| c.write_protected),
                flush: write_cache,
                fua: write_cache && caching.is_some_and(|c| c.fua),
                discard: max_unmap > 0,
                write_zeroes: false,
                rotational: true,
            },
            limits: Limits {
                max_segments,
                max_segment_bytes: u32::MAX,
                max_sectors,
                whole_pages: false,
                max_discard_sectors: max_unmap.min(u64::from(u32::MAX)) << block_shift,
                max_write_zeroes_sectors: 0,
                discard_granularity: limits
                    .unmap_granularity
                    .saturating_mul(block)
                    .max(capacity.physical_block_size),
            },
            driver: crate::block::Backend::Hardware(Arc::new(Unit {
                host: self.clone(),
                address: unit,
                addressing,
                block_shift,
                unmap,
                lost_write: Arc::default(),
            })),
            stats: Default::default(),
            sequence: 0,
            index: None,
            origin: None,
            users: Default::default(),
            ahead: Default::default(),
            wwid: None,
            namespace: None,
        };
        let what = What::ScsiUnit(scsi::identity(&inquiry));
        let device = device::add(Some(on), name, what);
        device.bind("sd");
        super::add_disk(&device, Kind::Scsi, disk);
        Ok(())
    }

    fn queues(&self) -> &[IrqSpinLock<HwQueue>] {
        self.queues.get().map_or(&[], Vec::as_slice)
    }

    fn submit(&self, commands: Vec<Command>) {
        let queues = self.queues();
        {
            let mut queue = queues[percpu::this().id % queues.len()].lock();
            if queue.state != State::Dead {
                for command in commands {
                    queue.waiting.push_back(command);
                }
                return self.start(&mut queue);
            }
        }
        for command in commands {
            command.owner.fail();
        }
    }

    /// Sends waiting commands while the queue has room, and rings the
    /// doorbell once for all of them.
    fn start(&self, queue: &mut HwQueue) {
        if queue.state != State::Live || queue.held {
            return;
        }
        let mut added = false;
        while queue.in_flight_count < self.per_queue && queue.queue.ring.free() > 0 {
            let Some(command) = queue.waiting.pop_front() else {
                break;
            };
            let in_flight = InFlight::new(command);
            let head = queue
                .queue
                .ring
                .add_indirect(bus_address(in_flight.table.as_ptr()), in_flight.table_len);
            let Some(head) = head else {
                queue.waiting.push_front(in_flight.command);
                break;
            };
            queue.in_flight[usize::from(head)] = Some(in_flight);
            queue.in_flight_count += 1;
            added = true;
        }
        if added {
            if !watchdog::loses_command() {
                queue.queue.kick();
            }
            watchdog::sent();
        }
    }

    /// Takes the finished commands off queue `index`, refills it, and
    /// tells their owners once the queue is unlocked.
    fn interrupt(&self, index: usize) {
        let Some(queue) = self.queues().get(index) else {
            return;
        };
        let mut finished = Row::new();
        {
            let mut queue = queue.lock();
            let queue = &mut *queue;
            loop {
                while let Some((head, _)) = queue.queue.ring.pop_used() {
                    let Some(done) = queue.in_flight[usize::from(head)].take() else {
                        continue;
                    };
                    queue.in_flight_count -= 1;
                    let answer = done.answer();
                    let mut command = done.command;
                    queue.held = answer.outcome == Outcome::Busy;
                    if let (Outcome::LostWrite, Owner::Request { lost_write, .. }) =
                        (answer.outcome, &command.owner)
                    {
                        lost_write.store(true, Ordering::Release);
                    }
                    let again = match answer.outcome {
                        Outcome::Retry | Outcome::LostWrite => true,
                        // Others end sooner or later and make room.
                        Outcome::Busy if queue.in_flight_count > 0 => {
                            queue.waiting.push_front(command);
                            continue;
                        }
                        Outcome::Busy => true,
                        _ => false,
                    };
                    if again && command.tries < RETRIES {
                        command.tries += 1;
                        queue.waiting.push_front(command);
                    } else {
                        finished.push_back((command, answer));
                    }
                }
                if !queue.queue.ring.enable_interrupts() {
                    break;
                }
            }
            self.start(queue);
        }
        while let Some((command, answer)) = finished.pop_front() {
            command.finish(answer);
        }
    }

    /// Resets the device and sends again what was in flight, but for the
    /// commands `expired` holds of that have had all their tries.
    fn reset(&self, expired: &dyn Fn(u32) -> bool) {
        for queue in self.queues() {
            queue.lock().state = State::Stopped;
        }
        // Once the device is reset it has given all memory back.
        let mut restarted = self.transport.negotiate(FEATURES).map(|_| ());
        let mut failed = Row::new();
        for (index, queue) in self.queues().iter().enumerate() {
            let fresh = match restarted {
                Ok(()) => self.set_up_queue(index),
                Err(why) => Err(why),
            };
            let mut queue = queue.lock();
            let queue = &mut *queue;
            for slot in &mut queue.in_flight {
                let Some(in_flight) = slot.take() else {
                    continue;
                };
                let mut command = in_flight.command;
                let late = expired(command.sent);
                command.tries += u8::from(late);
                match late && command.tries > RETRIES {
                    true => failed.push_back(command),
                    false => queue.waiting.push_front(command),
                }
            }
            queue.in_flight_count = 0;
            queue.held = false;
            match fresh {
                // SAFETY: the reset device uses no queue it had before.
                Ok(fresh) => unsafe { core::mem::replace(&mut queue.queue, fresh).free() },
                Err(why) => restarted = Err(why),
            }
        }
        while let Some(command) = failed.pop_front() {
            command.finish(Answer {
                outcome: Outcome::Failed,
                residual: 0,
            });
        }
        match restarted {
            Ok(()) => {
                self.transport.driver_ok();
                for queue in self.queues() {
                    let mut queue = queue.lock();
                    queue.state = State::Live;
                    self.start(&mut queue);
                }
            }
            Err(why) => {
                log!(Critical, "Epitaph virtio-scsi is gone: {why}");
                for queue in self.queues() {
                    let mut failed = {
                        let mut queue = queue.lock();
                        queue.state = State::Dead;
                        core::mem::take(&mut queue.waiting)
                    };
                    while let Some(command) = failed.pop_front() {
                        command.owner.fail();
                    }
                }
            }
        }
    }
}

impl Watched for Host {
    fn check(&self, expired: &dyn Fn(u32) -> bool) -> bool {
        let mut late = false;
        for (index, queue) in self.queues().iter().enumerate() {
            let is_late = {
                let mut queue = queue.lock();
                queue.held = false;
                self.start(&mut queue);
                queue.has(expired)
            };
            if is_late {
                // It may have ended with its interrupt lost.
                self.interrupt(index);
                match queue.lock().has(expired) {
                    true => late = true,
                    false => log!(
                        Warning,
                        "Epitaph virtio-scsi: a command ended without an interrupt"
                    ),
                }
            }
        }
        if late {
            log!(
                Warning,
                "Epitaph virtio-scsi: a command timed out; resetting"
            );
            self.reset(expired);
        }
        self.queues()
            .iter()
            .any(|queue| queue.lock().has(&|_| true))
    }
}

impl HwQueue {
    /// Whether a command is in flight that was sent at such a time.
    fn has(&self, sent: &dyn Fn(u32) -> bool) -> bool {
        let mut in_flight = self.in_flight.iter().flatten();
        in_flight.any(|in_flight| sent(in_flight.command.sent))
    }
}

impl Command {
    /// Gives the command's end to whoever waits for it.
    fn finish(self, answer: Answer) {
        match &self.owner {
            Owner::Request {
                op,
                done,
                lost_write,
            } => {
                let ok = match answer.outcome {
                    Outcome::Done => match op {
                        Op::Flush => !lost_write.swap(false, Ordering::AcqRel),
                        Op::Read | Op::Write => answer.residual == 0,
                        Op::Discard | Op::WriteZeroes => true,
                    },
                    // A disk without the command has no cache.
                    Outcome::Unsupported => *op == Op::Flush,
                    _ => false,
                };
                if !ok {
                    let [_, target, high, low, ..] = self.unit;
                    log!(Error, "Epitaph scsi target {target} unit {}: {op:?} failed: {:?}, {} bytes left, command {:02x?}",
                        u16::from_be_bytes([high & 0x3f, low]),
                        answer.outcome,
                        answer.residual,
                        self.cdb,
                    );
                }
                done.complete(ok);
            }
            Owner::Probe { answer: slot, done } => {
                slot.call_once(|| answer);
                done.complete(answer.outcome == Outcome::Done);
            }
        }
    }
}

impl Owner {
    fn fail(self) {
        match self {
            Owner::Request { done, .. } => done.complete(false),
            Owner::Probe { done, .. } => done.complete(false),
        }
    }
}

impl Data {
    fn owned(bytes: Vec<u8>) -> Data {
        let segment = Segment {
            phys: bus_address(bytes.as_ptr()),
            len: bytes.len() as u32,
        };
        Data::Owned(segment, bytes)
    }

    fn segments(&self) -> &[Segment] {
        match self {
            Data::Borrowed(segments) => segments,
            Data::Owned(segment, _) => core::slice::from_ref(segment),
        }
    }
}

impl InFlight {
    /// `command` laid out for the device.
    fn new(mut command: Command) -> Box<InFlight> {
        command.sent = watchdog::stamp();
        let mut cdb = [0; CDB_SIZE];
        cdb[..command.cdb.len()].copy_from_slice(&command.cdb);
        let mut in_flight = Box::new(InFlight {
            header: Header {
                unit: command.unit,
                tag: 0,
                attribute: 0,
                priority: 0,
                reference: 0,
                cdb,
            },
            response: Response {
                sense_len: 0,
                residual: 0,
                status_qualifier: 0,
                status: 0,
                response: RESPONSE_PENDING,
                sense: [0; SENSE_SIZE],
            },
            table: Vec::new(),
            table_len: 0,
            command,
        });
        let tag = bus_address(&*in_flight);
        in_flight.header.tag = tag;
        let reads = in_flight.command.reads;
        let data = in_flight
            .command
            .data
            .segments()
            .iter()
            .map(|segment| Buffer {
                addr: segment.phys,
                len: segment.len,
                device_writes: reads,
            });
        let header = Buffer {
            addr: bus_address(&raw const in_flight.header),
            len: size_of::<Header>() as u32,
            device_writes: false,
        };
        let response = Buffer {
            addr: bus_address(&raw const in_flight.response),
            len: size_of::<Response>() as u32,
            device_writes: true,
        };
        // What the device reads comes before what it writes, and its own
        // part before the data in each.
        let mut buffers = Vec::with_capacity(2 + data.len());
        buffers.push(header);
        if reads {
            buffers.push(response);
            buffers.extend(data);
        } else {
            buffers.extend(data);
            buffers.push(response);
        }
        let mut table = vec![Descriptor::default(); buffers.len()];
        in_flight.table_len = fill_indirect(&mut table, &buffers);
        in_flight.table = table;
        in_flight
    }

    fn answer(&self) -> Answer {
        // SAFETY: the device is done with the response, which it wrote
        // through memory the compiler does not know of.
        let response = unsafe { core::ptr::read_volatile(&self.response) };
        let sense = &response.sense[..(response.sense_len as usize).min(SENSE_SIZE)];
        let outcome = match response.response {
            RESPONSE_OK => scsi::outcome(response.status, sense),
            RESPONSE_BUSY => Outcome::Busy,
            RESPONSE_ABORTED | RESPONSE_RESET | RESPONSE_TRANSPORT_FAILURE => Outcome::Retry,
            _ => Outcome::Failed,
        };
        Answer {
            outcome,
            residual: response.residual,
        }
    }
}

impl Unit {
    fn command(&self, request: Request) -> Command {
        let block = request.sector >> self.block_shift;
        let blocks = (request.sectors >> self.block_shift) as u32;
        let (cdb, data) = match request.op {
            Op::Read => (
                scsi::read(self.addressing, block, blocks),
                Data::Borrowed(request.segments),
            ),
            Op::Write => (
                scsi::write(self.addressing, block, blocks, request.fua),
                Data::Borrowed(request.segments),
            ),
            Op::Discard if self.unmap == Some(Unmap::List) => {
                let list = scsi::unmap_list(block, blocks);
                (scsi::unmap(), Data::owned(list.to_vec()))
            }
            Op::Discard | Op::WriteZeroes => (
                scsi::write_same_unmap(block, blocks),
                Data::owned(vec![0; (SECTOR_SIZE as usize) << self.block_shift]),
            ),
            Op::Flush => (scsi::synchronize_cache(), Data::Borrowed(Vec::new())),
        };
        Command {
            unit: self.address,
            cdb,
            data,
            reads: request.op == Op::Read,
            owner: Owner::Request {
                op: request.op,
                done: request.done,
                lost_write: self.lost_write.clone(),
            },
            tries: 0,
            sent: 0,
        }
    }
}

impl Driver for Unit {
    fn submit(&self, requests: Vec<Request>) {
        let commands = requests.into_iter().map(|r| self.command(r)).collect();
        self.host.submit(commands);
    }
}
