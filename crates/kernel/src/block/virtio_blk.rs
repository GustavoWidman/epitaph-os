//! The virtio block device over PCI.
//!
//! The disk gets one request queue per CPU, up to what the device offers,
//! each with an MSI-X vector of its own delivered to the CPU that submits
//! on it. A request goes out as a header, its data segments and a status
//! byte, through an indirect table when the device takes one, so a request
//! of many pages uses one ring entry. The pages are the caller's: data is
//! never copied.
//!
//! A request that the device never answers waits for good, as on Linux. The
//! log tells of it.

use alloc::{boxed::Box, collections::VecDeque, sync::Arc, vec, vec::Vec};

use spin::Once;
use virtio::{fill_indirect, Descriptor, Segment as Buffer};

use super::{
    watchdog::{self, Watched},
    Disk, Driver, Features, Kind, Limits, Op, Request, SECTOR_SIZE,
};
use crate::{
    device::Device,
    irq::Handler,
    pci::Function,
    percpu,
    sync::IrqSpinLock,
    virtio_pci::{self, bus_address, Queue, Transport},
};

#[cfg(feature = "ktest")]
pub(crate) mod test;

const F_SIZE_MAX: u64 = 1 << 1;
const F_SEG_MAX: u64 = 1 << 2;
const F_RO: u64 = 1 << 5;
const F_BLK_SIZE: u64 = 1 << 6;
const F_FLUSH: u64 = 1 << 9;
const F_TOPOLOGY: u64 = 1 << 10;
const F_MQ: u64 = 1 << 12;
const F_DISCARD: u64 = 1 << 13;
const F_WRITE_ZEROES: u64 = 1 << 14;

// The device configuration structure.
const CAPACITY: usize = 0x00;
const SIZE_MAX: usize = 0x08;
const SEG_MAX: usize = 0x0c;
const BLK_SIZE: usize = 0x14;
const PHYSICAL_BLOCK_EXP: usize = 0x18;
const NUM_QUEUES: usize = 0x22;
const MAX_DISCARD_SECTORS: usize = 0x24;
const MAX_DISCARD_SEG: usize = 0x28;
const DISCARD_SECTOR_ALIGNMENT: usize = 0x2c;
const MAX_WRITE_ZEROES_SECTORS: usize = 0x30;
const MAX_WRITE_ZEROES_SEG: usize = 0x34;

const T_IN: u32 = 0;
const T_OUT: u32 = 1;
const T_FLUSH: u32 = 4;
const T_DISCARD: u32 = 11;
const T_WRITE_ZEROES: u32 = 13;

const S_OK: u8 = 0;
/// A status the device never writes, to tell a request it never finished.
const S_PENDING: u8 = 0xff;

/// The most entries a queue gets, and the most segments a request carries.
const QUEUE_SIZE: u16 = 256;
const MAX_SEGMENTS: usize = 128;
/// The largest read or write, in sectors: 512 KiB.
const MAX_SECTORS: u64 = 1024;

#[repr(C)]
struct Header {
    kind: u32,
    reserved: u32,
    sector: u64,
}

#[repr(C)]
struct Range {
    sector: u64,
    sectors: u32,
    flags: u32,
}

/// What the device reads and writes for one request besides its data,
/// kept at a fixed address until the request comes back.
struct InFlight {
    header: Header,
    range: Range,
    status: u8,
    table: Vec<Descriptor>,
    request: Request,
    /// The [`watchdog::stamp`] of when it went on the ring.
    sent: u32,
}

struct HwQueue {
    queue: Queue,
    /// Requests by the head of their chain.
    inflight: Vec<Option<Box<InFlight>>>,
    /// Requests that found the ring full.
    waiting: VecDeque<Request>,
}

struct Blk {
    transport: Transport,
    indirect: bool,
    queues: Once<Vec<IrqSpinLock<HwQueue>>>,
}

/// Brings up the virtio block device `function` and adds its disk.
pub fn probe(device: &Arc<Device>, function: Function) -> Result<(), &'static str> {
    let transport = Transport::new(function)?;
    let wanted = virtio_pci::F_VERSION_1
        | virtio_pci::F_INDIRECT_DESC
        | virtio_pci::F_EVENT_IDX
        | F_SIZE_MAX
        | F_SEG_MAX
        | F_RO
        | F_BLK_SIZE
        | F_FLUSH
        | F_TOPOLOGY
        | F_MQ
        | F_DISCARD
        | F_WRITE_ZEROES;
    let features = transport.negotiate(wanted)?;
    let has = |bit: u64| features & bit != 0;
    let config = transport.config(|c| Config {
        capacity: c.u64(CAPACITY),
        size_max: c.u32(SIZE_MAX),
        seg_max: c.u32(SEG_MAX),
        blk_size: c.u32(BLK_SIZE),
        physical_block_exp: c.u8(PHYSICAL_BLOCK_EXP),
        num_queues: c.u16(NUM_QUEUES),
        max_discard_sectors: c.u32(MAX_DISCARD_SECTORS),
        max_discard_seg: c.u32(MAX_DISCARD_SEG),
        discard_alignment: c.u32(DISCARD_SECTOR_ALIGNMENT),
        max_write_zeroes_sectors: c.u32(MAX_WRITE_ZEROES_SECTORS),
        max_write_zeroes_seg: c.u32(MAX_WRITE_ZEROES_SEG),
    });
    let cpus: Vec<usize> = percpu::online().iter().collect();
    let offered = if has(F_MQ) {
        config.num_queues.max(1)
    } else {
        1
    };
    let count = usize::from(offered).min(cpus.len()).max(1);
    let indirect = has(virtio_pci::F_INDIRECT_DESC);
    let event_index = has(virtio_pci::F_EVENT_IDX);
    let blk = Arc::new(Blk {
        transport,
        indirect,
        queues: Once::new(),
    });
    let targets = (0..count)
        .map(|queue| {
            let blk = blk.clone();
            let handler: Handler = Box::new(move || blk.interrupt(queue));
            (cpus[queue], handler)
        })
        .collect();
    blk.transport.function.interrupt(targets)?;
    let mut queues = Vec::with_capacity(count);
    for index in 0..count as u16 {
        let queue = blk
            .transport
            .setup_queue(index, QUEUE_SIZE, index, event_index)?;
        let size = usize::from(queue.ring.size());
        queues.push(IrqSpinLock::new(HwQueue {
            queue,
            inflight: (0..size).map(|_| None).collect(),
            waiting: VecDeque::new(),
        }));
    }
    let ring = usize::from(queues[0].lock().queue.ring.size());
    blk.queues.call_once(|| queues);
    blk.transport.driver_ok();
    watchdog::watch(blk.clone());

    let mut max_segments = MAX_SEGMENTS;
    if has(F_SEG_MAX) && config.seg_max > 0 {
        max_segments = max_segments.min(config.seg_max as usize);
    }
    if !indirect {
        // A direct chain also holds the header and the status.
        max_segments = max_segments.min(ring.saturating_sub(2)).max(1);
    }
    let max_segment_bytes = match has(F_SIZE_MAX) && config.size_max >= 4096 {
        true => config.size_max,
        false => u32::MAX,
    };
    let sector_size = match has(F_BLK_SIZE) && config.blk_size.is_power_of_two() {
        true => config.blk_size.clamp(512, 4096),
        false => 512,
    };
    let physical_sector_size = match has(F_TOPOLOGY) {
        true => sector_size << config.physical_block_exp.min(16),
        false => sector_size,
    };
    let discard = has(F_DISCARD) && config.max_discard_sectors > 0 && config.max_discard_seg > 0;
    let write_zeroes = has(F_WRITE_ZEROES)
        && config.max_write_zeroes_sectors > 0
        && config.max_write_zeroes_seg > 0;
    let disk = Disk {
        name: Default::default(),
        sectors: config.capacity,
        sector_size,
        physical_sector_size,
        features: Features {
            read_only: has(F_RO),
            flush: has(F_FLUSH),
            fua: false,
            discard,
            write_zeroes,
            rotational: true,
        },
        limits: Limits {
            max_segments,
            max_segment_bytes,
            max_sectors: MAX_SECTORS,
            whole_pages: false,
            max_discard_sectors: u64::from(config.max_discard_sectors),
            max_write_zeroes_sectors: u64::from(config.max_write_zeroes_sectors),
            discard_granularity: config
                .discard_alignment
                .saturating_mul(SECTOR_SIZE as u32)
                .max(sector_size),
        },
        driver: crate::block::Backend::Hardware(blk),
        stats: Default::default(),
        sequence: 0,
        index: None,
        origin: None,
        users: Default::default(),
        ahead: Default::default(),
        wwid: None,
        namespace: None,
    };
    super::add_disk(device, Kind::Virtio, disk);
    Ok(())
}

struct Config {
    capacity: u64,
    size_max: u32,
    seg_max: u32,
    blk_size: u32,
    physical_block_exp: u8,
    num_queues: u16,
    max_discard_sectors: u32,
    max_discard_seg: u32,
    /// In sectors, 0 if the disk does not say.
    discard_alignment: u32,
    max_write_zeroes_sectors: u32,
    max_write_zeroes_seg: u32,
}

impl Driver for Blk {
    fn submit(&self, requests: Vec<Request>) {
        let Some(queues) = self.queues.get() else {
            requests.into_iter().for_each(|r| r.done.complete(false));
            return;
        };
        let queue = &queues[percpu::this().id % queues.len()];
        let mut queue = queue.lock();
        queue.waiting.extend(requests);
        self.start(&mut queue);
    }
}

impl Blk {
    /// Puts waiting requests on the ring while it has room, and rings the
    /// doorbell once for all of them.
    fn start(&self, queue: &mut HwQueue) {
        let mut added = false;
        while let Some(request) = queue.waiting.pop_front() {
            match self.add(queue, request) {
                Ok(()) => added = true,
                Err(request) => {
                    queue.waiting.push_front(request);
                    break;
                }
            }
        }
        if added {
            queue.queue.kick();
            watchdog::sent();
        }
    }

    fn add(&self, queue: &mut HwQueue, request: Request) -> Result<(), Request> {
        let (kind, writes) = match request.op {
            Op::Read => (T_IN, true),
            Op::Write => (T_OUT, false),
            Op::Flush => (T_FLUSH, false),
            Op::Discard => (T_DISCARD, false),
            Op::WriteZeroes => (T_WRITE_ZEROES, false),
        };
        let ranged = matches!(request.op, Op::Discard | Op::WriteZeroes);
        let parts = 2 + request.segments.len() + usize::from(ranged);
        let use_table = self.indirect && parts > 2;
        let needed = if use_table { 1 } else { parts };
        if usize::from(queue.queue.ring.free()) < needed {
            return Err(request);
        }
        let mut inflight = Box::new(InFlight {
            header: Header {
                kind,
                reserved: 0,
                sector: request.sector,
            },
            range: Range {
                sector: request.sector,
                sectors: request.sectors as u32,
                flags: 0,
            },
            status: S_PENDING,
            table: Vec::new(),
            request,
            sent: watchdog::stamp(),
        });
        let mut buffers = Vec::with_capacity(parts);
        buffers.push(Buffer {
            addr: bus_address(&inflight.header),
            len: core::mem::size_of::<Header>() as u32,
            device_writes: false,
        });
        if ranged {
            buffers.push(Buffer {
                addr: bus_address(&inflight.range),
                len: core::mem::size_of::<Range>() as u32,
                device_writes: false,
            });
        }
        buffers.extend(inflight.request.segments.iter().map(|segment| Buffer {
            addr: segment.phys,
            len: segment.len,
            device_writes: writes,
        }));
        buffers.push(Buffer {
            addr: bus_address(&inflight.status),
            len: 1,
            device_writes: true,
        });
        let head = if use_table {
            inflight.table = vec![Descriptor::default(); buffers.len()];
            let len = fill_indirect(&mut inflight.table, &buffers);
            queue
                .queue
                .ring
                .add_indirect(bus_address(inflight.table.as_ptr()), len)
        } else {
            queue.queue.ring.add(&buffers)
        };
        match head {
            Some(head) => {
                queue.inflight[usize::from(head)] = Some(inflight);
                Ok(())
            }
            None => Err(inflight.request),
        }
    }

    /// Takes the finished requests off queue `index`, refills it, and
    /// signals the requests' completions once the queue is unlocked.
    fn interrupt(&self, index: usize) {
        let Some(queue) = self.queues.get().and_then(|queues| queues.get(index)) else {
            return;
        };
        let mut finished = Vec::new();
        {
            let mut queue = queue.lock();
            loop {
                while let Some((head, _)) = queue.queue.ring.pop_used() {
                    if let Some(done) = queue.inflight[usize::from(head)].take() {
                        finished.push(done);
                    }
                }
                if !queue.queue.ring.enable_interrupts() {
                    break;
                }
            }
            self.start(&mut queue);
        }
        for done in finished {
            // SAFETY: the device is done with the status byte.
            let status = unsafe { core::ptr::read_volatile(&done.status) };
            done.request.done.complete(status == S_OK);
        }
    }
}

impl Watched for Blk {
    fn check(&self, _: &dyn Fn(u32) -> bool) -> bool {
        let queues = self.queues.get().map_or(&[][..], Vec::as_slice);
        let address = self.transport.function.address;
        for (index, queue) in queues.iter().enumerate() {
            let indices = queue.lock().queue.ring.indices();
            watchdog::finds_expired(
                &format_args!("virtio-blk {address} queue {index} ({indices})"),
                &|_| false,
                &|sent| queue.lock().has(sent),
                &|| self.interrupt(index),
            );
        }
        queues.iter().any(|queue| queue.lock().has(&|_| true))
    }
}

impl HwQueue {
    /// Whether a request is in flight that was sent at such a time.
    fn has(&self, sent: &dyn Fn(u32) -> bool) -> bool {
        self.inflight.iter().flatten().any(|one| sent(one.sent))
    }
}
