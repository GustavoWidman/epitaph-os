//! Bulk-only storage. One worker owns each transport, across all LUNs:
//! no second wrapper is sent until status or reset ends the first.
use super::{delay, Device, Endpoint, Error, FunctionDriver, Peripheral, Result, Setup, Shared};
use crate::{
    block::{self, Disk, Driver, Features, Kind, Limits, Op, Request, Segment},
    device::{self, What},
    log,
    sched::{self, WaitQueue},
    sync::{IrqSpinLock, Mutex},
    time,
};
use ::usb::{
    bulk::{self, Status},
    endpoint, speed, xhci,
};
use alloc::{collections::VecDeque, format, sync::Arc, vec, vec::Vec};
use core::sync::atomic::Ordering;
use scsi::{Addressing, Cdb, Outcome};

struct Transport {
    dev: Arc<Peripheral>,
    interface: u8,
    input: Endpoint,
    output: Endpoint,
    tag: u32,
    buffer: Shared,
    residue: bulk::Residue,
    super_speed: bool,
}
#[derive(Clone, Copy)]
struct Lun {
    number: u8,
    addressing: Addressing,
    shift: u32,
}
struct Unit {
    queue: Arc<Queue>,
    lun: Lun,
}
struct Identified {
    lun: u8,
    identity: scsi::Identity,
    disk: Disk,
}

pub(super) struct Queue {
    number: u32,
    /// Held while the disks appear and while they go.
    publishing: Mutex<()>,
    pending: IrqSpinLock<VecDeque<(Lun, Request)>>,
    wake: WaitQueue,
    dev: Arc<Peripheral>,
    on: Arc<Device>,
}
impl Driver for Unit {
    fn submit(&self, requests: Vec<Request>) {
        let mut pending = self.queue.pending.lock();
        if self.queue.dev.gone.load(Ordering::Acquire) {
            drop(pending);
            for request in requests {
                request.done.complete(false)
            }
        } else {
            pending.extend(requests.into_iter().map(|request| (self.lun, request)));
            drop(pending);
            self.queue.wake.wake_one();
        }
    }
}
impl Queue {
    /// Partition discovery reads through this queue and takes as long as the
    /// disk does, so this has a thread of its own: the worker has to answer
    /// and the topology thread has other devices to see to.
    fn publish(&self, disks: Vec<Identified>) {
        let _publishing = self.publishing.lock();
        if self.dev.gone.load(Ordering::Acquire) {
            return;
        }
        let number = self.number;
        let target = device::add(
            Some(&self.on),
            format!("target{number}:0:0"),
            What::ScsiTarget,
        );
        for Identified {
            lun,
            identity,
            disk,
        } in disks
        {
            let unit = device::add(
                Some(&target),
                format!("{number}:0:0:{lun}"),
                What::ScsiUnit(identity),
            );
            unit.bind("sd");
            block::add_disk(&unit, Kind::Scsi, disk);
        }
    }

    pub(super) fn remove(&self) {
        self.wake.wake_all();
        // The device is gone, so whoever reads its partitions soon fails.
        let _publishing = self.publishing.lock();
        // Block devices and partitions leave before the SCSI hierarchy.
        let prefix = format!("{}/", self.on.path);
        for entry in device::all().iter().rev() {
            if entry.path.starts_with(&prefix) {
                if let What::Block(block) = &entry.what {
                    if block.partition.is_none() {
                        block::remove_disk(&block.disk);
                    }
                } else {
                    device::remove(entry)
                }
            }
        }
        device::remove(&self.on);
    }
    fn work(self: Arc<Self>, mut transport: Transport) {
        let mut max = [0];
        if self
            .dev
            .control(Setup::max_lun(transport.interface), &mut max)
            != Ok(1)
            || max[0] > 15
        {
            max[0] = 0;
        }
        let mut disks = Vec::new();
        for lun in 0..=max[0] {
            if self.dev.gone.load(Ordering::Acquire) {
                return;
            }
            match transport.identify(lun, &self) {
                Ok((identity, disk)) => disks.push(Identified {
                    lun,
                    identity,
                    disk,
                }),
                Err(Error::NoMedium) => {}
                Err(Error::Removed) => return,
                Err(why) => log!(Warning, "Epitaph USB LUN {lun}: {why}"),
            }
        }
        let queue = self.clone();
        if sched::spawn("usb-disks", move || queue.publish(disks)).is_err() {
            log!(Error, "Epitaph USB: no thread to look at the disks");
        }
        let mut lost = [false; 16];
        let next = || {
            let mut pending = self.pending.lock();
            if let Some(item) = pending.pop_front() {
                Some(Some(item))
            } else {
                self.dev.gone.load(Ordering::Acquire).then_some(None)
            }
        };
        sched::serve(
            || self.wake.wait_until(next),
            |(lun, request)| {
                let index = lun.number as usize;
                let ok = transport.io(lun, &request, &mut lost[index]).is_ok();
                let failed = request.op == Op::Flush && core::mem::take(&mut lost[index]);
                request.done.complete(ok && !failed);
            },
        );
    }
}
impl Transport {
    fn transfer(&self, ep: Endpoint, segments: &[Segment], size: u32) -> Result<u32> {
        let td = xhci::normal(
            segments.iter().map(|segment| (segment.phys, segment.len)),
            size,
            ep.packet,
        )
        .ok_or("invalid USB scatter list")?;
        let left = self.dev.run(ep.dci(), &td)?;
        size.checked_sub(left as u32)
            .ok_or(Error::Invalid("bad bulk residual"))
    }
    fn bytes(&self, ep: Endpoint, at: usize, len: u32) -> Result<u32> {
        self.transfer(
            ep,
            &[Segment {
                phys: self.buffer.address(at),
                len,
            }],
            len,
        )
    }
    fn clear(&self, ep: Endpoint) -> Result<()> {
        self.dev.control(Setup::clear_halt(ep.address), &mut [])?;
        Ok(())
    }
    fn reset(&self) -> Result<()> {
        self.dev
            .control(Setup::bulk_reset(self.interface), &mut [])?;
        for endpoint in [self.input, self.output] {
            self.clear(endpoint)?;
            self.dev.reset_toggle(endpoint.dci())?;
        }
        Ok(())
    }
    fn transaction(
        &mut self,
        lun: u8,
        cdb: Cdb,
        input: bool,
        segments: &[Segment],
        size: u32,
    ) -> Result<Status> {
        self.tag = self.tag.wrapping_add(1);
        let cbw = bulk::wrapper(self.tag, lun, input, size, &cdb);
        self.buffer.write(0, &cbw);
        if self.bytes(self.output, 0, 31)? != 31 {
            return Err(Error::Invalid("short bulk command"));
        }
        let mut actual = 0;
        if size != 0 {
            let ep = if input { self.input } else { self.output };
            match self.transfer(ep, segments, size) {
                Err(Error::Stall) => self.clear(ep)?,
                result => actual = result?,
            }
        }
        let mut csw = [0; 13];
        let mut received = self.bytes(self.input, 32, 13);
        if received == Err(Error::Stall) {
            self.clear(self.input)?;
            received = self.bytes(self.input, 32, 13);
        }
        if received? != 13 {
            return Err(Error::Invalid("short bulk status"));
        }
        self.buffer.read(32, &mut csw);
        Ok(self.residue.check(&csw, self.tag, cdb, size, actual))
    }
    fn scratch(&self, len: u32) -> [Segment; 1] {
        [Segment {
            phys: self.buffer.address(64),
            len,
        }]
    }
    fn run(
        &mut self,
        lun: u8,
        cdb: Cdb,
        input: bool,
        segments: &[Segment],
        len: u32,
    ) -> Result<u32> {
        let mut retries = 5;
        let start = time::now();
        while retries > 0 {
            if self.dev.gone.load(Ordering::Acquire) {
                return Err(Error::Removed);
            }
            retries -= 1;
            match self.transaction(lun, cdb, input, segments, len) {
                Ok(Status::Passed(received)) => return Ok(received),
                Ok(Status::Failed(moved)) => {
                    let mut sense = [0; 16];
                    const REQUEST_SENSE: u8 = 3;
                    sense[0] = REQUEST_SENSE;
                    sense[4] = 18;
                    if let Ok(Status::Passed(received)) =
                        self.transaction(lun, sense, true, &self.scratch(18), 18)
                    {
                        let mut data = [0; 18];
                        self.buffer.read(64, &mut data);
                        let data = &data[..received as usize];
                        const MEDIUM_NOT_PRESENT: u8 = 0x3a;
                        const NOT_READY: u8 = 4;
                        const START_NEEDED: u8 = 2;
                        match scsi::sense(data)
                            .filter(|sense| !sense.deferred)
                            .map(|sense| (sense.code, sense.qualifier))
                        {
                            Some((MEDIUM_NOT_PRESENT, _)) => return Err(Error::NoMedium),
                            // The disk stands still until it is told to spin,
                            // and answers once it does.
                            Some((NOT_READY, START_NEEDED)) => {
                                if self
                                    .transaction(lun, scsi::start_unit(), false, &[], 0)
                                    .is_err()
                                {
                                    self.reset()?;
                                }
                                continue;
                            }
                            _ => {}
                        }
                        match bulk::outcome(cdb, data) {
                            Outcome::Done => return Ok(moved),
                            // A drive spinning up reports NOT READY, 04/01.
                            // Only this answer extends the discovery deadline.
                            // An empty slot of a card reader may give it for
                            // ever, while the reader's other slots wait.
                            Outcome::Busy
                                if cdb == scsi::test_unit_ready()
                                    && time::now().saturating_duration_since(start)
                                        < self.dev.host.limits.ready =>
                            {
                                retries += 1;
                                delay(100);
                            }
                            Outcome::Busy => delay(100),
                            Outcome::Retry => {}
                            Outcome::LostWrite => return Err(Error::LostWrite),
                            Outcome::Unsupported => return Err(Error::Unsupported),
                            _ => return Err(Error::Invalid("USB command failed")),
                        }
                        continue;
                    }
                    self.reset()?;
                }
                _ => self.reset()?,
            }
        }
        Err(Error::Invalid("USB command retry limit"))
    }
    fn query(&mut self, lun: u8, cdb: Cdb, len: u32) -> Result<Vec<u8>> {
        let received = self.run(lun, cdb, true, &self.scratch(len), len)?;
        let mut bytes = vec![0; received as usize];
        self.buffer.read(64, &mut bytes);
        Ok(bytes)
    }
    fn io(&mut self, lun: Lun, request: &Request, lost: &mut bool) -> Result<()> {
        let lba = request.sector >> lun.shift;
        let blocks = (request.sectors >> lun.shift) as u32;
        let mut len = (request.sectors * 512) as u32;
        let cdb = match request.op {
            Op::Read => scsi::read(lun.addressing, lba, blocks),
            Op::Write => scsi::write(lun.addressing, lba, blocks, false),
            Op::Flush => {
                len = 0;
                scsi::synchronize_cache()
            }
            Op::Discard | Op::WriteZeroes => return Err(Error::Unsupported),
        };
        let result = self.run(
            lun.number,
            cdb,
            request.op == Op::Read,
            &request.segments,
            len,
        );
        if result == Err(Error::LostWrite) {
            *lost = true;
        }
        if result? != len {
            return Err(Error::Invalid("short disk transfer"));
        }
        Ok(())
    }
    fn identify(&mut self, lun: u8, queue: &Arc<Queue>) -> Result<(scsi::Identity, Disk)> {
        let inquiry = self.query(lun, scsi::inquiry(36), 36)?;
        if !scsi::is_disk(&inquiry) {
            return Err(Error::Invalid("not a USB disk"));
        }
        self.query(lun, scsi::test_unit_ready(), 0)?;
        // Small sticks sometimes reset on 16-byte commands. Ask first for
        // the short form and use long LBAs only when the medium needs them.
        let ten = self
            .query(lun, scsi::read_capacity_10(), 8)
            .ok()
            .and_then(|data| scsi::capacity_10(&data));
        let (addressing, capacity) = match ten {
            Some(capacity) => (Addressing::Ten, capacity),
            None => (
                Addressing::Sixteen,
                scsi::capacity_16(&self.query(lun, scsi::read_capacity_16(32), 32)?)
                    .ok_or("bad USB capacity")?,
            ),
        };
        let size = capacity.block_size;
        if !size.is_power_of_two() || !(512..=4096).contains(&size) {
            return Err(Error::Invalid("bad USB sector size"));
        }
        let shift = size.trailing_zeros() - 9;
        let sectors = capacity
            .blocks
            .checked_mul(u64::from(size))
            .ok_or("USB disk too large")?
            / 512;
        // EVPD requests can hang bulk-only bridges, so these disks never
        // advertise provisioning. MODE SENSE also supplies write protection.
        let caching = self
            .query(lun, scsi::mode_sense_caching(64), 64)
            .ok()
            .and_then(|bytes| scsi::caching(&bytes));
        let caching = caching.or_else(|| {
            // Some bridges implement only the six-byte form.
            const MODE_SENSE_6: u8 = 0x1a;
            const ALL_PAGES: u8 = 0x3f;
            let mut mode = [0; 16];
            mode[0] = MODE_SENSE_6;
            mode[2] = ALL_PAGES;
            mode[4] = 192;
            self.query(lun, mode, 192)
                .ok()
                .and_then(|bytes| scsi::caching_6(&bytes))
        });
        let read_only = caching.is_some_and(|page| page.write_protected);
        let unit = Unit {
            queue: queue.clone(),
            lun: Lun {
                number: lun,
                addressing,
                shift,
            },
        };
        let disk = Disk {
            name: Default::default(),
            sectors,
            sector_size: size,
            physical_sector_size: capacity.physical_block_size,
            features: Features {
                read_only,
                flush: bulk::needs_flush(caching),
                fua: false,
                discard: false,
                write_zeroes: false,
                // What Linux says of every disk that it does not ask.
                rotational: true,
            },
            limits: Limits {
                max_segments: 256,
                max_segment_bytes: 65536,
                max_sectors: if self.super_speed { 2048 } else { 240 },
                whole_pages: true,
                max_discard_sectors: 0,
                max_write_zeroes_sectors: 0,
                discard_granularity: 0,
            },
            driver: block::Backend::Hardware(Arc::new(unit)),
            stats: Default::default(),
            sequence: 0,
            index: None,
            origin: None,
            users: Default::default(),
            ahead: Default::default(),
            wwid: None,
            namespace: None,
        };
        Ok((scsi::identity(&inquiry), disk))
    }
}
pub(super) fn attach(
    dev: &Arc<Peripheral>,
    on: &Arc<Device>,
    function: &FunctionDriver,
    rate: u32,
) -> Result<Arc<Queue>> {
    let endpoint = |input: bool| {
        function
            .endpoints
            .iter()
            .copied()
            .find(|ep| ep.kind == endpoint::BULK && ep.input() == input)
            .ok_or(Error::Invalid("missing USB bulk pipe"))
    };
    let transport = Transport {
        super_speed: rate >= speed::SUPER_KBPS,
        residue: bulk::Residue::default(),
        dev: dev.clone(),
        interface: function.interface.number,
        input: endpoint(true)?,
        output: endpoint(false)?,
        tag: 0,
        buffer: Shared::new(4096)?,
    };
    let number = block::next_host();
    let host = device::add(Some(on), format!("host{number}"), What::ScsiHost);
    let queue = Arc::new(Queue {
        number,
        publishing: Mutex::new(()),
        pending: IrqSpinLock::new(VecDeque::new()),
        wake: WaitQueue::new(),
        dev: dev.clone(),
        on: host.clone(),
    });
    let worker = queue.clone();
    if sched::spawn("usb-storage", move || worker.work(transport)).is_err() {
        device::remove(&host);
        return Err(Error::Invalid("no USB disk thread"));
    }
    Ok(queue)
}
