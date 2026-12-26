//! A port owns one command list, one received-FIS area and one command
//! table per slot. Only the queue lock or the stopped port's owner may
//! change a slot. The scratch sector is for exclusive commands and TRIM.
use alloc::vec::Vec;
use core::time::Duration;

use ata::{
    command,
    fis::{self, Command, Status},
    Identify,
};
use spin::Once;

use super::{register::*, Op, Queue, Request, SECTOR_SIZE};
use crate::{device::poll, dma::Shared, mmio::Registers, sched, sync::IrqSpinLock};

const STOP: Duration = Duration::from_millis(500);
/// How long a command of [`Port::admin`] may take.
pub(super) const ADMIN_TIMEOUT: Duration = Duration::from_secs(5);

const RECEIVE: usize = 1024;
const SCRATCH: usize = 1536;
pub(super) const SEGMENTS: usize = (4096 - 128) / 16;
const PRDT: usize = 128;

pub(super) struct Port {
    pub number: u32,
    registers: Registers,
    list: Shared,
    tables: Vec<Shared>,
    pub queue: IrqSpinLock<Queue>,
    pub disk: Once<Identify>,
    pub depth: u8,
}

impl Port {
    pub fn new(number: u32, registers: Registers, slots: u8) -> Result<Self, &'static str> {
        Ok(Self {
            number,
            registers,
            list: Shared::new(4096)?,
            tables: alloc::vec![Shared::new(4096)?],
            queue: IrqSpinLock::new(Queue::new(slots)),
            disk: Once::new(),
            depth: 0,
        })
    }

    /// Only slot zero is needed for discovery, non-queued disks and ATAPI.
    pub fn configure(&mut self, id: Identify, cap: u32) {
        let depth = id.queue_depth(cap);
        while self.tables.len() < usize::from(depth) {
            let Ok(table) = Shared::new(4096) else { break };
            self.tables.push(table);
        }
        self.depth = depth.min(self.tables.len() as u8);
        self.disk.call_once(|| id);
    }

    pub fn read(&self, reg: usize) -> u32 {
        self.registers.read(reg)
    }
    pub fn write(&self, reg: usize, value: u32) {
        self.registers.write(reg, value);
    }

    pub fn status(&self) -> Status {
        let tfd = self.read(TFD);
        Status(tfd as u8, (tfd >> 8) as u8)
    }

    pub fn stop(&self) -> bool {
        self.write(IE, 0);
        self.write(CMD, self.read(CMD) & !ST);
        poll(STOP, || self.read(CMD) & CR == 0)
    }

    /// What happened since the last call.
    pub fn take_events(&self) -> u32 {
        let flags = self.read(IS);
        if flags != 0 {
            self.write(IS, flags);
        }
        #[cfg(feature = "ktest")]
        let flags = flags | super::test::EVENTS.swap(0, core::sync::atomic::Ordering::Relaxed);
        flags
    }

    pub fn clear_events(&self) {
        // PxIS.PCS and PRCS mirror PxSERR.DIAG.X and N. Clear the causes
        // first or an absent disk immediately interrupts again.
        self.write(SERR, u32::MAX);
        self.write(IS, u32::MAX);
    }

    pub fn start(&self) {
        self.clear_events();
        self.write(CMD, self.read(CMD) | ST);
    }

    /// Stop both engines before replacing their DMA addresses.
    fn assert_reset(&self) -> Result<u32, &'static str> {
        if !self.stop() {
            return Err("command engine stuck");
        }
        self.write(CMD, self.read(CMD) & !FRE);
        if !poll(STOP, || self.read(CMD) & FR == 0) {
            return Err("FIS receiver stuck");
        }
        for (reg, offset) in [(CLB, 0), (FB, RECEIVE)] {
            let addr = self.list.address(offset);
            self.write(reg, addr as u32);
            self.write(reg + 4, (addr >> 32) as u32);
        }
        self.list.clear(RECEIVE..RECEIVE + 256);
        self.write(CMD, (self.read(CMD) & !ATAPI) | FRE | POD | SUD);
        let control = self.read(SCTL) & !DET | NO_PARTIAL_OR_SLUMBER;
        self.write(SCTL, control | COMRESET);
        // Flush the posted write before timing the COMRESET pulse.
        self.read(SCTL);
        Ok(control)
    }

    fn identify(&self) -> Result<Identify, &'static str> {
        let packet = match self.read(SIG) {
            ATA_SIGNATURE => false,
            ATAPI_SIGNATURE => true,
            _ => return Err("unsupported SATA signature"),
        };
        if packet {
            self.write(CMD, self.read(CMD) | ATAPI);
        }
        self.start();
        let (bytes, _) = self.admin(Command::identify(packet), None, 512)?;
        let disk = Identify::parse(&bytes)?;
        if disk.packet != packet {
            return Err("signature and IDENTIFY disagree");
        }
        Ok(disk)
    }

    fn prepare(
        &self,
        slot: usize,
        cmd: Command,
        packet: Option<scsi::Cdb>,
        count: usize,
        write: bool,
    ) {
        let table = &self.tables[slot];
        for (i, word) in cmd.0.as_chunks::<4>().0.iter().enumerate() {
            table.store(4 * i, u32::from_le_bytes(*word));
        }
        if let Some(cdb) = packet {
            table.write(64, &cdb);
        }
        let [flags, addr] = ata::header(table.address(0), count as u16, write, packet.is_some());
        self.list.store(32 * slot, flags);
        self.list.store(32 * slot + 8, addr);
    }

    fn region(&self, slot: usize, index: usize, addr: u64, bytes: u32) -> Option<()> {
        let [addr, len] = ata::prd(addr, bytes)?;
        let offset = PRDT + index * 16;
        self.tables[slot].store(offset, addr);
        self.tables[slot].store(offset + 8, len);
        Some(())
    }

    pub fn request(&self, slot: usize, request: &Request, queued: bool) -> Option<()> {
        let disk = self.disk.get()?;
        let ratio = u64::from(disk.logical) / SECTOR_SIZE;
        let lba = request.sector / ratio;
        let blocks = request.sectors / ratio;
        let mut packet = None;
        let mut count = request.segments.len();
        if count > SEGMENTS {
            return None;
        }
        for (index, seg) in request.segments.iter().enumerate() {
            self.region(slot, index, seg.phys, seg.len)?;
        }
        let command = match request.op {
            Op::Read if disk.packet => {
                packet = Some(scsi::read(scsi::Addressing::Ten, lba, blocks as u32));
                Command::packet(true)
            }
            Op::Read | Op::Write if !disk.packet => Command::data(
                lba,
                blocks as u32,
                request.op == Op::Write,
                request.fua,
                disk.lba48,
                queued.then_some(slot as u8),
            )?,
            Op::Flush => Command::new(if disk.flush_ext {
                command::FLUSH_CACHE_EXT
            } else {
                command::FLUSH_CACHE
            }),
            Op::Discard if disk.trim != 0 => {
                for (i, range) in ata::trim(lba, blocks)?.into_iter().enumerate() {
                    self.list.store(SCRATCH + i * 8, range);
                }
                self.region(slot, 0, self.list.address(SCRATCH), 512)?;
                count = 1;
                Command::trim()
            }
            _ => return None,
        };
        self.prepare(
            slot,
            command,
            packet,
            count,
            matches!(request.op, Op::Write | Op::Discard),
        );
        Some(())
    }

    /// Whether an idle port takes commands. After an error that calls for a
    /// reset it does not.
    pub fn is_ready(&self) -> bool {
        self.read(CI) == 0 && self.read(CMD) & ST != 0
    }

    /// Runs with the queue frozen, no outstanding transfers and PxIE off.
    /// A task-file error can leave PxCI set until ST is cleared. The port
    /// starts again after a command that the device only refused.
    pub fn admin(
        &self,
        cmd: Command,
        packet: Option<scsi::Cdb>,
        bytes: u32,
    ) -> Result<([u8; 512], [u8; 20]), &'static str> {
        // After a timeout even the scratch sector belongs to the HBA
        // until the engine stops. A second packet command cannot reuse it.
        if !self.is_ready() {
            return Err("port needs reset");
        }
        self.list.clear(SCRATCH..SCRATCH + 512);
        self.list.clear(RECEIVE + fis::D2H..RECEIVE + fis::D2H + 20);
        if bytes != 0 {
            self.region(0, 0, self.list.address(SCRATCH), bytes)
                .ok_or("invalid region")?;
        }
        let is_packet = packet.is_some();
        self.prepare(0, cmd, packet, usize::from(bytes != 0), false);
        self.write(IS, u32::MAX);
        self.write(CI, 1);
        if !poll(ADMIN_TIMEOUT, || {
            self.read(CI) & 1 == 0 || self.read(IS) & ERRORS != 0
        }) {
            self.stop();
            return Err("polled command timeout");
        }
        let status = self.status();
        let errors = self.read(IS) & ERRORS;
        if errors != 0 || status.failed() {
            if !self.stop() {
                return Err("command engine stuck");
            }
            if errors & !TFES == 0 && status.refused(is_packet) {
                self.start();
            }
            return Err(status.reason());
        }
        let mut data = [0; 512];
        let mut result = [0; 20];
        self.list.read(SCRATCH, &mut data);
        self.list.read(RECEIVE + fis::D2H, &mut result);
        Ok((data, result))
    }

    pub fn capacity(&self) -> Result<u64, &'static str> {
        // UNIT ATTENTION is expected after a reset or a medium change.
        for _ in 0..2 {
            if let Ok((page, _)) =
                self.admin(Command::packet(true), Some(scsi::read_capacity_10()), 8)
            {
                if let Some(cap) = scsi::capacity_10(&page).filter(|c| c.block_size == 2048) {
                    return Ok(cap.blocks * 4);
                }
            }
            if !self.is_ready() {
                reset_ports(core::slice::from_ref(self), 1 << self.number)
                    .pop()
                    .unwrap()?;
            }
        }
        Ok(0)
    }
}

/// Each stage has one deadline for the whole controller. A slow spindle
/// therefore cannot add a second spin-up delay to the next port.
pub(super) fn reset_ports(ports: &[Port], linked: u32) -> Vec<Result<Identify, &'static str>> {
    #[cfg(feature = "ktest")]
    super::test::RESETS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    let controls: Vec<_> = ports.iter().map(Port::assert_reset).collect();
    sched::sleep(Duration::from_millis(1));
    let mut results: Vec<_> = ports
        .iter()
        .zip(controls)
        .map(|(port, control)| {
            port.write(SCTL, control?);
            port.read(SCTL);
            Ok(())
        })
        .collect();
    sched::sleep(Duration::from_millis(10));

    // A link that firmware had established may take longer to reappear
    // after the controller reset. Empty ports get only the initial 10 ms.
    for (port, result) in ports.iter().zip(&mut results) {
        if result.is_ok() && linked & (1 << port.number) == 0 && port.read(SSTS) & DET == 0 {
            *result = Err("no device");
        }
    }
    let mut wait = |limit, error, ready: fn(&Port) -> bool| {
        let mut pending = 0u32;
        for (port, result) in ports.iter().zip(&results) {
            if result.is_ok() {
                pending |= 1 << port.number;
            }
        }
        poll(limit, || {
            for port in ports {
                let bit = 1 << port.number;
                if pending & bit != 0 && ready(port) {
                    pending &= !bit;
                }
            }
            pending == 0
        });
        for (port, result) in ports.iter().zip(&mut results) {
            if pending & (1 << port.number) != 0 {
                *result = Err(error);
            }
        }
    };
    wait(Duration::from_millis(190), "no device", |port| {
        port.read(SSTS) & DET != 0
    });
    wait(Duration::from_secs(1), "no link", |port| {
        if port.read(SSTS) & DET != LINK_UP {
            return false;
        }
        port.write(SERR, u32::MAX);
        true
    });
    wait(
        Duration::from_secs(31),
        "device busy after COMRESET",
        |port| port.read(TFD) & (BSY | DRQ) == 0,
    );
    ports
        .iter()
        .zip(results)
        .map(|(port, result)| result.and_then(|()| port.identify()))
        .collect()
}
