//! One interrupt per AHCI controller. A port runs a set of queued ATA
//! requests or one ordinary command. The interrupt reaps the whole set
//! that finished and rings the port once for the next batch.
#![forbid(unsafe_code)]

mod ioctl;
mod port;
mod recovery;
mod register;
#[cfg(feature = "ktest")]
pub(crate) mod test;

use super::{
    watchdog, Backend, Disk, Driver, Features, Kind, Limits, Media, Op, Request, SECTOR_SIZE,
};
use crate::{
    device::{self, poll, Device, What},
    log,
    mmio::Registers,
    pci::Function,
    sched::{self, WaitQueue},
    sync::Mutex,
};
use alloc::{boxed::Box, collections::VecDeque, format, sync::Arc, vec, vec::Vec};
use ata::{capability, command, fis::Command, Identify};
use core::{
    sync::atomic::{AtomicU32, Ordering},
    time::Duration,
};
use port::{Port, ADMIN_TIMEOUT};
use register::*;

pub const CLASS: u32 = 0x010601;
static PORTS: AtomicU32 = AtomicU32::new(1);

struct Controller {
    function: Function,
    regs: Registers,
    ports: Vec<Port>,
    /// Serializes recovery, pass-through and shutdown. Never taken by IRQ.
    admin: Mutex<()>,
    work: WaitQueue,
}

struct Drive {
    hba: Arc<Controller>,
    index: usize,
    medium: Option<Media>,
}

struct Io {
    request: Request,
    stamp: u32,
    retries: u8,
    /// If a drive has no usable error log, isolate the failed batch.
    single: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Live,
    Draining,
    Fault(u32),
    Frozen,
    Offline,
    Dead,
}

struct Queue {
    state: State,
    active: ata::Active,
    slots: Vec<Option<Io>>,
    waiting: VecDeque<Io>,
    /// Commands held back by the timeout tests.
    lost: u32,
}

impl Queue {
    fn new(slots: u8) -> Self {
        Self {
            state: State::Frozen,
            active: ata::Active::default(),
            slots: (0..slots).map(|_| None).collect(),
            waiting: VecDeque::new(),
            lost: 0,
        }
    }
}

fn claim_firmware(regs: &Registers) -> Result<(), &'static str> {
    if regs.read::<u32>(CAP2) & BIOS_HANDOFF != 0 {
        regs.write(BOHC, regs.read::<u32>(BOHC) | OS_OWNED);
        let released = || regs.read::<u32>(BOHC) & (BIOS_OWNED | BIOS_BUSY) == 0;
        if !poll(Duration::from_millis(25), released) && !poll(Duration::from_secs(2), released) {
            return Err("firmware still owns AHCI");
        }
    }
    Ok(())
}

fn reset(regs: &Registers) -> bool {
    regs.write(GHC, AE);
    // Some controllers lose the registers programmed by firmware on HR.
    let cap = regs.read::<u32>(CAP);
    let ports = capability::ports(cap, regs.read(PI));
    regs.write(GHC, AE | HR);
    let done = poll(Duration::from_secs(1), || regs.read::<u32>(GHC) & HR == 0);
    regs.write(GHC, AE);
    if done {
        regs.write(CAP, cap);
        regs.write(PI, ports);
        regs.read::<u32>(PI);
    }
    done
}

/// Has the controller reach no memory: a reset stops every port.
pub fn stop(function: &Function, how: super::Shutdown) -> Result<(), &'static str> {
    if how != super::Shutdown::NextKernel {
        return Ok(());
    }
    match reset(&function.registers(ABAR, 0, PORT_BASE)?) {
        true => Ok(()),
        false => Err("HBA reset timed out"),
    }
}

pub fn probe(device: &Arc<Device>, function: Function) -> Result<(), &'static str> {
    function.enable();
    let hba = match Controller::take_over(function.clone()) {
        Ok(hba) => Arc::new(hba),
        Err(why) => {
            function.disable_bus_master();
            return Err(why);
        }
    };
    if hba.ports.iter().all(|port| port.disk.get().is_none()) {
        function.disable_bus_master();
        return Ok(());
    }
    // Keep the DMA pages alive until bus mastering is off, even when
    // installing the interrupt handler fails.
    if let Err(why) = Controller::listen(&hba) {
        function.disable_bus_master();
        return Err(why);
    }
    Controller::publish(&hba, device);
    Ok(())
}

impl Controller {
    fn take_over(function: Function) -> Result<Self, &'static str> {
        let length = function.regions[usize::from(ABAR)]
            .len
            .min((PORT_BASE + 32 * PORT_SIZE) as u64) as usize;
        if length < PORT_BASE + PORT_SIZE {
            return Err("short AHCI register BAR");
        }
        let regs = function.registers(ABAR, 0, length)?;
        claim_firmware(&regs)?;
        device::found(&function, regs.read::<u32>(GHC) & INTERRUPT_ENABLE != 0);
        regs.write(GHC, AE);
        let cap = regs.read::<u32>(CAP);
        if cap & capability::S64A == 0 {
            return Err("32-bit AHCI cannot address unrestricted DMA pages");
        }
        if function.vectors() == 0 {
            return Err("no MSI interrupt");
        }
        let slots = capability::slots(cap);
        let mask = capability::ports(cap, regs.read(PI));
        let mut ports = Vec::new();
        let mut linked = 0;
        for number in 0..32 {
            if mask & (1 << number) != 0 {
                let window = regs.window(PORT_BASE + number as usize * PORT_SIZE, PORT_SIZE)?;
                if window.read::<u32>(SSTS) & DET == LINK_UP {
                    linked |= 1 << number;
                }
                ports.push(Port::new(number, window, slots)?);
            }
        }
        if !reset(&regs) {
            return Err("HBA reset timed out");
        }
        let mut hba = Self {
            function,
            regs,
            ports,
            admin: Mutex::new(()),
            work: WaitQueue::new(),
        };
        hba.discover(cap, linked);
        Ok(hba)
    }

    fn discover(&mut self, cap: u32, linked: u32) {
        let found = port::reset_ports(&self.ports, linked);
        for (port, result) in self.ports.iter_mut().zip(found) {
            match result {
                Ok(id) => port.configure(id, cap),
                Err(why) => {
                    if why != "no device" {
                        log!(Warning, "Epitaph ahci port {}: {why}", port.number);
                    }
                    port.stop();
                }
            }
        }
    }

    fn listen(hba: &Arc<Self>) -> Result<(), &'static str> {
        let target = hba.clone();
        let handler: crate::irq::Handler = Box::new(move || target.interrupt());
        hba.function.interrupt(vec![(0, handler)])?;
        let worker = hba.clone();
        sched::spawn("ahci", move || worker.recover()).map_err(|_| "no AHCI recovery thread")?;
        watchdog::watch(hba.clone());
        hba.regs.write(IRQ, u32::MAX);
        hba.regs.write(GHC, ENABLE);
        Ok(())
    }

    fn publish(hba: &Arc<Self>, device: &Arc<Device>) {
        for (index, port) in hba.ports.iter().enumerate() {
            let n = PORTS.fetch_add(1, Ordering::Relaxed);
            let on = device::add(Some(device), format!("ata{n}"), What::AtaPort);
            // path_id locates the controller-relative port through its
            // class entry, whose name uses the system-wide ATA number.
            device::add(
                Some(&on),
                on.name.clone(),
                What::AtaPortClass(port.number + 1),
            );
            let host = super::next_host();
            let on = device::add(Some(&on), format!("host{host}"), What::ScsiHost);
            let Some(id) = port.disk.get() else { continue };
            let on = device::add(Some(&on), format!("target{host}:0:0"), What::ScsiTarget);
            let identity = scsi::identity(&id.inquiry());
            let unit = if id.packet {
                What::Optical(identity)
            } else {
                What::ScsiUnit(identity)
            };
            let on = device::add(Some(&on), format!("{host}:0:0:0"), unit);
            on.bind(if id.packet { "sr" } else { "sd" });
            let disk = match Self::disk(hba, index, id) {
                Ok(disk) => disk,
                Err(why) => {
                    log!(Error, "Epitaph ahci port {}: {why}", port.number);
                    continue;
                }
            };
            port.clear_events();
            port.queue.lock().state = State::Live;
            port.write(IE, EVENTS);
            super::add_disk(
                &on,
                if id.packet { Kind::Optical } else { Kind::Scsi },
                disk,
            );
            #[cfg(feature = "ktest")]
            test::PORTS.lock().push((hba.clone(), index));
        }
    }

    fn disk(hba: &Arc<Self>, index: usize, id: &Identify) -> Result<Disk, &'static str> {
        let ratio = u64::from(id.logical) / SECTOR_SIZE;
        let sectors = if id.packet {
            hba.ports[index].capacity()?
        } else {
            id.sectors * ratio
        };
        let medium = id.packet.then(|| {
            let media = Media::empty();
            media.replace(sectors, id.logical, true);
            media
        });
        let driver = Drive {
            hba: hba.clone(),
            index,
            medium,
        };
        Ok(Disk {
            name: Default::default(),
            sectors,
            sector_size: id.logical,
            physical_sector_size: id.physical,
            features: Features {
                read_only: id.packet,
                flush: id.cache,
                fua: id.cache && id.fua,
                discard: id.trim != 0,
                rotational: id.rotation != Some(1),
                write_zeroes: false,
            },
            limits: Limits {
                max_segments: port::SEGMENTS,
                max_segment_bytes: ata::MAX_REGION,
                max_sectors: if id.lba48 || id.packet { 2048 } else { 256 },
                whole_pages: false,
                max_discard_sectors: if id.trim != 0 {
                    ata::MAX_TRIM * ratio
                } else {
                    0
                },
                max_write_zeroes_sectors: 0,
                discard_granularity: id.physical,
            },
            driver: Backend::Hardware(Arc::new(driver)),
            stats: Default::default(),
            sequence: 0,
            index: None,
            origin: None,
            users: Default::default(),
            ahead: Default::default(),
            wwid: id.wwn.map(|n| format!("naa.{n:016x}")),
            namespace: None,
        })
    }
}

impl Port {
    fn issue(&self, queue: &mut Queue, finished: &mut Vec<(Io, bool)>) {
        let mut mask = 0;
        while queue.state == State::Live {
            let Some(next) = queue.waiting.front() else {
                break;
            };
            let data = !next.single && matches!(next.request.op, Op::Read | Op::Write);
            let mut active = queue.active;
            let Some(slot) = active.reserve(self.depth, data) else {
                break;
            };
            let mut io = queue.waiting.pop_front().unwrap();
            if self
                .request(slot as usize, &io.request, active.queued())
                .is_none()
            {
                finished.push((io, false));
                continue;
            }
            queue.active = active;
            io.stamp = watchdog::stamp();
            queue.slots[slot as usize] = Some(io);
            mask |= 1 << slot;
        }
        if mask != 0 {
            if watchdog::loses_command() {
                queue.lost |= mask;
            } else {
                if queue.active.queued() {
                    self.write(SACT, mask);
                }
                self.write(CI, mask);
            }
            watchdog::sent();
        }
    }
}

fn complete(finished: Vec<(Io, bool)>) {
    for (io, ok) in finished {
        io.request.done.complete(ok);
    }
}

impl Controller {
    fn interrupt(&self) {
        let pending = self.regs.read::<u32>(IRQ);
        for port in &self.ports {
            if pending & (1 << port.number) != 0 {
                self.reap(port);
            }
        }
        self.regs.write(IRQ, pending);
    }

    fn reap(&self, port: &Port) {
        // A single completion needs no allocation in the interrupt.
        let first;
        let mut finished = Vec::new();
        {
            let mut queue = port.queue.lock();
            if !matches!(queue.state, State::Live | State::Draining | State::Offline) {
                return;
            }
            let flags = port.take_events();
            if flags & ERRORS != 0 {
                port.write(IE, 0);
                queue.state = State::Fault(flags);
                drop(queue);
                self.work.wake_all();
                return;
            }
            if queue.active.mask() == 0 {
                return;
            }
            // PxCI clears when a queued command is accepted. Only PxSACT
            // says which queued transfers still own their pages.
            let remaining = port.read(if queue.active.queued() { SACT } else { CI }) | queue.lost;
            let mut done = queue.active.reap(remaining);
            if done == 0 {
                return;
            }
            first = queue.slots[done.trailing_zeros() as usize].take().unwrap();
            done &= done - 1;
            finished.reserve_exact(done.count_ones() as usize);
            while done != 0 {
                let i = done.trailing_zeros() as usize;
                done &= done - 1;
                finished.push((queue.slots[i].take().unwrap(), true));
            }
            port.issue(&mut queue, &mut finished);
        }
        first.request.done.complete(true);
        complete(finished);
    }
}

impl Drive {
    fn port(&self) -> &Port {
        &self.hba.ports[self.index]
    }
}

impl Driver for Drive {
    fn submit(&self, requests: Vec<Request>) {
        let port = self.port();
        let mut finished = Vec::new();
        let mut queue = port.queue.lock();
        if matches!(queue.state, State::Dead | State::Offline) {
            drop(queue);
            for request in requests {
                request.done.complete(false);
            }
            return;
        }
        queue.waiting.extend(requests.into_iter().map(|request| Io {
            request,
            stamp: 0,
            retries: 0,
            single: false,
        }));
        port.issue(&mut queue, &mut finished);
        drop(queue);
        complete(finished);
    }

    fn shut_down(&self, how: super::Shutdown) {
        if how == super::Shutdown::PowerOff
            && self.medium.is_none()
            && self
                .exclusive(|port| {
                    port.admin(Command::new(command::STANDBY_IMMEDIATE), None, 0)
                        .map(|_| ())
                })
                .is_err()
        {
            log!(
                Warning,
                "Epitaph ahci port {}: standby failed",
                self.port().number
            );
        }
    }

    /// The controller's disks go to standby one after the other.
    fn shutdown_limit(&self, how: super::Shutdown) -> Duration {
        let disks = self
            .hba
            .ports
            .iter()
            .filter(|port| port.disk.get().is_some());
        match how {
            super::Shutdown::PowerOff => ADMIN_TIMEOUT * disks.count() as u32,
            _ => Duration::ZERO,
        }
    }

    fn refresh(&self, device: &super::BlockDevice) {
        self.refresh_medium(device);
    }
    fn media(&self) -> Option<&Media> {
        self.medium.as_ref()
    }
    fn alignment(&self) -> u32 {
        self.port().disk.get().unwrap().alignment
    }
    fn ioctl(&self, device: &super::BlockDevice, cmd: u32, arg: u64) -> Result<u64, abi::Errno> {
        self.control(device, cmd, arg)
    }
}
