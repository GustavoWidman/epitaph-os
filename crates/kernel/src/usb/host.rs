//! One interrupter per host. The interrupt handler consumes events and
//! leaves the next step (including halt recovery) to the submitting task.
use super::{delay, Error, Result};
use crate::{
    device::{self, poll, What},
    dma::Shared,
    log,
    mmio::Registers,
    pci::Function,
    sched::WaitQueue,
    sync::{IrqSpinLock, Mutex},
    time,
};
use ::usb::xhci::{
    self, completion, state, trb, Capability, Cursor, Layout, Memory, Pending, Producer, Trb,
};
use alloc::{boxed::Box, sync::Arc, vec, vec::Vec};
use core::{
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

const ENTRIES: usize = 256;

mod register {
    pub const CAPLENGTH: usize = 0;
    pub const HCSPARAMS1: usize = 4;
    pub const HCSPARAMS2: usize = 8;
    pub const HCCPARAMS1: usize = 16;
    pub const DBOFF: usize = 20;
    pub const RTSOFF: usize = 24;
    pub const AC64: u32 = 1;
    pub const CSZ: u32 = 1 << 2;
    pub const BIOS_OWNED: u32 = 1 << 16;
    pub const OS_OWNED: u32 = 1 << 24;
    pub const LEGACY_CONTROL: usize = 4;
    pub const LEGACY_PRESERVE: u32 = 0xe000;
    pub const LEGACY_ACK: u32 = 0xe000_0000;

    pub const USBCMD: usize = 0;
    pub const USBSTS: usize = 4;
    pub const PAGESIZE: usize = 8;
    pub const CRCR: usize = 0x18;
    pub const DCBAAP: usize = 0x30;
    pub const CONFIG: usize = 0x38;
    pub const PORTSC: usize = 0x400;
    pub const PORT_STRIDE: usize = 16;
    pub const PORT_PRESERVE: u32 = 0x0e00_c200;
    pub const RUN: u32 = 1;
    pub const RESET: u32 = 2;
    pub const INTERRUPTS: u32 = 1 << 2;
    pub const SYSTEM_ERRORS: u32 = 1 << 3;
    pub const HALTED: u32 = 1;
    pub const HSE: u32 = 1 << 2;
    pub const INTERRUPT: u32 = 1 << 3;
    pub const NOT_READY: u32 = 1 << 11;
    pub const PAGE_4K: u32 = 1;

    pub const INTERRUPTER: usize = 32;
    pub const IMAN: usize = 0;
    pub const IMOD: usize = 4;
    pub const ERSTSZ: usize = 8;
    pub const ERSTBA: usize = 16;
    pub const ERDP: usize = 24;
    pub const PENDING: u32 = 1;
    pub const ENABLE: u32 = 2;
    pub const EVENT_HANDLER_BUSY: u64 = 8;
    pub const COMMAND_ABORT: u64 = 1 << 2;
    pub const COMMAND_RING_RUNNING: u32 = 1 << 3;
}
use register::*;
#[cfg(feature = "ktest")]
pub(super) mod simulated;

const SECOND: Duration = Duration::from_secs(1);
/// How long the devices of a controller get.
pub(super) struct Limits {
    /// For a command, before the driver aborts it.
    pub command: Duration,
    /// For a disk to spin up.
    pub ready: Duration,
}
/// A disk gets as long as on Linux.
const LIMITS: Limits = Limits {
    command: Duration::from_secs(3),
    ready: Duration::from_secs(100),
};
/// How long the command ring may take to stop.
const ABORT_TIMEOUT: Duration = Duration::from_secs(5);
/// How long an endpoint may take to start after its doorbell.
const START_LIMIT: Duration = Duration::from_millis(100);
/// Some controllers load their firmware in a reset.
const RESET_TIMEOUT: Duration = Duration::from_secs(10);

impl Memory for Shared {
    fn load(&self, at: usize) -> u32 {
        self.load(at)
    }
    fn store(&self, at: usize, value: u32) {
        self.store(at, value)
    }
}

pub struct Ring {
    pub memory: Shared,
    producer: Producer,
}
impl Ring {
    pub fn new(bulk: bool) -> Result<Self> {
        let entries = if bulk { xhci::BULK_ENTRIES } else { ENTRIES };
        let memory = Shared::new(entries * 16)?;
        let producer = Producer::new(memory.address(0), entries).ok_or("misaligned USB ring")?;
        Ok(Self { memory, producer })
    }
    pub fn dequeue(&self) -> u64 {
        self.producer.dequeue()
    }
}

struct Events {
    cursor: Cursor,
    active: Vec<Arc<Transfer>>,
    moderated: bool,
}
pub(super) enum Notify {
    Wait,
    Topology,
    Stream(Arc<super::stream::Signal>),
}

pub struct Transfer {
    slot: u8,
    ep: u8,
    pending: Pending,
    count: usize,
    notify: Notify,
    answer: IrqSpinLock<Option<Trb>>,
    short: IrqSpinLock<Option<usize>>,
    wake: WaitQueue,
}
impl Transfer {
    fn notify(&self) {
        match &self.notify {
            Notify::Stream(signal) => signal.notify(),
            Notify::Wait => {
                self.wake.wake_all();
            }
            Notify::Topology => {}
        }
    }
    pub fn answer(&self) -> Option<Trb> {
        *self.answer.lock()
    }
    pub fn residue(&self, event: Trb) -> usize {
        self.short.lock().unwrap_or(event.residue())
    }
    pub fn remaining(&self, event: Trb, td: &[Trb]) -> usize {
        if self.ep == xhci::EP0 {
            self.residue(event)
        } else {
            self.pending.residual(event, td).unwrap_or(usize::MAX)
        }
    }
    fn accepts(&self, event: Trb) -> bool {
        if self.slot == 0 {
            // That the ring stopped is an event of the ring. It has the
            // address of the next command, which may be there already.
            if event.kind() != trb::COMMAND_COMPLETION
                || event.code() == completion::COMMAND_RING_STOPPED
            {
                return false;
            }
        } else if event.kind() != trb::TRANSFER_EVENT
            || event.control & xhci::EVENT_DATA != 0
            || event.slot() != self.slot
            || event.endpoint() != self.ep
        {
            return false;
        }
        let Some(index) = self.pending.index(event) else {
            return false;
        };
        if index + 1 != self.count {
            if event.code() == completion::SHORT_PACKET && self.ep == xhci::EP0 {
                // A short data stage still needs its status handshake.
                *self.short.lock() = Some(event.residue());
                return false;
            }
            if event.code() == completion::SUCCESS {
                return false;
            }
        }
        true
    }
}
pub struct Host {
    function: Function,
    op: Registers,
    bells: Registers,
    irq: Registers,
    pub layout: Layout,
    pub ports: u8,
    pub protocols: Vec<Capability>,
    pub slots: u8,
    pub contexts: Shared,
    _scratch: Vec<Shared>,
    _table: Shared,
    commands: Mutex<Ring>,
    /// Held while a device answers to address 0, as each does after a reset.
    pub(super) default_address: Mutex<()>,
    pub(super) limits: Limits,
    event_ring: Shared,
    events: IrqSpinLock<Events>,
    dead: AtomicBool,
    pub changed: AtomicBool,
}

fn write64(registers: &Registers, at: usize, val: u64) {
    registers.write(at, val as u32);
    registers.write(at + 4, (val >> 32) as u32);
}

/// In Intel's chipsets of 2012 to 2014, the ports belong to an EHCI
/// controller until the system gives them to this one.
fn take_ports(function: &Function) {
    const INTEL: u16 = 0x8086;
    const EHCI: u32 = 0x0c_0320;
    // Each is followed by the mask of the ports that can be given.
    const HIGH_SPEED_PORTS: u16 = 0xd0;
    const SUPER_SPEED_PORTS: u16 = 0xd8;
    // Probing BAR sizes again would interrupt devices already in use.
    let shared = |device: &Arc<device::Device>| match &device.what {
        What::Pci(other) => other.vendor == INTEL && other.class == EHCI,
        _ => false,
    };
    if function.vendor == INTEL && device::all().iter().any(shared) {
        for ports in [SUPER_SPEED_PORTS, HIGH_SPEED_PORTS] {
            function.write32(ports, function.read32(ports + 4));
        }
    }
}

/// Has the controller reach no memory.
pub fn halt(function: &Function) -> core::result::Result<(), &'static str> {
    let regs = function.registers(0, 0, function.regions[0].len as usize)?;
    let op = regs.window(regs.read::<u32>(CAPLENGTH) as usize & 252, PORTSC)?;
    op.write(USBCMD, 0u32);
    match poll(SECOND, || op.read::<u32>(USBSTS) & HALTED != 0) {
        true => Ok(()),
        false => Err("the controller does not halt"),
    }
}

impl Host {
    pub fn start(function: Function) -> Result<Arc<Self>> {
        function.enable();
        take_ports(&function);
        let regs = function.registers(0, 0, function.regions[0].len as usize)?;
        Self::run(function, regs, LIMITS)
    }

    fn run(function: Function, regs: Registers, limits: Limits) -> Result<Arc<Self>> {
        if regs.len() < 32 || function.vectors() == 0 {
            return Err(Error::Invalid("missing xHCI registers or vector"));
        }
        let hcs = regs.read::<u32>(HCSPARAMS1);
        let slots = hcs as u8;
        let ports = (hcs >> 24) as u8;
        if slots == 0 || ports == 0 {
            return Err(Error::Invalid("no xHCI slots or ports"));
        }
        let hcs2 = regs.read::<u32>(HCSPARAMS2);
        let hcc = regs.read::<u32>(HCCPARAMS1);
        if hcc & AC64 == 0 {
            return Err(Error::Invalid("xHCI requires 64-bit DMA"));
        }
        let protocols =
            xhci::capabilities((hcc >> 16) as usize * 4, regs.len(), |at| regs.read(at))
                .ok_or("invalid xHCI capabilities")?;
        let op = regs.window(
            regs.read::<u32>(CAPLENGTH) as usize & 252,
            PORTSC + PORT_STRIDE * usize::from(ports),
        )?;
        let bells = regs.window(
            regs.read::<u32>(DBOFF) as usize & !3,
            4 * (usize::from(slots) + 1),
        )?;
        let irq = regs.window(
            (regs.read::<u32>(RTSOFF) as usize & !31) + INTERRUPTER,
            INTERRUPTER,
        )?;
        device::found(&function, op.read::<u32>(USBCMD) & RUN != 0);
        for cap in &protocols {
            if let &Capability::Legacy(at) = cap {
                let ownership = regs.read::<u32>(at);
                regs.write(at, ownership | OS_OWNED);
                if !poll(SECOND, || regs.read::<u32>(at) & BIOS_OWNED == 0) {
                    // Some firmware never answers, and is done with it too.
                    log!(Warning, "Epitaph xHCI: the firmware did not hand it over");
                    regs.write(at, (ownership & !BIOS_OWNED) | OS_OWNED);
                }
                // Disable legacy SMIs and acknowledge outstanding sources.
                regs.write(
                    at + LEGACY_CONTROL,
                    (regs.read::<u32>(at + LEGACY_CONTROL) & LEGACY_PRESERVE) | LEGACY_ACK,
                );
            }
        }
        if !poll(SECOND, || op.read::<u32>(USBSTS) & NOT_READY == 0) {
            return Err(Error::Invalid("xHCI not ready"));
        }
        op.write(USBCMD, 0u32);
        if !poll(SECOND, || op.read::<u32>(USBSTS) & HALTED != 0) {
            return Err(Error::Invalid("xHCI failed to halt"));
        }
        op.write(USBCMD, RESET);
        // Some Intel controllers hang if read immediately after reset.
        crate::sched::sleep(Duration::from_millis(1));
        if !poll(RESET_TIMEOUT, || {
            op.read::<u32>(USBCMD) & RESET == 0 && op.read::<u32>(USBSTS) & NOT_READY == 0
        }) {
            return Err(Error::Invalid("xHCI failed to reset"));
        }
        if op.read::<u32>(PAGESIZE) & PAGE_4K == 0 {
            return Err(Error::Invalid("no 4 KiB xHCI page size"));
        }
        let contexts = Shared::new(2048)?;
        let mut scratch = Vec::new();
        let pages = (((hcs2 >> 27) & 31) | ((hcs2 >> 16) & 0x3e0)) as usize;
        if pages > 0 {
            let array = Shared::new(pages * 8)?;
            for index in 0..pages {
                let page = Shared::new(4096)?;
                array.store(index * 8, page.address(0));
                scratch.push(page);
            }
            contexts.store(0, array.address(0));
            scratch.push(array);
        }
        let commands = Ring::new(false)?;
        let event_ring = Shared::new(16 * ENTRIES)?;
        let table = Shared::new(16)?;
        table.store(0, event_ring.address(0));
        table.store(8, ENTRIES as u32);
        let host = Arc::new(Self {
            function,
            op,
            bells,
            irq,
            slots,
            ports,
            protocols,
            layout: Layout(hcc & CSZ != 0),
            contexts,
            _scratch: scratch,
            _table: table,
            commands: Mutex::new(commands),
            default_address: Mutex::new(()),
            limits,
            event_ring,
            events: IrqSpinLock::new(Events {
                cursor: Cursor::new(ENTRIES).unwrap(),
                active: Vec::new(),
                moderated: false,
            }),
            dead: AtomicBool::new(false),
            changed: AtomicBool::new(true),
        });
        let handler = host.clone();
        host.function
            .interrupt(vec![(0, Box::new(move || handler.interrupt()))])?;
        host.op.write(CONFIG, u32::from(slots));
        write64(&host.op, DCBAAP, host.contexts.address(0));
        write64(&host.op, CRCR, host.commands.lock().dequeue());
        host.irq.write(ERSTSZ, 1u32);
        write64(&host.irq, ERDP, host.event_ring.address(0));
        write64(&host.irq, ERSTBA, host._table.address(0));
        host.irq.write(IMOD, 0u32);
        host.irq.write(IMAN, ENABLE);
        host.op.write(USBCMD, RUN | INTERRUPTS | SYSTEM_ERRORS);
        if !poll(SECOND, || host.op.read::<u32>(USBSTS) & HALTED == 0) {
            host.stop();
            return Err(Error::Invalid("xHCI failed to run"));
        }
        Ok(host)
    }

    pub fn port(&self, port: u8) -> u32 {
        self.op.read(PORTSC + PORT_STRIDE * usize::from(port - 1))
    }
    pub fn update(&self, port: u8, bits: u32) {
        // Preserve power, indicators and wake enables. PED clears on one.
        self.op.write(
            PORTSC + PORT_STRIDE * usize::from(port - 1),
            (self.port(port) & PORT_PRESERVE) | bits,
        );
    }
    pub fn dead(&self) -> bool {
        self.dead.load(Ordering::Acquire)
    }
    pub(super) fn stop(&self) {
        self.op.write(USBCMD, 0u32);
        self.function.disable_bus_master();
        // This path also runs in interrupt context. Quiesce DMA before
        // waking the owners of the transfer buffers, without sleeping.
        self.dead.store(true, Ordering::Release);
        self.cancel(None);
        super::changed();
    }
    pub fn cancel(&self, slot: Option<u8>) {
        self.events.lock().active.retain(|transfer| {
            if slot.is_some_and(|s| transfer.slot != s) {
                return true;
            }
            *transfer.answer.lock() = Some(Trb::default());
            transfer.notify();
            false
        });
    }
    /// Ends the waits for transfers of `slot`, which the controller may still
    /// be at.
    pub(super) fn end_waits(&self, slot: u8) {
        self.events.lock().active.retain(|transfer| {
            if transfer.slot != slot || !matches!(transfer.notify, Notify::Wait) {
                return true;
            }
            *transfer.answer.lock() = Some(Trb::default());
            transfer.notify();
            false
        });
    }
    fn interrupt(&self) {
        if self.dead() {
            return;
        }
        if self.op.read::<u32>(USBSTS) & (HSE | HALTED) != 0 {
            self.stop();
            return;
        }
        let mut events = self.events.lock();
        self.op.write(USBSTS, INTERRUPT);
        self.irq.write(IMAN, ENABLE | PENDING);
        let mut changed = false;
        let mut streaming = 0;
        for _ in 0..ENTRIES {
            let Some(event) = events.cursor.event(&self.event_ring) else {
                break;
            };
            if event.kind() == trb::PORT_CHANGE {
                self.changed.store(true, Ordering::Release);
                changed = true;
                continue;
            }
            if let Some(index) = events
                .active
                .iter()
                .position(|transfer| transfer.accepts(event))
            {
                let transfer = events.active.swap_remove(index);
                *transfer.answer.lock() = Some(event);
                transfer.notify();
                changed |= matches!(transfer.notify, Notify::Topology);
                streaming += usize::from(matches!(transfer.notify, Notify::Stream(_)));
            }
        }
        // IMOD counts 250 ns intervals. Bound a burst to one interrupt
        // per 16 us, restoring immediate delivery for isolated requests.
        let moderate = streaming >= 4;
        if moderate != events.moderated {
            self.irq.write(IMOD, if moderate { 64u32 } else { 0 });
            events.moderated = moderate;
        }
        write64(
            &self.irq,
            ERDP,
            self.event_ring.address(events.cursor.offset()) | EVENT_HANDLER_BUSY,
        );
        drop(events);
        if changed {
            super::changed();
        }
    }
    pub(super) fn submit(
        &self,
        ring: &mut Ring,
        slot: u8,
        ep: u8,
        td: &[Trb],
        notify: Notify,
    ) -> Result<Arc<Transfer>> {
        let mut events = self.events.lock();
        if self.dead() {
            return Err(Error::Invalid("xHCI stopped"));
        }
        let pending = ring
            .producer
            .submit(&ring.memory, td)
            .ok_or("USB transfer too large")?;
        let transfer = Arc::new(Transfer {
            slot,
            ep,
            pending,
            count: td.len(),
            notify,
            answer: IrqSpinLock::new(None),
            short: IrqSpinLock::new(None),
            wake: WaitQueue::new(),
        });
        events.active.push(transfer.clone());
        if !matches!(transfer.notify, Notify::Stream(_)) {
            self.ring(slot, ep);
        }
        Ok(transfer)
    }
    pub(super) fn ring(&self, slot: u8, ep: u8) {
        self.bells.write(usize::from(slot) * 4, u32::from(ep));
    }
    pub fn wait(&self, transfer: &Transfer, timeout: Duration) -> Option<Trb> {
        if let Some(event) = transfer
            .wake
            .wait_until_deadline(Some(time::now() + timeout), || transfer.answer())
        {
            return Some(event);
        }
        // A lost message need not cost the endpoint.
        self.interrupt();
        transfer.answer()
    }
    pub fn command(&self, trb: Trb) -> Result<u8> {
        let mut ring = self.commands.lock();
        let transfer = self.submit(&mut ring, 0, 0, &[trb], Notify::Wait)?;
        let event = match self.wait(&transfer, self.limits.command) {
            Some(event) => event,
            None => self.abort(&ring, &transfer)?,
        };
        if event.code() != completion::SUCCESS {
            return Err(Error::Command(event.code()));
        }
        Ok(event.slot())
    }
    /// Ends the command that runs, such as an Address Device whose device
    /// never answers, and gives how it ended. The other devices go on. A
    /// controller that does not even stop its command ring is given up.
    fn abort(&self, ring: &Ring, transfer: &Arc<Transfer>) -> Result<Trb> {
        // A ring that stops between the two halves of the write takes the
        // address, so it has to be where the next command goes.
        write64(&self.op, CRCR, ring.dequeue() | COMMAND_ABORT);
        let is_running = || self.op.read::<u32>(CRCR) & COMMAND_RING_RUNNING != 0;
        if !poll(ABORT_TIMEOUT, || !is_running()) {
            self.stop();
            return Err(Error::Invalid("xHCI command timed out"));
        }
        if let Some(event) = self.wait(transfer, SECOND) {
            return Ok(event);
        }
        // The ring stopped before the command, and goes on there.
        self.events
            .lock()
            .active
            .retain(|other| !Arc::ptr_eq(other, transfer));
        transfer.pending.cancel(&ring.memory);
        Err(Error::Command(completion::COMMAND_ABORTED))
    }
    pub fn disable(&self, slot: u8) {
        if self
            .command(Trb::command(trb::DISABLE_SLOT, slot, 0, 0))
            .is_err()
        {
            self.stop();
        }
        self.cancel(Some(slot));
        self.contexts.store(usize::from(slot) * 8, 0u64);
    }
    pub fn recover(
        &self,
        slot: u8,
        ep: u8,
        timeout: bool,
        dequeue: u64,
        output: &Shared,
    ) -> Result<()> {
        // The caller gives back the memory of the transfer. An endpoint that
        // did not take the command could still go through it.
        let command = |kind, pointer| {
            let result = self.command(Trb::command(kind, slot, ep, pointer));
            if let Err(Error::Command(completion::COMMAND_ABORTED)) = result {
                self.stop();
            }
            result
        };
        let mut is_halted = !timeout;
        let start = time::now();
        while !is_halted {
            let Err(error) = command(trb::STOP_ENDPOINT, 0) else {
                break;
            };
            // The command can come before the endpoint starts, which some
            // controllers take a few ms for, or after a late transfer error
            // halts it. Its output context settles the race.
            let is_early = time::now().saturating_duration_since(start) < START_LIMIT;
            match (&error, self.layout.state(output, ep)) {
                (Error::Command(completion::CONTEXT_STATE_ERROR), state::HALTED) => {
                    is_halted = true;
                }
                (
                    Error::Command(completion::CONTEXT_STATE_ERROR),
                    state::STOPPED | state::RUNNING,
                ) if is_early => delay(1),
                // It never started.
                (Error::Command(completion::CONTEXT_STATE_ERROR), state::STOPPED) => break,
                _ => {
                    self.stop();
                    return Err(error);
                }
            }
        }
        if is_halted {
            command(trb::RESET_ENDPOINT, 0)?;
        }
        self.events
            .lock()
            .active
            .retain(|transfer| transfer.slot != slot || transfer.ep != ep);
        command(trb::SET_DEQUEUE, dequeue)?;
        Ok(())
    }
}
