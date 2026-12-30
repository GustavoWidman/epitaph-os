//! An xHCI controller and its devices played by a thread, for tests of what
//! no emulated machine does. Its registers and its configuration space are
//! plain memory that the thread looks at over and over. It serves the rings
//! without waiting for a doorbell.
use super::{super::topology::Bus, *};
use crate::{
    dma, sched,
    test::{check, Test, TestResult},
    time::skip::{self, Skips},
};
use ::usb::{
    class,
    descriptor::kind,
    endpoint, port, request, speed,
    xhci::{CHAIN, EP0, LENGTH_MASK},
    Setup,
};
use alloc::{collections::VecDeque, vec};

pub(crate) const TESTS: &[Test] = &[
    ("keyboard", keyboard),
    ("hid_without_input", hid_without_input),
    ("silent_device", silent_device),
    ("gone_in_setup", gone_in_setup),
    ("loose_plug", loose_plug),
    ("refused_thread", refused_thread),
    ("order_of_setups", order_of_setups),
    ("numbers_by_port", numbers_by_port),
    ("stop_before_start", stop_before_start),
    ("dropped_report", dropped_report),
    ("stuck_disk", stuck_disk),
    ("unready_slot", unready_slot),
    ("busy_stream", super::super::stream::busy),
];

const OPERATIONAL: usize = 0x40;
const PROTOCOL: usize = 0x600;
const DOORBELLS: usize = 0x800;
const RUNTIME: usize = 0x1000;
const WINDOW: usize = 0x2000;
const SLOTS: usize = 8;
const PORTS: usize = 2;
const PORT_CHANGES: u32 = 0xfe_0000;
const CONNECT_CHANGE: u32 = 1 << 17;
/// The bytes of a context, as the controller has short ones.
const CONTEXT: u64 = 32;

/// Whether there is no memory for the thread of another device.
pub(in super::super) static NO_THREADS: AtomicBool = AtomicBool::new(false);

/// Where the controller reads next in a ring that a driver fills.
#[derive(Clone, Copy)]
struct Reader {
    at: u64,
    cycle: bool,
}
impl Reader {
    fn new(dequeue: u64) -> Self {
        Self {
            at: dequeue & !15,
            cycle: dequeue & 1 != 0,
        }
    }
    /// The next TRB and its address, past any link.
    fn next(&mut self) -> Option<(u64, Trb)> {
        loop {
            let at = self.at;
            let control = dma::device_load::<u32>(at + 12);
            if control & 1 != u32::from(self.cycle) {
                return None;
            }
            let trb = Trb {
                pointer: dma::device_load(at),
                status: dma::device_load(at + 8),
                control,
            };
            if trb.kind() == trb::LINK {
                self.at = trb.pointer;
                self.cycle ^= control & 2 != 0;
                continue;
            }
            self.at += 16;
            return Some((at, trb));
        }
    }
}

struct Endpoint {
    ring: Reader,
    /// Its context, which the driver reads.
    context: u64,
    /// It was stopped, and rests until the driver says where to go on.
    rests: bool,
}
impl Endpoint {
    fn state(&self) -> u32 {
        dma::device_load::<u32>(self.context) & 7
    }
    fn set_state(&self, state: u32) {
        dma::device_store(self.context, state);
    }
}

/// A slot's port and its endpoints by context index.
struct Slot {
    port: usize,
    endpoints: [Option<Endpoint>; xhci::CONTEXTS],
}

/// The units of a card reader, which hold zeros and cannot be written to.
#[derive(Default)]
struct Drive {
    units: u8,
    /// The one that becomes ready for ever.
    unready: Option<u8>,
    /// Whether it leaves reads without an answer.
    is_stuck: bool,
    reads: usize,
    /// Why the last command that failed did.
    sense: [u8; 3],
}
impl Drive {
    /// What it says to the command in `wrapper`: the data and the status.
    fn command(&mut self, wrapper: &[u8; 31]) -> Vec<Vec<u8>> {
        const TEST_UNIT_READY: u8 = 0;
        const REQUEST_SENSE: u8 = 3;
        const INQUIRY: u8 = 0x12;
        const READ_CAPACITY: u8 = 0x25;
        const READ: u8 = 0x28;
        const BECOMING_READY: [u8; 3] = [2, 4, 1];
        const NO_SUCH_COMMAND: [u8; 3] = [5, 0x20, 0];
        let size = u32::from_le_bytes(wrapper[8..12].try_into().unwrap()) as usize;
        let mut data = vec![0; size];
        let mut error = None;
        match wrapper[15] {
            TEST_UNIT_READY if self.unready == Some(wrapper[13]) => error = Some(BECOMING_READY),
            TEST_UNIT_READY => {}
            REQUEST_SENSE => {
                let [key, code, qualifier] = self.sense;
                (data[0], data[2], data[7]) = (0x70, key, 10);
                (data[12], data[13]) = (code, qualifier);
            }
            INQUIRY => (data[2], data[4]) = (5, 31),
            READ_CAPACITY => {
                data[..4].copy_from_slice(&2047u32.to_be_bytes());
                data[4..8].copy_from_slice(&512u32.to_be_bytes());
            }
            READ => {
                self.reads += 1;
                if self.is_stuck {
                    return Vec::new();
                }
            }
            _ => error = Some(NO_SUCH_COMMAND),
        }
        if let Some(sense) = error {
            self.sense = sense;
            data.clear();
        }
        let mut status = b"USBS".to_vec();
        status.extend(&wrapper[4..8]);
        status.extend(((size - data.len()) as u32).to_le_bytes());
        status.push(error.is_some().into());
        match size {
            0 => vec![status],
            _ => vec![data, status],
        }
    }
}

/// A device with one configuration.
#[derive(Default)]
struct Gadget {
    device: Vec<u8>,
    configuration: Vec<u8>,
    /// The description of its HID reports.
    format: Vec<u8>,
    drive: Option<Drive>,
    /// What its interrupt or bulk endpoint has to say.
    reports: VecDeque<Vec<u8>>,
    /// Where the driver had each of them put.
    buffers: Vec<u64>,
    /// Whether it never answers the controller that gives it an address.
    is_silent: bool,
    /// Whether it leaves control transfers without an answer.
    is_mute: bool,
    /// Until when it does.
    is_slow_until: Option<time::Instant>,
}
impl Gadget {
    /// A device whose one interface has the descriptors `function`.
    fn new(function: &[u8]) -> Self {
        let device = vec![
            18,
            kind::DEVICE,
            0,
            2,
            0,
            0,
            0,
            64,
            0x34,
            0x12,
            0x78,
            0x56,
            0,
            1,
            0,
            0,
            0,
            1,
        ];
        let size = 9 + function.len() as u8;
        let mut configuration = vec![9, kind::CONFIGURATION, size, 0, 1, 1, 0, 0x80, 50];
        configuration.extend(function);
        Self {
            device,
            configuration,
            ..Self::default()
        }
    }
    /// A HID device of the class `[subclass, protocol]` at high speed.
    fn hid(boot: [u8; 2], format: &[u8]) -> Self {
        let mut function = vec![9, kind::INTERFACE, 0, 0, 1, class::HID, boot[0], boot[1], 0];
        function.extend([9, kind::HID, 0x11, 1, 0, 1, kind::REPORT]);
        function.extend((format.len() as u16).to_le_bytes());
        function.extend([7, kind::ENDPOINT, endpoint::IN | 1]);
        function.extend([endpoint::INTERRUPT, 8, 0, 4]);
        Self {
            format: format.to_vec(),
            ..Self::new(&function)
        }
    }
    fn storage(drive: Drive) -> Self {
        let mut function = vec![9, kind::INTERFACE, 0, 0, 2, class::STORAGE];
        function.extend([class::SCSI, class::BULK_ONLY, 0]);
        for address in [1, endpoint::IN | 1] {
            function.extend([7, kind::ENDPOINT, address, endpoint::BULK, 0, 2, 0]);
        }
        Self {
            drive: Some(drive),
            ..Self::new(&function)
        }
    }
    /// The answer to a control transfer, or a stall.
    fn control(&mut self, setup: Setup) -> Option<Vec<u8>> {
        let [direction, request, _, number, ..] = setup.0;
        if direction & request::IN == 0 {
            return Some(Vec::new());
        }
        if request == request::GET_MAX_LUN {
            return self.drive.as_ref().map(|drive| vec![drive.units - 1]);
        }
        if request != request::GET_DESCRIPTOR {
            return None;
        }
        let bytes = match number {
            kind::DEVICE => &self.device,
            kind::CONFIGURATION => &self.configuration,
            kind::REPORT => &self.format,
            _ => return None,
        };
        Some(bytes[..bytes.len().min(setup.length())].to_vec())
    }
    /// Makes a transfer of the endpoint with the context `dci`, once there is
    /// one to make. Returns its last block, with the bytes left of that.
    fn transfer(&mut self, dci: u8, transfer: &[(u64, Trb)]) -> Option<(u64, Trb)> {
        let is_input = dci & 1 != 0;
        if !is_input {
            let (at, mut trb) = transfer[0];
            let wrapper = core::array::from_fn(|at| dma::device_load(trb.pointer + at as u64));
            self.reports.extend(self.drive.as_mut()?.command(&wrapper));
            trb.status = 0;
            return Some((at, trb));
        }
        let bytes = self.reports.pop_front()?;
        self.buffers.push(transfer[0].1.pointer);
        let mut rest = &bytes[..];
        for &(at, mut trb) in transfer {
            let room = trb.status & LENGTH_MASK;
            let (now, later) = rest.split_at(rest.len().min(room as usize));
            write(trb.pointer, now);
            rest = later;
            trb.status = room - now.len() as u32;
            if trb.status != 0 {
                return Some((at, trb));
            }
        }
        let &(at, mut trb) = transfer.last()?;
        trb.status = 0;
        Some((at, trb))
    }
}

struct Controller {
    registers: Registers,
    function: Function,
    commands: Option<Reader>,
    /// The kind of each command, and the port that it is for.
    log: Vec<(u8, usize)>,
    /// When a slot was last given back, and when a port was last reset.
    disabled: Option<time::Instant>,
    reset: Option<time::Instant>,
    /// The address of a command that does not end by itself, and its slot.
    stuck: Option<(u64, u8)>,
    /// How many events it has sent.
    events: usize,
    interrupt: bool,
    /// How many commands to stop an endpoint come before it has started.
    late_starts: usize,
    /// On the heap: they take 9 KiB, and the stack that a controller is made
    /// on can hold several copies of it.
    slots: Vec<Option<Slot>>,
    /// What each port's register said when the driver last wrote to it.
    ports: [u32; PORTS],
    gadgets: [Option<Gadget>; PORTS],
}
impl Controller {
    fn op(&self) -> Registers {
        self.registers
            .window(OPERATIONAL, PROTOCOL - OPERATIONAL)
            .unwrap()
    }
    fn plug(&mut self, port: usize, gadget: Gadget) {
        self.gadgets[port] = Some(gadget);
        self.ports[port] = port::CONNECTED | CONNECT_CHANGE | 1 << 9 | u32::from(speed::HIGH) << 10;
        self.op()
            .write(PORTSC + PORT_STRIDE * port, self.ports[port]);
    }
    fn unplug(&mut self, port: usize) {
        self.gadgets[port] = None;
        self.ports[port] = CONNECT_CHANGE | 1 << 9;
        self.op()
            .write(PORTSC + PORT_STRIDE * port, self.ports[port]);
    }
    fn port_changes(&mut self, port: usize) {
        let number = port as u64 + 1;
        let status = u32::from(completion::SUCCESS) << 24;
        self.event(Trb::new(trb::PORT_CHANGE, number << 24, status, 0));
    }
    /// How many commands of `kind` there were for `port`.
    fn count(&self, kind: u8, port: usize) -> usize {
        let is_one = |one: &&(u8, usize)| **one == (kind, port);
        self.log.iter().filter(is_one).count()
    }
    fn is_stuck(&self) -> bool {
        self.stuck.is_some()
    }

    /// Sees to everything that waits for the controller.
    fn step(&mut self) {
        let op = self.op();
        let command = op.read::<u32>(USBCMD);
        if command & RUN == 0 {
            if command & RESET != 0 {
                op.write(USBCMD, 0u32);
            }
            op.write(USBSTS, HALTED);
            return;
        }
        if op.read::<u32>(USBSTS) & HALTED != 0 {
            op.write(USBSTS, 0u32);
        }
        if !self.function.is_bus_master() {
            return;
        }
        for port in 0..PORTS {
            self.serve_port(&op, port);
        }
        self.serve_commands(&op);
        for slot in 1..=SLOTS {
            for dci in EP0..xhci::CONTEXTS as u8 {
                self.serve_endpoint(slot, dci);
            }
        }
    }

    fn serve_port(&mut self, op: &Registers, number: usize) {
        let at = PORTSC + PORT_STRIDE * number;
        let written = op.read::<u32>(at);
        let status = &mut self.ports[number];
        if written == *status {
            return;
        }
        *status &= !(written & PORT_CHANGES);
        if written & port::RESETTING != 0 && *status & port::CONNECTED != 0 {
            *status = *status & !PORT_CHANGES | port::ENABLED;
            self.reset = Some(time::now());
        }
        op.write(at, *status);
    }

    fn serve_commands(&mut self, op: &Registers) {
        let mut ring = self
            .commands
            .unwrap_or_else(|| Reader::new(op.read::<u32>(CRCR).into()));
        if self.commands.is_none() {
            ring.at |= u64::from(op.read::<u32>(CRCR + 4)) << 32;
        }
        if self.commands.is_some() && op.read::<u32>(CRCR) & COMMAND_ABORT as u32 != 0 {
            if let Some((at, slot)) = self.stuck.take() {
                self.command_ends(at, completion::COMMAND_ABORTED, slot.into());
            }
            self.command_ends(ring.at, completion::COMMAND_RING_STOPPED, 0);
            op.write(CRCR, 0u32);
        }
        while self.stuck.is_none() {
            let Some((at, trb)) = ring.next() else {
                break;
            };
            op.write(CRCR, COMMAND_RING_RUNNING);
            let port = match trb.kind() {
                trb::ADDRESS_DEVICE => root_port(trb),
                _ => {
                    let slot = self.slots[usize::from(trb.slot())].as_ref();
                    slot.map_or(0, |slot| slot.port)
                }
            };
            self.log.push((trb.kind(), port));
            if trb.kind() == trb::ADDRESS_DEVICE && self.is_silent(trb) {
                self.stuck = Some((at, trb.slot()));
            } else {
                let (code, slot) = self.command(op, trb);
                self.command_ends(at, code, slot);
            }
        }
        self.commands = Some(ring);
    }
    fn command_ends(&mut self, at: u64, code: u8, slot: usize) {
        self.event(Trb::new(
            trb::COMMAND_COMPLETION,
            at,
            u32::from(code) << 24,
            (slot as u32) << 24,
        ));
    }
    /// Whether the device that an Address Device is for never answers.
    fn is_silent(&self, address: Trb) -> bool {
        let gadget = &self.gadgets[root_port(address)];
        gadget.as_ref().is_some_and(|gadget| gadget.is_silent)
    }

    fn command(&mut self, op: &Registers, trb: Trb) -> (u8, usize) {
        const NO_SLOTS: u8 = 9;
        let contexts = |slot: usize| {
            let array =
                u64::from(op.read::<u32>(DCBAAP + 4)) << 32 | u64::from(op.read::<u32>(DCBAAP));
            dma::device_load::<u64>(array + slot as u64 * 8)
        };
        let number = usize::from(trb.slot());
        match trb.kind() {
            trb::ADDRESS_DEVICE if self.gadgets[root_port(trb)].is_none() => {
                return (completion::TRANSACTION_ERROR, number);
            }
            trb::ENABLE_SLOT => {
                return match (1..=SLOTS).find(|&slot| self.slots[slot].is_none()) {
                    Some(free) => {
                        self.slots[free] = Some(Slot {
                            port: 0,
                            endpoints: [const { None }; xhci::CONTEXTS],
                        });
                        (completion::SUCCESS, free)
                    }
                    None => (NO_SLOTS, 0),
                };
            }
            trb::DISABLE_SLOT => {
                self.slots[number] = None;
                self.disabled = Some(time::now());
            }
            trb::ADDRESS_DEVICE | trb::CONFIGURE_ENDPOINT => {
                let input = |index: u64, word: u64| {
                    dma::device_load::<u32>(trb.pointer + index * CONTEXT + word * 4)
                };
                let output = contexts(number);
                let Some(slot) = &mut self.slots[number] else {
                    return (completion::CONTEXT_STATE_ERROR, number);
                };
                if trb.kind() == trb::ADDRESS_DEVICE {
                    slot.port = root_port(trb);
                }
                let added = input(0, 1);
                for dci in (EP0..32).filter(|dci| added & 1 << dci != 0) {
                    let index = u64::from(dci) + 1;
                    let dequeue = u64::from(input(index, 3)) << 32 | u64::from(input(index, 2));
                    let endpoint = Endpoint {
                        ring: Reader::new(dequeue),
                        context: output + u64::from(dci) * CONTEXT,
                        rests: false,
                    };
                    endpoint.set_state(state::RUNNING);
                    slot.endpoints[usize::from(dci)] = Some(endpoint);
                }
            }
            trb::STOP_ENDPOINT | trb::RESET_ENDPOINT | trb::SET_DEQUEUE => {
                let dci = usize::from(trb.endpoint());
                let slot = self.slots[number].as_mut();
                let Some(endpoint) = slot.and_then(|slot| slot.endpoints[dci].as_mut()) else {
                    return (completion::CONTEXT_STATE_ERROR, number);
                };
                let needed = match trb.kind() {
                    trb::STOP_ENDPOINT => state::RUNNING,
                    trb::RESET_ENDPOINT => state::HALTED,
                    _ => state::STOPPED,
                };
                if trb.kind() == trb::STOP_ENDPOINT && self.late_starts > 0 {
                    self.late_starts -= 1;
                    endpoint.set_state(state::STOPPED);
                }
                if endpoint.state() != needed {
                    return (completion::CONTEXT_STATE_ERROR, number);
                }
                endpoint.set_state(state::STOPPED);
                endpoint.rests = trb.kind() != trb::SET_DEQUEUE;
                if !endpoint.rests {
                    endpoint.ring = Reader::new(trb.pointer);
                }
            }
            _ => {}
        }
        (completion::SUCCESS, number)
    }

    fn serve_endpoint(&mut self, number: usize, dci: u8) {
        if self.late_starts > 0 {
            return;
        }
        loop {
            let Some(slot) = &mut self.slots[number] else {
                return;
            };
            let Some(endpoint) = &mut slot.endpoints[usize::from(dci)] else {
                return;
            };
            let Some(gadget) = &mut self.gadgets[slot.port] else {
                return;
            };
            let is_slow = gadget.is_slow_until.is_some_and(|end| time::now() < end);
            if gadget.is_mute || is_slow {
                return;
            }
            let mut ring = endpoint.ring;
            let Some((mut at, mut trb)) = ring
                .next()
                .filter(|_| !endpoint.rests && endpoint.state() != state::HALTED)
            else {
                return;
            };
            endpoint.set_state(state::RUNNING);
            let code = if dci == EP0 {
                let setup = Setup(trb.pointer.to_le_bytes());
                let answer = gadget.control(setup);
                (at, trb) = ring.next().unwrap();
                if let Some(bytes) = answer {
                    if trb.kind() == trb::DATA {
                        // What the host sends is of no interest here.
                        write(trb.pointer, &bytes);
                        (at, trb) = ring.next().unwrap();
                    }
                    completion::SUCCESS
                } else {
                    completion::STALL
                }
            } else {
                let mut transfer = vec![(at, trb)];
                while transfer.last().unwrap().1.control & CHAIN != 0 {
                    transfer.push(ring.next().unwrap());
                }
                let Some(left) = gadget.transfer(dci, &transfer) else {
                    return;
                };
                (at, trb) = left;
                match trb.status {
                    0 => completion::SUCCESS,
                    _ => completion::SHORT_PACKET,
                }
            };
            if code == completion::STALL {
                endpoint.set_state(state::HALTED);
            }
            endpoint.ring = ring;
            self.event(Trb::new(
                trb::TRANSFER_EVENT,
                at,
                u32::from(code) << 24 | trb.status & LENGTH_MASK,
                (number as u32) << 24 | u32::from(dci) << 16,
            ));
        }
    }

    fn event(&mut self, trb: Trb) {
        let table = self.registers.window(RUNTIME + INTERRUPTER, 32).unwrap();
        let table =
            u64::from(table.read::<u32>(ERSTBA + 4)) << 32 | u64::from(table.read::<u32>(ERSTBA));
        let at = dma::device_load::<u64>(table) + (self.events % ENTRIES) as u64 * 16;
        let cycle = u32::from((self.events / ENTRIES).is_multiple_of(2));
        dma::device_store(at, trb.pointer);
        dma::device_store(at + 8, trb.status);
        dma::device_store(at + 12, trb.control | cycle);
        self.events += 1;
        self.interrupt = true;
    }
}

/// The port in the slot context of a command, counted from 0.
fn root_port(command: Trb) -> usize {
    (dma::device_load::<u32>(command.pointer + CONTEXT + 4) >> 16 & 255) as usize - 1
}

fn write(at: u64, bytes: &[u8]) {
    for (at, &byte) in (at..).zip(bytes) {
        dma::device_store(at, byte);
    }
}

/// How long the controller rests between two looks for something to do: longer
/// each time that it finds nothing.
const LEAST_REST: Duration = Duration::from_micros(100);
const MOST_REST: Duration = Duration::from_millis(2);

/// A controller that runs, and the bus that a driver makes of it.
struct Machine {
    controller: Arc<Mutex<Controller>>,
    bus: Bus,
    is_over: Arc<AtomicBool>,
    /// Nothing here waits for a device of the machine.
    _skips: Skips,
}
impl Machine {
    fn start(gadgets: [Option<Gadget>; PORTS]) -> Result<Self> {
        let page = |len| Shared::new(len).map(|memory| &*Box::leak(Box::new(memory)));
        let registers = Registers::simulated(page(WINDOW)?);
        for (at, value) in [
            (CAPLENGTH, OPERATIONAL as u32),
            (HCSPARAMS1, (PORTS as u32) << 24 | SLOTS as u32),
            (HCCPARAMS1, (PROTOCOL as u32 / 4) << 16 | AC64),
            (DBOFF, DOORBELLS as u32),
            (RTSOFF, RUNTIME as u32),
            (OPERATIONAL + PAGESIZE, PAGE_4K),
            (PROTOCOL, 2 << 24 | 2),
            (PROTOCOL + 4, u32::from_le_bytes(*b"USB ")),
            (PROTOCOL + 8, (PORTS as u32) << 8 | 1),
        ] {
            registers.write(at, value);
        }
        let function = Function::simulated(page(4096)?);
        let mut controller = Controller {
            registers: registers.clone(),
            function: function.clone(),
            commands: None,
            log: Vec::new(),
            disabled: None,
            reset: None,
            stuck: None,
            events: 0,
            interrupt: false,
            late_starts: 0,
            slots: (0..=SLOTS).map(|_| None).collect(),
            ports: [0; PORTS],
            gadgets: [const { None }; PORTS],
        };
        for (port, gadget) in gadgets.into_iter().enumerate() {
            if let Some(gadget) = gadget {
                controller.plug(port, gadget);
            }
        }
        let controller = Arc::new(Mutex::new(controller));
        let is_over = Arc::new(AtomicBool::new(false));
        let host = Arc::new(spin::Once::<Arc<Host>>::new());
        {
            let (controller, is_over, host) = (controller.clone(), is_over.clone(), host.clone());
            sched::spawn("simulated-xhci", move || {
                let mut rest = LEAST_REST;
                while !is_over.load(Ordering::Acquire) {
                    let interrupt = {
                        let mut controller = controller.lock();
                        controller.step();
                        core::mem::take(&mut controller.interrupt)
                    };
                    if let Some(host) = host.get().filter(|_| interrupt) {
                        host.interrupt();
                    }
                    rest = match interrupt {
                        true => LEAST_REST,
                        false => (2 * rest).min(MOST_REST),
                    };
                    sched::sleep(rest);
                }
            })
            .map_err(|_| "no thread for the controller")?;
        }
        let limits = Limits {
            command: SECOND,
            ready: SECOND,
        };
        let running = Host::run(function, registers, limits)?;
        host.call_once(|| running.clone());
        let on = device::add(None, "simulated-xhci", What::Platform { modalias: "" });
        Ok(Self {
            controller,
            bus: Bus::new(running, on, true),
            is_over,
            _skips: skip::idle_time(),
        })
    }

    /// Serves the bus until `done` holds.
    fn serve(&mut self, done: impl Fn(&Controller) -> bool) -> bool {
        poll(SECOND, || {
            self.bus.service();
            done(&self.controller.lock())
        })
    }
    /// Serves the bus until no device is being set up.
    fn settle(&mut self) -> TestResult {
        let is_done = poll(20 * SECOND, || {
            self.bus.service();
            self.bus.arrivals.is_empty() && !self.bus.host.changed.load(Ordering::Acquire)
        });
        check(is_done, "a setup without an end")
    }
    /// Serves the bus until it has a device.
    fn find_device(&mut self) -> TestResult {
        let is_there = poll(3 * SECOND, || {
            self.bus.service();
            !self.bus.devices.is_empty()
        });
        check(is_there, "no device")
    }
    fn plug(&self, port: usize, gadget: Gadget) {
        let mut controller = self.controller.lock();
        controller.plug(port, gadget);
        controller.port_changes(port);
        drop(controller);
        self.wait_for_event();
    }
    fn unplug(&self, port: usize) {
        let mut controller = self.controller.lock();
        controller.unplug(port);
        controller.port_changes(port);
        drop(controller);
        self.wait_for_event();
    }
    /// Waits until the driver knows that a port changed.
    fn wait_for_event(&self) {
        poll(SECOND, || self.bus.host.changed.load(Ordering::Acquire));
    }
    fn report(&self, port: usize, bytes: &[u8]) {
        let mut controller = self.controller.lock();
        let gadget = controller.gadgets[port].as_mut().unwrap();
        gadget.reports.push_back(bytes.to_vec());
    }
    /// Whether the reports of the device at `port` went to the driver.
    fn is_heard(port: usize) -> impl Fn(&Controller) -> bool {
        move |controller| {
            let gadget = controller.gadgets[port].as_ref();
            gadget.is_some_and(|gadget| gadget.reports.is_empty())
        }
    }
}
impl Drop for Machine {
    fn drop(&mut self) {
        poll(20 * SECOND, || self.bus.end_arrivals());
        while let Some(device) = self.bus.devices.pop() {
            Bus::remove(device);
        }
        for root in &self.bus.roots {
            root.remove();
        }
        device::remove(&self.bus.on);
        // The thread writes to the driver's memory until it ends.
        self.is_over.store(true, Ordering::Release);
        poll(SECOND, || Arc::strong_count(&self.is_over) == 1);
        self.bus.host.stop();
    }
}

/// Each report of a keyboard reaches the driver, which then waits for the
/// next one.
fn keyboard() -> TestResult {
    let gadget = Gadget::hid([1, 1], &[]);
    let mut machine = Machine::start([Some(gadget), None]).map_err(reason)?;
    machine.settle()?;
    check(machine.bus.devices.len() == 1, "no device")?;
    check(machine.bus.devices[0].hid.len() == 1, "no keyboard")?;
    for key in [4, 0, 5, 0] {
        machine.report(0, &[0, 0, key, 0, 0, 0, 0, 0]);
        check(machine.serve(Machine::is_heard(0)), "a report that stays")?;
    }
    // Memory for the next one could be missing, and the keyboard lost.
    let controller = machine.controller.lock();
    let buffers = &controller.gadgets[0].as_ref().unwrap().buffers;
    let is_same = buffers.windows(2).all(|pair| pair[0] == pair[1]);
    check(is_same, "memory of its own for a report")
}

/// The media keys of a keyboard, whose usages give no input device. The
/// driver leaves the endpoint alone, as nobody would keep the memory for its
/// reports.
fn hid_without_input() -> TestResult {
    const MEDIA_KEYS: &[u8] = &[
        5, 12, 9, 1, 161, 1, 21, 0, 38, 255, 3, 25, 0, 42, 255, 3, 117, 16, 149, 1, 129, 0, 192,
    ];
    let gadget = Gadget::hid([0, 0], MEDIA_KEYS);
    let mut machine = Machine::start([Some(gadget), None]).map_err(reason)?;
    machine.settle()?;
    check(machine.bus.devices.len() == 1, "no device")?;
    check(machine.bus.devices[0].hid.is_empty(), "an input device")?;
    machine.report(0, &[0xe9, 0]);
    sched::sleep(Duration::from_millis(20));
    let has_it = !Machine::is_heard(0)(&machine.controller.lock());
    check(has_it, "the device wrote to memory that is free")
}

/// A device that never answers costs its own port alone. The controller
/// goes on with the other devices once the driver ends the command, and those
/// do not wait for the next tries. No command is lost for that, or sent twice.
fn silent_device() -> TestResult {
    let silent = Gadget {
        is_silent: true,
        ..Gadget::hid([1, 1], &[])
    };
    let keyboard = Gadget::hid([1, 1], &[]);
    let mut machine = Machine::start([Some(silent), Some(keyboard)]).map_err(reason)?;
    machine.find_device()?;
    check(machine.bus.arrivals.len() == 1, "the keyboard came last")?;
    check(machine.serve(Controller::is_stuck), "no second try")?;
    machine.report(1, &[0, 0, 4, 0, 0, 0, 0, 0]);
    check(machine.serve(Machine::is_heard(1)), "a report that stays")?;
    let tries = machine.controller.lock().count(trb::ADDRESS_DEVICE, 0);
    check(tries < 4, "the keyboard waited for each try")?;
    // This one waits behind the command that does not end.
    check(machine.serve(Controller::is_stuck), "no other try")?;
    let host = machine.bus.host.clone();
    let slot = host.command(Trb::command(trb::ENABLE_SLOT, 0, 0, 0));
    host.disable(slot.map_err(reason)?);
    machine.settle()?;
    check(!host.dead(), "the controller was given up")?;
    check(machine.bus.devices.len() == 1, "not one device")?;
    machine.report(1, &[0, 0, 5, 0, 0, 0, 0, 0]);
    check(machine.serve(Machine::is_heard(1)), "a report that stays")?;
    let controller = machine.controller.lock();
    for (kind, port, count) in [
        (trb::ADDRESS_DEVICE, 0, 4),
        (trb::ADDRESS_DEVICE, 1, 1),
        (trb::CONFIGURE_ENDPOINT, 1, 1),
    ] {
        check(controller.count(kind, port) == count, "a command too many")?;
    }
    let of_kind = |kind| controller.log.iter().filter(|one| one.0 == kind).count();
    check(of_kind(trb::ENABLE_SLOT) == 6, "not a slot for each try")?;
    check(of_kind(trb::DISABLE_SLOT) == 5, "a slot that nobody has")
}

/// A device that goes away while it is set up makes room at its port at once,
/// whether the controller waits for it or the driver does.
fn gone_in_setup() -> TestResult {
    for (is_silent, is_mute) in [(true, false), (false, true)] {
        let gadget = Gadget {
            is_silent,
            is_mute,
            ..Gadget::hid([1, 1], &[])
        };
        let mut machine = Machine::start([Some(gadget), None]).map_err(reason)?;
        let is_waiting = |controller: &Controller| match is_silent {
            true => controller.is_stuck(),
            false => controller.count(trb::ADDRESS_DEVICE, 0) == 1,
        };
        check(machine.serve(is_waiting), "nobody sets it up")?;
        sched::sleep(Duration::from_millis(20));
        machine.unplug(0);
        machine.serve(|_| true);
        machine.plug(0, Gadget::hid([1, 1], &[]));
        let start = time::now();
        machine.find_device()?;
        machine.settle()?;
        // Each wait for an answer of the first one is one of 2 seconds.
        let took = time::now().saturating_duration_since(start);
        check(
            took < Duration::from_millis(1900),
            "it waited for the other",
        )?;
        check(machine.bus.devices.len() == 1, "not one device")?;
        machine.report(0, &[0, 0, 4, 0, 0, 0, 0, 0]);
        check(machine.serve(Machine::is_heard(0)), "a report that stays")?;
        check(!machine.bus.host.dead(), "the controller was given up")?;
        let tries = machine.controller.lock().count(trb::ADDRESS_DEVICE, 0);
        check(tries == 2, "another try for a device that is gone")?;
        let controller = machine.controller.lock();
        let (disabled, reset) = (controller.disabled, controller.reset);
        let (disabled, reset) = (disabled.ok_or("no slot")?, reset.ok_or("no reset")?);
        // The plug of the second one bounces as any does.
        let rested = reset.saturating_duration_since(disabled);
        check(rested >= Duration::from_millis(100), "no rest for its plug")?;
    }
    Ok(())
}

/// A plug that comes and goes has one thread at a time, and leaves the device
/// that stays.
fn loose_plug() -> TestResult {
    let mut machine = Machine::start([None, None]).map_err(reason)?;
    for round in 0..40u64 {
        machine.plug(0, Gadget::hid([1, 1], &[]));
        for _ in 0..3 {
            machine.bus.service();
            check(machine.bus.arrivals.len() <= 1, "two threads for a port")?;
            sched::sleep(Duration::from_millis(round * 7 % 60));
        }
        machine.unplug(0);
        machine.bus.service();
        check(machine.bus.arrivals.len() <= 1, "two threads for a port")?;
    }
    machine.settle()?;
    check(machine.bus.devices.is_empty(), "a device that is gone")?;
    machine.plug(0, Gadget::hid([1, 1], &[]));
    machine.find_device()?;
    machine.settle()?;
    check(machine.bus.devices.len() == 1, "not one device")?;
    let controller = machine.controller.lock();
    let slots = controller.slots.iter().flatten().count();
    check(slots == 1, "a slot that nobody has")
}

/// Without memory for its thread a device waits until there is some.
fn refused_thread() -> TestResult {
    let mut machine = Machine::start([Some(Gadget::hid([1, 1], &[])), None]).map_err(reason)?;
    NO_THREADS.store(true, Ordering::Relaxed);
    machine.serve(|_| false);
    NO_THREADS.store(false, Ordering::Relaxed);
    check(machine.bus.devices.is_empty(), "a device without a thread")?;
    machine.find_device()
}

/// A keyboard that is ready before the one at the port before it has the
/// higher number all the same.
fn numbers_by_port() -> TestResult {
    let slow = Gadget {
        is_slow_until: Some(time::now() + Duration::from_millis(500)),
        ..Gadget::hid([1, 1], &[])
    };
    let keyboard = Gadget::hid([1, 1], &[]);
    let mut machine = Machine::start([Some(slow), Some(keyboard)]).map_err(reason)?;
    machine.settle()?;
    check(machine.bus.devices.len() == 2, "not two devices")?;
    let number = |port: u8| {
        let mut devices = machine.bus.devices.iter();
        let device = devices.find(|device| device.location.port == port)?;
        let on = &device.entry.path;
        device::all().iter().find_map(|entry| match &entry.what {
            What::Input(input) if entry.path.starts_with(on) => Some(input.dev.minor),
            _ => None,
        })
    };
    let (first, second) = (number(1).ok_or("no input")?, number(2).ok_or("no input")?);
    check(first < second, "the numbers do not follow the ports")
}

/// A device that gets a number waits for the devices found before it.
fn order_of_setups() -> TestResult {
    let machine = Machine::start([None, None]).map_err(reason)?;
    super::super::arrival::tests::order(&machine.bus.host)
}

/// An endpoint that has not started when the command to stop it comes is
/// stopped a moment later, and nothing of the transfer is left.
fn stop_before_start() -> TestResult {
    let mut machine = Machine::start([Some(Gadget::hid([1, 1], &[])), None]).map_err(reason)?;
    machine.settle()?;
    let device = machine.bus.devices.first().ok_or("no device")?;
    let dev = device.dev.clone();
    let host = dev.host.clone();
    // The input side of endpoint 1.
    let report = 3;
    for late_starts in [3, usize::MAX] {
        machine.controller.lock().late_starts = late_starts;
        let dequeue = dev.pipe(report).map_err(reason)?.lock().ring.dequeue();
        let result = host.recover(dev.slot, report, true, dequeue, &dev.output);
        machine.controller.lock().late_starts = 0;
        check(result.is_ok(), "the endpoint was not stopped")?;
        check(!host.dead(), "the controller was given up")?;
    }
    machine.report(0, &[0, 0, 4, 0, 0, 0, 0, 0]);
    sched::sleep(Duration::from_millis(20));
    let has_it = !Machine::is_heard(0)(&machine.controller.lock());
    check(has_it, "the transfer went on")
}

/// A disk that never answers a read keeps only those waiting who read from
/// it, and not the keyboard beside it.
fn stuck_disk() -> TestResult {
    let disk = Gadget::storage(Drive {
        units: 1,
        is_stuck: true,
        ..Drive::default()
    });
    let keyboard = Gadget::hid([1, 1], &[]);
    let mut machine = Machine::start([Some(disk), Some(keyboard)]).map_err(reason)?;
    let is_read = |controller: &Controller| {
        let disk = controller.gadgets[0].as_ref().unwrap();
        disk.drive.as_ref().unwrap().reads > 0
    };
    let start = time::now();
    check(machine.serve(is_read), "nobody looks for partitions")?;
    machine.report(1, &[0, 0, 4, 0, 0, 0, 0, 0]);
    check(machine.serve(Machine::is_heard(1)), "a report that stays")?;
    let took = time::now().saturating_duration_since(start);
    // The driver gives up on a read after 30 seconds.
    check(took < 10 * SECOND, "the keyboard waited for the disk")
}

/// A slot of a card reader that becomes ready for ever does not hide the
/// card in the next one.
fn unready_slot() -> TestResult {
    let reader = Gadget::storage(Drive {
        units: 2,
        unready: Some(0),
        ..Drive::default()
    });
    let mut machine = Machine::start([Some(reader), None]).map_err(reason)?;
    let on = machine.bus.on.path.clone();
    let has_disk = |_: &Controller| {
        device::all()
            .iter()
            .any(|entry| entry.path.starts_with(&on) && matches!(entry.what, What::Block(_)))
    };
    let found = (0..5).any(|_| machine.serve(has_disk));
    check(found, "the card in the second slot is missing")
}

/// A report that nobody waits for any more does not go to the memory that
/// was there for it.
fn dropped_report() -> TestResult {
    let mut machine = Machine::start([Some(Gadget::hid([1, 1], &[])), None]).map_err(reason)?;
    machine.settle()?;
    let device = machine.bus.devices.first_mut().ok_or("no device")?;
    let keyboard = device.hid.pop().ok_or("no keyboard")?;
    keyboard.remove();
    machine.report(0, &[0, 0, 4, 0, 0, 0, 0, 0]);
    sched::sleep(Duration::from_millis(20));
    check(!machine.bus.host.dead(), "the controller was given up")?;
    let has_it = !Machine::is_heard(0)(&machine.controller.lock());
    check(has_it, "the device wrote to memory that is free")
}

fn reason(error: Error) -> &'static str {
    match error {
        Error::Invalid(reason) => reason,
        _ => "the simulated controller does not start",
    }
}
