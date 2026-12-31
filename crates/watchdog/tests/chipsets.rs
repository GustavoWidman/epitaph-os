//! The timers against models of their chipsets, which count in tenths of a
//! second.

use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};

use watchdog::{Function, Machine, Memory, Unusable, Watchdog};

const POWER: u16 = 0x600;
const TCO: u16 = POWER + 0x60;
const GCS: u64 = 0xfed1_c000 + 0x3410;

/// Intel's timer and what is around it.
struct Intel {
    /// What the firmware left in [`GCS`], and whether the board holds the bit
    /// that forbids a reset.
    gcs: Cell<u32>,
    is_strapped: bool,
    smi: u32,
    event_port: Option<u16>,
    status: [Cell<u16>; 2],
    /// QEMU keeps what is written to a status register.
    keeps_status: bool,
    control: Cell<u16>,
    initial: Cell<u16>,
    left: Cell<u32>,
    resets: Cell<u32>,
    /// What the firmware heard.
    interrupts: Cell<u32>,
}

impl Intel {
    fn new() -> Self {
        Self {
            gcs: Cell::new(1 << 5),
            is_strapped: false,
            smi: 0,
            event_port: None,
            status: [Cell::new(0), Cell::new(0)],
            keeps_status: false,
            control: Cell::new(1 << 11),
            initial: Cell::new(4),
            left: Cell::new(4 * 6),
            resets: Cell::new(0),
            interrupts: Cell::new(0),
        }
    }

    fn is_forbidden(&self) -> bool {
        self.gcs.get() & 1 << 5 != 0
    }

    fn pass(&self, seconds: u32) {
        for _ in 0..seconds * 10 {
            if self.control.get() & 1 << 11 != 0 {
                return;
            }
            self.left.set(self.left.get() - 1);
            if self.left.get() != 0 {
                continue;
            }
            self.left.set(u32::from(self.initial.get()) * 6);
            let [first, second] = &self.status;
            if first.get() & 1 << 3 == 0 {
                first.set(first.get() | 1 << 3);
                if self.smi & (1 << 13 | 1) == 1 << 13 | 1 {
                    self.interrupts.set(self.interrupts.get() + 1);
                }
                continue;
            }
            second.set(second.get() | 1 << 1);
            if !self.is_forbidden() {
                self.resets.set(self.resets.get() + 1);
                self.control.set(1 << 11);
            }
        }
    }
}

struct Gcs(Rc<Intel>);

impl Memory for Gcs {
    fn read8(&self, _: usize) -> u8 {
        unreachable!()
    }
    fn write8(&self, _: usize, _: u8) {
        unreachable!()
    }
    fn read32(&self, offset: usize) -> u32 {
        assert_eq!(offset, 0);
        self.0.gcs.get()
    }
    fn write32(&self, offset: usize, value: u32) {
        assert_eq!(offset, 0);
        let held = u32::from(self.0.is_strapped) << 5;
        self.0.gcs.set(value | held);
    }
}

struct Pch(Rc<Intel>);

impl Machine for Pch {
    type Memory = Gcs;

    fn map(&self, start: u64, len: usize) -> Option<Gcs> {
        assert_eq!((start, len), (GCS, 4));
        Some(Gcs(self.0.clone()))
    }
    fn read_port8(&self, port: u16) -> u8 {
        panic!("a byte of port {port:#x}")
    }
    fn write_port8(&self, port: u16, _: u8) {
        panic!("a byte for port {port:#x}")
    }
    fn read_port16(&self, port: u16) -> u16 {
        match port - TCO {
            0x04 => self.0.status[0].get(),
            0x06 => self.0.status[1].get(),
            0x08 => self.0.control.get(),
            0x12 => self.0.initial.get(),
            other => panic!("a read of the timer's port {other:#x}"),
        }
    }
    fn write_port16(&self, port: u16, value: u16) {
        let is_smbus = self.0.event_port.is_some();
        match port - TCO {
            0x00 => self.0.left.set(u32::from(self.0.initial.get()) * 6),
            register @ (0x04 | 0x06) => {
                let status = &self.0.status[usize::from(register == 0x06)];
                status.set(match self.0.keeps_status {
                    true => value,
                    false => status.get() & !value,
                });
            }
            0x08 if is_smbus && self.0.is_strapped => self.0.control.set(value | 1),
            0x08 => self.0.control.set(value),
            0x12 => self.0.initial.set(value),
            other => panic!("a write to the timer's port {other:#x}"),
        }
    }
    fn read_port32(&self, port: u16) -> u32 {
        assert_eq!(port, POWER + 0x30);
        self.0.smi
    }
    fn event_port(&self) -> Option<u16> {
        self.0.event_port
    }
}

const ICH9: Function = Function {
    vendor: 0x8086,
    id: 0x2918,
    revision: 2,
    class: 0x0601,
    device: 31,
    function: 0,
};
const ALDER_LAKE: Function = Function {
    id: 0x7aa3,
    class: 0x0c05,
    function: 4,
    ..ICH9
};

fn config(offset: u16) -> u32 {
    match offset {
        0x40 => u32::from(POWER) | 1,
        0x44 => 1 << 7,
        0xf0 => 0xfed1_c001,
        // Of the SMBus controller.
        0x50 => u32::from(TCO) | 1,
        0x54 => 1 << 8,
        other => panic!("a read of the configuration at {other:#x}"),
    }
}

fn intel(function: &Function, model: Intel) -> (Rc<Intel>, Result<Watchdog<Pch>, Unusable>) {
    let model = Rc::new(model);
    let found = Watchdog::find(function, config, Pch(model.clone())).expect("a timer");
    (model, found)
}

#[test]
fn intel_resets_after_the_second_count_and_never_early() {
    let (model, timer) = intel(&ICH9, Intel::new());
    let timer = timer.unwrap();
    assert!(!timer.is_running());
    assert_eq!(timer.most(), 1227);
    for seconds in [5, 10, 61, 1227] {
        model.resets.set(0);
        timer.set(seconds).unwrap();
        assert!(timer.is_running());
        model.pass(seconds - 1);
        assert_eq!(model.resets.get(), 0, "{seconds} s are not over");
        model.pass(3);
        assert_eq!(model.resets.get(), 1, "{seconds} s are over");
    }
}

#[test]
fn a_renewal_in_the_second_count_gives_the_whole_time() {
    for keeps_status in [false, true] {
        let mut model = Intel::new();
        model.keeps_status = keeps_status;
        let (model, timer) = intel(&ICH9, model);
        let timer = timer.unwrap();
        timer.set(20).unwrap();
        model.pass(15);
        assert_ne!(model.status[0].get(), 0);
        timer.set(20).unwrap();
        model.pass(19);
        assert_eq!(model.resets.get(), 0, "with {keeps_status}");
        timer.stop();
        model.pass(100);
        assert_eq!(model.resets.get(), 0);
    }
}

#[test]
fn firmware_that_hears_of_the_first_count_hears_of_it_at_the_end() {
    let mut model = Intel::new();
    model.smi = 1 << 13 | 1;
    let (model, timer) = intel(&ICH9, model);
    let timer = timer.unwrap();
    assert_eq!(timer.most(), 613);
    timer.set(30).unwrap();
    model.pass(29);
    assert_eq!(model.interrupts.get(), 0);
    model.pass(2);
    assert_eq!((model.interrupts.get(), model.resets.get()), (1, 0));
    model.pass(30);
    assert_eq!(model.resets.get(), 1);
}

#[test]
fn a_reset_that_the_board_forbids_is_an_error() {
    let mut model = Intel::new();
    model.is_strapped = true;
    assert_eq!(intel(&ICH9, model).1.err(), Some(Unusable::NoReset));

    let mut model = Intel::new();
    model.is_strapped = true;
    model.event_port = Some(POWER);
    model.control.set(1 << 11 | 1);
    assert_eq!(intel(&ALDER_LAKE, model).1.err(), Some(Unusable::NoReset));
}

#[test]
fn what_expired_is_told_once() {
    for keeps_status in [false, true] {
        let mut model = Intel::new();
        model.keeps_status = keeps_status;
        model.status[1].set(0b110);
        let (model, timer) = intel(&ICH9, model);
        let timer = timer.unwrap();
        assert!(timer.take_expired());
        assert!(!timer.take_expired());
        assert_eq!(model.status[1].get(), 0);
    }
}

#[test]
fn newer_chipsets_have_the_timer_behind_the_smbus() {
    let mut model = Intel::new();
    model.gcs.set(0);
    model.event_port = Some(POWER);
    model.control.set(1 << 11 | 1);
    let (model, timer) = intel(&ALDER_LAKE, model);
    let timer = timer.unwrap();
    assert_eq!(model.control.get() & 1, 0, "a reset is allowed");
    timer.set(30).unwrap();
    model.pass(31);
    assert_eq!(model.resets.get(), 1);
}

#[test]
fn a_bridge_without_addresses_has_no_timer() {
    for missing in [0x40, 0x44, 0xf0] {
        let config = |offset| if offset == missing { 0 } else { config(offset) };
        let found = Watchdog::find(&ICH9, config, Pch(Rc::new(Intel::new())));
        let why = found.expect("a timer").err();
        assert_eq!(why, Some(Unusable::NoRegisters), "without {missing:#x}");
    }
}

/// AMD's timer, and the registers of power management that lead to it.
#[derive(Default)]
struct Hub {
    power: RefCell<[u8; 8]>,
    index: Cell<u8>,
    has_ports: bool,
    is_disabled: bool,
    control: Cell<u32>,
    initial: Cell<u32>,
    left: Cell<u32>,
    resets: Cell<u32>,
    mapped: RefCell<Vec<u64>>,
}

impl Hub {
    fn pass(&self, seconds: u32) {
        for _ in 0..seconds {
            let is_on = self.power.borrow()[0] & 1 << 7 != 0;
            if !is_on || self.control.get() & 1 == 0 {
                return;
            }
            assert_eq!(self.power.borrow()[3], 0b11, "the step is a second");
            self.left.set(self.left.get() - 1);
            if self.left.get() == 0 {
                assert_eq!(self.control.get() & 1 << 2, 0, "it turns the machine off");
                self.resets.set(self.resets.get() + 1);
                self.control.set(1 << 1);
            }
        }
    }
}

struct HubMemory(Rc<Hub>, u64);

impl Memory for HubMemory {
    fn read8(&self, offset: usize) -> u8 {
        assert_eq!(self.1, 0xfed8_0300);
        self.0.power.borrow()[offset]
    }
    fn write8(&self, offset: usize, value: u8) {
        assert_eq!(self.1, 0xfed8_0300);
        self.0.power.borrow_mut()[offset] = value;
    }
    fn read32(&self, offset: usize) -> u32 {
        assert_ne!(self.1, 0xfed8_0300);
        match offset {
            0 => self.0.control.get() | u32::from(self.0.is_disabled) << 3,
            _ => self.0.left.get(),
        }
    }
    fn write32(&self, offset: usize, value: u32) {
        assert_ne!(self.1, 0xfed8_0300);
        if offset == 4 {
            return self.0.initial.set(value);
        }
        let fired = self.0.control.get() & !value & 1 << 1;
        let was_running = self.0.control.get() & 1 != 0;
        self.0.control.set(value & 0b101 | fired);
        if value & 1 << 7 != 0 && was_running {
            self.0.left.set(self.0.initial.get());
        }
    }
}

struct Amd(Rc<Hub>);

impl Machine for Amd {
    type Memory = HubMemory;

    fn map(&self, start: u64, len: usize) -> Option<HubMemory> {
        assert_eq!(len, 8);
        self.0.mapped.borrow_mut().push(start);
        Some(HubMemory(self.0.clone(), start))
    }
    fn read_port8(&self, port: u16) -> u8 {
        assert!(self.0.has_ports && port == 0xcd7);
        self.0.power.borrow()[usize::from(self.0.index.get())]
    }
    fn write_port8(&self, port: u16, value: u8) {
        assert!(self.0.has_ports);
        match port {
            0xcd6 => self.0.index.set(value),
            0xcd7 => self.0.power.borrow_mut()[usize::from(self.0.index.get())] = value,
            other => panic!("port {other:#x}"),
        }
    }
    fn read_port16(&self, _: u16) -> u16 {
        unreachable!()
    }
    fn write_port16(&self, _: u16, _: u16) {
        unreachable!()
    }
    fn read_port32(&self, _: u16) -> u32 {
        unreachable!()
    }
    fn event_port(&self) -> Option<u16> {
        unreachable!()
    }
}

const ZEN: Function = Function {
    vendor: 0x1022,
    id: 0x790b,
    revision: 0x71,
    class: 0x0c05,
    device: 20,
    function: 0,
};
const CARRIZO: Function = Function {
    revision: 0x4a,
    ..ZEN
};

fn amd(function: &Function, hub: Hub) -> (Rc<Hub>, Result<Watchdog<Amd>, Unusable>) {
    let hub = Rc::new(hub);
    let found = Watchdog::find(function, |_| unreachable!(), Amd(hub.clone()));
    (hub, found.expect("a timer"))
}

#[test]
fn amd_resets_once_the_seconds_are_over() {
    for (function, has_ports) in [(&ZEN, false), (&CARRIZO, true)] {
        for (mmio, place) in [(0, 0xfeb0_0000), (1 << 1, 0xfed8_0b00)] {
            let mut power = [0; 8];
            // Disabled, in steps of 32 microseconds.
            power[3] = 0b1100;
            power[4] = mmio;
            let (hub, timer) = amd(
                function,
                Hub {
                    power: power.into(),
                    has_ports,
                    control: Cell::new(1 << 2),
                    ..Hub::default()
                },
            );
            let timer = timer.unwrap();
            assert_eq!(hub.mapped.borrow().last(), Some(&place));
            assert!(!timer.is_running() && !timer.take_expired());
            timer.set(40).unwrap();
            hub.pass(30);
            timer.set(40).unwrap();
            hub.pass(39);
            assert!(timer.is_running());
            assert_eq!(hub.resets.get(), 0);
            hub.pass(1);
            assert_eq!(hub.resets.get(), 1);
            assert!(timer.take_expired() && !timer.take_expired());
            timer.set(40).unwrap();
            timer.stop();
            assert!(!timer.is_running());
            hub.pass(100);
            assert_eq!(hub.resets.get(), 1);
        }
    }
}

#[test]
fn amd_has_none_if_the_firmware_disabled_it() {
    let hub = Hub {
        is_disabled: true,
        ..Hub::default()
    };
    assert_eq!(amd(&ZEN, hub).1.err(), Some(Unusable::Disabled));
}

#[test]
fn other_functions_have_none() {
    let others = [
        Function {
            vendor: 0x1af4,
            ..ICH9
        },
        // A bridge of the ICH8, and one of a chipset with the timer elsewhere.
        Function { id: 0x2810, ..ICH9 },
        Function { id: 0xa143, ..ICH9 },
        // The SMBus controllers of the ICH9 and of the sixth Core generation.
        Function {
            id: 0x2930,
            class: 0x0c05,
            ..ICH9
        },
        Function {
            id: 0xa123,
            class: 0x0c05,
            ..ICH9
        },
        Function { device: 3, ..ICH9 },
    ];
    for function in others {
        let found = Watchdog::find(&function, config, Pch(Rc::new(Intel::new())));
        assert!(found.is_none(), "{function:x?}");
    }
    for function in [
        Function {
            revision: 0x40,
            ..CARRIZO
        },
        Function { id: 0x4385, ..ZEN },
    ] {
        let found = Watchdog::find(&function, |_| 0, Amd(Rc::default()));
        assert!(found.is_none(), "{function:x?}");
    }
}
