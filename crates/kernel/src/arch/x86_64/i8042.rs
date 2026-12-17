//! The PC's two PS/2 ports. One thread probes, programs and decodes both.
//! The two interrupt handlers only drain the controller into a bounded FIFO.
use super::{
    apic,
    cpu::{inb, outb},
};
use crate::{
    device,
    input::{Capabilities, Identity, Registration, EV_KEY, EV_LED, EV_REL},
    sched,
    sync::IrqSpinLock,
    time,
};
use alloc::{boxed::Box, collections::VecDeque, vec, vec::Vec};
use core::{
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use keymap::i8042::{self, *};

const COMMAND: u16 = 0x64;
const DATA: u16 = 0x60;
const TIMEOUT: Duration = Duration::from_millis(50);
const MOUSE: u8 = 0x20;
const OUTPUT_FULL: u8 = 1;
const INPUT_FULL: u8 = 2;
const ERROR: u8 = 0xc0;
const ABSENT: u8 = 0xff;
const WHEEL_MOUSE: u8 = 3;
static BYTES: IrqSpinLock<VecDeque<(bool, u8)>> = IrqSpinLock::new(VecDeque::new());
static WORK: AtomicBool = AtomicBool::new(false);
static WAKE: sched::WaitQueue = sched::WaitQueue::new();

fn wake() {
    WORK.store(true, Ordering::Release);
    WAKE.wake_one();
}

fn interrupt() {
    let mut bytes = BYTES.lock();
    for _ in 0..32 {
        let status = inb(COMMAND);
        if status & OUTPUT_FULL == 0 || status == ABSENT {
            break;
        }
        let byte = inb(DATA);
        if bytes.len() < 128 && status & ERROR == 0 {
            bytes.push_back((status & MOUSE != 0, byte));
        }
    }
    drop(bytes);
    wake();
}

fn send(port: u16, byte: u8) -> Option<()> {
    device::poll(TIMEOUT, || inb(COMMAND) & INPUT_FULL == 0).then(|| outb(port, byte))
}

struct Ports;

impl Controller for Ports {
    fn command(&mut self, byte: u8) -> Option<()> {
        send(COMMAND, byte)
    }

    fn data(&mut self, byte: u8) -> Option<()> {
        send(DATA, byte)
    }

    fn response(&mut self) -> Option<u8> {
        device::poll(TIMEOUT, || inb(COMMAND) & OUTPUT_FULL != 0).then(|| inb(DATA))
    }
}

fn mouse_port() -> Option<bool> {
    if Ports.test(TEST_MOUSE)? != PORT_OK {
        return None;
    }
    Ports.command(ENABLE_MOUSE)?;
    // The sample rate sequence asks an IntelliMouse for four-byte packets.
    Ports.device(
        true,
        &[
            DEFAULTS, SET_RATE, 200, SET_RATE, 100, SET_RATE, 80, IDENTIFY,
        ],
    )?;
    let wheel = Ports.response()? == WHEEL_MOUSE;
    Ports.device(true, &[ENABLE])?;
    Some(wheel)
}

fn register(mouse: bool, wheel: bool) -> Option<Registration> {
    let mut caps = Capabilities::default();
    let (name, phys, id) = if mouse {
        for button in 272..=274 {
            caps.enable(EV_KEY, button)
        }
        caps.enable(EV_REL, 0);
        caps.enable(EV_REL, 1);
        if wheel {
            caps.enable(EV_REL, 8)
        }
        (
            "PS/2 Mouse",
            "isa0060/serio1/input0",
            [17, 2, if wheel { 3 } else { 1 }, 0],
        )
    } else {
        for code in 1..=127 {
            caps.enable(EV_KEY, code)
        }
        for led in 0..3 {
            caps.enable(EV_LED, led)
        }
        (
            "AT Translated Set 2 keyboard",
            "isa0060/serio0/input0",
            [17, 1, 1, 0xab41],
        )
    };
    let identity = Identity {
        name: name.into(),
        phys: phys.into(),
        serial: Default::default(),
        id,
    };
    caps.register(None, identity, wake)
}

fn probe() -> Option<()> {
    if inb(COMMAND) == ABSENT {
        return None;
    }
    Ports.command(DISABLE_KEYBOARD)?;
    Ports.command(DISABLE_MOUSE)?;
    for _ in 0..32 {
        if inb(COMMAND) & OUTPUT_FULL == 0 {
            break;
        }
        inb(DATA);
    }
    i8042::keyboard(&mut Ports, |reason| {
        crate::log!(Warning, "Epitaph i8042: {reason}, trying keyboard");
    })?;
    let wheel = mouse_port();
    BYTES.lock().reserve(128);
    apic::serve_line(1, "i8042", Box::new(interrupt)).ok()?;
    let mouse = wheel.and_then(|wheel| {
        apic::serve_line(12, "i8042", Box::new(interrupt)).ok()?;
        Some(Mouse {
            input: register(true, wheel)?,
            wheel,
            packet: [0; 4],
            used: 0,
        })
    });
    // Translation to set 1, IRQ 1, and IRQ 12 only with a mouse.
    Ports.config(
        TRANSLATE
            | KEYBOARD_IRQ
            | if mouse.is_some() {
                MOUSE_IRQ
            } else {
                MOUSE_DISABLED
            },
    )?;
    let keyboard = register(false, false)?;
    serve(keyboard, mouse)
}

/// Start discovery in parallel with PCI enumeration.
pub(crate) fn start() {
    if sched::spawn("i8042", || {
        let _ = probe();
    })
    .is_err()
    {
        crate::log!(Warning, "Epitaph cannot probe PS/2 ports");
    }
}

struct Mouse {
    input: Registration,
    wheel: bool,
    packet: [u8; 4],
    used: usize,
}

impl Mouse {
    fn receive(&mut self, byte: u8) {
        if self.used == 0 && byte & 8 == 0 {
            return;
        }
        self.packet[self.used] = byte;
        self.used += 1;
        if self.used < if self.wheel { 4 } else { 3 } {
            return;
        }
        self.used = 0;
        let [flags, horizontal, vertical, wheel] = self.packet;
        let buttons = (0..3)
            .filter(|button| flags & (1 << button) != 0)
            .map(|button| 272 + button)
            .collect();
        let right = i32::from(horizontal) - i32::from(flags & 16 != 0) * 256;
        let down = i32::from(flags & 32 != 0) * 256 - i32::from(vertical);
        let mut axes = vec![(true, 0, right), (true, 1, down)];
        if self.wheel {
            axes.push((true, 8, -i32::from(wheel as i8)))
        }
        axes.retain(|axis| axis.2 != 0);
        self.input.sample(0, buttons, axes);
    }
}

#[derive(Default)]
struct Keyboard {
    prefix: u8,
    held: Vec<u16>,
}

impl Keyboard {
    fn receive(&mut self, byte: u8, input: &Registration) {
        if matches!(byte, 0xe0 | 0xe1) {
            self.prefix = byte;
            return;
        }
        let scan = byte & 127;
        let code = match core::mem::take(&mut self.prefix) {
            0xe0 => keymap::extended(scan),
            0xe1 if scan == 29 => {
                self.prefix = 1;
                return;
            }
            1 if scan == 69 => Some(119),
            // Alt+Print emits the single SysRq code on an AT keyboard.
            0 if scan == 0x54 => Some(99),
            0 if matches!(scan,1..=83|86..=88) => Some(scan),
            _ => None,
        };
        let Some(code) = code.map(u16::from) else {
            return;
        };
        if byte & 128 != 0 {
            self.held.retain(|&key| key != code)
        } else if !self.held.contains(&code) {
            self.held.push(code)
        } else {
            return;
        }
        input.sample(0, self.held.clone(), Vec::new());
    }
}

// Once IRQs are enabled the acknowledgements arrive on the same queue as
// the keystrokes. Keep intervening keyboard and mouse bytes in order.
fn program(command: u8, value: u8) -> Option<()> {
    for byte in [command, value] {
        exchange(|| {
            send(DATA, byte)?;
            WAKE.wait_until_deadline(Some(time::now() + TIMEOUT), || {
                let mut queue = BYTES.lock();
                let at = queue
                    .iter()
                    .position(|&(aux, reply)| !aux && matches!(reply, ACK | RESEND))?;
                queue.remove(at).map(|(_, reply)| reply)
            })
        })?;
    }
    Some(())
}

fn rate([delay, period]: [u32; 2]) -> u8 {
    let delay = (delay.clamp(250, 1000) - 125) / 250;
    let rate = (0..32u8)
        .min_by_key(|&code| {
            let millis = (8 + u32::from(code & 7)) * (1 << (code >> 3)) * 1000 / 240;
            millis.abs_diff(period)
        })
        .unwrap_or(0);
    (delay as u8) << 5 | rate
}

fn serve(input: Registration, mut mouse: Option<Mouse>) -> ! {
    let mut keyboard = Keyboard::default();
    let mut leds = None;
    let mut repeat = None;
    loop {
        let (deadline, lights, timing) = input.service();
        if leds != Some(lights) {
            let mask = (lights & 3) << 1 | (lights >> 2 & 1);
            let _ = program(SET_LEDS, mask);
            leds = Some(lights);
        }
        if repeat != Some(timing) {
            let _ = program(SET_RATE, rate(timing));
            repeat = Some(timing);
        }
        let deadline = (deadline != time::Instant::NEVER).then_some(deadline);
        WAKE.wait_until_deadline(deadline, || {
            WORK.swap(false, Ordering::AcqRel).then_some(())
        });
        loop {
            let next = BYTES.lock().pop_front();
            match next {
                Some((false, byte)) => keyboard.receive(byte, &input),
                Some((true, byte)) => {
                    if let Some(mouse) = &mut mouse {
                        mouse.receive(byte)
                    }
                }
                None => break,
            }
        }
    }
}
