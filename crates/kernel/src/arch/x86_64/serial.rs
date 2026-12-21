use core::sync::atomic::{AtomicUsize, Ordering};

use super::{
    apic,
    cpu::{inb, outb},
};
use crate::arch::contract::serial::{self, Input, Names};

/// COM1, a 16550.
pub struct SerialPort {
    /// How many bytes the transmitter takes at once: one without its FIFO.
    fifo: AtomicUsize,
}

const COM1: u16 = 0x3f8;
const DATA: u16 = COM1;
const INTERRUPT_ENABLE: u16 = COM1 + 1;
/// Written. What identifies the interrupt is read at the same address.
const FIFO_CONTROL: u16 = COM1 + 2;
const INTERRUPT_IDENTIFICATION: u16 = COM1 + 2;
const MODEM_CONTROL: u16 = COM1 + 4;
const LINE_STATUS: u16 = COM1 + 5;

const RECEIVED_DATA_INTERRUPT: u8 = 0x01;
/// The interrupt for a transmitter that has become empty, or is empty when
/// this is turned on.
const TRANSMITTER_EMPTY_INTERRUPT: u8 = 0x02;
/// Enable and clear both FIFOs, interrupt on every received byte.
const FIFO_ENABLE_CLEAR: u8 = 0x07;
/// Both are set only if the FIFOs are on and work.
const FIFO_WORKS: u8 = 0xc0;
const FIFO: usize = 16;
/// DTR, RTS, and OUT2, which gates the IRQ line on PC hardware.
const MODEM_DTR_RTS_OUT2: u8 = 0x0b;
const LINE_DATA_READY: u8 = 0x01;
const LINE_BREAK: u8 = 0x10;
/// The FIFO is empty.
const LINE_TRANSMIT_EMPTY: u8 = 0x20;
/// And the last byte is on the line.
const LINE_IDLE: u8 = 0x40;
/// What every register of a port that the machine does not have reads as. It
/// takes all that is written.
const ABSENT: u8 = 0xff;

static SERIAL: SerialPort = SerialPort {
    fifo: AtomicUsize::new(1),
};

pub(super) fn serial() -> &'static SerialPort {
    &SERIAL
}

impl SerialPort {
    pub(super) fn enable_receive_interrupt(&self) {
        // Clearing the FIFO would take the last bytes with it. This counts
        // reads, as time may not run yet.
        for _ in 0..100_000 {
            if inb(LINE_STATUS) & LINE_IDLE != 0 {
                break;
            }
            core::hint::spin_loop();
        }
        outb(FIFO_CONTROL, FIFO_ENABLE_CLEAR);
        if inb(INTERRUPT_IDENTIFICATION) & FIFO_WORKS == FIFO_WORKS {
            self.fifo.store(FIFO, Ordering::Relaxed);
        }
        outb(MODEM_CONTROL, MODEM_DTR_RTS_OUT2);
        outb(INTERRUPT_ENABLE, RECEIVED_DATA_INTERRUPT);
    }
}

impl serial::Serial for SerialPort {
    const NAMES: Names = Names {
        terminal: "ttyS0",
        number: (4, 64),
        port: "serial8250",
        driver: "serial8250",
        modalias: "platform:serial8250",
    };

    fn room(&self) -> usize {
        match inb(LINE_STATUS) {
            ABSENT => usize::MAX,
            status if status & LINE_TRANSMIT_EMPTY != 0 => self.fifo(),
            _ => 0,
        }
    }

    fn put(&self, byte: u8) {
        outb(DATA, byte);
    }

    fn fifo(&self) -> usize {
        self.fifo.load(Ordering::Relaxed)
    }

    fn is_idle(&self) -> bool {
        inb(LINE_STATUS) & LINE_IDLE != 0
    }

    fn can_interrupt(&self) -> bool {
        inb(LINE_STATUS) != ABSENT && apic::routes_console()
    }

    fn start_sending(&self) -> bool {
        outb(
            INTERRUPT_ENABLE,
            RECEIVED_DATA_INTERRUPT | TRANSMITTER_EMPTY_INTERRUPT,
        );
        true
    }

    fn stop_sending(&self) {
        outb(INTERRUPT_ENABLE, RECEIVED_DATA_INTERRUPT);
    }

    /// The I/O APIC sees the edges of the line alone, which stays up as long
    /// as either interrupt has a reason. With both off for a moment it goes
    /// down, and any reason that is left raises it again.
    fn served(&self, more: bool) {
        outb(INTERRUPT_ENABLE, 0);
        match more {
            true => _ = self.start_sending(),
            false => self.stop_sending(),
        }
    }

    fn read(&self) -> Option<Input> {
        let status = inb(LINE_STATUS);
        if status & LINE_DATA_READY == 0 || status == ABSENT {
            return None;
        }
        // A break comes with a byte of zeros.
        let byte = inb(DATA);
        Some(match status & LINE_BREAK {
            0 => Input::Byte(byte),
            _ => Input::Break,
        })
    }
}
