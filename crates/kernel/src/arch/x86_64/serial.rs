use super::cpu::{inb, outb};
use crate::arch::contract::serial::{self, Input, Names};

/// COM1, a 16550.
pub struct SerialPort;

const COM1: u16 = 0x3f8;
const DATA: u16 = COM1;
const INTERRUPT_ENABLE: u16 = COM1 + 1;
const FIFO_CONTROL: u16 = COM1 + 2;
const MODEM_CONTROL: u16 = COM1 + 4;
const LINE_STATUS: u16 = COM1 + 5;

const RECEIVED_DATA_INTERRUPT: u8 = 0x01;
/// Enable and clear both FIFOs, interrupt on every received byte.
const FIFO_ENABLE_CLEAR: u8 = 0x07;
/// DTR, RTS, and OUT2, which gates the IRQ line on PC hardware.
const MODEM_DTR_RTS_OUT2: u8 = 0x0b;
const LINE_DATA_READY: u8 = 0x01;
const LINE_BREAK: u8 = 0x10;
const LINE_TRANSMIT_EMPTY: u8 = 0x20;
/// What every register of a port that the machine does not have reads as. It
/// takes all that is written.
const ABSENT: u8 = 0xff;

static SERIAL: SerialPort = SerialPort;

pub(super) fn serial() -> &'static SerialPort {
    &SERIAL
}

impl SerialPort {
    pub fn write_byte(&self, byte: u8) {
        <Self as serial::Serial>::write_byte(self, byte)
    }

    pub(super) fn enable_receive_interrupt(&self) {
        outb(FIFO_CONTROL, FIFO_ENABLE_CLEAR);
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

    fn write_byte(&self, byte: u8) {
        while inb(LINE_STATUS) & LINE_TRANSMIT_EMPTY == 0 {
            core::hint::spin_loop();
        }
        outb(DATA, byte);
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
