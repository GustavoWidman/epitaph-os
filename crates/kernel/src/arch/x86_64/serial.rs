use super::cpu::{inb, outb};
use crate::arch::contract::serial;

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
const LINE_TRANSMIT_EMPTY: u8 = 0x20;

static SERIAL: SerialPort = SerialPort;

pub(super) fn serial() -> &'static SerialPort {
    &SERIAL
}

impl SerialPort {
    pub fn write_byte(&self, byte: u8) {
        <Self as serial::Serial>::write_byte(self, byte)
    }

    pub fn write_str(&self, message: &str) {
        <Self as serial::Serial>::write_str(self, message)
    }

    pub(super) fn enable_receive_interrupt(&self) {
        outb(FIFO_CONTROL, FIFO_ENABLE_CLEAR);
        outb(MODEM_CONTROL, MODEM_DTR_RTS_OUT2);
        outb(INTERRUPT_ENABLE, RECEIVED_DATA_INTERRUPT);
    }
}

impl serial::Serial for SerialPort {
    fn write_byte(&self, byte: u8) {
        while inb(LINE_STATUS) & LINE_TRANSMIT_EMPTY == 0 {
            core::hint::spin_loop();
        }
        outb(DATA, byte);
    }

    fn read_byte(&self) -> Option<u8> {
        (inb(LINE_STATUS) & LINE_DATA_READY != 0).then(|| inb(DATA))
    }
}
