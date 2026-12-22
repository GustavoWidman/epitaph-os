use super::{
    apic,
    cpu::{inb, outb},
};
use crate::arch::{
    contract::serial::{self, Input, Names},
    ns16550::{Ns16550, Registers},
};

/// COM1, a 16550.
pub struct SerialPort(Ns16550<Com1>);

struct Com1;

const COM1: u16 = 0x3f8;

impl Registers for Com1 {
    fn read(&self, register: u16) -> u8 {
        inb(COM1 + register)
    }

    fn write(&self, register: u16, value: u8) {
        outb(COM1 + register, value);
    }
}

static SERIAL: SerialPort = SerialPort(Ns16550::new(Com1));

pub(super) fn serial() -> &'static SerialPort {
    &SERIAL
}

impl SerialPort {
    pub(super) fn enable_receive_interrupt(&self) {
        self.0.enable_receive_interrupt();
    }
}

impl serial::Serial for SerialPort {
    fn names(&self) -> Option<&'static Names> {
        Some(&Names {
            terminal: "ttyS0",
            number: (4, 64),
            port: "serial8250",
            driver: "serial8250",
            modalias: "platform:serial8250",
        })
    }

    fn room(&self) -> usize {
        self.0.room()
    }

    fn put(&self, byte: u8) {
        self.0.put(byte);
    }

    fn fifo(&self) -> usize {
        self.0.fifo()
    }

    fn is_idle(&self) -> bool {
        self.0.is_idle()
    }

    fn can_interrupt(&self) -> bool {
        self.0.is_there() && apic::routes_console()
    }

    fn start_sending(&self) -> bool {
        self.0.start_sending()
    }

    fn stop_sending(&self) {
        self.0.stop_sending();
    }

    fn served(&self, more: bool) {
        self.0.served(more);
    }

    fn read(&self) -> Option<Input> {
        self.0.receive()
    }
}
