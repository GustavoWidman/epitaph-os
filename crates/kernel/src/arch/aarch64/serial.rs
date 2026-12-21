use core::sync::atomic::{AtomicUsize, Ordering};

use crate::{
    arch::contract::serial::{self, Input, Names},
    mm::{paging::map_mmio, PhysAddr},
    mmio,
};

/// PL011 on QEMU `virt`.
const UART_PHYS: u64 = 0x0900_0000;
const UART_DR: usize = 0x000;
const UART_FR: usize = 0x018;
const UART_LCR_H: usize = 0x02c;
const UART_IFLS: usize = 0x034;
const UART_IMSC: usize = 0x038;
const UART_RIS: usize = 0x03c;
const UART_ICR: usize = 0x044;
/// Set beside the byte of zeros a break comes with.
const DR_BREAK: u32 = 1 << 10;
const FR_BUSY: u32 = 1 << 3;
const FR_RX_EMPTY: u32 = 1 << 4;
const FR_TX_FULL: u32 = 1 << 5;
const FR_TX_EMPTY: u32 = 1 << 7;
const LCR_H_FIFO_ENABLE: u32 = 1 << 4;
/// At what level of the transmit FIFO its interrupt comes. 0 is an eighth.
const IFLS_TX: u32 = 0b111;
/// Receive, and receive timeout for bytes left below the FIFO level.
const INT_RX: u32 = (1 << 4) | (1 << 6);
const INT_TX: u32 = 1 << 5;
/// What the transmit FIFO of every revision holds. Some hold twice as much.
const FIFO: usize = 16;

pub struct SerialPort {
    base: AtomicUsize,
    /// How many bytes the transmitter takes at once: one without its FIFO.
    fifo: AtomicUsize,
}

static SERIAL: SerialPort = SerialPort {
    base: AtomicUsize::new(0),
    fifo: AtomicUsize::new(1),
};

pub(super) fn serial() -> &'static SerialPort {
    &SERIAL
}

impl SerialPort {
    pub(super) fn enable_receive_interrupt(&self) {
        self.write(UART_ICR, 0x7ff);
        // The interrupt comes as the FIFO empties past its level, which 16
        // bytes in an empty one are always above.
        self.write(UART_IFLS, self.register(UART_IFLS) & !IFLS_TX);
        self.write(UART_IMSC, INT_RX);
    }

    /// Output before `init` is dropped: the kernel has no device mapping for
    /// the UART until the page allocator exists.
    fn is_mapped(&self) -> bool {
        self.base.load(Ordering::Acquire) != 0
    }

    /// Reads the register at `offset` of the mapped UART.
    fn register(&self, offset: usize) -> u32 {
        // SAFETY: the register lies in the UART's mapping.
        unsafe { mmio::read(self.base.load(Ordering::Acquire) + offset) }
    }

    fn write(&self, offset: usize, value: u32) {
        // SAFETY: as in `register`.
        unsafe { mmio::write(self.base.load(Ordering::Acquire) + offset, value) }
    }
}

impl serial::Serial for SerialPort {
    const NAMES: Names = Names {
        terminal: "ttyAMA0",
        number: (204, 64),
        port: "ARMH0011:00",
        driver: "uart-pl011",
        modalias: "acpi:ARMH0011:",
    };

    fn init(&self) {
        let base = map_mmio(PhysAddr::new(UART_PHYS), 4096).expect("cannot map the UART");
        self.base.store(base.as_u64() as usize, Ordering::Release);
        if self.register(UART_LCR_H) & LCR_H_FIFO_ENABLE != 0 {
            self.fifo.store(FIFO, Ordering::Relaxed);
        }
    }

    fn room(&self) -> usize {
        if !self.is_mapped() {
            return usize::MAX;
        }
        let flags = self.register(UART_FR);
        match (flags & FR_TX_EMPTY != 0, flags & FR_TX_FULL != 0) {
            (true, _) => self.fifo(),
            (false, true) => 0,
            (false, false) => 1,
        }
    }

    fn put(&self, byte: u8) {
        if self.is_mapped() {
            self.write(UART_DR, u32::from(byte));
        }
    }

    fn fifo(&self) -> usize {
        self.fifo.load(Ordering::Relaxed)
    }

    fn is_idle(&self) -> bool {
        !self.is_mapped() || self.register(UART_FR) & (FR_BUSY | FR_TX_EMPTY) == FR_TX_EMPTY
    }

    fn can_interrupt(&self) -> bool {
        self.is_mapped()
    }

    /// The interrupt stays raised from when the FIFO last emptied past its
    /// level until it is filled above it. After a start, and after fewer
    /// bytes than that, it is not raised however empty the FIFO is.
    fn start_sending(&self) -> bool {
        self.write(UART_IMSC, INT_RX | INT_TX);
        self.register(UART_RIS) & INT_TX != 0
    }

    fn stop_sending(&self) {
        self.write(UART_IMSC, INT_RX);
    }

    fn served(&self, more: bool) {
        if !more {
            self.stop_sending();
        }
    }

    fn read(&self) -> Option<Input> {
        if !self.is_mapped() || self.register(UART_FR) & FR_RX_EMPTY != 0 {
            return None;
        }
        let received = self.register(UART_DR);
        Some(match received & DR_BREAK {
            0 => Input::Byte(received as u8),
            _ => Input::Break,
        })
    }
}
