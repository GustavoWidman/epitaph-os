use core::sync::atomic::{AtomicUsize, Ordering};

use crate::{
    arch::contract::serial::{self, Input},
    mm::{paging::map_mmio, PhysAddr},
};

/// PL011 on QEMU `virt`.
const UART_PHYS: u64 = 0x0900_0000;
const UART_DR: usize = 0x000;
const UART_FR: usize = 0x018;
const UART_IMSC: usize = 0x038;
const UART_ICR: usize = 0x044;
/// Set beside the byte of zeros a break comes with.
const DR_BREAK: u32 = 1 << 10;
const FR_RX_EMPTY: u32 = 1 << 4;
const FR_TX_FULL: u32 = 1 << 5;
/// Receive, and receive timeout for bytes left below the FIFO level.
const IMSC_RX: u32 = (1 << 4) | (1 << 6);

pub struct SerialPort {
    base: AtomicUsize,
}

static SERIAL: SerialPort = SerialPort {
    base: AtomicUsize::new(0),
};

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
        let base = self.base.load(Ordering::Acquire);
        unsafe {
            ((base + UART_ICR) as *mut u32).write_volatile(0x7ff);
            ((base + UART_IMSC) as *mut u32).write_volatile(IMSC_RX);
        }
    }

    fn register(&self, offset: usize) -> Option<*mut u32> {
        match self.base.load(Ordering::Acquire) {
            0 => None,
            base => Some((base + offset) as *mut u32),
        }
    }
}

impl serial::Serial for SerialPort {
    fn init(&self) {
        let base = map_mmio(PhysAddr::new(UART_PHYS), 4096).expect("cannot map the UART");
        self.base.store(base.as_u64() as usize, Ordering::Release);
    }

    /// Output before `init` is dropped: the kernel has no device mapping for
    /// the UART until the page allocator exists.
    fn write_byte(&self, byte: u8) {
        let (Some(flags), Some(data)) = (self.register(UART_FR), self.register(UART_DR)) else {
            return;
        };
        unsafe {
            while flags.read_volatile() & FR_TX_FULL != 0 {
                core::hint::spin_loop();
            }
            data.write_volatile(u32::from(byte));
        }
    }

    fn read(&self) -> Option<Input> {
        let flags = self.register(UART_FR)?;
        let data = self.register(UART_DR)?;
        // SAFETY: both registers lie in the UART's mapping.
        let received = unsafe {
            if flags.read_volatile() & FR_RX_EMPTY != 0 {
                return None;
            }
            data.read_volatile()
        };
        Some(match received & DR_BREAK {
            0 => Input::Byte(received as u8),
            _ => Input::Break,
        })
    }
}
