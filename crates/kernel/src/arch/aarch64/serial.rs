use core::sync::atomic::{AtomicUsize, Ordering};

use crate::{arch::contract::serial, mm::paging::map_mmio, mm::PhysAddr};

/// PL011 on QEMU `virt`.
const UART_PHYS: u64 = 0x0900_0000;
const UART_DR: usize = 0x000;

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
}

impl serial::Serial for SerialPort {
    fn init(&self) {
        let base = map_mmio(PhysAddr::new(UART_PHYS), 4096).expect("cannot map the UART");
        self.base.store(base.as_u64() as usize, Ordering::Release);
    }

    /// Output before `init` is dropped: the kernel has no device mapping for
    /// the UART until the page allocator exists.
    fn write_byte(&self, byte: u8) {
        let base = self.base.load(Ordering::Acquire);
        if base != 0 {
            unsafe { core::ptr::write_volatile((base + UART_DR) as *mut u32, u32::from(byte)) };
        }
    }
}
