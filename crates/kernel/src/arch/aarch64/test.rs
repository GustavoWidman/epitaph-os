//! Tests of what the boards of the other tests do not have.

use alloc::boxed::Box;

use spcr::Width;

use super::serial::Spaced;
use crate::{
    arch::{contract::serial::Input, ns16550::Ns16550},
    dma::Shared,
    mmio::Registers,
    test::{check, Test, TestResult},
};

pub(crate) const TESTS: &[Test] = &[("serial_16550", serial_16550)];

/// The driver of the 16550 finds the registers wherever a machine has them.
fn serial_16550() -> TestResult {
    [Width::Byte, Width::Half, Width::Word]
        .into_iter()
        .try_for_each(drives)
}

fn drives(width: Width) -> TestResult {
    const LINE_STATUS: usize = 5;
    const ROOM_AND_BYTE: u8 = 0x61;
    const ROOM_AND_BREAK: u8 = 0x71;
    let memory: &'static Shared = Box::leak(Box::new(Shared::new(4096)?));
    let place = |register: usize| register * width as usize;
    let port = Ns16550::new(Spaced {
        registers: Registers::simulated(memory),
        width,
    });
    check(port.room() == 0, "room without the status that says so")?;

    memory.store(place(LINE_STATUS), ROOM_AND_BYTE);
    port.enable_receive_interrupt();
    let written = [1, 4].map(|register| memory.load::<u8>(place(register)));
    check(written == [0x01, 0x0b], "a port that is not set up")?;
    check(port.room() == 1, "no room for a byte")?;
    port.put(b'e');
    check(memory.load::<u8>(place(0)) == b'e', "a byte that is lost")?;
    check(port.receive() == Some(Input::Byte(b'e')), "no byte to read")?;
    memory.store(place(LINE_STATUS), ROOM_AND_BREAK);
    check(port.receive() == Some(Input::Break), "no break")
}
