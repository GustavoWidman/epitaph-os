//! Tests of what the boards of the other tests do not have.

use alloc::boxed::Box;
use core::sync::atomic::{AtomicU64, Ordering};

use spcr::Width;

use super::{platform::map_area, serial::Spaced, Aarch64};
use crate::{
    acpi::{ByteRegister, Fadt},
    arch::{contract::serial::Input, ns16550::Ns16550, Platform},
    dma::Shared,
    mm::{frame, PhysAddr},
    mmio::Registers,
    test::{check, Test, TestResult},
};

pub(crate) const TESTS: &[Test] = &[
    ("serial_16550", serial_16550),
    ("reset", reset),
    ("stolen_time_area", stolen_time_area),
];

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

/// A machine whose PSCI does not reset it has a register that does.
fn reset() -> TestResult {
    let memory: &'static Shared = Box::leak(Box::new(Shared::new(4096)?));
    let register = |offset, value| {
        let registers = Registers::simulated(memory).window(offset, 1)?;
        Ok::<_, &str>(Some((ByteRegister::Memory(registers), value)))
    };
    let fadt = Fadt {
        soft_off: None,
        sleep_control: register(1, 0x34)?,
        psci: None,
        reset: register(0, 0x12)?,
        timer: None,
    };
    Aarch64::reset(&fadt);
    let written = [0, 1].map(|offset| memory.load::<u8>(offset));
    check(written == [0x12, 0], "a reset without its register")?;
    Aarch64::power_off(&fadt);
    check(
        memory.load::<u8>(1) == 0x34,
        "no way to turn the machine off",
    )
}

/// What a host counts for a CPU is read where the host says that it is, and
/// left alone in a layout of another revision.
fn stolen_time_area() -> TestResult {
    const OFFSET: u64 = 192;
    let page = frame::alloc_zeroed_frames(0).ok_or("no memory for a page")?;
    let address = PhysAddr::new(page.as_u64() + OFFSET);
    let host = address.to_virt().as_ptr::<u64>();
    // SAFETY: nobody else has the page, which stays mapped and is not freed.
    let (header, stolen) = unsafe { (AtomicU64::from_ptr(host), AtomicU64::from_ptr(host.add(1))) };
    stolen.store(12345, Ordering::Relaxed);
    let area = map_area(address).ok_or("a count that is not found")?;
    // SAFETY: as above.
    let area = unsafe { area.as_ref() };
    check(area.read() == 12345, "another count than the host's")?;
    stolen.fetch_add(1, Ordering::Release);
    check(area.read() == 12346, "a count that stands still")?;
    for other in [1, 1 << 32] {
        header.store(other, Ordering::Relaxed);
        check(map_area(address).is_none(), "a layout that is not known")?;
    }
    Ok(())
}
