use alloc::vec::Vec;
use core::{
    arch::asm,
    ptr::NonNull,
    sync::atomic::{AtomicU32, Ordering},
};

use ::sched::pv_time;

use super::{gic, gicv2m, its, random, serial, smp, timer, Aarch64};
use crate::{
    acpi::{ByteRegister, Fadt, Madt, PsciConduit},
    arch::contract::platform::{CpuStart, Platform},
    irq::{LineHandler, Msi},
    mm::{
        paging::{kernel_root, map, reserve_kernel_pages, PageFlags},
        PhysAddr, VirtAddr, PAGE_SIZE,
    },
    percpu, power,
    sched::stolen_time::{self, Area},
    time::{self, Instant},
};

impl Platform for Aarch64 {
    const LINE_CONTROLLER: &'static str = "GICv3";

    fn init_platform(madt: &Madt) {
        timer::disarm();
        timer::find_clock(madt);
        gic::init(madt);
        count_stolen_time();
        serial::serial().enable_receive_interrupt();
    }

    fn init_secondary_platform() {
        timer::disarm();
        gic::init_cpu();
        count_stolen_time();
    }

    fn hardware_id() -> u64 {
        gic::affinity()
    }

    fn send_kick(hardware_id: u64) {
        gic::send_kick(hardware_id);
    }

    unsafe fn prepare_cpu(
        hardware_id: u64,
        stack_top: usize,
        arg: usize,
    ) -> Result<CpuStart, &'static str> {
        // SAFETY: the caller's.
        unsafe { smp::prepare_cpu(hardware_id, stack_top, arg) }
    }

    fn start_cpu(start: CpuStart) -> Result<(), &'static str> {
        smp::start_cpu(start)
    }

    fn allocate_msi(requester_id: u32, cpus: &[usize]) -> Result<Vec<(Msi, usize)>, &'static str> {
        match its::exists() {
            true => its::allocate_msi(requester_id, cpus),
            false => gicv2m::allocate_msi(cpus),
        }
    }

    fn serve_pin(
        pin: u8,
        _line: u8,
        device: &'static str,
        handler: LineHandler,
    ) -> Result<(), &'static str> {
        gic::serve_pin(pin, device, handler)
    }

    fn io_barrier() {
        unsafe { asm!("dmb oshst", options(nostack, preserves_flags)) };
    }

    fn clock_ticks() -> u64 {
        timer::ticks()
    }

    fn clock_hz() -> u64 {
        timer::hz()
    }

    #[inline(always)]
    fn timing() -> u64 {
        timer::ticks_unordered()
    }

    fn hardware_random(bytes: &mut [u8]) -> bool {
        random::fill(bytes)
    }

    fn arm_timer(deadline: Instant) {
        timer::arm(time::ticks_at(deadline));
    }

    fn let_only_timer_in(deadline: Instant) {
        gic::let_only_timer_in();
        Self::arm_timer(deadline);
    }

    #[cfg(feature = "ktest")]
    fn let_all_in() {
        gic::let_all_in();
    }

    fn rtc_unix_seconds() -> Option<u64> {
        timer::rtc_unix_seconds()
    }

    /// PSCI, which returns only if it cannot, and then the FADT's register.
    fn reset(fadt: &Fadt) {
        const PSCI_SYSTEM_RESET: u64 = 0x8400_0009;
        psci_call(fadt, PSCI_SYSTEM_RESET, 0, 0, 0);
        write_byte(&fadt.reset);
    }

    fn power_off(fadt: &Fadt) {
        const PSCI_SYSTEM_OFF: u64 = 0x8400_0008;
        psci_call(fadt, PSCI_SYSTEM_OFF, 0, 0, 0);
        write_byte(&fadt.sleep_control);
    }
}

/// Writes what the FADT says to the register that it names, if it does, and
/// gives the machine 20 ms to act on it.
fn write_byte(register: &Option<(ByteRegister, u8)>) {
    if let Some((ByteRegister::Memory(register), value)) = register {
        register.write(0, *value);
        let start = timer::ticks();
        while timer::ticks() - start < timer::hz() / 50 {
            core::hint::spin_loop();
        }
    }
}

/// Reads from here on how much time the host takes from this CPU, if it counts
/// that.
///
/// The memory that it counts in is not among what the machine may use, and it
/// does so whether it is asked or not. So there is nothing to end before
/// another kernel starts.
fn count_stolen_time() {
    let fadt = power::fadt();
    let call = |function: u32, about: u32| psci_call(fadt, function.into(), about.into(), 0, 0);
    let found = pv_time::find(call).and_then(|address| map_area(PhysAddr::new(address)));
    if let Some(area) = found {
        // SAFETY: it stays mapped, and nothing else is there.
        unsafe { stolen_time::tell(percpu::this().id, area) };
    }
}

/// Maps what the host counts at `address`, if this kernel knows the layout.
pub(super) fn map_area(address: PhysAddr) -> Option<NonNull<Area>> {
    let offset = address.as_u64() % PAGE_SIZE as u64;
    let page = reserve_kernel_pages(1).ok()?;
    let frame = PhysAddr::new(address.as_u64() - offset);
    // Only a test writes there.
    let flags = match cfg!(feature = "ktest") {
        true => PageFlags::WRITE,
        false => PageFlags::READ,
    };
    map(kernel_root(), page, frame, flags).ok()?;
    let area = NonNull::new(VirtAddr::new(page.as_u64() + offset).as_ptr::<Area>())?;
    // SAFETY: it is mapped for good, and aligned as `address` is.
    let header = unsafe { area.as_ref() };
    let read = |field: &AtomicU32| field.load(Ordering::Relaxed);
    pv_time::is_known(read(&header.revision), read(&header.attributes)).then_some(area)
}

/// Makes the call `function`, of PSCI or another that goes the same way, with
/// up to three arguments through the conduit the FADT names, and returns its
/// result; -1 (`NOT_SUPPORTED`) without a conduit.
pub(super) fn psci_call(fadt: &Fadt, function: u64, a: u64, b: u64, c: u64) -> i64 {
    let mut result = function;
    match fadt.psci {
        Some(PsciConduit::Hvc) => unsafe {
            asm!("hvc #0", inout("x0") result, inout("x1") a => _, inout("x2") b => _, inout("x3") c => _, clobber_abi("C"), options(nostack))
        },
        Some(PsciConduit::Smc) => unsafe {
            asm!("smc #0", inout("x0") result, inout("x1") a => _, inout("x2") b => _, inout("x3") c => _, clobber_abi("C"), options(nostack))
        },
        None => return -1,
    }
    result as i64
}
