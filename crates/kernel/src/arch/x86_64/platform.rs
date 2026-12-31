use alloc::vec::Vec;
use core::arch::x86_64::__cpuid;

use super::{
    apic, clock, cpu, exception, kvm, machine_check, microcode, paging, random, serial, smp, X86_64,
};
use crate::{
    acpi::{ByteRegister, Fadt, Madt},
    arch::contract::platform::{CpuStart, Platform},
    irq::{LineHandler, Msi},
    percpu,
    time::{self, Instant},
};

fn write_byte(register: &ByteRegister, value: u8) {
    match register {
        ByteRegister::Port(port) => cpu::outb(*port, value),
        ByteRegister::Memory(register) => register.write(0, value),
    }
}

/// Gives the chipset some 20 ms. Counts reads of a port, of close to 1 us each,
/// rather than time, which may not run yet.
fn settle() {
    const POST_CODE: u16 = 0x80;
    for _ in 0..20_000 {
        cpu::inb(POST_CODE);
    }
}

impl Platform for X86_64 {
    const LINE_CONTROLLER: &'static str = "IO-APIC";

    fn init_platform(madt: &Madt) {
        apic::init(madt);
        clock::calibrate();
        apic::enable_timer();
        kvm::share_acknowledgements();
        kvm::count_stolen_time();
        machine_check::init_cpu();
        cpu::name_cpu(percpu::this().id);
        microcode::note(percpu::this().id);
        serial::serial().enable_receive_interrupt();
        crate::syscall::vsyscall::init();
    }

    fn init_secondary_platform() {
        paging::set_memory_types();
        apic::init_local_apic();
        apic::enable_timer();
        kvm::share_acknowledgements();
        kvm::count_stolen_time();
        machine_check::init_cpu();
        cpu::name_cpu(percpu::this().id);
        microcode::note(percpu::this().id);
    }

    /// The x2APIC ID from CPUID leaf 0xb when the CPU has the leaf, else
    /// the initial APIC ID from leaf 1; neither needs the local APIC
    /// mapped.
    fn hardware_id() -> u64 {
        if __cpuid(0).eax >= 0xb && __cpuid(0xb).ebx != 0 {
            return u64::from(__cpuid(0xb).edx);
        }
        u64::from(__cpuid(1).ebx >> 24)
    }

    fn send_kick(hardware_id: u64) {
        apic::send_kick(hardware_id as u32);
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

    fn allocate_msi(_requester_id: u32, cpus: &[usize]) -> Result<Vec<(Msi, usize)>, &'static str> {
        apic::allocate_msi(cpus)
    }

    fn serve_pin(
        _pin: u8,
        line: u8,
        device: &'static str,
        handler: LineHandler,
    ) -> Result<(), &'static str> {
        apic::serve_pin(line, device, handler)
    }

    /// Stores reach memory and devices in program order on x86_64.
    fn io_barrier() {
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }

    fn clock_ticks() -> u64 {
        cpu::read_tsc()
    }

    fn clock_hz() -> u64 {
        clock::tsc_hz()
    }

    #[inline(always)]
    fn timing() -> u64 {
        cpu::read_tsc_unordered()
    }

    fn hardware_random(bytes: &mut [u8]) -> bool {
        random::fill(bytes)
    }

    fn arm_timer(deadline: Instant) {
        if apic::timer_takes_deadlines() {
            return apic::start_timer_until(time::ticks_at(deadline));
        }
        let nanos = deadline.as_nanos().saturating_sub(time::now().as_nanos());
        let count = u128::from(nanos) * u128::from(clock::apic_timer_hz()) / 1_000_000_000;
        apic::start_timer(count.clamp(1, u128::from(u32::MAX)) as u32);
    }

    fn let_only_timer_in(deadline: Instant) {
        apic::let_only_timer_in();
        Self::arm_timer(deadline);
    }

    #[cfg(feature = "ktest")]
    fn let_all_in() {
        apic::let_all_in();
    }

    fn rtc_unix_seconds() -> Option<u64> {
        clock::rtc_unix_seconds()
    }

    /// The FADT's reset register, then the line of the keyboard controller, the
    /// reset control register of the chipset and a fault that no CPU survives,
    /// as firmware does not always tell of a register that works.
    fn reset(fadt: &Fadt) {
        const KEYBOARD_CONTROLLER: u16 = 0x64;
        const PULSE_RESET: u8 = 0xfe;
        const RESET_CONTROL: u16 = 0xcf9;
        const HARD: u8 = 1 << 1;
        const RESET_CPU: u8 = 1 << 2;
        if let Some((register, value)) = &fadt.reset {
            write_byte(register, *value);
            settle();
        }
        cpu::outb(KEYBOARD_CONTROLLER, PULSE_RESET);
        settle();
        // The edge of the second bit resets, as the first one says.
        cpu::outb(RESET_CONTROL, HARD);
        cpu::outb(RESET_CONTROL, HARD | RESET_CPU);
        settle();
        exception::fault_for_good()
    }

    fn power_off(fadt: &Fadt) {
        const SCI_EN: u16 = 1 << 0;
        const SLP_TYP: u16 = 0b111 << 10;
        const SLP_EN: u16 = 1 << 13;
        let Some(soft_off) = fadt.soft_off else {
            if let Some((register, value)) = &fadt.sleep_control {
                write_byte(register, *value);
            }
            return;
        };
        let control = soft_off.pm1a_control;
        let handover = soft_off
            .acpi_enable
            .filter(|_| cpu::inw(control) & SCI_EN == 0);
        if let Some((smi_command, acpi_enable)) = handover {
            cpu::outb(smi_command, acpi_enable);
            // The firmware sets SCI_EN once it has handed ACPI over. This
            // counts reads rather than time, which may not run yet.
            for _ in 0..1_000_000 {
                if cpu::inw(control) & SCI_EN != 0 {
                    break;
                }
                core::hint::spin_loop();
            }
        }
        let enter = |port: u16, sleep_type: u16| {
            let kept = cpu::inw(port) & !(SLP_TYP | SLP_EN);
            cpu::outw(port, kept | (sleep_type << 10 & SLP_TYP) | SLP_EN);
        };
        enter(control, soft_off.sleep_type_a);
        if let Some(port) = soft_off.pm1b_control {
            enter(port, soft_off.sleep_type_b);
        }
    }
}
