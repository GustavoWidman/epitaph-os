#[cfg(not(test))]
core::arch::global_asm!(include_str!("../../asm/aarch64_switch.S"));

use core::arch::asm;

use super::{control, debug, features, Aarch64};
use crate::arch::contract::context::Context;

unsafe extern "C" {
    fn aarch64_switch_context(save: *mut usize, next: usize);
    fn aarch64_task_trampoline();
}

impl Context for Aarch64 {
    type CpuLocal = ();

    const MACHINE: backtrace::Machine = backtrace::Machine::Aarch64;

    fn new_cpu_local() -> Self::CpuLocal {}

    unsafe fn install_cpu_local(_local: &'static Self::CpuLocal, percpu: usize) {
        unsafe {
            asm!("msr tpidr_el1, {}", in(reg) percpu, options(nomem, nostack, preserves_flags))
        };
        control::init_cpu();
        debug::init_cpu();
        features::init_cpu();
    }

    fn percpu_base() -> usize {
        let base: usize;
        unsafe {
            asm!("mrs {}, tpidr_el1", out(reg) base, options(nomem, nostack, preserves_flags))
        };
        base
    }

    /// An exception from EL0 lands on SP_EL1, which holds whatever the
    /// kernel left there when it returned to user space.
    fn set_kernel_stack(_local: &Self::CpuLocal, _top: usize) {}

    unsafe fn initial_frame(
        stack_top: usize,
        entry: extern "C" fn(usize) -> !,
        arg: usize,
    ) -> usize {
        // x19 to x30, as the switch saves them.
        let mut frame = [0usize; 12];
        frame[0] = entry as usize;
        frame[1] = arg;
        frame[11] = aarch64_task_trampoline as *const () as usize;
        let sp = stack_top - size_of_val(&frame);
        unsafe { (sp as *mut [usize; 12]).write(frame) };
        sp
    }

    unsafe fn switch(save: *mut usize, next: usize) {
        unsafe { aarch64_switch_context(save, next) };
    }

    unsafe fn call_on_stack(stack_top: usize, entry: extern "C" fn(usize), arg: usize) {
        unsafe {
            asm!(
                "mov x9, sp",
                "mov sp, x20",
                "mov x20, x9",
                "blr x10",
                "mov sp, x20",
                inout("x20") stack_top => _,
                inout("x10") entry => _,
                inout("x0") arg => _,
                clobber_abi("C"),
            )
        };
    }
}
