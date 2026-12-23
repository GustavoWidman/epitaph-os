#[cfg(not(test))]
core::arch::global_asm!(include_str!("../../asm/x86_64_switch.asm"));

use core::arch::asm;

use super::{cpu, exception, gdt, leaks, user, X86_64};
use crate::arch::contract::context::Context;

pub(super) const IA32_GS_BASE: u32 = 0xc000_0101;
/// The base that the next `swapgs` loads: the program's while the kernel runs.
pub(super) const IA32_KERNEL_GS_BASE: u32 = 0xc000_0102;

unsafe extern "C" {
    fn x86_64_switch_context(save: *mut usize, next: usize);
    fn x86_64_task_trampoline();
}

impl Context for X86_64 {
    type CpuLocal = gdt::CpuLocal;

    const MACHINE: backtrace::Machine = backtrace::Machine::X86_64;

    fn new_cpu_local() -> Self::CpuLocal {
        gdt::CpuLocal::new()
    }

    unsafe fn install_cpu_local(local: &'static Self::CpuLocal, percpu: usize) {
        unsafe { local.load() };
        exception::use_interrupt_stacks();
        user::init_cpu();
        leaks::init_cpu();
        cpu::write_msr(IA32_GS_BASE, percpu as u64);
        cpu::write_msr(IA32_KERNEL_GS_BASE, 0);
        local.set_percpu(percpu);
    }

    fn percpu_base() -> usize {
        let base: usize;
        unsafe {
            asm!("mov {}, gs:[0]", out(reg) base, options(readonly, nostack, preserves_flags))
        };
        base
    }

    fn set_kernel_stack(local: &Self::CpuLocal, top: usize) {
        local.set_rsp0(top);
    }

    unsafe fn initial_frame(
        stack_top: usize,
        entry: extern "C" fn(usize) -> !,
        arg: usize,
    ) -> usize {
        // r15, r14, r13, r12, rbx, rbp, return address; the trampoline then
        // calls with the stack 16-byte aligned.
        let frame = [
            0,
            0,
            0,
            arg,
            entry as usize,
            0,
            x86_64_task_trampoline as *const () as usize,
        ];
        let sp = stack_top - 16 - size_of_val(&frame);
        unsafe { (sp as *mut [usize; 7]).write(frame) };
        sp
    }

    unsafe fn switch(save: *mut usize, next: usize) {
        unsafe { x86_64_switch_context(save, next) };
    }

    unsafe fn call_on_stack(stack_top: usize, entry: extern "C" fn(usize), arg: usize) {
        unsafe {
            asm!(
                "xchg rsp, r12",
                "call {entry}",
                "mov rsp, r12",
                entry = in(reg) entry,
                inout("r12") stack_top => _,
                inout("rdi") arg => _,
                clobber_abi("C"),
            )
        };
    }
}
