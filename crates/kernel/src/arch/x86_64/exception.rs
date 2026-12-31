#[cfg(not(test))]
core::arch::global_asm!(include_str!("../../asm/x86_64_exception.asm"));
#[cfg(all(not(test), feature = "ktest"))]
core::arch::global_asm!(include_str!("../../asm/x86_64_gdbstub_exception_test.asm"));

use core::{arch::asm, fmt};

use abi::Signal;

use crate::arch::contract::exception as contract;
use crate::exception::{self, ExceptionContext, ExceptionKind};
use crate::mm::{paging, user::Access, VirtAddr, PAGE_SIZE};
use crate::process::signal;
use crate::profile::Interrupted;

use super::{
    apic, control, debug, firmware, fpu, gdt,
    idt::{self, IdtEntry, InterruptFrame, SavedRegisters, SyncUnsafeCell},
    microcode, uaccess,
    user::TrapFrame,
};

const DIVIDE_ERROR_VECTOR: u8 = 0;
const DEBUG_VECTOR: u8 = 1;
const NMI_VECTOR: u8 = 2;
const BREAKPOINT_VECTOR: u8 = 3;
const INVALID_OPCODE_VECTOR: u8 = 6;
const DOUBLE_FAULT_VECTOR: u8 = 8;
const SEGMENT_NOT_PRESENT_VECTOR: u8 = 11;
const STACK_SEGMENT_VECTOR: u8 = 12;
const GENERAL_PROTECTION_VECTOR: u8 = 13;
const PAGE_FAULT_VECTOR: u8 = 14;
const X87_FLOATING_POINT_VECTOR: u8 = 16;
const ALIGNMENT_CHECK_VECTOR: u8 = 17;
const MACHINE_CHECK_VECTOR: u8 = 18;
const SIMD_FLOATING_POINT_VECTOR: u8 = 19;
const FIRST_IRQ_VECTOR: u8 = 32;
const TRAP_STUB_SIZE: usize = 16;
const INTERRUPT_GATE_ATTRIBUTES: u8 = 0x8e;
/// A gate user code may reach with `int3`.
const USER_INTERRUPT_GATE_ATTRIBUTES: u8 = 0xee;

const PAGE_FAULT_WRITE: u64 = 1 << 1;
const PAGE_FAULT_INSTRUCTION: u64 = 1 << 4;

pub struct Exceptions;

struct X86ExceptionMetadata {
    vector: u8,
    error_code: Option<u64>,
}

impl fmt::Display for X86ExceptionMetadata {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "x86_vector={:#04x}", self.vector)?;
        match self.error_code {
            Some(error_code) => write!(f, " x86_error_code={error_code:#018x}"),
            None => Ok(()),
        }
    }
}

unsafe extern "C" {
    fn x86_64_nmi_entry();
    fn x86_64_machine_check_entry();
    fn x86_64_double_fault_entry();
    fn x86_64_trap_stubs();
    fn x86_64_debug_entry();
    #[cfg(feature = "ktest")]
    fn gdbstub_exception_test_loop() -> !;
}

/// Raises an exception that nothing handles, nor what comes of that, on which
/// the CPU shuts down and the chipset resets the machine.
pub(super) fn fault_for_good() -> ! {
    idt::unload();
    unsafe { asm!("ud2", options(noreturn, nomem, nostack)) }
}

static IDT: SyncUnsafeCell<[IdtEntry; 256]> =
    SyncUnsafeCell(core::cell::UnsafeCell::new([IdtEntry::missing(); 256]));

impl Exceptions {
    pub fn install(self) {
        <Self as contract::Exceptions>::install(self)
    }

    pub fn classify(self, vector: u8) -> ExceptionKind {
        <Self as contract::Exceptions>::classify(self, vector)
    }
}

impl contract::Exceptions for Exceptions {
    type Code = u8;

    fn install(self) {
        control::take_from_firmware();
        gdt::load_early();
        let idt = unsafe { &mut *IDT.0.get() };
        for (vector, entry) in idt.iter_mut().enumerate() {
            let attributes = if vector == usize::from(BREAKPOINT_VECTOR) {
                USER_INTERRUPT_GATE_ATTRIBUTES
            } else {
                INTERRUPT_GATE_ATTRIBUTES
            };
            *entry = IdtEntry::new(
                x86_64_trap_stubs as *const () as usize + vector * TRAP_STUB_SIZE,
                gdt::KERNEL_CODE_SELECTOR,
                attributes,
            );
        }
        let own_stack: [(u8, unsafe extern "C" fn()); 4] = [
            (DEBUG_VECTOR, x86_64_debug_entry),
            (NMI_VECTOR, x86_64_nmi_entry),
            (MACHINE_CHECK_VECTOR, x86_64_machine_check_entry),
            (DOUBLE_FAULT_VECTOR, x86_64_double_fault_entry),
        ];
        for (vector, stub) in own_stack {
            idt[usize::from(vector)] = IdtEntry::new(
                stub as *const () as usize,
                gdt::KERNEL_CODE_SELECTOR,
                INTERRUPT_GATE_ATTRIBUTES,
            );
        }
        idt::load(idt);
    }

    fn classify(self, vector: Self::Code) -> ExceptionKind {
        match vector {
            BREAKPOINT_VECTOR => ExceptionKind::Breakpoint,
            PAGE_FAULT_VECTOR => ExceptionKind::PageFault,
            INVALID_OPCODE_VECTOR => ExceptionKind::UndefinedInstruction,
            GENERAL_PROTECTION_VECTOR => ExceptionKind::GeneralProtection,
            DOUBLE_FAULT_VECTOR => ExceptionKind::DoubleFault,
            _ => ExceptionKind::Unknown,
        }
    }
}

/// Loads the IDT that `install` filled, on a CPU that came up after it.
pub(super) fn load() {
    idt::load(unsafe { &*IDT.0.get() });
}

/// Moves double faults, NMIs, debug exceptions and machine checks onto their
/// own stacks, once this CPU's TSS is loaded.
pub(super) fn use_interrupt_stacks() {
    let idt = unsafe { &mut *IDT.0.get() };
    idt[usize::from(DOUBLE_FAULT_VECTOR)].set_ist(gdt::DOUBLE_FAULT_IST);
    idt[usize::from(NMI_VECTOR)].set_ist(gdt::NMI_IST);
    idt[usize::from(DEBUG_VECTOR)].set_ist(gdt::DEBUG_IST);
    idt[usize::from(MACHINE_CHECK_VECTOR)].set_ist(gdt::MACHINE_CHECK_IST);
}

#[cfg(feature = "ktest")]
pub(crate) fn run_probe_loop() -> ! {
    unsafe { gdbstub_exception_test_loop() }
}

/// Every vector without a stack of its own, and debug exceptions: interrupts, and exceptions from
/// user space or the kernel.
#[unsafe(no_mangle)]
extern "C" fn x86_64_trap(frame: &mut TrapFrame) {
    let vector = frame.vector as u8;
    if vector >= FIRST_IRQ_VECTOR {
        if !frame.is_from_user() && crate::firmware::makes_last_calls() {
            apic::end_last(vector);
            if let Some(status) = crate::firmware::overdue(firmware::is_called()) {
                firmware::end_call(frame, status);
            }
            return;
        }
        let from = if frame.is_from_user() {
            uaccess::close_user_pages();
            Interrupted::User
        } else {
            Interrupted::Kernel {
                pc: frame.rip,
                link: None,
                frame: frame.rbp,
            }
        };
        let user = frame.is_from_user();
        crate::irq::on_interrupt_stack(&from, || apic::handle_irq(vector, user));
        if frame.is_from_user() {
            crate::trap::return_to_user(frame);
        }
        return;
    }
    if !frame.is_from_user() {
        if vector == PAGE_FAULT_VECTOR && uaccess::fixup(frame, read_cr2()) {
            return;
        }
        if vector == GENERAL_PROTECTION_VECTOR && microcode::fixup(frame) {
            return;
        }
        let kind = Exceptions.classify(vector).as_str();
        let what = format_args!("{kind} fault_addr={:#x}", read_cr2());
        if let Some(status) = crate::firmware::fault(frame.rip, &what) {
            firmware::end_call(frame, status);
            return;
        }
        report_kernel_exception(frame);
    }
    uaccess::close_user_pages();
    match vector {
        PAGE_FAULT_VECTOR => {
            let access = if frame.error_code & PAGE_FAULT_INSTRUCTION != 0 {
                Access::Execute
            } else if frame.error_code & PAGE_FAULT_WRITE != 0 {
                Access::Write
            } else {
                Access::Read
            };
            crate::trap::user_page_fault(frame, read_cr2(), access)
        }
        DEBUG_VECTOR => {
            let code = debug::user_trap(frame);
            crate::trap::user_exception(frame, Signal::SIGTRAP, code, frame.rip)
        }
        BREAKPOINT_VECTOR => {
            crate::trap::user_exception(frame, Signal::SIGTRAP, signal::SI_KERNEL, 0)
        }
        _ => {
            let (signal, code, address) = match vector {
                DIVIDE_ERROR_VECTOR => (Signal::SIGFPE, signal::FPE_INTDIV, frame.rip),
                X87_FLOATING_POINT_VECTOR | SIMD_FLOATING_POINT_VECTOR => {
                    match fpu::raised(vector == X87_FLOATING_POINT_VECTOR) {
                        Some(code) => (Signal::SIGFPE, code, frame.rip),
                        // Nothing is wrong, so the instruction runs again.
                        None => return crate::trap::return_to_user(frame),
                    }
                }
                INVALID_OPCODE_VECTOR => (Signal::SIGILL, signal::ILL_ILLOPN, frame.rip),
                ALIGNMENT_CHECK_VECTOR => (Signal::SIGBUS, signal::BUS_ADRALN, 0),
                SEGMENT_NOT_PRESENT_VECTOR | STACK_SEGMENT_VECTOR => {
                    (Signal::SIGBUS, signal::SI_KERNEL, 0)
                }
                _ => (Signal::SIGSEGV, signal::SI_KERNEL, 0),
            };
            crate::trap::user_exception(frame, signal, code, address)
        }
    }
}

fn report_kernel_exception(frame: &TrapFrame) -> ! {
    let vector = frame.vector as u8;
    let mut context = ExceptionContext::new(Exceptions.classify(vector));
    if vector == PAGE_FAULT_VECTOR {
        context.faulting_address = Some(read_cr2() as usize);
    }
    context.instruction_pointer = Some(adjusted_instruction_pointer(vector, frame.rip) as usize);
    context.stack_pointer = Some(frame.rsp as usize);
    let metadata = X86ExceptionMetadata {
        vector,
        error_code: error_code_for_vector(vector, frame.error_code),
    };
    exception::report(&context, &metadata)
}

#[unsafe(no_mangle)]
extern "C" fn x86_64_exception_entry(
    vector: u64,
    _registers: *mut SavedRegisters,
    frame: *mut InterruptFrame,
    error_code: u64,
) {
    let frame = unsafe { &mut *frame };
    let vector = vector as u8;
    let mut context = ExceptionContext::new(Exceptions.classify(vector));
    if vector == DOUBLE_FAULT_VECTOR && is_stack_overflow(read_cr2(), frame.rsp) {
        context.kind = ExceptionKind::StackOverflow;
        context.faulting_address = Some(read_cr2() as usize);
    }
    context.instruction_pointer = Some(frame.rip as usize);
    context.stack_pointer = Some(frame.rsp as usize);
    let metadata = X86ExceptionMetadata {
        vector,
        error_code: error_code_for_vector(vector, error_code),
    };
    exception::report(&context, &metadata)
}

/// Whether a double fault came from a stack that ran into the unmapped page
/// below it. The access that faults there, at `fault`, pushes no frame for
/// its page fault on the same stack, which raises the double fault. A
/// function touches each page of its frame in turn, so `fault` lies within
/// a page of the stack pointer.
fn is_stack_overflow(fault: u64, stack_pointer: u64) -> bool {
    fault.abs_diff(stack_pointer) <= PAGE_SIZE as u64
        && !paging::is_mapped(paging::kernel_root(), VirtAddr::new(fault))
}

fn read_cr2() -> u64 {
    let cr2: u64;
    unsafe {
        core::arch::asm!("mov {}, cr2", out(reg) cr2, options(nomem, nostack, preserves_flags));
    }
    cr2
}

fn adjusted_instruction_pointer(vector: u8, instruction_pointer: u64) -> u64 {
    match vector {
        BREAKPOINT_VECTOR => instruction_pointer.saturating_sub(1),
        _ => instruction_pointer,
    }
}

fn error_code_for_vector(vector: u8, error_code: u64) -> Option<u64> {
    match vector {
        DOUBLE_FAULT_VECTOR | GENERAL_PROTECTION_VECTOR | PAGE_FAULT_VECTOR => Some(error_code),
        _ => None,
    }
}
