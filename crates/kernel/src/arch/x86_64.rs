#[cfg(feature = "zombie-test")]
use core::cell::UnsafeCell;

use epitaph_boot::BootInfo;

use crate::arch::contract::{
    self,
    boot::BootEntry,
    cpu::Cpu,
    exception::{ExceptionClassifier, ExceptionSelfTest},
};
use crate::exception::ExceptionKind;
#[cfg(feature = "zombie-test")]
use crate::exception::{ExceptionContext, ExceptionSink};
use crate::kernel_main;

#[cfg(feature = "zombie-test")]
unsafe extern "C" {
    fn zombie_breakpoint_stub();
    fn zombie_exec_invoke(entry: usize);
    fn zombie_exec_recovery();
}

#[cfg(feature = "zombie-test")]
struct SyncUnsafeCell<T>(UnsafeCell<T>);

#[cfg(feature = "zombie-test")]
unsafe impl<T> Sync for SyncUnsafeCell<T> {}

#[cfg(feature = "zombie-test")]
static ZOMBIE_IDT: SyncUnsafeCell<[IdtEntry; 256]> =
    SyncUnsafeCell(UnsafeCell::new([IdtEntry::missing(); 256]));

pub struct Arch;

const _: () = contract::assert_arch::<Arch>();

const BREAKPOINT_VECTOR: u8 = 3;

#[unsafe(no_mangle)]
pub extern "C" fn arch_entry(boot_info: *const BootInfo) -> ! {
    contract::boot::arch_entry::<Arch>(boot_info)
}

pub fn exception_self_test() -> ! {
    contract::exception::exception_self_test::<Arch>()
}

pub fn classify_exception_vector(vector: u8) -> ExceptionKind {
    contract::exception::classify::<Arch>(vector)
}

pub fn halt() -> ! {
    contract::cpu::halt::<Arch>()
}

impl BootEntry for Arch {
    fn arch_entry(boot_info: *const BootInfo) -> ! {
        kernel_main(boot_info)
    }
}

impl ExceptionSelfTest for Arch {
    fn exception_self_test() -> ! {
        contract::exception::run_self_test::<Self>(
            BREAKPOINT_VECTOR,
            exception_self_test as *const () as usize,
        )
    }
}

impl ExceptionClassifier for Arch {
    type Code = u8;

    fn classify_exception(vector: Self::Code) -> ExceptionKind {
        match vector {
            BREAKPOINT_VECTOR => ExceptionKind::Breakpoint,
            14 => ExceptionKind::PageFault,
            6 => ExceptionKind::UndefinedInstruction,
            13 => ExceptionKind::GeneralProtection,
            8 => ExceptionKind::DoubleFault,
            _ => ExceptionKind::Unknown,
        }
    }
}

impl Cpu for Arch {
    fn halt() -> ! {
        loop {
            unsafe {
                core::arch::asm!("hlt", options(nomem, nostack, preserves_flags));
            }
        }
    }
}

#[cfg(feature = "zombie-test")]
pub(crate) fn install_zombie_breakpoint_handler() {
    let idt = unsafe { &mut *ZOMBIE_IDT.0.get() };
    idt[3] = IdtEntry::new(
        zombie_breakpoint_stub as *const () as usize,
        code_segment_selector(),
    );

    let descriptor = DescriptorTablePointer {
        limit: (core::mem::size_of::<[IdtEntry; 256]>() - 1) as u16,
        base: idt.as_ptr() as u64,
    };

    unsafe {
        core::arch::asm!("lidt [{0}]", in(reg) &descriptor, options(readonly, nostack, preserves_flags));
    }
}

#[cfg(feature = "zombie-test")]
pub(crate) fn set_zombie_exec_recovery_ip(recovery_out: &mut usize) {
    *recovery_out = zombie_exec_recovery as *const () as usize;
}

#[cfg(feature = "zombie-test")]
pub(crate) fn invoke_zombie_exec(entry: usize) {
    unsafe {
        zombie_exec_invoke(entry);
    }
}

#[cfg(feature = "zombie-test")]
#[unsafe(no_mangle)]
extern "C" fn zombie_breakpoint_entry(_registers: *mut SavedRegisters, frame: *mut InterruptFrame) {
    let frame = unsafe { &mut *frame };
    let trapped_ip = frame.rip.saturating_sub(1);
    if crate::zombie::handle_breakpoint(trapped_ip, &mut frame.rip) {
        return;
    }

    let sink = crate::exception::serial_exception_sink();
    let mut context = ExceptionContext::new(classify_exception_vector(3));
    context.instruction_pointer = Some(trapped_ip as usize);
    sink.handle(&context)
}

#[cfg(feature = "zombie-test")]
fn code_segment_selector() -> u16 {
    let segment: u16;
    unsafe {
        core::arch::asm!("mov {0:x}, cs", out(reg) segment, options(nomem, nostack, preserves_flags));
    }
    segment
}

#[cfg(feature = "zombie-test")]
#[repr(C, packed)]
#[derive(Clone, Copy)]
struct IdtEntry {
    offset_low: u16,
    selector: u16,
    ist: u8,
    attributes: u8,
    offset_mid: u16,
    offset_high: u32,
    zero: u32,
}

#[cfg(feature = "zombie-test")]
impl IdtEntry {
    const fn missing() -> Self {
        Self {
            offset_low: 0,
            selector: 0,
            ist: 0,
            attributes: 0,
            offset_mid: 0,
            offset_high: 0,
            zero: 0,
        }
    }

    fn new(handler: usize, selector: u16) -> Self {
        let offset = handler as u64;
        Self {
            offset_low: offset as u16,
            selector,
            ist: 0,
            attributes: 0x8e,
            offset_mid: (offset >> 16) as u16,
            offset_high: (offset >> 32) as u32,
            zero: 0,
        }
    }
}

#[cfg(feature = "zombie-test")]
#[repr(C, packed)]
struct DescriptorTablePointer {
    limit: u16,
    base: u64,
}

#[cfg(feature = "zombie-test")]
#[repr(C)]
struct SavedRegisters {
    r15: u64,
    r14: u64,
    r13: u64,
    r12: u64,
    r11: u64,
    r10: u64,
    r9: u64,
    r8: u64,
    rdi: u64,
    rsi: u64,
    rbp: u64,
    rbx: u64,
    rdx: u64,
    rcx: u64,
    rax: u64,
}

#[cfg(feature = "zombie-test")]
#[repr(C)]
struct InterruptFrame {
    rip: u64,
    cs: u64,
    rflags: u64,
}
