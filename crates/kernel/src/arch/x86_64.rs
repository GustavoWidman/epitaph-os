#[cfg(not(test))]
core::arch::global_asm!(include_str!("../asm/x86_64_entry.asm"));
#[cfg(all(not(test), feature = "zombie-test"))]
core::arch::global_asm!(include_str!("../asm/x86_64_zombie.asm"));

use epitaph_boot::BootInfo;

use crate::arch::contract::{
    self,
    boot::BootEntry,
    cpu::Cpu,
    exception::{ExceptionClassifier, ExceptionSelfTest},
};
use crate::exception::ExceptionKind;
use crate::kernel_main;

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

pub(crate) mod serial {
    const COM1_DATA: u16 = 0x3f8;
    #[cfg(feature = "zombie-test")]
    const COM1_LINE_STATUS: u16 = 0x3fd;
    #[cfg(feature = "zombie-test")]
    const LINE_STATUS_DATA_READY: u8 = 1;

    pub(crate) fn write_str(message: &str) {
        for byte in message.bytes() {
            write_byte(byte);
        }
    }

    pub(crate) fn write_byte(byte: u8) {
        unsafe {
            core::arch::asm!(
                "out dx, al",
                in("dx") COM1_DATA,
                in("al") byte,
                options(nomem, nostack, preserves_flags)
            );
        }
    }

    #[cfg(feature = "zombie-test")]
    pub(crate) fn read_byte() -> Option<u8> {
        let mut status = 0u8;
        unsafe {
            core::arch::asm!(
                "in al, dx",
                in("dx") COM1_LINE_STATUS,
                out("al") status,
                options(nomem, nostack, preserves_flags)
            );
        }

        if status & LINE_STATUS_DATA_READY == 0 {
            return None;
        }

        let mut byte = 0u8;
        unsafe {
            core::arch::asm!(
                "in al, dx",
                in("dx") COM1_DATA,
                out("al") byte,
                options(nomem, nostack, preserves_flags)
            );
        }
        Some(byte)
    }
}

#[cfg(feature = "zombie-test")]
pub(crate) mod zombie {
    use core::cell::UnsafeCell;

    use crate::exception::{ExceptionContext, ExceptionSink};

    struct SyncUnsafeCell<T>(UnsafeCell<T>);

    unsafe impl<T> Sync for SyncUnsafeCell<T> {}

    static EXEC_STATE: SyncUnsafeCell<ExecState> =
        SyncUnsafeCell(UnsafeCell::new(ExecState::new()));

    struct ExecState {
        active: bool,
        start: usize,
        len: usize,
        recovery_ip: usize,
        trap: Option<crate::zombie::TrapReply>,
    }

    impl ExecState {
        const fn new() -> Self {
            Self {
                active: false,
                start: 0,
                len: 0,
                recovery_ip: 0,
                trap: None,
            }
        }
    }

    unsafe extern "C" {
        fn zombie_breakpoint_stub();
        fn zombie_exec_invoke(entry: usize);
        fn zombie_exec_recovery();
        static mut zombie_exec_scratch: u8;
    }

    static ZOMBIE_IDT: SyncUnsafeCell<[IdtEntry; 256]> =
        SyncUnsafeCell(UnsafeCell::new([IdtEntry::missing(); 256]));

    pub(crate) fn install() {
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

    pub(crate) fn exec(bytes: &[u8]) -> crate::zombie::TrapReply {
        let scratch = core::ptr::addr_of_mut!(zombie_exec_scratch);
        unsafe {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), scratch, bytes.len());
            scratch.add(bytes.len()).write(b'\xc3');
        }

        begin_exec(scratch as usize, bytes.len());
        set_exec_recovery_ip(zombie_exec_recovery as *const () as usize);
        unsafe {
            zombie_exec_invoke(scratch as usize);
        }
        finish_exec()
    }

    fn begin_exec(start: usize, len: usize) {
        let state = unsafe { &mut *EXEC_STATE.0.get() };
        state.active = true;
        state.start = start;
        state.len = len;
        state.recovery_ip = 0;
        state.trap = None;
    }

    fn set_exec_recovery_ip(recovery_ip: usize) {
        let state = unsafe { &mut *EXEC_STATE.0.get() };
        state.recovery_ip = recovery_ip;
    }

    fn finish_exec() -> crate::zombie::TrapReply {
        let state = unsafe { &mut *EXEC_STATE.0.get() };
        state.active = false;
        state.trap.take().unwrap_or_else(|| {
            crate::zombie::TrapReply::new(0, crate::exception::ExceptionKind::Unknown, 0, None, 0)
        })
    }

    fn handle_breakpoint(trapped_ip: u64, resume_ip: &mut u64) -> bool {
        let state = unsafe { &mut *EXEC_STATE.0.get() };
        if !state.active {
            return false;
        }

        let start = state.start as u64;
        let end = start + state.len as u64;
        if trapped_ip < start || trapped_ip >= end {
            return false;
        }

        state.trap = Some(crate::zombie::TrapReply::new(
            0,
            crate::exception::ExceptionKind::Breakpoint,
            trapped_ip,
            None,
            1,
        ));
        state.active = false;
        *resume_ip = state.recovery_ip as u64;
        true
    }

    #[unsafe(no_mangle)]
    extern "C" fn zombie_breakpoint_entry(
        _registers: *mut SavedRegisters,
        frame: *mut InterruptFrame,
    ) {
        let frame = unsafe { &mut *frame };
        let trapped_ip = frame.rip.saturating_sub(1);
        if handle_breakpoint(trapped_ip, &mut frame.rip) {
            return;
        }

        let sink = crate::exception::serial_exception_sink();
        let mut context =
            ExceptionContext::new(super::classify_exception_vector(super::BREAKPOINT_VECTOR));
        context.instruction_pointer = Some(trapped_ip as usize);
        sink.handle(&context)
    }

    fn code_segment_selector() -> u16 {
        let segment: u16;
        unsafe {
            core::arch::asm!("mov {0:x}, cs", out(reg) segment, options(nomem, nostack, preserves_flags));
        }
        segment
    }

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

    #[repr(C, packed)]
    struct DescriptorTablePointer {
        limit: u16,
        base: u64,
    }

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

    #[repr(C)]
    struct InterruptFrame {
        rip: u64,
        cs: u64,
        rflags: u64,
    }
}
