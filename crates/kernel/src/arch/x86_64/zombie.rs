#[cfg(not(test))]
core::arch::global_asm!(include_str!("../../asm/x86_64_zombie.asm"));

use core::cell::UnsafeCell;

use crate::arch::contract;
use crate::exception::{ExceptionContext, ExceptionSink};

use super::idt::{self, IdtEntry, InterruptFrame, SavedRegisters, SyncUnsafeCell};
use super::Arch;

static EXEC_STATE: SyncUnsafeCell<ExecState> = SyncUnsafeCell(UnsafeCell::new(ExecState::new()));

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

impl contract::zombie::Zombie for Arch {
    fn install() {
        install()
    }

    fn exec(bytes: &[u8]) -> crate::zombie::TrapReply {
        exec(bytes)
    }
}

fn install() {
    let idt = unsafe { &mut *ZOMBIE_IDT.0.get() };
    idt[3] = IdtEntry::new(
        zombie_breakpoint_stub as *const () as usize,
        idt::code_segment_selector(),
        0x8e,
    );
    idt::load(idt);
}

fn exec(bytes: &[u8]) -> crate::zombie::TrapReply {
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
extern "C" fn zombie_breakpoint_entry(_registers: *mut SavedRegisters, frame: *mut InterruptFrame) {
    let frame = unsafe { &mut *frame };
    let trapped_ip = frame.rip.saturating_sub(1);
    if handle_breakpoint(trapped_ip, &mut frame.rip) {
        return;
    }

    let sink = crate::exception::serial_exception_sink();
    let mut context = ExceptionContext::new(crate::exception::ExceptionKind::Breakpoint);
    context.instruction_pointer = Some(trapped_ip as usize);
    sink.handle(&context)
}
