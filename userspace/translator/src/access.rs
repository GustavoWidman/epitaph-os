//! A guest pointer may fault even after checking its range. Keep the
//! faultable instructions between two labels, outside Rust references.
use crate::recover::Ucontext;
use crate::{system, thread::Thread};
use abi::{Pod, Siginfo};
use epitaph::translation::START;

unsafe extern "C" {
    fn copy_bytes(dst: *mut u8, src: *const u8, count: usize) -> usize;
    #[cfg(target_arch = "aarch64")]
    fn fetch_bytes(dst: *mut u8, src: *const u8, count: usize) -> usize;
    fn copy_begin();
    fn copy_end();
    fn copy_error();
    fn fault_entry();
}

// SAFETY: leaf routines use only caller-saved registers. On a fault the
// saved count still includes the byte that could not be transferred.
#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".global copy_bytes, copy_begin, copy_end, copy_error, fault_entry",
    ".global fetch_bytes",
    "fetch_bytes:", "cmp x2, #16", "b.lo copy_bytes",
    "copy_begin:", "ldp x3,x4,[x1],#16", "stp x3,x4,[x0],#16",
    "sub x2,x2,#16", "cmp x2,#16", "b.hs copy_begin",
    "copy_bytes:", "cbz x2, copy_end",
    "2:", "ldrb w3, [x1], #1","strb w3, [x0], #1",
    "sub x2, x2, #1", "cbnz x2, 2b",
    "copy_end:", "copy_error:", "mov x0, x2","ret",
    "fault_entry:","b {fault}",fault=sym fault
);
// SAFETY: the fault frame has a return slot. Skip it before rt_sigreturn.
#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".global copy_bytes, copy_begin, copy_end, copy_error, fault_entry",
    "copy_bytes:", "mov rcx,rdx",
    "copy_begin:", "rep movsb",
    "copy_end:", "copy_error:", "mov rax,rcx","ret",
    "fault_entry:","sub rsp,8","call {fault}","add rsp,16",
    "mov eax, {number}","syscall","ud2",
    fault=sym fault,number=const system::number(abi::Sysno::rt_sigreturn)
);

pub fn handler() -> u64 {
    fault_entry as *const () as u64
}

extern "C" fn fault(_signal: i32, _info: &Siginfo, context: &mut Ucontext) {
    #[cfg(target_arch = "aarch64")]
    let pc = &mut context.uc_mcontext.pc;
    #[cfg(target_arch = "x86_64")]
    let pc = &mut context.uc_mcontext.rip;
    let host = *pc;
    let copy = copy_begin as *const () as u64..copy_end as *const () as u64;
    if copy.contains(pc) {
        *pc = copy_error as *const () as u64;
    } else if crate::dispatch::recover(host, _info, context) {
        // Resume the fallback transfer or reenter on the empty host stack.
    } else {
        system::log(format_args!("translator fault at {:#x}\n", host));
        system::fatal(11, host);
    }
    let ptr = Thread::current();
    // SAFETY: only this thread and the kernel on its behalf write handler.
    unsafe { (&raw mut (*ptr).area.handler).write_volatile(handler()) }
}

pub fn read(address: u64, dst: &mut [u8]) -> usize {
    let len = dst.len().min(START.saturating_sub(address) as usize);
    // SAFETY: the destination is borrowed for len bytes. The copy routine
    // checks the source through the page tables and returns on a fault.
    len - unsafe { copy_bytes(dst.as_mut_ptr(), address as *const u8, len) }
}
/// Wide copies can stop before the end of a readable page on fault.
/// Decoding requests one page at a time. Validation needs the full span.
pub fn fetch(address: u64, dst: &mut [u8]) -> usize {
    #[cfg(target_arch = "aarch64")]
    {
        let len = dst.len().min(START.saturating_sub(address) as usize);
        // SAFETY: the same fault fixup covers both loops. Only the
        // borrowed destination is written, in complete pairs and a tail.
        len - unsafe { fetch_bytes(dst.as_mut_ptr(), address as *const u8, len) }
    }
    #[cfg(target_arch = "x86_64")]
    read(address, dst)
}

pub fn value<T: Pod>(address: u64) -> Option<T> {
    let mut out = T::zeroed();
    // SAFETY: Pod has no padding and accepts every bit pattern.
    let bytes = unsafe { core::slice::from_raw_parts_mut((&raw mut out).cast(), size_of::<T>()) };
    (read(address, bytes) == size_of::<T>()).then_some(out)
}

pub fn write<T: Pod>(address: u64, value: &T) -> bool {
    if START.saturating_sub(address) < size_of::<T>() as u64 {
        return false;
    }
    // SAFETY: the source is valid. The copy can write only program memory.
    let copy = || unsafe {
        copy_bytes(
            address as *mut u8,
            value.as_bytes().as_ptr(),
            size_of::<T>(),
        ) == 0
    };
    copy() || (crate::dispatch::unprotect(address, size_of::<T>() as u64) && copy())
}
