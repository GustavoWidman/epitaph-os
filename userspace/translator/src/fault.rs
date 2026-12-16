//! Locate synchronous faults in the code cache. Only the guest thread
//! enters generated code. A handler runs on that same thread and makes
//! no allocation, takes no lock and can retry an ordered access after patching it.

use crate::dispatch::Cache;
use abi::{SigactionFlags as Flags, Siginfo};
use std::io::{Error, Result};
use std::ptr;
use std::sync::atomic::{AtomicPtr, Ordering};

#[cfg(target_arch = "aarch64")]
use abi::aarch64::Ucontext;
#[cfg(target_arch = "x86_64")]
use abi::x86_64::Ucontext;

static ACTIVE: AtomicPtr<Cache> = AtomicPtr::new(ptr::null_mut());
const SIGBUS: i32 = 7;
const SIGSEGV: i32 = 11;
const SIGFPE: i32 = 8;

// musl's public sigaction, whose mask is 1024 bits on both targets.
#[repr(C)]
struct Action {
    handler: extern "C" fn(i32, *const Siginfo, *const Ucontext),
    mask: [u64; 16],
    flags: i32,
    restorer: usize,
}

unsafe extern "C" {
    fn signal(sig: i32, handler: usize) -> usize;
    fn sigaction(signal: i32, action: *const Action, old: *mut Action) -> i32;
    fn write(fd: i32, bytes: *const std::ffi::c_void, len: usize) -> isize;
}

pub(crate) fn install() -> Result<()> {
    let mut action = Action {
        handler: report,
        mask: [0; 16],
        flags: (Flags::SA_SIGINFO | Flags::SA_NODEFER).0 as i32,
        restorer: 0,
    };
    for signal in [SIGBUS, SIGSEGV, SIGFPE] {
        if signal != SIGBUS {
            action.flags |= Flags::SA_RESETHAND.0 as i32;
        }
        // SAFETY: The handler has the three-argument signal ABI. musl
        // copies the action and supplies its own signal restorer.
        if unsafe { sigaction(signal, &action, ptr::null_mut()) } != 0 {
            return Err(Error::last_os_error());
        }
    }
    Ok(())
}

pub(crate) fn during(text: &Cache, enter: impl FnOnce() -> usize) -> usize {
    ACTIVE.store(ptr::from_ref(text).cast_mut(), Ordering::Release);
    let token = enter();
    ACTIVE.store(ptr::null_mut(), Ordering::Release);
    token
}

extern "C" fn report(sig: i32, _info: *const Siginfo, context: *const Ucontext) {
    let active = ACTIVE.load(Ordering::Acquire);
    if !active.is_null() {
        // SAFETY: SA_SIGINFO supplies an aligned host context. The only
        // thread in the runtime is interrupted inside during(), which
        // borrows the block, including the immutable sites, across entry.
        let guest = unsafe {
            #[cfg(target_arch = "x86_64")]
            let host = (*context).uc_mcontext.rip;
            #[cfg(target_arch = "aarch64")]
            let host = (*context).uc_mcontext.pc;
            #[cfg(target_arch = "aarch64")]
            if sig == SIGBUS && (*_info).si_code == 1 && (*active).align(host) {
                return;
            }
            (*active).guest_pc(host)
        };
        if let Some((pc, unit)) = guest {
            // SAFETY: A site in generated text owns a live State at the
            // ABI register. This synchronous handler has exclusive use
            // of it until the interrupted instruction resumes or dies.
            unsafe { restore(pc, unit, &*context) };
            let mut message = *b"translator: memory or arithmetic fault at 0x0000000000000000\n";
            for (index, byte) in message.iter_mut().rev().skip(1).take(16).enumerate() {
                *byte = b"0123456789abcdef"[((pc >> (4 * index)) & 15) as usize]
            }
            // SAFETY: write is async-signal-safe. The buffer lives on
            // this handler's stack and is fully initialized.
            unsafe { write(2, message.as_ptr().cast(), message.len()) };
        }
    }
    if sig == SIGBUS {
        // SAFETY: SIG_DFL is zero. Only SIGBUS can be handled repeatedly.
        unsafe { signal(SIGBUS, 0) };
    }
    crate::memory::fault(sig)
}

/// Reconstruct the guest immediately before the faulting instruction.
/// The state pointer must belong to a running translated unit.
unsafe fn restore(pc: u64, unit: &translate::Unit, context: &Ucontext) {
    let host = &context.uc_mcontext;
    #[cfg(target_arch = "x86_64")]
    let (address, gprs) = (
        host.rdi,
        [
            host.rax, host.rcx, host.rdx, host.rbx, host.rsp, host.rbp, host.rsi, host.rdi,
            host.r8, host.r9, host.r10, host.r11, host.r12, host.r13, host.r14, host.r15,
        ],
    );
    #[cfg(target_arch = "aarch64")]
    let (address, gprs) = (host.regs[0], host.regs);
    // SAFETY: The caller verified the interrupted PC belongs to a unit.
    // Its state base is invariant across all guest instructions.
    let state = unsafe { &mut *(address as *mut translate::State) };
    state.pc = pc;
    #[cfg(target_arch = "x86_64")]
    for (n, slot) in unit.locals.iter().enumerate() {
        if let Some(r) = slot {
            state.r[*r as usize] = gprs[10 + n];
        }
    }
    for &(guest, reg) in translate::registers(crate::HOST) {
        state.r[guest as usize] = gprs[reg as usize];
    }
    #[cfg(target_arch = "aarch64")]
    if unit.native_flags {
        let [c, z, n, v] = [29, 30, 31, 28].map(|bit| (host.pstate >> bit) & 1u64);
        let p = u64::from((gprs[27] as u8).count_ones().is_multiple_of(2));
        state.flags[..6].copy_from_slice(&[c ^ 1, z, n, v, p, (gprs[28] >> 4) & 1]);
    }
    #[cfg(target_arch = "aarch64")]
    if let Some(bytes) = vectors(&host.__reserved.bytes) {
        for (pair, src) in state.v[..16].iter_mut().zip(bytes.as_chunks::<16>().0) {
            pair[0] = u64::from_le_bytes(src[..8].try_into().unwrap());
            pair[1] = u64::from_le_bytes(src[8..].try_into().unwrap());
        }
    }
}

#[cfg(target_arch = "aarch64")]
fn vectors(mut records: &[u8]) -> Option<&[u8]> {
    use abi::aarch64::{FpsimdContext, FPSIMD_MAGIC};
    while let Some(header) = records.first_chunk::<8>() {
        let magic = u32::from_le_bytes(header[..4].try_into().ok()?);
        let size = u32::from_le_bytes(header[4..].try_into().ok()?) as usize;
        if size < 8 {
            break;
        }
        let (record, rest) = records.split_at_checked(size)?;
        if magic == FPSIMD_MAGIC {
            let start = std::mem::offset_of!(FpsimdContext, vregs)
                + usize::from(translate::ARM_VECTOR_BASE) * 16;
            return record.get(start..start + 16 * 16);
        }
        records = rest;
    }
    None
}
