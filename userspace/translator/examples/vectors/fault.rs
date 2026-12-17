//! Locate synchronous faults in the code cache. Only the guest thread
//! enters generated code. A handler runs on that same thread and makes
//! no allocation, takes no lock and can retry an ordered access after patching it.

use crate::dispatch::Cache;
use abi::{SigactionFlags as Flags, Siginfo};
use std::io::{Error, Result};
use std::ptr;
use std::sync::atomic::{AtomicPtr, Ordering};

#[cfg(target_arch = "aarch64")]
pub(crate) use abi::aarch64::Ucontext;
#[cfg(target_arch = "x86_64")]
pub(crate) use abi::x86_64::Ucontext;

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
    install_with(report)
}

/// Tests can resume a protected transfer after checking its fault frame.
pub(crate) fn install_with(
    segv: extern "C" fn(i32, *const Siginfo, *const Ucontext),
) -> Result<()> {
    let mut action = Action {
        handler: report,
        mask: [0; 16],
        flags: (Flags::SA_SIGINFO | Flags::SA_NODEFER).0 as i32,
        restorer: 0,
    };
    for signal in [SIGBUS, SIGSEGV, SIGFPE] {
        if signal == SIGSEGV {
            action.handler = segv;
        } else {
            action.handler = report;
        }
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

/// Restore State from an interrupted unit. The caller must pass the
/// current thread's live synchronous signal frame.
pub(crate) unsafe fn recover(context: &Ucontext) -> Option<u64> {
    let active = ACTIVE.load(Ordering::Acquire);
    #[cfg(target_arch = "x86_64")]
    let host = context.uc_mcontext.rip;
    #[cfg(target_arch = "aarch64")]
    let host = context.uc_mcontext.pc;
    // SAFETY: during() keeps this cache alive and immutable until the
    // interrupted call returns. A unit site implies a live State base.
    unsafe {
        let (site, unit) = active.as_ref()?.site(host)?;
        restore(site, unit, context);
        Some(site.pc)
    }
}

extern "C" fn report(sig: i32, _info: *const Siginfo, context: *const Ucontext) {
    #[cfg(target_arch = "aarch64")]
    if sig == SIGBUS {
        let active = ACTIVE.load(Ordering::Acquire);
        // SAFETY: SA_SIGINFO supplies both pointers, and during() holds
        // the cache while this single guest thread is interrupted.
        unsafe {
            if (*_info).si_code == 1
                && active
                    .as_ref()
                    .is_some_and(|cache| cache.align((*context).uc_mcontext.pc))
            {
                return;
            }
        }
    }
    // SAFETY: SA_SIGINFO supplies the live synchronous frame.
    if let Some(pc) = unsafe { recover(&*context) } {
        let mut message = *b"translator: memory or arithmetic fault at 0x0000000000000000\n";
        for (index, byte) in message.iter_mut().rev().skip(1).take(16).enumerate() {
            *byte = b"0123456789abcdef"[((pc >> (4 * index)) & 15) as usize]
        }
        // SAFETY: write is async-signal-safe. The buffer lives on
        // this handler's stack and is fully initialized.
        unsafe { write(2, message.as_ptr().cast(), message.len()) };
    }
    if sig == SIGBUS {
        // SAFETY: SIG_DFL is zero. Only SIGBUS can be handled repeatedly.
        unsafe { signal(SIGBUS, 0) };
    }
    crate::memory::fault(sig)
}

/// Reconstruct the guest immediately before the faulting instruction.
/// The state pointer must belong to a running translated unit.
unsafe fn restore(site: translate::Site, unit: &translate::Unit, context: &Ucontext) {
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
    state.pc = site.pc;
    #[cfg(target_arch = "x86_64")]
    if unit.guest == translate::Arch::X86 && host.fpstate != 0 {
        // SAFETY: A non-null fpstate in the live Linux signal frame
        // points to at least the legacy FXSAVE region.
        let fp = unsafe { &*(host.fpstate as *const abi::x86_64::Fpstate) };
        state.mxcsr.0 = u64::from(fp.mxcsr);
    }
    #[cfg(target_arch = "x86_64")]
    for (n, slot) in unit.locals.iter().enumerate() {
        if let Some(r) = slot {
            state.r[*r as usize] = gprs[10 + n];
        }
    }
    #[cfg(target_arch = "x86_64")]
    if let Some(flags) = site.flags.arm_flags(host.eflags) {
        state.flags[..4].copy_from_slice(&flags);
    }
    for &(guest, reg) in translate::registers(crate::HOST) {
        state.r[guest as usize] = gprs[reg as usize];
    }
    #[cfg(target_arch = "x86_64")]
    if site.flags == translate::FlagSource::SavedRbx {
        state.r[3] = host.r10;
    }
    #[cfg(target_arch = "aarch64")]
    if unit.guest == translate::Arch::X86 {
        state.flags[..6].copy_from_slice(&site.flags.recover(host.pstate, &gprs));
    }
    #[cfg(target_arch = "aarch64")]
    if let Some((status, bytes)) = vectors(&host.__reserved.bytes) {
        if unit.guest == translate::Arch::X86 {
            state.mxcsr.accumulate(status);
        }
        for (pair, src) in state.v[..16].iter_mut().zip(bytes.as_chunks::<16>().0) {
            pair[0] = u64::from_le_bytes(src[..8].try_into().unwrap());
            pair[1] = u64::from_le_bytes(src[8..].try_into().unwrap());
        }
    }
}

#[cfg(target_arch = "aarch64")]
fn vectors(mut records: &[u8]) -> Option<(u32, &[u8])> {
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
            let offset = std::mem::offset_of!(FpsimdContext, fpsr);
            let status = record.get(offset..offset + 4)?.try_into().ok()?;
            return Some((
                u32::from_le_bytes(status),
                record.get(start..start + 16 * 16)?,
            ));
        }
        records = rest;
    }
    None
}

#[cfg(all(test, target_arch = "aarch64"))]
#[test]
fn interrupted_product_restores_pinned_registers_and_flags() {
    use abi::{
        aarch64::{FpsimdContext, FPSIMD_MAGIC},
        Pod,
    };
    use translate::{Arch, Features, State};
    // IMUL EAX,ECX; MOV EBX,[RSI-1]; ADD EAX,EDX.
    let bytes = [0x0f, 0xaf, 0xc1, 0x8b, 0x5e, 0xff, 0x01, 0xd0];
    let u = translate::unit(
        Arch::X86,
        Arch::Arm,
        Features {
            rcpc: true,
            rcpc2: true,
            ..Features::default()
        },
        0,
        0,
        |pc| bytes.get(pc as usize..),
    )
    .unwrap();
    let mut context = Ucontext::zeroed();
    let host = &mut context.uc_mcontext;
    for &(guest, r) in translate::registers(Arch::Arm) {
        host.regs[r as usize] = 0x100 + u64::from(guest);
    }
    host.regs[4] = 1 << 34;
    host.regs[27] = 3;
    host.regs[28] = 16;
    host.pstate = 1 << 31;
    let mut fp = FpsimdContext::zeroed();
    fp.fpsr = 0x0800_009f;
    fp.head.magic = FPSIMD_MAGIC;
    fp.head.size = std::mem::size_of_val(&fp) as u32;
    for (i, v) in fp.vregs.iter_mut().enumerate() {
        *v = (i as u128) << 64 | (i as u128 + 50)
    }
    let bytes = &mut host.__reserved.bytes;
    // A preceding record tests the size walk in the signal context.
    bytes[..4].copy_from_slice(&abi::aarch64::ESR_MAGIC.to_le_bytes());
    bytes[4..8].copy_from_slice(&16u32.to_le_bytes());
    bytes[16..16 + fp.as_bytes().len()].copy_from_slice(fp.as_bytes());
    let mut count = 0;
    for site in u.text.sites.iter().filter(|s| s.pc == 3) {
        let mut state = State::default();
        context.uc_mcontext.regs[0] = std::ptr::from_mut(&mut state) as u64;
        // SAFETY: The synthetic frame points at the live, exclusively
        // borrowed state above, in the documented unit entry register.
        unsafe { restore(*site, &u, &context) }
        assert_eq!(state.pc, 3);
        assert_eq!(state.mxcsr.0, 0x1fbd);
        assert_eq!(state.flags[..6], [1, 0, 1, 1, 1, 1]);
        for i in 0..16 {
            assert_eq!(state.r[i], 0x100 + i as u64);
            assert_eq!(state.v[i], [66 + i as u64, 16 + i as u64]);
        }
        count += 1;
    }
    assert_eq!(count, 2);
}
