//! Reconstruct guest state at an instruction inside a translated unit.
#[cfg(target_arch = "aarch64")]
pub(crate) use abi::aarch64::Ucontext;
#[cfg(target_arch = "x86_64")]
pub(crate) use abi::x86_64::Ucontext;

/// Reconstruct the guest immediately before the faulting instruction.
/// The state pointer must belong to a running translated unit.
pub(crate) unsafe fn restore(site: translate::Site, unit: &translate::Unit, context: &Ucontext) {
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
    if host.fpstate != 0 {
        // SAFETY: A non-null fpstate in the live Linux signal frame
        // points to at least the legacy FXSAVE region.
        let fp = unsafe { &*(host.fpstate as *const abi::x86_64::Fpstate) };
        match unit.guest {
            translate::Arch::X86 => state.mxcsr.0 = u64::from(fp.mxcsr),
            translate::Arch::Arm => state.raise(fp.mxcsr),
        }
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
            let start = core::mem::offset_of!(FpsimdContext, vregs)
                + usize::from(translate::ARM_VECTOR_BASE) * 16;
            let offset = core::mem::offset_of!(FpsimdContext, fpsr);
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
