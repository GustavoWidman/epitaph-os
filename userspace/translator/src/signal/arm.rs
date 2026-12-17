//! The AArch64 frame is followed by a frame record for unwinders.
use super::*;
use abi::aarch64::{Aarch64Ctx, FpsimdContext, Ucontext, FPSIMD_MAGIC};
const FLAGS: [u32; 4] = [29, 30, 31, 28];
const INFO: u64 = size_of::<Siginfo>() as u64;
const FP_SIZE: usize = size_of::<FpsimdContext>();

pub(super) fn push(s: &mut State, d: &Delivery) -> Option<()> {
    let top = if d.stack == 0 { s.r[SP] } else { d.stack };
    let record = top.checked_sub(16)? & !15;
    let base = record.checked_sub(INFO + size_of::<Ucontext>() as u64)? & !15;
    let mut u = Ucontext {
        uc_stack: d.altstack,
        uc_sigmask: d.mask,
        ..Ucontext::zeroed()
    };
    let m = &mut u.uc_mcontext;
    m.regs.copy_from_slice(&s.r[..31]);
    m.sp = s.r[SP];
    m.pc = s.pc;
    m.fault_address = fault_address(d);
    for (value, bit) in s.flags.into_iter().zip(FLAGS) {
        m.pstate |= value << bit;
    }
    let fp = FpsimdContext {
        head: Aarch64Ctx {
            magic: FPSIMD_MAGIC,
            size: FP_SIZE as u32,
        },
        fpsr: s.fpsr as u32,
        fpcr: s.fpcr as u32,
        vregs: s.v.map(|[a, b]| u128::from(a) | u128::from(b) << 64),
    };
    m.__reserved.bytes[..FP_SIZE].copy_from_slice(fp.as_bytes());
    if !(access::write(record, &[s.r[29], s.r[30]])
        && access::write(base, &d.info)
        && access::write(base + INFO, &u))
    {
        return None;
    }
    s.r[0] = d.info.si_signo as u64;
    if d.flags & SigactionFlags::SA_SIGINFO.0 != 0 {
        s.r[1] = base;
        s.r[2] = base + INFO;
    }
    s.r[29] = record;
    s.r[30] = if d.flags & SigactionFlags::SA_RESTORER.0 != 0 {
        d.restorer
    } else {
        crate::vdso::restorer()?
    };
    s.r[SP] = base;
    s.pc = d.handler;
    s.exclusive = [0; 2];
    Some(())
}

fn fpsimd(mut bytes: &[u8]) -> Option<FpsimdContext> {
    let mut found = None;
    loop {
        let head = Aarch64Ctx::read_from(bytes)?;
        if head.magic == 0 {
            return found;
        }
        let size = head.size as usize;
        if size == 0 || !size.is_multiple_of(16) {
            return None;
        }
        if head.magic == FPSIMD_MAGIC && size == FP_SIZE {
            found = FpsimdContext::read_from(bytes);
        }
        bytes = bytes.get(size..)?;
    }
}

pub(super) fn pop(s: &mut State) -> Option<()> {
    if s.r[SP] & 15 != 0 {
        return None;
    }
    let u: Ucontext = access::value(s.r[SP].checked_add(INFO)?)?;
    let m = &u.uc_mcontext;
    if m.pstate & 31 != 0 {
        return None;
    }
    let f = fpsimd(&m.__reserved.bytes)?;
    s.fpsr = u64::from(f.fpsr);
    s.fpcr = u64::from(f.fpcr);
    s.v = f.vregs.map(|v| [v as u64, (v >> 64) as u64]);
    s.r[..31].copy_from_slice(&m.regs);
    s.r[SP] = m.sp;
    s.pc = m.pc;
    s.flags[..4].copy_from_slice(&FLAGS.map(|bit| (m.pstate >> bit) & 1));
    translation::restore(u.uc_sigmask, &u.uc_stack, m.sp).ok()
}
