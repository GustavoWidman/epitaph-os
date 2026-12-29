//! Linux rt_sigframe for an x86 CPU with FXSAVE and no XSAVE.
use super::*;
use abi::{
    x86_64::{Fpstate, Ucontext},
    SigaltStack,
};
const FLAGS: [u32; 7] = [0, 6, 7, 11, 2, 4, 10];
const RED_ZONE: u64 = 128;

/// Whether `sp` is on the alternate stack `stack`, if that stays in its place
/// while a handler runs.
fn is_on(stack: &SigaltStack, sp: u64) -> bool {
    const SS_DISABLE: i32 = 2;
    const SS_AUTODISARM: i32 = i32::MIN;
    let stays = stack.ss_flags & (SS_DISABLE | SS_AUTODISARM) == 0;
    stays && sp > stack.ss_sp && sp - stack.ss_sp <= stack.ss_size
}

pub(super) fn push(s: &mut State, d: &Delivery) -> Option<()> {
    if d.flags & SigactionFlags::SA_RESTORER.0 == 0 {
        return None;
    }
    let top = if d.stack == 0 {
        s.r[SP].checked_sub(RED_ZONE)?
    } else {
        d.stack
    };
    let fp = top.checked_sub(size_of::<Fpstate>() as u64)? & !63;
    let uc = fp.checked_sub((size_of::<Ucontext>() + size_of::<Siginfo>()) as u64)? & !15;
    let base = uc.checked_sub(8)?;
    let info = uc + size_of::<Ucontext>() as u64;
    if (d.stack != 0 || is_on(&d.altstack, s.r[SP])) && base <= d.altstack.ss_sp {
        return None;
    }
    let mut f = Fpstate::zeroed();
    (f.cwd, f.swd, f.twd) = s.x87.save(&mut f.st_space);
    f.mxcsr = s.mxcsr.0 as u32;
    f.mxcsr_mask = 0xffff;
    for (words, v) in f.xmm_space.as_chunks_mut::<4>().0.iter_mut().zip(s.v) {
        words.copy_from_slice(&[
            v[0] as u32,
            (v[0] >> 32) as u32,
            v[1] as u32,
            (v[1] >> 32) as u32,
        ]);
    }
    let mut u = Ucontext {
        uc_flags: 6,
        uc_stack: d.altstack,
        uc_sigmask: d.mask,
        ..Ucontext::zeroed()
    };
    let m = &mut u.uc_mcontext;
    [
        m.rax, m.rcx, m.rdx, m.rbx, m.rsp, m.rbp, m.rsi, m.rdi, m.r8, m.r9, m.r10, m.r11, m.r12,
        m.r13, m.r14, m.r15,
    ] = s.r[..16].try_into().ok()?;
    m.rip = s.pc;
    m.eflags = 0x202 | s.r[translate::X86_EXTRA_FLAGS as usize] & translate::X86_AC_ID;
    for (value, bit) in s.flags.into_iter().zip(FLAGS) {
        m.eflags |= value << bit;
    }
    m.cs = 0x33;
    m.ss = 0x2b;
    // SAFETY: only this thread writes its last exception.
    let trap = unsafe { (*Thread::current()).trap };
    m.err = trap.error;
    m.trapno = trap.number;
    m.oldmask = d.mask;
    m.cr2 = fault_address(d);
    m.fpstate = fp;
    if !(access::write(fp, &f)
        && access::write(uc, &u)
        && access::write(info, &d.info)
        && access::write(base, &d.restorer))
    {
        return None;
    }
    s.r[0] = 0;
    s.r[7] = d.info.si_signo as u64;
    s.r[6] = info;
    s.r[2] = uc;
    s.r[SP] = base;
    s.flags[6] = 0;
    s.x87 = Default::default();
    s.mxcsr = Default::default();
    s.v.fill([0; 2]);
    s.pc = d.handler;
    Some(())
}

pub(super) fn pop(s: &mut State) -> Option<()> {
    let u: Ucontext = access::value(s.r[SP])?;
    let m = u.uc_mcontext;
    if m.fpstate != 0 {
        let f: Fpstate = access::value(m.fpstate)?;
        if f.mxcsr > 0xffff {
            return None;
        }
        s.mxcsr.0 = u64::from(f.mxcsr);
        s.x87.restore(&f.st_space, f.cwd, f.swd, f.twd);
        for (v, w) in s.v.iter_mut().zip(f.xmm_space.as_chunks::<4>().0.iter()) {
            *v = [
                u64::from(w[0]) | u64::from(w[1]) << 32,
                u64::from(w[2]) | u64::from(w[3]) << 32,
            ];
        }
    } else {
        s.x87 = Default::default();
        s.mxcsr = Default::default();
        s.v.fill([0; 2]);
    }
    s.r[..16].copy_from_slice(&[
        m.rax, m.rcx, m.rdx, m.rbx, m.rsp, m.rbp, m.rsi, m.rdi, m.r8, m.r9, m.r10, m.r11, m.r12,
        m.r13, m.r14, m.r15,
    ]);
    s.pc = m.rip;
    // The rest of the slot holds the selectors, which no frame has.
    let extra = &mut s.r[translate::X86_EXTRA_FLAGS as usize];
    *extra = *extra & !translate::X86_AC_ID | m.eflags & translate::X86_AC_ID;
    s.flags = FLAGS.map(|bit| (m.eflags >> bit) & 1);
    translation::restore(u.uc_sigmask, &u.uc_stack, m.rsp).ok()
}
