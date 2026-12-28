//! Restartable sequences, `rseq(2)`. A thread registers a structure in its
//! memory, where the kernel keeps the number of the CPU the thread runs on.
//! The structure also names a section of code, which the thread leaves for an
//! address of its choice if it loses the CPU or takes a signal on the way
//! through, or if another thread asks for that with `membarrier(2)`: what it
//! did there for this CPU alone starts over.
//!
//! A switch of threads costs a registered one no more than a note of it.
//! Memory is written on the way to user mode, if the CPU changed, and the
//! section looked at if the thread was switched out of user code.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use abi::{
    ptrace::RseqConfiguration,
    rseq::{Rseq, RseqCs, NO_CPU},
    Errno, Pod, Signal,
};

use super::{current, signal};
use crate::{
    arch::{TrapFrame, UserFrame},
    mm::USER_END,
    percpu, sched, uaccess,
};

/// Whether a structure of `size` bytes can be at `address`.
fn check_place(address: u64, size: u32) -> Result<(), Errno> {
    // A structure of the first version's size has only its alignment, which
    // is the same.
    let fits = size as usize >= size_of::<Rseq>();
    if !fits || !address.is_multiple_of(Rseq::ALIGN as u64) {
        return Err(Errno::EINVAL);
    }
    if address == 0 || address > USER_END - u64::from(size) {
        return Err(Errno::EFAULT);
    }
    Ok(())
}

/// What a thread registered. The thread itself changes it; the scheduler
/// notes a switch while the thread does not run, and an interrupt on its CPU
/// that it is to leave its section.
#[derive(Default)]
pub struct Registration {
    /// Where the structure is, or 0 without one.
    address: AtomicU64,
    size: AtomicU32,
    signature: AtomicU32,
    /// The CPU that the structure names.
    cpu: AtomicU32,
    /// The thread lost a CPU, or was told to leave the section of code, since
    /// that was last looked at.
    was_switched: AtomicBool,
}

impl Registration {
    pub fn register(&self, address: u64, size: u32, signature: u32) -> Result<(), Errno> {
        if self.is_registered() {
            self.check(address, size, signature)?;
            return Err(Errno::EBUSY);
        }
        check_place(address, size)?;
        uaccess::write(address, &unregistered())?;
        self.size.store(size, Ordering::Relaxed);
        self.signature.store(signature, Ordering::Relaxed);
        self.start(address);
        // It learns its CPU on its way to user mode.
        current().thread().notify();
        Ok(())
    }

    pub fn unregister(&self, address: u64, size: u32, signature: u32) -> Result<(), Errno> {
        if !self.is_registered() {
            return Err(Errno::EINVAL);
        }
        self.check(address, size, signature)?;
        uaccess::write(address, &unregistered())?;
        self.forget();
        Ok(())
    }

    /// Whether these are the arguments of the registration.
    fn check(&self, address: u64, size: u32, signature: u32) -> Result<(), Errno> {
        let known = self.configuration();
        if (address, size) != (known.rseq_abi_pointer, known.rseq_abi_size) {
            return Err(Errno::EINVAL);
        }
        match signature == known.signature {
            true => Ok(()),
            false => Err(Errno::EPERM),
        }
    }

    /// The structure went with the memory it was in.
    pub fn forget(&self) {
        self.address.store(0, Ordering::Relaxed);
        self.was_switched.store(false, Ordering::Relaxed);
    }

    /// Takes over the registration of `parent`, for a thread that has yet to
    /// run and has a copy of its memory.
    pub fn inherit(&self, parent: &Registration) {
        for (own, other) in [
            (&self.size, &parent.size),
            (&self.signature, &parent.signature),
        ] {
            own.store(other.load(Ordering::Relaxed), Ordering::Relaxed);
        }
        self.start(parent.address.load(Ordering::Relaxed));
    }

    /// The registration that a thread had under the last kernel, by its
    /// address, size and signature.
    pub(super) fn arrived([address, size, signature]: [u64; 3]) -> Result<Registration, Errno> {
        let registration = Registration::default();
        if address != 0 {
            let number = |value| u32::try_from(value).map_err(|_| Errno::EINVAL);
            let size = number(size)?;
            check_place(address, size)?;
            registration.size.store(size, Ordering::Relaxed);
            let signature = number(signature)?;
            registration.signature.store(signature, Ordering::Relaxed);
            registration.start(address);
        }
        Ok(registration)
    }

    fn start(&self, address: u64) {
        self.cpu.store(NO_CPU, Ordering::Relaxed);
        self.address.store(address, Ordering::Relaxed);
    }

    fn is_registered(&self) -> bool {
        self.address.load(Ordering::Relaxed) != 0
    }

    /// The thread is about to run on `cpu`. Reports whether the structure
    /// names another.
    #[inline]
    pub fn switched_in(&self, cpu: u32) -> bool {
        if !self.is_registered() {
            return false;
        }
        self.was_switched.store(true, Ordering::Relaxed);
        self.cpu.load(Ordering::Relaxed) != cpu
    }

    /// Whether the thread has to leave the section of code it may be in.
    #[inline]
    pub fn was_switched(&self) -> bool {
        self.was_switched.load(Ordering::Relaxed)
    }

    /// What `PTRACE_GET_RSEQ_CONFIGURATION` shows.
    pub fn configuration(&self) -> RseqConfiguration {
        match self.address.load(Ordering::Relaxed) {
            0 => RseqConfiguration::zeroed(),
            address => RseqConfiguration {
                rseq_abi_pointer: address,
                rseq_abi_size: self.size.load(Ordering::Relaxed),
                signature: self.signature.load(Ordering::Relaxed),
                flags: 0,
                pad: 0,
            },
        }
    }

    /// Has the structure name the CPU of the calling thread.
    fn show_cpu(&self, address: u64) -> Result<(), Errno> {
        loop {
            let cpu = percpu::this().id as u32;
            if self.cpu.swap(cpu, Ordering::Relaxed) == cpu {
                return Ok(());
            }
            // A switch from here on has the thread come by again, unless it
            // was before `cpu` was stored: hence the next round.
            uaccess::write(address, &[cpu, cpu])?;
        }
    }

    /// Has `frame` go on where the section of code it is in, if any, says it
    /// starts over. `SIGSEGV` if the section makes no sense.
    pub fn leave_section(&self, frame: &mut TrapFrame) {
        let address = self.address.load(Ordering::Relaxed);
        if address != 0 && self.try_leave_section(address, frame).is_err() {
            signal::force(signal::info(Signal::SIGSEGV, signal::SI_KERNEL));
        }
    }

    fn try_leave_section(&self, address: u64, frame: &mut TrapFrame) -> Result<(), Errno> {
        let field = address + core::mem::offset_of!(Rseq, rseq_cs) as u64;
        let at: u64 = uaccess::read(field)?;
        if at == 0 {
            return Ok(());
        }
        let section: RseqCs = uaccess::read(at)?;
        let is_in = |ip: u64| ip.wrapping_sub(section.start_ip) < section.post_commit_offset;
        if is_in(frame.pc()) {
            let end = section.start_ip.checked_add(section.post_commit_offset);
            let sensible = section.version == 0
                && end.is_some_and(|end| end < USER_END)
                && (4..USER_END).contains(&section.abort_ip)
                && !is_in(section.abort_ip);
            let signature = || uaccess::read::<u32>(section.abort_ip - 4);
            if !sensible || signature()? != self.signature.load(Ordering::Relaxed) {
                return Err(Errno::EINVAL);
            }
            frame.set_pc(section.abort_ip);
        }
        uaccess::write(field, &0u64)
    }
}

/// The structure as a thread without a registration has it.
fn unregistered() -> Rseq {
    Rseq {
        cpu_id: NO_CPU,
        ..Rseq::zeroed()
    }
}

/// Has the thread that runs on this CPU leave the section of code it may be in
/// when it goes on there, for an interrupt.
pub(crate) fn interrupt() {
    sched::with_current(|task| {
        let registration = task.user().map(|thread| &thread.rseq);
        if let Some(registration) = registration.filter(|it| it.is_registered()) {
            registration.was_switched.store(true, Ordering::Relaxed);
        }
    });
}

/// Brings the calling thread's structure up to date on its way to user mode,
/// where it goes on with `frame`. `from_code` says that it came from there by
/// no system call.
pub(crate) fn settle(frame: &mut TrapFrame, from_code: bool) {
    let current = current();
    let registration = &current.thread().rseq;
    let address = registration.address.load(Ordering::Relaxed);
    if address == 0 {
        return;
    }
    if registration.was_switched.swap(false, Ordering::Relaxed) && from_code {
        registration.leave_section(frame);
    }
    if registration.show_cpu(address).is_err() {
        signal::force(signal::info(Signal::SIGSEGV, signal::SI_KERNEL));
    }
}
