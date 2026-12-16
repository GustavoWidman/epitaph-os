//! The threads of a program that a translator runs, which look after the
//! program's registers themselves. [`abi::native::translation`] says what they
//! and the kernel expect of each other; the calls for it are in
//! [`crate::syscall`].

use core::{
    mem::offset_of,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
};

use abi::{
    native::translation::{Area, GONE, SIGNALLED, START},
    Errno, KernelSigaction, Personality, Pod, SigactionFlags, Siginfo,
};

use super::{signal::Restart, Thread, NO_ALTSTACK};
use crate::{
    arch::{CurrentArch, SignalDelivery, TrapFrame, User},
    exec::HOST_PERSONALITY,
    mm::{VirtAddr, USER_END},
    sync::IrqSpinLock,
    uaccess,
};

/// What the kernel knows of one such thread. Only the thread itself changes
/// it.
#[derive(Default)]
pub struct Translation {
    /// The address of its [`Area`], or 0.
    area: AtomicU64,
    /// The translator was told that signals with handlers wait, and the thread
    /// goes on as if there were none until it asks for them.
    announced: AtomicBool,
    /// A signal that the thread's tracer has let through to its handler.
    passed: IrqSpinLock<Option<Siginfo>>,
    /// Its call under way, or its last one, is the program's.
    is_for_program: AtomicBool,
    /// How the program's call starts over that a signal interrupted.
    restart: IrqSpinLock<Option<Restart>>,
}

impl Translation {
    /// Gives the thread the area at `address`, or none for 0.
    pub fn set_area(&self, address: u64) -> Result<(), Errno> {
        if address != 0 {
            let _: Area = uaccess::read(address)?;
        }
        self.area.store(address, Ordering::Relaxed);
        if self.has_announced() {
            self.tell(SIGNALLED);
        }
        Ok(())
    }

    /// Starts with the area at the same address as that of `parent`, of whose
    /// memory the thread has a copy.
    pub(super) fn inherit(&self, parent: &Translation) {
        let area = parent.area.load(Ordering::Relaxed);
        self.area.store(area, Ordering::Relaxed);
    }

    pub(super) fn has_announced(&self) -> bool {
        self.announced.load(Ordering::Relaxed)
    }

    pub(super) fn forget_announced(&self) -> bool {
        self.announced.swap(false, Ordering::Relaxed)
    }

    /// Keeps a signal that only waits for the translator to ask for it, unless
    /// there is one already.
    pub(super) fn pass(&self, info: Siginfo) -> bool {
        let mut passed = self.passed.lock();
        let has_room = passed.is_none();
        passed.get_or_insert(info);
        has_room
    }

    pub(super) fn has_passed(&self) -> bool {
        self.passed.lock().is_some()
    }

    pub(super) fn take_passed(&self) -> Option<Siginfo> {
        self.passed.lock().take()
    }

    pub fn begin_call(&self, is_for_program: bool) {
        self.is_for_program.store(is_for_program, Ordering::Relaxed);
    }

    pub(super) fn is_for_program(&self) -> bool {
        self.is_for_program.load(Ordering::Relaxed)
    }

    /// Has the translator know that signals wait for the thread.
    pub(super) fn announce(&self) {
        self.announced.store(true, Ordering::Relaxed);
        self.tell(SIGNALLED);
    }

    fn tell(&self, state: u32) {
        let area = self.area.load(Ordering::Relaxed);
        if area != 0 {
            // A thread without its area misses its signals.
            let _ = uaccess::write(area + offset_of!(Area, state) as u64, &state);
        }
    }

    pub fn set_restart(&self, restart: Option<Restart>) {
        *self.restart.lock() = restart;
    }

    pub fn take_restart(&self) -> Option<Restart> {
        self.restart.lock().take()
    }
}

impl Thread {
    /// Whether its program is for another architecture.
    #[inline]
    pub fn is_translated(&self) -> bool {
        self.call_work() & super::trace::TRANSLATED != 0
    }

    /// Whether the thread's system call is a translator's own.
    pub fn is_translating(&self) -> bool {
        self.is_translated() && !self.translation.is_for_program()
    }

    /// The personality that the thread's system call goes by.
    pub fn personality(&self) -> Personality {
        match self.is_translating() {
            true => HOST_PERSONALITY,
            false => self.process().personality(),
        }
    }

    /// Lets go of the thread's area, as the thread ends or runs another
    /// program. It still has its memory.
    pub(super) fn leave_translator(&self) {
        self.translation.tell(GONE);
        self.translation.area.store(0, Ordering::Relaxed);
        self.translation.forget_announced();
        if let Some(info) = self.translation.take_passed() {
            let _ = self.with_signals(|signals| signals.pending.add(info.into()));
        }
        self.translation.set_restart(None);
    }
}

/// `ENOMEM` unless a system call of the caller may give memory to the `len`
/// bytes at `address`. The program of a translator has none in the part above.
pub fn within_reach(address: u64, len: u64) -> Result<(), Errno> {
    let for_program =
        super::with_thread(|thread| thread.is_translated() && thread.translation.is_for_program());
    let top = if for_program { START } else { USER_END };
    match address.checked_add(len) {
        Some(end) if end <= top => Ok(()),
        _ => Err(Errno::ENOMEM),
    }
}

/// Has the translator look at a fault of the calling `thread`, which `frame`
/// is of, the way that a signal handler looks at one. It fails if the
/// translator is not ready for one.
pub(super) fn fault(frame: &mut TrapFrame, thread: &Thread, info: Siginfo) -> Result<(), Errno> {
    let address = thread.translation.area.load(Ordering::Relaxed);
    if address == 0 {
        return Err(Errno::EFAULT);
    }
    let area: Area = uaccess::read(address)?;
    if area.handler == 0 {
        return Err(Errno::EFAULT);
    }
    // The handler returns to where the section starts over.
    thread.rseq.leave_section(frame);
    let sigreturn = thread.mm().with(|space| space.sigreturn());
    // Without a place of the kernel's to return to, the handler returns by
    // itself.
    let returns = match sigreturn {
        Some(_) => 0,
        None => SigactionFlags::SA_RESTORER.0,
    };
    let delivery = SignalDelivery {
        info,
        action: KernelSigaction {
            sa_handler: area.handler,
            sa_flags: SigactionFlags::SA_SIGINFO.0 | returns,
            ..KernelSigaction::zeroed()
        },
        mask: thread.with_signals(|signals| signals.mask),
        altstack: NO_ALTSTACK,
        stack_top: Some(area.stack),
        sigreturn: sigreturn.map(VirtAddr::as_u64),
    };
    uaccess::write(address + offset_of!(Area, handler) as u64, &0u64)?;
    CurrentArch::push_signal_frame(frame, &delivery)
}
