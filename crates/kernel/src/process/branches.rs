//! Whether a CPU may guess the indirect branches of a thread from what other
//! programs did, and theirs from what it did. That is faster, and it lets a
//! program that knows another's code steer it and find out what it has in
//! memory. So a thread may be guessed at until it asks for the opposite with
//! `PR_SPEC_INDIRECT_BRANCH`.

use core::sync::atomic::{AtomicU8, Ordering};

use abi::Errno;
use errata::branches::{Owner, Step};

use super::{
    speculation::{
        PR_SPEC_DISABLE, PR_SPEC_ENABLE, PR_SPEC_FORCE_DISABLE, PR_SPEC_NOT_AFFECTED, PR_SPEC_PRCTL,
    },
    Thread,
};
use crate::{
    arch::{Arch, BranchGuesses, Cpu, CurrentArch, User},
    percpu,
};

/// What a thread asked for: one of the three `PR_SPEC_ENABLE`,
/// `PR_SPEC_DISABLE` and `PR_SPEC_FORCE_DISABLE`.
pub struct Choice(AtomicU8);

impl Default for Choice {
    fn default() -> Choice {
        Choice(AtomicU8::new(PR_SPEC_ENABLE as u8))
    }
}

impl Choice {
    #[inline]
    fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed).into()
    }

    pub fn is_default(&self) -> bool {
        self.get() == PR_SPEC_ENABLE
    }

    pub(super) fn inherit(&self, parent: &Choice) {
        self.0
            .store(parent.0.load(Ordering::Relaxed), Ordering::Relaxed);
    }

    /// The answer to `PR_GET_SPECULATION_CTRL`.
    pub fn shown(&self) -> Result<u64, Errno> {
        Ok(match CurrentArch::branch_guesses() {
            BranchGuesses::Unknown => return Err(Errno::ENODEV),
            BranchGuesses::Never => PR_SPEC_NOT_AFFECTED,
            BranchGuesses::Always => PR_SPEC_ENABLE,
            BranchGuesses::ByThread => PR_SPEC_PRCTL | self.get(),
        })
    }

    /// As `/proc/<pid>/status` has it.
    pub fn name(&self) -> &'static str {
        const FORCED: u64 = PR_SPEC_PRCTL | PR_SPEC_FORCE_DISABLE;
        const DISABLED: u64 = PR_SPEC_PRCTL | PR_SPEC_DISABLE;
        const ENABLED: u64 = PR_SPEC_PRCTL | PR_SPEC_ENABLE;
        match self.shown() {
            Ok(PR_SPEC_NOT_AFFECTED) => "not affected",
            Ok(FORCED) => "conditional force disabled",
            Ok(DISABLED) => "conditional disabled",
            Ok(ENABLED) => "conditional enabled",
            Ok(PR_SPEC_ENABLE) => "always enabled",
            _ => "unknown",
        }
    }
}

impl Thread {
    /// `PR_SET_SPECULATION_CTRL` by the thread itself.
    pub fn choose_branches(&self, wanted: u64) -> Result<(), Errno> {
        let guesses = CurrentArch::branch_guesses();
        if guesses == BranchGuesses::Unknown {
            return Err(Errno::ENODEV);
        }
        let can_ask = guesses == BranchGuesses::ByThread;
        let is_forced = self.branches.get() == PR_SPEC_FORCE_DISABLE;
        let next = match wanted {
            PR_SPEC_ENABLE if !can_ask => return Ok(()),
            PR_SPEC_DISABLE | PR_SPEC_FORCE_DISABLE if !can_ask => return Err(Errno::EPERM),
            PR_SPEC_ENABLE if is_forced => return Err(Errno::EPERM),
            PR_SPEC_DISABLE if is_forced => PR_SPEC_FORCE_DISABLE,
            PR_SPEC_ENABLE | PR_SPEC_DISABLE | PR_SPEC_FORCE_DISABLE => wanted,
            _ => return Err(Errno::ERANGE),
        };
        self.branches.0.store(next as u8, Ordering::Relaxed);
        self.guard_branches();
        Ok(())
    }

    /// [`Thread::take_branches`] for the calling thread, whose address space or
    /// choice changed.
    pub(super) fn guard_branches(&self) {
        let interrupts = CurrentArch::cpu().disable_interrupts();
        self.take_branches();
        CurrentArch::cpu().restore_interrupts(interrupts);
    }

    /// Has this CPU, whose interrupts are masked, guess the branches of this
    /// thread as it asked, before it is back in user mode.
    #[inline]
    pub(super) fn take_branches(&self) {
        // One without memory is not going back there.
        if let Some(mm) = &self.resources.peek().mm {
            let is_guarded = self.branches.get() != PR_SPEC_ENABLE;
            take(Owner::new(mm.root.number(), is_guarded));
        }
    }
}

/// Has this CPU, whose interrupts are masked, guess the branches of `next`.
#[inline]
pub(crate) fn take(next: Owner) {
    let owner = &percpu::this().branches;
    let last = Owner::from_bits(owner.load(Ordering::Relaxed));
    if next == last {
        return;
    }
    owner.store(next.bits(), Ordering::Relaxed);
    let step = last.then(next);
    if step != Step::default() {
        CurrentArch::guard_branches(step, next.is_guarded());
    }
}
