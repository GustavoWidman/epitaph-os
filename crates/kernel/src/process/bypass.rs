//! Whether the loads of a thread may run ahead of earlier stores whose
//! addresses the CPU does not know yet. That is faster, and it lets a program
//! that runs untrusted code of its own read what that code should not. So a
//! thread may, until it asks for the opposite with `PR_SPEC_STORE_BYPASS`.

use core::sync::atomic::{AtomicU8, Ordering};

use abi::Errno;

use crate::arch::{CurrentArch, StoreBypass, TrapFrame, User, UserFrame};

/// The thread may ask for a change.
const PR_SPEC_PRCTL: u64 = 1 << 0;
const PR_SPEC_ENABLE: u64 = 1 << 1;
const PR_SPEC_DISABLE: u64 = 1 << 2;
const PR_SPEC_FORCE_DISABLE: u64 = 1 << 3;
const PR_SPEC_DISABLE_NOEXEC: u64 = 1 << 4;
const PR_SPEC_NOT_AFFECTED: u64 = 0;

/// What a thread asked for: one of `PR_SPEC_ENABLE` and the three after it.
pub struct Choice(AtomicU8);

impl Default for Choice {
    fn default() -> Choice {
        Choice(AtomicU8::new(PR_SPEC_ENABLE as u8))
    }
}

impl Choice {
    fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed).into()
    }

    pub(super) fn inherit(&self, parent: &Choice) {
        self.0
            .store(parent.0.load(Ordering::Relaxed), Ordering::Relaxed);
    }

    /// The answer to `PR_GET_SPECULATION_CTRL`.
    pub fn shown(&self) -> u64 {
        match CurrentArch::store_bypass() {
            StoreBypass::Never => PR_SPEC_NOT_AFFECTED,
            StoreBypass::Always => PR_SPEC_ENABLE,
            StoreBypass::ByThread => PR_SPEC_PRCTL | self.get(),
        }
    }

    /// `PR_SET_SPECULATION_CTRL` by the thread itself, which goes on with
    /// `frame`.
    pub fn set(&self, wanted: u64, frame: &mut TrapFrame) -> Result<(), Errno> {
        if CurrentArch::store_bypass() != StoreBypass::ByThread {
            return Err(Errno::ENXIO);
        }
        let is_forced = self.get() == PR_SPEC_FORCE_DISABLE;
        let next = match wanted {
            PR_SPEC_ENABLE | PR_SPEC_DISABLE_NOEXEC if is_forced => return Err(Errno::EPERM),
            PR_SPEC_DISABLE if is_forced => PR_SPEC_FORCE_DISABLE,
            PR_SPEC_ENABLE | PR_SPEC_DISABLE | PR_SPEC_FORCE_DISABLE | PR_SPEC_DISABLE_NOEXEC => {
                wanted
            }
            _ => return Err(Errno::ERANGE),
        };
        self.0.store(next as u8, Ordering::Relaxed);
        frame.set_store_bypass(next == PR_SPEC_ENABLE);
        Ok(())
    }

    /// The thread begins a new program with `frame`.
    pub(super) fn exec(&self, frame: &mut TrapFrame) {
        if self.get() == PR_SPEC_DISABLE_NOEXEC {
            self.0.store(PR_SPEC_ENABLE as u8, Ordering::Relaxed);
        }
        frame.set_store_bypass(self.get() == PR_SPEC_ENABLE);
    }

    /// As `/proc/<pid>/status` has it.
    pub fn name(&self) -> &'static str {
        const FORCED: u64 = PR_SPEC_PRCTL | PR_SPEC_FORCE_DISABLE;
        const DISABLED: u64 = PR_SPEC_PRCTL | PR_SPEC_DISABLE;
        const ENABLED: u64 = PR_SPEC_PRCTL | PR_SPEC_ENABLE;
        match self.shown() {
            PR_SPEC_NOT_AFFECTED => "not vulnerable",
            FORCED => "thread force mitigated",
            DISABLED => "thread mitigated",
            ENABLED => "thread vulnerable",
            _ => "vulnerable",
        }
    }
}
