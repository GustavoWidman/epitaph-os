//! `PR_SET_MDWE`: a program may give up, for good, that its memory gains
//! execution. No mapping is then executable while it is writable, or becomes
//! executable if it was not made so. systemd asks for it for a service with
//! `MemoryDenyWriteExecute`.

use core::sync::atomic::{AtomicU32, Ordering};

use abi::Errno;

use super::{current, Mm};
use crate::mm::user::Protection;

const REFUSED: u32 = 1;
/// Neither a child nor the next program is held to it.
const NOT_INHERITED: u32 = 2;

/// Whether the memory of an address space may gain execution, which it may to
/// begin with.
#[derive(Default)]
pub struct ExecGain(AtomicU32);

impl ExecGain {
    /// As `PR_GET_MDWE` gives it.
    pub fn bits(&self) -> u32 {
        self.0.load(Ordering::Relaxed)
    }

    /// Takes the `bits` of `PR_SET_MDWE`. `EPERM` for others than are set.
    pub fn refuse(&self, bits: u32) -> Result<(), Errno> {
        if ![0, REFUSED, REFUSED | NOT_INHERITED].contains(&bits) {
            return Err(Errno::EINVAL);
        }
        let order = Ordering::Relaxed;
        match self.0.compare_exchange(0, bits, order, order) {
            Err(set) if set != bits => Err(Errno::EPERM),
            _ => Ok(()),
        }
    }

    /// The memory of a child, and of the next program, is held to what `other`
    /// is.
    pub(super) fn inherit(&self, other: &ExecGain) {
        let bits = other.bits();
        if bits & NOT_INHERITED == 0 {
            self.0.store(bits, Ordering::Relaxed);
        }
    }
}

impl Mm {
    /// `EACCES` if the program gave up that memory with the protection `old`
    /// gets `new`, which are the same for a new mapping. A translator writes
    /// the code that it runs, and is not held to what its program said.
    pub fn may_gain(&self, old: Protection, new: Protection) -> Result<(), Errno> {
        let (writes, runs) = (Protection::WRITE, Protection::EXEC);
        let gains = new.contains(runs) && (new.contains(writes) || !old.contains(runs));
        match gains && self.exec_gain.bits() != 0 && !current().thread().is_translating() {
            true => Err(Errno::EACCES),
            false => Ok(()),
        }
    }
}
