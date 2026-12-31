//! The place of [`Machines`] in a kernel that makes no virtual machines.

use core::ops::Range;

use super::VirtAddr;

pub(super) struct Machines;

impl Machines {
    pub(super) const fn new() -> Machines {
        Machines
    }

    pub(super) fn is_any(&self) -> bool {
        false
    }

    pub(super) fn forget(&self, _owner: &Range<u64>) {}

    pub(super) fn take_young(&self, _owner: VirtAddr) -> bool {
        false
    }
}
