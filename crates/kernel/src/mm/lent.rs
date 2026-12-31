//! Pages of programs that others read later, without a copy: those that
//! `vmsplice` puts in a pipe.
//!
//! Such a page has one owner more, so it stays when the program unmaps it or
//! ends, and whoever shares it after a `fork` gets a copy with the first store.
//! It does not go to swap, as the program would find another page in its place
//! when it stores there again. Its memory stays charged to whom it was.

use core::ptr;

use super::{frame, PhysAddr, PAGE_SIZE};

/// A page of a program, which stays for as long as this is there.
pub struct Lent(PhysAddr);

impl Lent {
    /// The page at `frame`, which the caller has a reference to. `None` if it
    /// is lent so often that nobody could count it.
    pub(super) fn new(frame: PhysAddr) -> Option<Lent> {
        frame::page_info(frame).lend().then_some(Lent(frame))
    }

    /// The same page for somebody else, as [`Lent::new`].
    pub fn again(&self) -> Option<Lent> {
        Lent::new(self.0)
    }

    /// Fills `out` with what the page holds from `offset` on. Of what a program
    /// stores there meanwhile it gets the old bytes or the new.
    ///
    /// # Panics
    ///
    /// If that leaves the page.
    pub fn read(&self, offset: usize, out: &mut [u8]) {
        assert!(offset <= PAGE_SIZE && out.len() <= PAGE_SIZE - offset);
        // SAFETY: the range lies inside the page, which has a reference, and
        // `out` is memory of the kernel, which no program has mapped.
        unsafe {
            let from = self.0.to_virt().as_ptr::<u8>().add(offset);
            ptr::copy_nonoverlapping(from, out.as_mut_ptr(), out.len());
        }
    }
}

impl Drop for Lent {
    fn drop(&mut self) {
        frame::page_info(self.0).end_lend();
        frame::put_frames(self.0);
    }
}
