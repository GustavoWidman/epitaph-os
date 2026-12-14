use super::{
    object::{copy_frame, zero_page},
    page_flags, page_floor, AddressSpace, Backing, Protection, Sharing,
};
use crate::mm::{
    frame,
    paging::{self, PageFlags},
    PhysAddr, VirtAddr, PAGE_SIZE,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Read,
    Write,
    Execute,
}

/// Why a fault could not be resolved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// No mapping covers the address: `SIGSEGV` with `SEGV_MAPERR`.
    Unmapped,
    /// The mapping forbids the access: `SIGSEGV` with `SEGV_ACCERR`.
    Forbidden,
    /// The backing object has no page there: `SIGBUS`.
    Bus,
    OutOfMemory,
}

impl AddressSpace {
    /// Resolves a page fault at `addr`: maps the zero page or a new zeroed
    /// page, a page of the backing object, or a private copy of a
    /// copy-on-write page. A fault some earlier call already resolved
    /// succeeds without a change.
    pub fn handle_fault(&mut self, addr: VirtAddr, access: Access) -> Result<(), Fault> {
        self.resolve(addr, access, true).map(|_| ())
    }

    /// The frame that backs `addr` if its mapping is shared, faulting it in;
    /// `None` for a private mapping. `EFAULT` if nothing maps `addr`.
    pub fn shared_frame(&mut self, addr: VirtAddr) -> Result<Option<PhysAddr>, abi::Errno> {
        let vma = self.vma_at(addr).ok_or(abi::Errno::EFAULT)?;
        if vma.sharing != Sharing::Shared {
            return Ok(None);
        }
        self.resolve(addr, Access::Read, true)
            .map(Some)
            .map_err(|_| abi::Errno::EFAULT)
    }

    /// Like `handle_fault`, and returns the frame now at `addr`. Without
    /// `check_protection`, a write leaves a private page this address space
    /// owns alone but keeps the mapping's protection, which is how `exec`
    /// fills read-only segments.
    pub(super) fn resolve(
        &mut self,
        addr: VirtAddr,
        access: Access,
        check_protection: bool,
    ) -> Result<PhysAddr, Fault> {
        let vma = self.vma_at(addr).ok_or(Fault::Unmapped)?;
        if check_protection && !vma.protection.allows(access) {
            return Err(Fault::Forbidden);
        }
        let page = VirtAddr::new(page_floor(addr.as_u64()));
        let protection = vma.protection;
        let may_write = protection.contains(Protection::WRITE);
        let shared = vma.sharing == Sharing::Shared;
        let write = access == Access::Write;

        if let Some((frame, flags)) = paging::query(self.root, page) {
            if !write || flags.contains(PageFlags::WRITE) {
                return Ok(frame);
            }
            if shared || frame::page_info(frame).refcount() == 1 {
                let _ = paging::protect(self.root, page, page_flags(protection, may_write));
                return Ok(frame);
            }
            let copy = copy_frame(frame).ok_or(Fault::OutOfMemory)?;
            let _ = paging::remap(self.root, page, copy, page_flags(protection, may_write));
            frame::put_frames(frame);
            return Ok(copy);
        }

        let (frame, writable) = match &vma.backing {
            Backing::Anonymous if write => (
                frame::alloc_zeroed_frames(0).ok_or(Fault::OutOfMemory)?,
                may_write,
            ),
            Backing::Anonymous => (shared_ref(zero_page()), false),
            Backing::Object { object, first_page } => {
                let index = first_page + (page.as_u64() - vma.start.as_u64()) / PAGE_SIZE as u64;
                let frame = object.frame(index)?;
                if shared {
                    (shared_ref(frame), may_write)
                } else if write {
                    (copy_frame(frame).ok_or(Fault::OutOfMemory)?, may_write)
                } else {
                    (shared_ref(frame), false)
                }
            }
        };
        if paging::map(self.root, page, frame, page_flags(protection, writable)).is_err() {
            frame::put_frames(frame);
            return Err(Fault::OutOfMemory);
        }
        Ok(frame)
    }
}

fn shared_ref(frame: PhysAddr) -> PhysAddr {
    frame::page_info(frame).get();
    frame
}
