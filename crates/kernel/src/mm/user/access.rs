//! Copies between kernel buffers and user memory. Every page goes through
//! the address space's own tables and the direct map, so the address space
//! need not be active, and a page that is missing or copy-on-write is
//! resolved the way a fault from user mode would resolve it.

use alloc::vec::Vec;
use core::{
    slice,
    sync::atomic::{AtomicU32, Ordering},
};

use abi::Errno;
use cgroup::memory::Kind;

use super::{page_floor, Access, AddressSpace, Fault, Protection, Sharing};
use crate::{
    cgroup::memory,
    mm::{
        code,
        lent::Lent,
        paging::{self, Mapping, PageFlags},
        PhysAddr, VirtAddr, PAGE_SIZE, USER_END,
    },
};

impl AddressSpace {
    pub fn copy_from_user(&mut self, src: VirtAddr, dst: &mut [u8]) -> Result<(), Errno> {
        let mut copied = 0;
        self.for_each_chunk(src, dst.len(), Access::Read, true, |chunk| {
            dst[copied..copied + chunk.len()].copy_from_slice(chunk);
            copied += chunk.len();
            true
        })
    }

    pub fn copy_to_user(&mut self, dst: VirtAddr, src: &[u8]) -> Result<(), Errno> {
        let mut copied = 0;
        self.for_each_chunk(dst, src.len(), Access::Write, true, |chunk| {
            chunk.copy_from_slice(&src[copied..copied + chunk.len()]);
            copied += chunk.len();
            true
        })
    }

    /// Changes the aligned word at `addr` to what `change` makes of it, or
    /// leaves it for `None`, while other threads may change it too. Returns
    /// what it was, as an error if it stays.
    pub fn update_word(
        &mut self,
        addr: VirtAddr,
        change: impl Fn(u32) -> Option<u32>,
    ) -> Result<Result<u32, u32>, Errno> {
        assert!(addr.as_u64().is_multiple_of(4));
        let mut word = Err(0);
        self.for_each_chunk(addr, 4, Access::Write, true, |chunk| {
            // SAFETY: the word is aligned, so it lies in one page, which
            // this maps; others that map it use it as an atomic.
            let found = unsafe { AtomicU32::from_ptr(chunk.as_mut_ptr().cast()) };
            word = found.try_update(Ordering::SeqCst, Ordering::SeqCst, &change);
            true
        })?;
        Ok(word)
    }

    /// Writes a word that other threads may be waiting for: with one store if
    /// it is aligned, as [`AddressSpace::copy_to_user`] can store twice, and
    /// what another thread put there after the first would be lost.
    pub fn store_word(&mut self, addr: VirtAddr, word: u32) -> Result<(), Errno> {
        if !addr.as_u64().is_multiple_of(4) {
            return self.copy_to_user(addr, &word.to_ne_bytes());
        }
        self.for_each_chunk(addr, 4, Access::Write, true, |chunk| {
            // SAFETY: the word is aligned, so it lies in one page, which
            // this maps; others that map it use it as an atomic.
            let to = unsafe { AtomicU32::from_ptr(chunk.as_mut_ptr().cast()) };
            to.store(word, Ordering::Release);
            true
        })
    }

    /// Reads for a debugger, without `check_protection` also what is
    /// `PROT_NONE`.
    pub fn peek(
        &mut self,
        src: VirtAddr,
        dst: &mut [u8],
        check_protection: bool,
    ) -> Result<(), Errno> {
        let mut copied = 0;
        self.for_each_chunk(src, dst.len(), Access::Read, check_protection, |chunk| {
            dst[copied..copied + chunk.len()].copy_from_slice(chunk);
            copied += chunk.len();
            true
        })
    }

    /// Writes for a debugger, without `check_protection` also to private
    /// memory that the program itself may not write: what it gets is a copy
    /// of its own. The program's CPUs run what was written from then on.
    pub fn poke(&mut self, dst: VirtAddr, src: &[u8], check_protection: bool) -> Result<(), Errno> {
        let mut copied = 0;
        self.for_each_chunk(dst, src.len(), Access::Write, check_protection, |chunk| {
            chunk.copy_from_slice(&src[copied..copied + chunk.len()]);
            code::sync(chunk);
            copied += chunk.len();
            true
        })
    }

    /// Lends the page at `addr`, faulting it in. What the program stores there
    /// from then on is in what is lent too, until a `fork` or a change of the
    /// protection has the next store make a copy. A page of private memory that
    /// is read-only because others have or had it, or as it was in swap, becomes
    /// the program's own first, but one that it never stored to does not.
    pub fn lend(&mut self, addr: VirtAddr) -> Result<Lent, Errno> {
        let page = VirtAddr::new(page_floor(addr.as_u64()));
        if page.as_u64() >= USER_END {
            return Err(Errno::EFAULT);
        }
        let may_store = self.vma_at(page).is_some_and(|vma| {
            vma.sharing == Sharing::Private && vma.protection.contains(Protection::WRITE)
        });
        let is_own = may_store
            && match paging::lookup(self.root.table(), page) {
                Some(Mapping::Page(frame, _)) => memory::kind_of(frame) == Some(Kind::Private),
                Some(Mapping::Swapped(_)) => true,
                None => false,
            };
        let access = if is_own { Access::Write } else { Access::Read };
        let frame = self.user_frame(page, access, true)?;
        Lent::new(frame).ok_or(Errno::ENOMEM)
    }

    /// Fills `len` bytes at `dst` with zeroes.
    pub fn clear_user(&mut self, dst: VirtAddr, len: usize) -> Result<(), Errno> {
        self.for_each_chunk(dst, len, Access::Write, true, |chunk| {
            chunk.fill(0);
            true
        })
    }

    /// The NUL-terminated string at `src`, without its NUL. Fails with
    /// `ENAMETOOLONG` when the first `max` bytes hold no NUL.
    pub fn read_c_string(&mut self, src: VirtAddr, max: usize) -> Result<Vec<u8>, Errno> {
        let mut string = Vec::new();
        let mut terminated = false;
        let len = max.min(USER_END.saturating_sub(src.as_u64()) as usize);
        self.for_each_chunk(src, len, Access::Read, true, |chunk| {
            match chunk.iter().position(|&byte| byte == 0) {
                Some(nul) => {
                    string.extend_from_slice(&chunk[..nul]);
                    terminated = true;
                    false
                }
                None => {
                    string.extend_from_slice(chunk);
                    true
                }
            }
        })?;
        match terminated {
            true => Ok(string),
            false if len < max => Err(Errno::EFAULT),
            false => Err(Errno::ENAMETOOLONG),
        }
    }

    /// Writes `src` at `dst` whatever the mapping's protection, for `exec`
    /// to fill the segments of a new image, which `runs` if it is code: the
    /// page is mapped, and so in step with the instruction caches, before
    /// it is written. The address space is not yet
    /// any task's, so no lock is held and pages missing from a file's
    /// memory are read in place, which may sleep, as a wait for memory does.
    pub(crate) fn write_ignoring_protection(
        &mut self,
        dst: VirtAddr,
        src: &[u8],
        runs: bool,
    ) -> Result<(), Errno> {
        loop {
            let result = memory::patiently(|| {
                let mut copied = 0;
                self.for_each_chunk(dst, src.len(), Access::Write, false, |chunk| {
                    chunk.copy_from_slice(&src[copied..copied + chunk.len()]);
                    if runs {
                        code::sync(chunk);
                    }
                    copied += chunk.len();
                    true
                })
            });
            match self.take_missing() {
                Some(missing) if result.is_err() => missing.resolve().map_err(|_| Errno::EFAULT)?,
                _ => return result,
            }
        }
    }

    /// Hands `visit` the bytes of `addr..addr + len` one page at a time,
    /// through the direct map, until it returns `false`.
    fn for_each_chunk(
        &mut self,
        addr: VirtAddr,
        len: usize,
        access: Access,
        check_protection: bool,
        mut visit: impl FnMut(&mut [u8]) -> bool,
    ) -> Result<(), Errno> {
        if len == 0 {
            return Ok(());
        }
        let end = addr
            .as_u64()
            .checked_add(len as u64)
            .filter(|&end| end <= USER_END)
            .ok_or(Errno::EFAULT)?;
        let mut at = addr.as_u64();
        while at < end {
            let page = page_floor(at);
            let offset = (at - page) as usize;
            let chunk_len = (PAGE_SIZE - offset).min((end - at) as usize);
            let frame = self.user_frame(VirtAddr::new(page), access, check_protection)?;
            let chunk = unsafe {
                slice::from_raw_parts_mut(frame.to_virt().as_ptr::<u8>().add(offset), chunk_len)
            };
            if !visit(chunk) {
                break;
            }
            at += chunk_len as u64;
        }
        Ok(())
    }

    fn user_frame(
        &mut self,
        page: VirtAddr,
        access: Access,
        check_protection: bool,
    ) -> Result<PhysAddr, Errno> {
        if let Some((frame, flags)) = paging::query(self.root.table(), page) {
            if flags.contains(PageFlags::USER)
                && (access != Access::Write || flags.contains(PageFlags::WRITE))
            {
                return Ok(frame);
            }
        }
        self.resolve_alone(page, access, check_protection)
            .map_err(|fault| match fault {
                Fault::OutOfMemory => Errno::ENOMEM,
                Fault::Unmapped | Fault::Forbidden | Fault::Bus | Fault::Missing => Errno::EFAULT,
            })
    }
}
