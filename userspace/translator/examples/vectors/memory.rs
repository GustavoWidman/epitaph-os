//! Executable storage for host tests. Each unit owns its pages so that
//! a test can switch them between writing and execution.
use std::ffi::{c_int, c_void};
use std::io::{Error, Result};
use std::ptr;
use translate::{State, Unit};
pub(crate) const READ: i32 = 1;
pub(crate) const WRITE: i32 = 2;
const EXEC: i32 = 4;
const PRIVATE: i32 = 2;
#[cfg(not(target_os = "macos"))]
pub(crate) const ANON: i32 = 0x20;
#[cfg(target_os = "macos")]
pub(crate) const ANON: i32 = 0x1000;
const FAILED: *mut c_void = usize::MAX as *mut c_void;

unsafe extern "C" {
    pub(crate) fn mmap(
        addr: *mut c_void,
        len: usize,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        off: i64,
    ) -> *mut c_void;
    pub(crate) fn munmap(addr: *mut c_void, len: usize) -> c_int;
    pub(crate) fn mprotect(addr: *mut c_void, len: usize, prot: c_int) -> c_int;
}
unsafe extern "C" {
    fn raise(signal: c_int) -> c_int;
}
pub(crate) fn fault(signal: i32) -> ! {
    // SAFETY: raise takes a signal number and no pointers.
    unsafe { raise(signal) };
    std::process::abort()
}

fn protect(addr: u64, len: u64, prot: i32) -> Result<()> {
    // SAFETY: Callers own the pages in this range and hold no references
    // into them while their permissions change.
    if unsafe { mprotect(addr as *mut c_void, len as usize, prot) } != 0 {
        return Err(Error::last_os_error());
    }
    Ok(())
}

pub(crate) struct Text {
    addr: *mut c_void,
    len: usize,
    pub(crate) unit: Unit,
}
impl Text {
    pub(crate) fn new(unit: Unit) -> Result<Self> {
        let len = unit.text.code.len();
        // SAFETY: a fresh anonymous mapping has no users until publication.
        let addr = unsafe { mmap(ptr::null_mut(), len, READ | WRITE, PRIVATE | ANON, -1, 0) };
        if addr == FAILED {
            return Err(Error::last_os_error());
        }
        let text = Self { addr, len, unit };
        // SAFETY: the text fits the allocation and the two ranges are disjoint.
        unsafe {
            ptr::copy_nonoverlapping(text.unit.text.code.as_ptr(), addr.cast(), len);
        }
        text.publish(0, len)?;
        Ok(text)
    }
    fn publish(&self, offset: usize, len: usize) -> Result<()> {
        #[cfg(target_arch = "aarch64")]
        crate::cache::publish(
            self.addr as usize + offset,
            self.addr as usize + offset,
            len,
        );
        #[cfg(target_arch = "x86_64")]
        let _ = (offset, len);
        protect(self.start(), self.len as u64, READ | EXEC)
    }
    pub(crate) fn start(&self) -> u64 {
        self.addr as u64
    }
    pub(crate) fn entry(&self) -> usize {
        self.addr as usize + self.unit.entry
    }

    /// The dispatcher is the only caller and the guest is stopped. A
    /// distant target keeps the dispatcher stub instead of truncating
    /// the branch displacement.
    pub(crate) fn patch(&mut self, link: translate::Link, target: Option<usize>) -> Result<()> {
        let from = self.addr as usize + link.offset;
        let Some(jump) = link.encoding(crate::HOST, from, target) else {
            return Ok(());
        };
        assert!(link.offset + jump.len() <= self.len);
        let write = self.addr as usize;
        {
            protect(self.start(), self.len as u64, READ | WRITE)?;
        }
        // SAFETY: The stopped guest cannot execute the patch. The
        // bounds check above covers the same offsets in both views.
        unsafe {
            ptr::copy_nonoverlapping(jump.as_ptr(), (write + link.offset) as *mut u8, jump.len())
        };
        self.publish(link.offset, jump.len())
    }
    #[cfg(target_arch = "aarch64")]
    pub(crate) fn align(&self, host: u64) -> bool {
        let offset = host.wrapping_sub(self.addr as u64) as usize;
        if offset >= self.len {
            return false;
        }
        let Ok(n) = self.unit.alignment.binary_search_by_key(&offset, |a| a.0) else {
            return false;
        };
        let replacement = self.unit.alignment[n].1;
        // SAFETY: A synchronous fault has stopped the sole executing
        // thread at this aligned instruction. The handler runs outside
        // the mapping. Do not allocate or report errors from the handler.
        unsafe {
            let write = self.addr as usize;

            if mprotect(self.addr, self.len, READ | WRITE) != 0 {
                return false;
            }
            ((write + offset) as *mut u32).write(u32::from_le_bytes(replacement));
            crate::cache::publish(write + offset, host as usize, 4);
            mprotect(self.addr, self.len, READ | EXEC) == 0
        }
    }

    pub(crate) fn site(&self, host: u64) -> Option<translate::Site> {
        self.unit
            .text
            .site(host.checked_sub(self.addr as u64)? as usize)
    }

    pub(crate) fn enter(&self, state: &mut State, lookup: &[[u64; 2]]) -> usize {
        assert_eq!(lookup.len(), 4096);
        // SAFETY: Only translate's host emitter supplies code. It obeys
        // the C ABI and has balanced spills. As with native code, the
        // trusted guest must access only its own mappings.
        unsafe {
            let run: extern "C" fn(*mut State, *const [u64; 2]) -> usize =
                std::mem::transmute(self.addr);
            run(state, lookup.as_ptr())
        }
    }
}

impl Drop for Text {
    fn drop(&mut self) {
        // SAFETY: each text owns the complete mapping until all tests leave it.
        unsafe {
            munmap(self.addr, self.len);
        }
    }
}
