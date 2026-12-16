//! The low part of the address space belongs to the guest. Reserve the
//! whole range before installing a segment or executing a block. Only the
//! runtime allocates executable pages, outside that reservation.

use abi::Sysno;
use std::ffi::{c_int, c_long, c_void};
use std::io::{Error, Result};
use std::ptr;
use translate::{Block, State, LIMIT};

pub(crate) const PAGE: u64 = 4096;
pub(crate) const STACK_TOP: u64 = LIMIT - PAGE;
pub(crate) const STACK_SIZE: u64 = 8 << 20;
pub(crate) const READ: i32 = 1;
pub(crate) const WRITE: i32 = 2;
const EXEC: i32 = 4;
const PRIVATE: i32 = 2;
const FIXED: i32 = 0x10;
const ANON: i32 = 0x20;
const NOREPLACE: i32 = 0x100000;
const LOW: u64 = 65536;
const RESERVE: u64 = LIMIT - LOW;
const HEAP_END: u64 = 512 << 20;
const MAP_END: u64 = STACK_TOP - STACK_SIZE - PAGE;
const FAILED: *mut c_void = usize::MAX as *mut c_void;

unsafe extern "C" {
    fn mmap(
        addr: *mut c_void,
        len: usize,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        off: i64,
    ) -> *mut c_void;
    fn munmap(addr: *mut c_void, len: usize) -> c_int;
    fn mprotect(addr: *mut c_void, len: usize, prot: c_int) -> c_int;
    fn getrandom(dst: *mut u8, len: usize, flags: u32) -> isize;
    fn syscall(number: c_long, ...) -> c_long;
    fn raise(signal: c_int) -> c_int;
}

pub(crate) fn entropy(bytes: &mut [u8]) -> Result<()> {
    // SAFETY: The destination is writable for precisely this length.
    if unsafe { getrandom(bytes.as_mut_ptr(), bytes.len(), 0) } != bytes.len() as isize {
        return Err(Error::last_os_error());
    }
    Ok(())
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

pub(crate) struct Arena {
    heap: u64,
    brk: u64,
    next: u64,
}

impl Arena {
    pub(crate) fn new() -> Result<Self> {
        // SAFETY: NOREPLACE never discards an existing mapping. Check the
        // result too, for kernels which treat the address as a hint.
        let ptr = unsafe {
            mmap(
                LOW as *mut c_void,
                RESERVE as usize,
                0,
                PRIVATE | ANON | NOREPLACE,
                -1,
                0,
            )
        };
        if ptr == FAILED {
            return Err(Error::last_os_error());
        }
        if ptr as u64 != LOW {
            // SAFETY: This is the untouched reservation just allocated.
            unsafe { munmap(ptr, RESERVE as usize) };
            return Err(Error::other("low guest address range unavailable"));
        }
        Ok(Self {
            heap: LOW,
            brk: LOW,
            next: HEAP_END,
        })
    }
    pub(crate) fn segment(&mut self, addr: u64, end: u64, data: &[u8], prot: i32) -> Result<()> {
        let start = addr & !(PAGE - 1);
        if start < self.heap || end > HEAP_END || end < addr || end - addr < data.len() as u64 {
            return Err(Error::other("ELF segment outside image range"));
        }
        protect(start, end - start, READ | WRITE)?;
        // SAFETY: The range check puts the whole copy in fresh RW pages
        // and the file bytes live outside the reservation.
        unsafe { ptr::copy_nonoverlapping(data.as_ptr(), addr as *mut u8, data.len()) };
        protect(start, end - start, prot)?;
        self.heap = end;
        self.brk = end;
        Ok(())
    }
    pub(crate) fn stack(&mut self, data: &[u8]) -> Result<()> {
        assert!(data.len() <= STACK_SIZE as usize);
        protect(STACK_TOP - STACK_SIZE, STACK_SIZE, READ | WRITE)?;
        // SAFETY: The stack is writable and separate from the source.
        unsafe {
            ptr::copy_nonoverlapping(
                data.as_ptr(),
                (STACK_TOP as usize - data.len()) as *mut u8,
                data.len(),
            )
        };
        Ok(())
    }
    pub(crate) fn mapping(&mut self, call: Sysno, args: [u64; 6]) -> i64 {
        let [addr, len, prot, flags, _, _] = args;
        if call == Sysno::brk {
            if (self.heap..HEAP_END).contains(&addr) {
                let old = self.brk.next_multiple_of(PAGE);
                let new = addr.next_multiple_of(PAGE);
                let ok = if new > old {
                    protect(old, new - old, READ | WRITE).is_ok()
                } else if old > new {
                    self.replace(new, old - new, 0) == 0
                } else {
                    true
                };
                if ok {
                    self.brk = addr
                }
            }
            return self.brk as i64;
        }
        let Some(size) = len.checked_next_multiple_of(PAGE) else {
            return -12;
        };
        if call == Sysno::mmap {
            if flags != (PRIVATE | ANON) as u64 || prot > 3 || size == 0 {
                return -22;
            }
            if size > MAP_END - self.next {
                return -12;
            }
            let start = self.next;
            if protect(start, size, prot as i32).is_err() {
                return -12;
            }
            self.next += size;
            return start as i64;
        }
        if !addr.is_multiple_of(PAGE)
            || addr < HEAP_END
            || addr > self.next
            || size > self.next - addr
        {
            return -22;
        }
        match call {
            Sysno::munmap if size > 0 => self.replace(addr, size, 0),
            Sysno::mprotect if prot <= 3 => protect(addr, size, prot as i32).map_or(-12, |_| 0),
            _ => -22,
        }
    }
    fn replace(&mut self, addr: u64, size: u64, prot: i32) -> i64 {
        // SAFETY: Only anonymous heap and mapping pages inside the
        // reservation can reach this point. The guest is stopped.
        let p = unsafe {
            mmap(
                addr as *mut c_void,
                size as usize,
                prot,
                PRIVATE | ANON | FIXED,
                -1,
                0,
            )
        };
        if p == FAILED {
            -12
        } else {
            0
        }
    }
}

impl Drop for Arena {
    fn drop(&mut self) {
        // SAFETY: No guest mappings outlive this owner.
        unsafe { munmap(LOW as *mut c_void, RESERVE as usize) };
    }
}

/// One immutable published block. There is no writable alias.
pub(crate) struct Text {
    addr: *mut c_void,
    len: usize,
    pub(crate) block: Block,
}
impl Text {
    pub(crate) fn new(block: Block) -> Result<Self> {
        let len = block.code.len();
        // SAFETY: Anonymous, non-fixed allocation. The exclusive mapping
        // is writable for len bytes until mprotect below.
        let addr = unsafe { mmap(ptr::null_mut(), len, READ | WRITE, PRIVATE | ANON, -1, 0) };
        if addr == FAILED {
            return Err(Error::last_os_error());
        }
        let text = Self { addr, len, block };
        // SAFETY: Distinct allocations of the same length.
        unsafe { ptr::copy_nonoverlapping(text.block.code.as_ptr(), addr.cast(), len) };
        #[cfg(target_arch = "aarch64")]
        synchronize(addr as usize, len);
        protect(addr as u64, len as u64, READ | EXEC)?;
        Ok(text)
    }
    pub(crate) fn enter(&self, state: &mut State, _arena: &mut Arena) {
        // SAFETY: Only translate's host emitter supplies code. It obeys
        // the C ABI, has balanced stack spills, bounds every guest access
        // to the reserved range and returns before any guest branch.
        unsafe {
            let run: extern "C" fn(*mut State) = std::mem::transmute(self.addr);
            run(state)
        }
    }
}
impl Drop for Text {
    fn drop(&mut self) {
        // SAFETY: The block has returned and no entry point escapes.
        unsafe { munmap(self.addr, self.len) };
    }
}

#[cfg(target_arch = "aarch64")]
fn synchronize(addr: usize, len: usize) {
    use std::arch::asm;
    // SAFETY: Cache maintenance covers only the new mapping. CTR_EL0
    // gives log2 of the minimum line sizes in words. Complete the data
    // clean before invalidating instructions, then refetch on this CPU.
    unsafe {
        let ctr: u64;
        asm!("mrs {}, ctr_el0",out(reg) ctr,options(nostack));
        for p in (addr..addr + len).step_by(4 << ((ctr >> 16) & 15)) {
            asm!("dc cvau, {}",in(reg)p,options(nostack))
        }
        asm!("dsb ish", options(nostack));
        for p in (addr..addr + len).step_by(4 << (ctr & 15)) {
            asm!("ic ivau, {}",in(reg)p,options(nostack))
        }
        asm!("dsb ish", "isb", options(nostack));
    }
}

pub(crate) fn forward(number: u32, args: [u64; 6]) -> i64 {
    let [a, b, c, d, e, f] = args;
    // SAFETY: The allowlist in calls checks all destinations before a
    // syscall can write. The kernel checks accessibility of guest pages.
    let r = unsafe { syscall(number.into(), a, b, c, d, e, f) };
    if r == -1 {
        -i64::from(Error::last_os_error().raw_os_error().unwrap_or(5))
    } else {
        r
    }
}
