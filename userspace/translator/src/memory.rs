//! Install guest pages at their architectural addresses. Reserve each
//! range without replacement, including growth of the program break.
//! The guest shares this address space and must be trusted.

use abi::Sysno;
use std::ffi::{c_int, c_long, c_void};
use std::io::{Error, Result};
use std::ptr;
use std::rc::Rc;
use translate::{State, Unit, LIMIT};

pub(crate) const PAGE: u64 = 4096;
// Leave room above the guest stack for the host loader, stack and vDSO.
pub(crate) const STACK_TOP: u64 = LIMIT - (1 << 44);
pub(crate) const STACK_SIZE: u64 = 8 << 20;
pub(crate) const READ: i32 = 1;
pub(crate) const WRITE: i32 = 2;
const EXEC: i32 = 4;
const PRIVATE: i32 = 2;
const FIXED: i32 = 0x10;
#[cfg(not(target_os = "macos"))]
const ANON: i32 = 0x20;
#[cfg(target_os = "macos")]
const ANON: i32 = 0x1000;
const NOREPLACE: i32 = 0x100000;
const LOW: u64 = 65536;
const MAP_END: u64 = STACK_TOP - STACK_SIZE - PAGE;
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
    ranges: Vec<(u64, u64)>,
}

fn reserve(addr: u64, len: u64, prot: i32) -> Result<()> {
    map_at(addr, len, prot, PRIVATE | ANON, -1, 0)
}

fn map_at(addr: u64, len: u64, prot: i32, flags: i32, fd: i32, offset: i64) -> Result<()> {
    // SAFETY: NOREPLACE cannot overwrite the runtime. Older kernels may
    // ignore the flag and return a different, still fresh, allocation.
    let p = unsafe {
        mmap(
            addr as *mut c_void,
            len as usize,
            prot,
            flags | NOREPLACE,
            fd,
            offset,
        )
    };
    if p == FAILED {
        return Err(Error::last_os_error());
    }
    if p as u64 != addr {
        release(p as u64, len);
        return Err(Error::other("guest address unavailable"));
    }
    Ok(())
}

fn release(addr: u64, len: u64) {
    // SAFETY: The caller owns this entire mapping. Generated code has
    // returned and no runtime reference points into the guest pages.
    unsafe { munmap(addr as *mut c_void, len as usize) };
}

impl Arena {
    pub(crate) fn new() -> Self {
        Self {
            heap: LOW,
            brk: LOW,
            next: MAP_END,
            ranges: Vec::new(),
        }
    }
    pub(crate) fn segment(&mut self, addr: u64, end: u64, data: &[u8], prot: i32) -> Result<()> {
        let start = addr & !(PAGE - 1);
        if start < self.heap || end > MAP_END || end < addr || end - addr < data.len() as u64 {
            return Err(Error::other("ELF segment outside image range"));
        }
        reserve(start, end - start, READ | WRITE)?;
        self.ranges.push((start, end - start));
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
        reserve(STACK_TOP - STACK_SIZE, STACK_SIZE, READ | WRITE)?;
        self.ranges.push((STACK_TOP - STACK_SIZE, STACK_SIZE));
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
        let [addr, len, prot, flags, fd, offset] = args;
        if call == Sysno::brk {
            if (self.heap..self.next).contains(&addr) {
                let old = self.brk.next_multiple_of(PAGE);
                let new = addr.next_multiple_of(PAGE);
                let ok = if new > old {
                    reserve(old, new - old, READ | WRITE).is_ok()
                } else if old > new {
                    release(new, old - new);
                    true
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
            // Only accept non-fixed data mappings. File offsets have
            // the same byte units on both guest architectures.
            if !matches!(flags, 1 | 2 | 0x21 | 0x22)
                || prot > 3
                || size == 0
                || !offset.is_multiple_of(PAGE)
            {
                return -22;
            }
            if offset > i64::MAX as u64 {
                return -75;
            }
            if size > self.next - self.brk.next_multiple_of(PAGE) {
                return -12;
            }
            let start = self.next - size;
            if let Err(e) = map_at(
                start,
                size,
                prot as i32,
                flags as i32,
                fd as i32,
                offset as i64,
            ) {
                return -i64::from(e.raw_os_error().unwrap_or(12));
            }
            self.next = start;
            return start as i64;
        }
        if !addr.is_multiple_of(PAGE) || addr < self.next || addr > MAP_END || size > MAP_END - addr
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
        for &(addr, len) in &self.ranges {
            release(addr, len)
        }
        if self.brk > self.heap {
            release(self.heap, self.brk.next_multiple_of(PAGE) - self.heap)
        }
        if self.next < MAP_END {
            release(self.next, MAP_END - self.next)
        }
    }
}

// Any pair of instructions in this reservation is in range of B or BL.
// Reserve a writable alias on kernels which support shared executable files.
const CODE_SIZE: u64 = 128 << 20;
const HIGH_CODE: u64 = LIMIT - (32 << 30);

struct Reservation {
    execute: u64,
    write: u64,
}

impl Reservation {
    fn new(base: u64) -> Option<Self> {
        #[cfg(target_os = "linux")]
        if let Ok(shared) = Self::shared(base) {
            return Some(shared);
        }
        reserve(base, CODE_SIZE, 0).ok()?;
        Some(Self {
            execute: base,
            write: base,
        })
    }

    #[cfg(target_os = "linux")]
    fn shared(execute: u64) -> Result<Self> {
        use std::fs::File;
        use std::os::fd::{AsRawFd, FromRawFd};
        const SHARED: i32 = 1;
        const CLOSE_ON_EXEC: u32 = 1;
        unsafe extern "C" {
            fn memfd_create(name: *const std::ffi::c_char, flags: u32) -> i32;
        }
        // SAFETY: The name is terminated and static. A successful call
        // transfers sole ownership of a fresh descriptor to File.
        let file = unsafe {
            let fd = memfd_create(c"translated code".as_ptr(), CLOSE_ON_EXEC);
            if fd < 0 {
                return Err(Error::last_os_error());
            }
            File::from_raw_fd(fd)
        };
        file.set_len(CODE_SIZE)?;
        let write = execute - CODE_SIZE;
        map_at(write, CODE_SIZE, READ | WRITE, SHARED, file.as_raw_fd(), 0)?;
        if let Err(err) = map_at(execute, CODE_SIZE, READ | EXEC, SHARED, file.as_raw_fd(), 0) {
            release(write, CODE_SIZE);
            return Err(err);
        }
        let region = Self { write, execute };
        // SAFETY: Both fresh mappings cover this byte and the first
        // unit has yet to be published. A kernel that copied pages
        // instead of sharing them must use the protection-change path.
        let shared = unsafe {
            (write as *mut u8).write_volatile(1);
            (execute as *const u8).read_volatile() == 1
        };
        if !shared {
            return Err(Error::other("code aliases are not shared"));
        }
        Ok(region)
    }

    fn aliased(&self) -> bool {
        self.execute != self.write
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        release(self.execute, CODE_SIZE);
        if self.aliased() {
            release(self.write, CODE_SIZE);
        }
    }
}

#[derive(Default)]
pub(crate) struct CodePool {
    region: Option<Rc<Reservation>>,
    used: u64,
}

impl CodePool {
    pub(crate) fn reserve() -> Self {
        #[cfg(target_arch = "aarch64")]
        let candidates = &[LIMIT, HIGH_CODE];
        #[cfg(target_arch = "x86_64")]
        let candidates = &[HIGH_CODE];
        let region = candidates
            .iter()
            .copied()
            .find_map(Reservation::new)
            .map(Rc::new);
        Self { region, used: 0 }
    }

    pub(crate) fn clear(&mut self) {
        if let Some(region) = &self.region {
            // All stale entries must be gone before pages can be reused.
            assert_eq!(Rc::strong_count(region), 1);
        }
        self.used = 0;
    }

    fn pages(&mut self, len: usize) -> Result<Option<(u64, Rc<Reservation>)>> {
        let Some(region) = &self.region else {
            return Ok(None);
        };
        // The Linux runtime and test kernels use 4 KiB pages. Native
        // Apple Silicon tests need independent 16 KiB protection units.
        let page = if cfg!(target_os = "macos") {
            16384
        } else {
            PAGE
        };
        // Keep a gap so the byte past the last instruction never
        // identifies another unit, even when its size is a multiple of 64.
        const ALIGNMENT: u64 = 64;
        let len = if region.aliased() {
            (len as u64 + 1).next_multiple_of(ALIGNMENT)
        } else {
            (len as u64).next_multiple_of(page)
        };
        if len > CODE_SIZE - self.used {
            return Ok(None);
        }
        let start = region.execute + self.used;
        if !region.aliased() {
            protect(start, len, READ | WRITE)?;
        }
        self.used += len;
        Ok(Some((start, Rc::clone(region))))
    }
}

/// Text executes from its read-only address. Only a stopped guest may be patched.
pub(crate) struct Text {
    addr: *mut c_void,
    len: usize,
    pub(crate) unit: Unit,
    region: Option<Rc<Reservation>>,
}
impl Text {
    pub(crate) fn new(unit: Unit, pool: &mut CodePool) -> Result<Self> {
        let len = unit.text.code.len();
        let (addr, region) = if let Some((start, reservation)) = pool.pages(len)? {
            (start as *mut c_void, Some(reservation))
        } else {
            // SAFETY: If the reservation is unavailable or full, only
            // a fresh non-fixed allocation can be used for this unit.
            let addr = unsafe { mmap(ptr::null_mut(), len, READ | WRITE, PRIVATE | ANON, -1, 0) };
            if addr == FAILED {
                return Err(Error::last_os_error());
            }
            (addr, None)
        };
        let text = Self {
            addr,
            len,
            unit,
            region,
        };
        let write = text.writable();
        // SAFETY: The reservation supplies len writable bytes, disjoint
        // from the Vec. Execution cannot start before publication.
        unsafe { ptr::copy_nonoverlapping(text.unit.text.code.as_ptr(), write as *mut u8, len) };
        text.publish(0, len)?;
        Ok(text)
    }
    fn writable(&self) -> usize {
        let address = self.addr as usize;
        self.region.as_ref().map_or(address, |r| {
            r.write as usize + (address - r.execute as usize)
        })
    }
    fn publish(&self, offset: usize, len: usize) -> Result<()> {
        let write = self.writable();
        let execute = self.addr as usize;
        #[cfg(target_arch = "aarch64")]
        crate::cache::publish(write + offset, execute + offset, len);
        #[cfg(target_arch = "x86_64")]
        let _ = (offset, len);
        if write == execute {
            protect(execute as u64, self.len as u64, READ | EXEC)?;
        }
        Ok(())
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
        let write = self.writable();
        if write == self.addr as usize {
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
            let write = self.writable();
            let single = write == self.addr as usize;
            if single && mprotect(self.addr, self.len, READ | WRITE) != 0 {
                return false;
            }
            ((write + offset) as *mut u32).write(u32::from_le_bytes(replacement));
            crate::cache::publish(write + offset, host as usize, 4);
            !single || mprotect(self.addr, self.len, READ | EXEC) == 0
        }
    }

    pub(crate) fn site(&self, host: u64) -> Option<translate::Site> {
        self.unit
            .text
            .site(host.checked_sub(self.addr as u64)? as usize)
    }

    pub(crate) fn enter(
        &self,
        state: &mut State,
        _arena: &mut Arena,
        lookup: &[[u64; 2]],
    ) -> usize {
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
        if self.region.is_none() {
            release(self.addr as u64, self.len as u64)
        }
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
