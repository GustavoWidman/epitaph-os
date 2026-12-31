//! Mappings for the tests of memory calls.

use std::ffi::{c_int, c_void};
use std::fs::File;
use std::io;
use std::ops::Range;
use std::os::fd::{AsRawFd, FromRawFd};

use crate::fail;
use crate::identity::must;
use crate::raw::{call, Sys};
use crate::sys::{self, SigAction, SigInfo, SA_SIGINFO, SIGSEGV};

pub const PAGE: usize = 4096;

pub const PROT_NONE: c_int = 0;
pub const PROT_READ: c_int = 1;
pub const PROT_RW: c_int = 3;
pub const MAP_SHARED: c_int = 1;
pub const MAP_PRIVATE: c_int = 2;
pub const MAP_FIXED: c_int = 0x10;
pub const MAP_ANONYMOUS: c_int = 0x20;

pub const MADV_DONTNEED: c_int = 4;

pub const EPERM: i32 = 1;
pub const EAGAIN: i32 = 11;
pub const ENOMEM: i32 = 12;
pub const EACCES: i32 = 13;
pub const EFAULT: i32 = 14;
pub const EINVAL: i32 = 22;

pub const SIGBUS: c_int = 7;
/// Nothing is mapped there, in a `SIGSEGV`.
pub const SEGV_MAPERR: c_int = 1;
/// The mapping forbids it, in a `SIGSEGV`.
pub const SEGV_ACCERR: c_int = 2;

extern "C" {
    fn mmap(
        addr: *mut c_void,
        len: usize,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        offset: i64,
    ) -> *mut c_void;
    fn munmap(addr: *mut c_void, len: usize) -> c_int;
    fn mprotect(addr: *mut c_void, len: usize, prot: c_int) -> c_int;
    fn madvise(addr: *mut c_void, len: usize, advice: c_int) -> c_int;
    fn mincore(addr: *mut c_void, len: usize, vector: *mut u8) -> c_int;
}

/// A file of `pages` zeroed pages that is only in memory.
pub fn file(pages: usize) -> File {
    let name = c"file".as_ptr() as u64;
    let fd = must(call(Sys::memfd_create, [name, 0]), "memfd_create");
    // SAFETY: the descriptor is new and nobody else has it.
    let file = unsafe { File::from_raw_fd(fd as c_int) };
    must(file.set_len((pages * PAGE) as u64), "ftruncate");
    file
}

/// The result of a libc call that returns 0 or -1.
pub fn done(result: c_int) -> Result<(), i32> {
    match result {
        -1 => Err(sys::errno()),
        _ => Ok(()),
    }
}

/// Maps `pages` pages of `fd`, from `offset` on, at `at` in the place of what is
/// there. With `MAP_FIXED` the caller has that memory.
pub fn map_at(
    at: *mut u8,
    pages: usize,
    prot: c_int,
    flags: c_int,
    fd: c_int,
    offset: usize,
) -> Result<(), i32> {
    // SAFETY: the memory is the test's own.
    let mapped = unsafe { mmap(at.cast(), pages * PAGE, prot, flags, fd, offset as i64) };
    match mapped as isize {
        -1 => Err(sys::errno()),
        _ => Ok(()),
    }
}

/// Moves the bytes that `parts` name, each by its address and length, into the
/// pipe `end` or out of it, and returns how many.
pub fn vmsplice(end: &impl AsRawFd, parts: &[(u64, u64)], flags: u64) -> Result<u64, i32> {
    let args = [
        end.as_raw_fd() as u64,
        parts.as_ptr() as u64,
        parts.len() as u64,
        flags,
    ];
    call(Sys::vmsplice, args)
}

/// Pages mapped for a test, which unmaps them at the end.
pub struct Region {
    pub at: *mut u8,
    pub pages: usize,
}

// SAFETY: it only says where the mapping is. Threads that use the memory of
// one at the same time do so with atomics, or in pages of their own.
unsafe impl Sync for Region {}

impl Region {
    /// `pages` pages of `fd`, or of new memory for -1.
    pub fn map(pages: usize, prot: c_int, flags: c_int, fd: c_int) -> Result<Region, i32> {
        // SAFETY: a new mapping, at a place the kernel picks.
        let at = unsafe { mmap(std::ptr::null_mut(), pages * PAGE, prot, flags, fd, 0) };
        match at as isize {
            -1 => Err(sys::errno()),
            _ => Ok(Region {
                at: at.cast(),
                pages,
            }),
        }
    }

    /// New memory of this process alone, or shared with its children.
    pub fn anonymous(pages: usize, sharing: c_int) -> Region {
        Region::map(pages, PROT_RW, sharing | MAP_ANONYMOUS, -1)
            .unwrap_or_else(|errno| fail(format!("mmap failed with {errno}")))
    }

    pub fn page(&self, page: usize) -> *mut u8 {
        self.at.wrapping_add(page * PAGE)
    }

    pub fn get(&self, page: usize) -> u8 {
        // SAFETY: the caller asks for a page that is mapped.
        unsafe { self.page(page).read_volatile() }
    }

    pub fn set(&self, page: usize, value: u8) {
        // SAFETY: the caller asks for a page that is mapped.
        unsafe { self.page(page).write_volatile(value) }
    }

    /// Writes `page + 1` to the first byte of every page.
    pub fn number(&self) {
        (0..self.pages).for_each(|page| self.set(page, page as u8 + 1));
    }

    /// The first byte of every page.
    pub fn first_bytes(&self) -> Vec<u8> {
        (0..self.pages).map(|page| self.get(page)).collect()
    }

    pub fn advise(&self, pages: Range<usize>, advice: c_int) -> Result<(), i32> {
        // SAFETY: advice about memory of the test, which expects what follows.
        done(unsafe { madvise(self.page(pages.start).cast(), pages.len() * PAGE, advice) })
    }

    pub fn protect(&self, pages: Range<usize>, prot: c_int) {
        // SAFETY: as in `advise`.
        let result =
            done(unsafe { mprotect(self.page(pages.start).cast(), pages.len() * PAGE, prot) });
        if let Err(errno) = result {
            fail(format!("mprotect of pages {pages:?} failed with {errno}"));
        }
    }

    pub fn unmap(&self, pages: Range<usize>) {
        // SAFETY: as in `advise`.
        let result = done(unsafe { munmap(self.page(pages.start).cast(), pages.len() * PAGE) });
        if let Err(errno) = result {
            fail(format!("munmap of pages {pages:?} failed with {errno}"));
        }
    }

    /// Which pages `mincore` finds in memory.
    pub fn resident(&self) -> Result<Vec<bool>, i32> {
        // Not on the heap, which could grow into a hole of the region.
        let mut vector = [0u8; 512];
        let vector = &mut vector[..self.pages];
        // SAFETY: the vector has a byte for each page.
        done(unsafe { mincore(self.at.cast(), self.pages * PAGE, vector.as_mut_ptr()) })?;
        Ok(vector.iter().map(|page| page & 1 == 1).collect())
    }

    /// What `smaps` says of the mapping that starts at this one: the numbers of
    /// the fields asked for, in kB, and its flags.
    pub fn smaps<const N: usize>(&self, names: [&str; N]) -> ([u64; N], String) {
        let text = std::fs::read_to_string("/proc/self/smaps")
            .unwrap_or_else(|err| fail(format!("smaps: {err}")));
        let head = format!("{:08x}-", self.at as u64);
        let lines: Vec<&str> = text
            .lines()
            .skip_while(|line| !line.starts_with(&head))
            .skip(1)
            .take_while(|line| {
                line.split(' ')
                    .next()
                    .is_some_and(|name| name.ends_with(':'))
            })
            .collect();
        let value = |name: &str| {
            lines
                .iter()
                .find_map(|line| line.strip_prefix(name)?.strip_prefix(':'))
                .map(str::trim)
                .unwrap_or_else(|| fail(format!("no {name} for {head}: {lines:?}")))
        };
        let numbers = names.map(|name| {
            let text = value(name);
            let number = text.strip_suffix(" kB").unwrap_or(text).parse();
            number.unwrap_or_else(|_| fail(format!("{name} is {text:?}")))
        });
        (numbers, value("VmFlags").to_string())
    }
}

impl Drop for Region {
    fn drop(&mut self) {
        // SAFETY: the test is done with it.
        unsafe { munmap(self.at.cast(), self.pages * PAGE) };
    }
}

extern "C" fn report(signal: c_int, info: *const SigInfo, _context: *mut c_void) {
    // SAFETY: the kernel hands a valid siginfo, and `_exit` may be called in
    // a handler.
    unsafe { sys::_exit(signal << 2 | (*info).code & 3) }
}

/// The signal and its code that `access` raises in a child, or `None`.
pub fn fault(access: impl FnOnce()) -> Option<(c_int, c_int)> {
    let child = sys::spawn(|| {
        for signal in [SIGSEGV, SIGBUS] {
            let action = SigAction {
                handler: report as extern "C" fn(_, _, _) as usize,
                mask: [0; 16],
                flags: SA_SIGINFO,
                restorer: 0,
            };
            // SAFETY: the handler only exits.
            if unsafe { sys::sigaction(signal, &action, std::ptr::null_mut()) } != 0 {
                return 1;
            }
        }
        access();
        0
    });
    match sys::exit_code(sys::wait(child)) {
        Some(0) => None,
        Some(code) if code >= 4 => Some((code >> 2, code & 3)),
        other => fail(format!("the child that faults ended with {other:?}")),
    }
}

/// Fails unless `got` is what was `wanted` of `what`.
pub fn check<T: PartialEq + std::fmt::Debug>(what: &str, got: T, wanted: T) {
    if got != wanted {
        fail(format!("{what}: got {got:?}, wanted {wanted:?}"));
    }
}

/// The memory in kB that programs can still have.
pub fn available() -> u64 {
    meminfo("MemAvailable")
}

/// The value of `name` in `/proc/meminfo`, in kB.
pub fn meminfo(name: &str) -> u64 {
    kib_in("/proc/meminfo", name)
}

/// The memory that nothing uses, in kB.
pub fn free() -> u64 {
    kib_in("/proc/meminfo", "MemFree")
}

/// The value of `name` in `/proc/self/<file>`, in kB.
pub fn kib(file: &str, name: &str) -> u64 {
    kib_in(&format!("/proc/self/{file}"), name)
}

/// The value of `name` in the file at `path`, in kB.
pub fn kib_in(path: &str, name: &str) -> u64 {
    let text = std::fs::read_to_string(path)
        .unwrap_or_else(|err: io::Error| fail(format!("{path}: {err}")));
    text.lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(':'))
        .and_then(|rest| rest.trim().strip_suffix("kB")?.trim().parse().ok())
        .unwrap_or_else(|| fail(format!("{path} says nothing of {name}")))
}
