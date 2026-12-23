//! Permissions requested by the guest and temporary write protection
//! applied by the translator. All map changes and translations serialize
//! on the same lock. A large untouched mapping costs two boundaries.
use crate::{
    access,
    system::{number, EXEC, PAGE, READ, WRITE},
    GUEST,
};
use abi::{MapFlags, ProtFlags, Sysno};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec,
    vec::Vec,
};
use core::{
    cell::RefCell,
    ops::Range,
    sync::atomic::{AtomicU32, Ordering},
};
use epitaph::{
    translation::{program_call, START},
    Error, Result,
};
use translate::Arch;

const SIZE: u64 = PAGE as u64;
// Internal provenance, stripped before passing protections to the kernel.
const FILE: u64 = 1 << 63;
// The bytes can change without a store through this mapping, so write
// protection proves nothing. Units from here check their source instead.
// The stack counts too: hardly an instruction passes without a store to it.
// So does a page whose code stores to it, which could never run protected.
const SHARED: u64 = 1 << 62;
const PROTECTION: u64 = READ | WRITE | EXEC;
const MASK: u64 = SIZE - 1;
const MREMAP_FIXED: u64 = 2;
const MREMAP_DONTUNMAP: u64 = 4;
/// Calls in progress whose output can go to any page. Code pages that the
/// program can write stay writable meanwhile, and units from them check
/// their source. Changes under the lock of the maps.
pub static LENT: AtomicU32 = AtomicU32::new(0);

pub fn page(address: u64) -> u64 {
    address & !MASK
}

/// The most bytes that one node of a unit can come from.
pub const NODE: usize = 64 * 15;
/// The longest instruction of the guest.
pub const LONGEST: u64 = if matches!(GUEST, Arch::Arm) { 4 } else { 15 };

/// A mapping whose contents another mapping or descriptor can change.
/// A private mapping shows changes to its file until the first store to
/// each page, so a descriptor open for writing counts too.
fn shares(flags: u64, descriptor: u64) -> bool {
    const GETFL: u64 = 3;
    const ACCESS_MODE: u64 = 3;
    let private = u64::from(MapFlags::MAP_PRIVATE.0);
    if flags & 3 != private {
        return true;
    }
    if flags & u64::from(MapFlags::MAP_ANONYMOUS.0) != 0 {
        return false;
    }
    // A program with a system call filter keeps the translator from
    // asking. Its mapping then counts as one of an unchanging file.
    let args = [descriptor, GETFL, 0, 0, 0, 0];
    // SAFETY: F_GETFL takes no pointer and changes nothing.
    unsafe { epitaph::call(number(Sysno::fcntl), args) }.is_ok_and(|f| f & ACCESS_MODE != 0)
}

/// How far the stack may grow. No program comes near the bound for one
/// without a limit.
fn stack_limit() -> u64 {
    const RLIMIT_STACK: u64 = 3;
    const DEFAULT: u64 = 8 << 20;
    const BOUND: u64 = 1 << 30;
    let mut limit = [DEFAULT; 2];
    let args = [0, RLIMIT_STACK, 0, (&raw mut limit) as u64, 0, 0];
    // SAFETY: the call writes two words. When it fails the default stays.
    unsafe {
        let _ = epitaph::call(number(Sysno::prlimit64), args);
    }
    limit[0].min(BOUND)
}

/// Whether write protection cannot tell of changes to such a page.
fn unprotected(prot: u64) -> bool {
    prot & SHARED != 0 || prot & (WRITE | EXEC) == WRITE | EXEC && LENT.load(Ordering::Relaxed) != 0
}

pub fn range(start: u64, len: u64) -> Range<u64> {
    page(start)..page(start.saturating_add(len).saturating_add(MASK))
}

#[derive(Default)]
pub struct Images {
    /// The stack pointer at the start and the name of the program, which
    /// is the highest string on the stack.
    pub stack: u64,
    pub name: u64,
    pub headers: u64,
    pub count: u64,
    pub interpreter: u64,
}

/// The files that the kernel mapped at the start.
pub struct Files {
    pub program: Range<u64>,
    /// With its path, which ends in a NUL.
    pub interpreter: Option<(Range<u64>, Vec<u8>)>,
}

#[derive(Default)]
pub struct Maps {
    boundaries: BTreeMap<u64, u64>,
    protected: BTreeSet<u64>,
    pub outputs: BTreeMap<usize, Vec<Range<u64>>>,
    // One root may cover many pages, including speculative successors.
    pub sources: crate::sources::Sources,
}
impl Maps {
    fn at(&self, address: u64) -> u64 {
        self.boundaries
            .range(..=address)
            .next_back()
            .map_or(0, |(_, p)| *p)
    }
    fn set(&mut self, r: Range<u64>, prot: u64) {
        if r.is_empty() {
            return;
        }
        let end = self.at(r.end);
        while let Some((&key, _)) = self.boundaries.range(r.clone()).next() {
            self.boundaries.remove(&key);
        }
        self.boundaries.insert(r.start, prot);
        self.boundaries.insert(r.end, end);
    }

    /// The stack down to where it may grow. Its file says whether it can
    /// hold code. Later mappings in the part it does not use replace it here.
    fn stack(&mut self, images: &Images) {
        const PT_GNU_STACK: u32 = 0x6474_e551;
        const PF_X: u64 = 1;
        let headers = (0..images.count.min(65536))
            .filter_map(|i| access::value::<[u64; 7]>(images.headers.checked_add(i * 56)?));
        let flags = headers.map(|h| h[0]).find(|h| *h as u32 == PT_GNU_STACK);
        let exec = if flags.is_some_and(|h| h >> 32 & PF_X != 0) {
            EXEC
        } else {
            0
        };
        let mut end = images.name;
        while access::value::<u8>(end).is_some_and(|byte| byte != 0) {
            end += 1;
        }
        let start = images.stack.saturating_sub(stack_limit());
        self.set(range(start, end + 1 - start), READ | WRITE | exec | SHARED);
    }

    /// Read the load permissions and those of the stack. The kernel has
    /// already laid out both files. AT_PHDR can name unmapped memory, hence
    /// the checked reads.
    pub fn initial(&mut self, images: Images) -> Files {
        const PT_LOAD: u32 = 1;
        const PT_INTERP: u32 = 3;
        const PT_PHDR: u32 = 6;
        const ELF: u32 = u32::from_le_bytes(*b"\x7fELF");
        self.stack(&images);
        let mut image = |table: u64, count: u64, base: Option<u64>| {
            let headers = || {
                (0..count.min(65536))
                    .filter_map(|i| access::value::<[u64; 7]>(table.checked_add(i * 56)?))
            };
            let bias = base
                .or_else(|| {
                    headers()
                        .find(|h| h[0] as u32 == PT_PHDR)
                        .map(|h| table.wrapping_sub(h[2]))
                })
                .or_else(|| {
                    // A loader that is started as a program has no PT_PHDR.
                    // Its file header is mapped before the table.
                    let file = table & !(SIZE - 1);
                    let header = access::value::<[u64; 8]>(file)?;
                    let first = headers().find(|h| h[0] as u32 == PT_LOAD && h[1] == 0)?;
                    (header[0] as u32 == ELF && file.wrapping_add(header[4]) == table)
                        .then(|| file.wrapping_sub(first[2]))
                })
                .unwrap_or(0);
            let path = headers().find(|h| h[0] as u32 == PT_INTERP).map(|h| {
                let mut path = vec![0; h[4].min(SIZE) as usize];
                access::read(bias.wrapping_add(h[2]), &mut path);
                path
            });
            let (mut first, mut last) = (u64::MAX, 0);
            for h in headers().filter(|h| h[0] as u32 == PT_LOAD) {
                let flags = h[0] >> 32;
                let prot = (flags & 1) << 2 | (flags & 2) | (flags & 4) >> 2;
                let start = bias.wrapping_add(h[2]);
                self.set(range(start, h[5]), prot);
                if h[4] != 0 && prot & WRITE == 0 {
                    let part = range(start, h[4].min(h[5]));
                    (first, last) = (first.min(part.start), last.max(part.end));
                    self.set(part, prot | FILE);
                }
            }
            (first..last, path)
        };
        let (program, path) = image(images.headers, images.count, None);
        let base = images.interpreter;
        let header = access::value::<[u64; 8]>(base).filter(|_| base != 0);
        let interpreter = header.map(|header| {
            let table = base.wrapping_add(header[4]);
            image(table, header[7] & 0xffff, Some(base)).0
        });
        Files {
            program,
            interpreter: interpreter.zip(path.filter(|path| path.last() == Some(&0))),
        }
    }

    fn protect(&mut self, p: u64, frozen: bool) -> bool {
        let prot = self.at(p) & PROTECTION;
        let actual = if frozen { (prot | READ) & !WRITE } else { prot };
        // SAFETY: this is one guest page, never a runtime mapping.
        // The dispatch lock excludes a concurrent change of ownership.
        if p >= START
            || unsafe { epitaph::call(number(Sysno::mprotect), [p, SIZE, actual, 0, 0, 0]) }
                .is_err()
        {
            return false;
        }
        if frozen {
            self.protected.insert(p);
        } else {
            self.protected.remove(&p);
        }
        true
    }

    /// Change the permissions and keep the provenance of each part. A write
    /// permission permanently disqualifies a part from the archive,
    /// including JITs that alternate RW and RX.
    fn reprotect(&mut self, r: Range<u64>, prot: u64) {
        let mut start = r.start;
        while start < r.end {
            let next = self.boundaries.range(start + 1..r.end).next();
            let end = next.map_or(r.end, |(&key, _)| key);
            let kept = if prot & WRITE == 0 {
                SHARED | FILE
            } else {
                SHARED
            };
            self.set(start..end, prot | self.at(start) & kept);
            start = end;
        }
    }

    /// Leave a page writable from here on, as its code stores to it.
    pub fn mark(&mut self, p: u64) {
        self.set(p..p + SIZE, self.at(p) | SHARED);
    }

    /// The part of `shared` that lasts longer than a call.
    pub fn marked(&self, pc: u64) -> bool {
        (self.at(pc) | self.at(pc.saturating_add(LONGEST - 1))) & SHARED != 0
    }

    /// Whether an instruction at this address can come from memory whose
    /// changes stay unseen.
    pub fn shared(&self, pc: u64) -> bool {
        [pc, pc.saturating_add(LONGEST - 1)]
            .iter()
            .any(|&address| unprotected(self.at(address)))
    }

    pub fn cacheable(&self, address: u64) -> bool {
        address < START && self.at(address) & (FILE | EXEC | WRITE) == FILE | EXEC
    }

    pub fn eligible(&self, sources: &[(u64, Vec<u8>)]) -> bool {
        !sources.is_empty()
            && sources.iter().all(|(pc, bytes)| {
                !bytes.is_empty()
                    && bytes.len() <= NODE
                    && self.cacheable(*pc)
                    && (page(*pc) == page(*pc + bytes.len() as u64 - 1)
                        || self.cacheable(*pc + bytes.len() as u64 - 1))
            })
    }

    /// Called under the publication lock. A hit participates in exactly
    /// the same reverse index and invalidations as decoded instructions.
    pub fn validate(&mut self, root: u64, sources: &[(u64, Vec<u8>)]) -> bool {
        let mut scratch = [0u8; NODE];
        if !self.eligible(sources)
            || !sources.iter().all(|(pc, bytes)| {
                let dst = &mut scratch[..bytes.len()];
                access::fetch(*pc, dst) == bytes.len() && dst == bytes
            })
        {
            return false;
        }
        for (pc, bytes) in sources {
            for p in range(*pc, bytes.len() as u64).step_by(PAGE) {
                self.sources.record(p, root);
            }
        }
        true
    }

    pub fn writable(&self, address: u64) -> bool {
        self.at(address) & (WRITE | EXEC) == WRITE | EXEC
    }

    pub fn first_frozen(&self, r: Range<u64>) -> Option<u64> {
        self.protected.range(r).next().copied()
    }

    pub fn thaw(&mut self, r: Range<u64>) {
        while let Some(&p) = self.protected.range(r.clone()).next() {
            assert!(self.protect(p, false));
        }
    }

    /// The pages of an mprotect. With PROT_GROWSDOWN it begins where the
    /// stack does.
    fn protected_range(&self, start: u64, len: u64, prot: u64) -> Range<u64> {
        let r = range(start, len);
        let down = prot & u64::from(ProtFlags::PROT_GROWSDOWN.0) != 0;
        let first = self.boundaries.range(..=r.start).next_back();
        match first.filter(|_| down) {
            Some((&first, _)) => first..r.end,
            None => r,
        }
    }

    pub fn changes(&self, op: Sysno, args: [u64; 6]) -> [Range<u64>; 2] {
        let [a, b, c, d, e, _] = args;
        match op {
            Sysno::mmap if d & u64::from(MapFlags::MAP_FIXED.0) == 0 => [0..0, 0..0],
            Sysno::mremap if d & MREMAP_FIXED != 0 => [range(a, b), range(e, c)],
            Sysno::mprotect | Sysno::pkey_mprotect => [self.protected_range(a, b, c), 0..0],
            _ => [range(a, b), 0..0],
        }
    }

    pub fn change(&mut self, op: Sysno, nr: u64, args: [u64; 6]) -> Result<u64> {
        let [a, b, c, d, e, _] = args;
        if op != Sysno::mmap && a.saturating_add(b) > START
            || op == Sysno::mremap && d & MREMAP_FIXED != 0 && e.saturating_add(c) > START
        {
            return Err(Error(14));
        }
        // SAFETY: the affected guest ranges have been detached from the
        // cache. No translator page may be replaced by a program request.
        let result = unsafe { program_call(nr, args) }?;
        match op {
            Sysno::mmap => {
                let kind = if shares(d, e) {
                    SHARED
                } else if d & u64::from(MapFlags::MAP_ANONYMOUS.0) == 0 && c & WRITE == 0 {
                    FILE
                } else {
                    0
                };
                self.set(range(result, b), c & PROTECTION | kind);
            }
            Sysno::munmap => self.set(range(a, b), 0),
            Sysno::mprotect | Sysno::pkey_mprotect => {
                self.reprotect(self.protected_range(a, b, c), c & PROTECTION);
            }
            Sysno::mremap => {
                let prot = self.at(a) & !FILE;
                if d & MREMAP_DONTUNMAP == 0 {
                    self.set(range(a, b), 0);
                }
                self.set(range(result, c), prot);
            }
            _ => unreachable!(),
        }
        Ok(result)
    }
}

/// An input can span a page boundary. Protect each page before its
/// first read. A failed speculative fetch simply shortens the graph.
pub struct Fetch<'a> {
    maps: RefCell<&'a mut Maps>,
    root: u64,
    checked: bool,
    moved: core::cell::Cell<bool>,
    blocked: core::cell::Cell<bool>,
    check: RefCell<Vec<(u64, Vec<u8>)>>,
}
impl<'a> Fetch<'a> {
    pub fn new(maps: &'a mut Maps, root: u64, checked: bool) -> Self {
        Self {
            checked,
            moved: core::cell::Cell::new(false),
            maps: RefCell::new(maps),
            root,
            blocked: core::cell::Cell::new(false),
            check: RefCell::new(Vec::new()),
        }
    }
    pub fn read(&self, pc: u64) -> Option<Vec<u8>> {
        if pc >= START {
            return None;
        }
        let mut bytes = vec![0; 64 * LONGEST as usize];
        let mut done = 0;
        let mut maps = self.maps.borrow_mut();
        while done < bytes.len() {
            let address = pc + done as u64;
            let p = page(address);
            let prot = maps.at(p);
            if prot & EXEC == 0 || address >= START {
                break;
            }
            // The bytes that the first instruction can have. `shared` looked
            // at their pages when the compiler chose the kind of the unit.
            let first = pc == self.root && done < LONGEST as usize;
            // Other units stop where write protection proves nothing. The
            // first instruction needs a checked one if it can reach there.
            if !self.checked && unprotected(prot) {
                self.moved.set(first);
                break;
            }
            let writable = prot & WRITE != 0 && !self.checked;
            if writable
                && maps
                    .outputs
                    .values()
                    .flatten()
                    .any(|range| range.contains(&p))
            {
                // A speculative successor can end the graph. Retry a
                // blocked root after releasing the generation lock.
                self.blocked.set(first);
                break;
            }
            if writable && !maps.protected.contains(&p) && !maps.protect(p, true) {
                break;
            }
            let n = (bytes.len() - done).min((p + SIZE - address) as usize);
            let chunk = &mut bytes[done..done + n];
            let read = access::fetch(address, chunk);
            if read == 0 {
                break;
            }
            maps.sources.record(p, self.root);
            if writable {
                self.check
                    .borrow_mut()
                    .push((address, chunk[..read].to_vec()));
            }
            done += read;
            if read < n {
                break;
            }
        }
        bytes.truncate(done);
        (done != 0).then_some(bytes)
    }
    pub fn blocked(&self) -> bool {
        self.blocked.get()
    }
    pub fn stable(&self) -> bool {
        let mut scratch = [0; PAGE];
        !self.blocked.get()
            && !self.moved.get()
            && self.check.borrow().iter().all(|(addr, bytes)| {
                let dst = &mut scratch[..bytes.len()];
                access::read(*addr, dst) == bytes.len() && dst == bytes
            })
    }
}
