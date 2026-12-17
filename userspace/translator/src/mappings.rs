//! Permissions requested by the guest and temporary write protection
//! applied by the translator. All map changes and translations serialize
//! on the same lock. A large untouched mapping costs two boundaries.
use crate::{
    access,
    system::{number, EXEC, PAGE, READ, WRITE},
    GUEST,
};
use abi::{MapFlags, Sysno};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec,
    vec::Vec,
};
use core::{cell::RefCell, ops::Range};
use epitaph::{
    translation::{program_call, START},
    Error, Result,
};
use translate::Arch;

const SIZE: u64 = PAGE as u64;
// Internal provenance, stripped before passing protections to the kernel.
const FILE: u64 = 1 << 63;
const MASK: u64 = SIZE - 1;
const MREMAP_FIXED: u64 = 2;
const MREMAP_DONTUNMAP: u64 = 4;
pub fn page(address: u64) -> u64 {
    address & !MASK
}

fn range(start: u64, len: u64) -> Range<u64> {
    page(start)..page(start.saturating_add(len).saturating_add(MASK))
}

#[derive(Default)]
pub struct Images {
    pub headers: u64,
    pub count: u64,
    pub interpreter: u64,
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

    /// Read only the load permissions. The kernel has already laid out
    /// both files. AT_PHDR can name unmapped memory, hence the checked reads.
    pub fn initial(&mut self, images: Images) {
        const PT_LOAD: u32 = 1;
        const PT_PHDR: u32 = 6;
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
                .unwrap_or(0);
            for h in headers().filter(|h| h[0] as u32 == PT_LOAD) {
                let flags = h[0] >> 32;
                let prot = (flags & 1) << 2 | (flags & 2) | (flags & 4) >> 2;
                let start = bias.wrapping_add(h[2]);
                self.set(range(start, h[5]), prot);
                if h[4] != 0 && prot & WRITE == 0 {
                    self.set(range(start, h[4].min(h[5])), prot | FILE);
                }
            }
        };
        image(images.headers, images.count, None);
        let base = images.interpreter;
        if base != 0 {
            if let Some(header) = access::value::<[u64; 8]>(base) {
                image(base.wrapping_add(header[4]), header[7] & 0xffff, Some(base));
            }
        }
    }

    fn protect(&mut self, p: u64, frozen: bool) -> bool {
        let prot = self.at(p) & !FILE;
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

    fn file_range(&self, r: Range<u64>) -> bool {
        self.at(r.start) & FILE != 0 && self.boundaries.range(r).all(|(_, prot)| prot & FILE != 0)
    }

    pub fn cacheable(&self, address: u64) -> bool {
        address < START && self.at(address) & (FILE | EXEC | WRITE) == FILE | EXEC
    }

    pub fn eligible(&self, sources: &[(u64, Vec<u8>)]) -> bool {
        !sources.is_empty()
            && sources.iter().all(|(pc, bytes)| {
                !bytes.is_empty()
                    && bytes.len() <= 960
                    && self.cacheable(*pc)
                    && (page(*pc) == page(*pc + bytes.len() as u64 - 1)
                        || self.cacheable(*pc + bytes.len() as u64 - 1))
            })
    }

    /// Called under the publication lock. A hit participates in exactly
    /// the same reverse index and invalidations as decoded instructions.
    pub fn validate(&mut self, root: u64, sources: &[(u64, Vec<u8>)]) -> bool {
        let mut scratch = [0u8; 960];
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

    pub fn changes(op: Sysno, args: [u64; 6]) -> [Range<u64>; 2] {
        let [a, b, c, d, e, _] = args;
        match op {
            Sysno::mmap if d & u64::from(MapFlags::MAP_FIXED.0) == 0 => [0..0, 0..0],
            Sysno::mremap if d & MREMAP_FIXED != 0 => [range(a, b), range(e, c)],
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
                let private_file = d & u64::from(MapFlags::MAP_ANONYMOUS.0 | 3)
                    == u64::from(MapFlags::MAP_PRIVATE.0);
                self.set(
                    range(result, b),
                    (c & !FILE)
                        | if private_file && c & WRITE == 0 {
                            FILE
                        } else {
                            0
                        },
                );
            }
            Sysno::munmap => self.set(range(a, b), 0),
            Sysno::mprotect | Sysno::pkey_mprotect => {
                // A write permission permanently disqualifies this mapping,
                // including JITs that alternate RW and RX.
                let r = range(a, b);
                let file = c & WRITE == 0 && self.file_range(r.clone());
                self.set(r, (c & !FILE) | if file { FILE } else { 0 });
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
    blocked: core::cell::Cell<bool>,
    check: RefCell<Vec<(u64, Vec<u8>)>>,
}
impl<'a> Fetch<'a> {
    pub fn new(maps: &'a mut Maps, root: u64) -> Self {
        Self {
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
        let mut bytes = vec![0; 64 * if GUEST == Arch::Arm { 4 } else { 15 }];
        let mut done = 0;
        let mut maps = self.maps.borrow_mut();
        while done < bytes.len() {
            let address = pc + done as u64;
            let p = page(address);
            let prot = maps.at(p);
            if prot & EXEC == 0 || address >= START {
                break;
            }
            let writable = prot & WRITE != 0;
            if writable
                && maps
                    .outputs
                    .values()
                    .flatten()
                    .any(|range| range.contains(&p))
            {
                // A speculative successor can end the graph. Retry a
                // blocked root after releasing the generation lock.
                self.blocked.set(pc == self.root && done < 15);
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
            && self.check.borrow().iter().all(|(addr, bytes)| {
                let dst = &mut scratch[..bytes.len()];
                access::read(*addr, dst) == bytes.len() && dst == bytes
            })
    }
}
