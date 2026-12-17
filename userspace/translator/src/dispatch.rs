//! Code and its exit tokens have the same lifetime. Only the entry
//! lookup and publication run under the lock. Linked execution does not.
use crate::{
    arena::{Arena, CAPACITY},
    mappings::{page, Fetch, Images, Maps},
    Thread,
};
use crate::{
    lock::Lock,
    system::{self, EXEC, READ, WRITE},
    thread::{Table, SLOTS},
    GUEST, HOST,
};
use abi::Siginfo;
use alloc::{
    collections::{BTreeMap, VecDeque},
    vec::Vec,
};
use core::sync::atomic::{AtomicUsize, Ordering};
use translate::{tiered_unit, Arch, Exit, Features, Link, State, Tier, Unit};

static START: AtomicUsize = AtomicUsize::new(0);
static CACHE: Lock<Option<Cache>> = Lock::new(None);

struct Text {
    address: usize,
    unit: Unit,
    base: usize,
    older: Option<usize>,
}
impl Text {
    fn entry(&self) -> usize {
        self.address + self.unit.entry
    }
    fn patch(&self, link: Link, target: Option<usize>) {
        let from = self.address + link.offset;
        let bytes = link.encoding(HOST, from, target).unwrap();
        assert!(link.offset + bytes.len() <= self.unit.text.code.len());
        // Only the displacement of an x86 E9 changes. Its opcode was
        // installed before publication. On Arm replace one complete B.
        let field = from + bytes.len() - size_of::<u32>();
        assert!(field.is_multiple_of(4));
        let word = u32::from_le_bytes(bytes.last_chunk().copied().unwrap());
        // SAFETY: link fields are aligned inside the private, executable
        // mapping. Release orders all target writes before this transfer.
        // An observer of the old value may execute the old target until
        // it leaves generated code, so reclamation waits for that exit.
        unsafe { core::sync::atomic::AtomicU32::from_ptr(field as *mut u32) }
            .store(word, Ordering::Release);
        publish(field, size_of::<u32>());
    }
}
fn publish(_addr: usize, _len: usize) {
    #[cfg(target_arch = "aarch64")]
    crate::cache::publish(_addr, _addr, _len);
}

struct Cache {
    threads: crate::thread::Pool,
    features: Features,
    log: bool,
    maps: Maps,
    images: Option<Images>,
    arena: Arena,
    epoch: u64,
    active: BTreeMap<usize, u64>,
    retired: VecDeque<(u64, usize)>,
    index: BTreeMap<u64, usize>,
    incoming: BTreeMap<u64, Vec<(usize, Link)>>,
    text: BTreeMap<usize, Text>,
    next: usize,
    stops: BTreeMap<usize, Exit>,
}

pub fn initialize(features: Features, log: bool, first: *mut Thread, images: Images) {
    let start = system::map(CAPACITY, READ | WRITE | EXEC).unwrap();
    START.store(start, Ordering::Release);
    *CACHE.lock() = Some(Cache {
        threads: crate::thread::Pool::new(first),
        features,
        log,
        maps: Maps::default(),
        images: Some(images),
        arena: Arena::new(start),
        epoch: 1,
        active: BTreeMap::new(),
        retired: VecDeque::new(),
        index: BTreeMap::new(),
        incoming: BTreeMap::new(),
        text: BTreeMap::new(),
        next: 0,
        stops: BTreeMap::new(),
    });
}
pub fn initial() {
    let mut guard = CACHE.lock();
    let cache = guard.as_mut().unwrap();
    if let Some(images) = cache.images.take() {
        cache.maps.initial(images);
    }
}

impl Cache {
    fn enter(&mut self, pc: u64) -> Result<Option<usize>, i32> {
        self.collect();
        let Some(address) = self.lookup(pc)? else {
            return Ok(None);
        };
        // The same lock orders entry against removal. Once active, this
        // thread may follow old branches until its next dispatcher exit.
        self.active.insert(Thread::current() as usize, self.epoch);
        Ok(Some(address))
    }

    fn leave(&mut self) {
        self.active.remove(&(Thread::current() as usize));
    }

    fn collect(&mut self) {
        if self.retired.is_empty() {
            return;
        }
        let oldest = self.active.values().copied().min().unwrap_or(self.epoch);
        while let Some(&(epoch, address)) = self.retired.front() {
            if epoch >= oldest {
                break;
            }
            self.retired.pop_front();
            let old = self.text.remove(&address).unwrap();
            for i in 1..=old.unit.stops.len() {
                self.stops.remove(&(old.base + i));
            }
            self.arena.free(address, old.unit.text.code.len());
        }
    }

    fn invalidate(&mut self, r: core::ops::Range<u64>) {
        let victims = self.maps.take(r.clone());
        if !victims.is_empty() {
            // No dispatcher can install another edge under this lock.
            // Remove the roots first, then tables and every incoming edge.
            // A CPU which has sampled an old target still owns its epoch.
            let mut dead = Vec::new();
            for pc in victims {
                if let Some(address) = self.index.remove(&pc) {
                    dead.push((pc, address));
                }
            }
            for &(pc, _) in &dead {
                self.threads.clear(pc);
                if let Some(edges) = self.incoming.get(&pc) {
                    for &(from, link) in edges {
                        self.text[&from].patch(link, None);
                    }
                }
            }
            for (pc, address) in dead {
                let mut next = Some(address);
                while let Some(from) = next {
                    let text = &self.text[&from];
                    if from != address {
                        text.patch(
                            Link {
                                offset: text.unit.entry,
                                target: pc,
                            },
                            None,
                        );
                    }
                    for link in &text.unit.links {
                        let edges = self.incoming.get_mut(&link.target).unwrap();
                        edges
                            .retain(|&(source, edge)| source != from || edge.offset != link.offset);
                        if edges.is_empty() {
                            self.incoming.remove(&link.target);
                        }
                        // A suspended old caller must miss even if a successor
                        // is removed and reused in a later generation.
                        text.patch(*link, None);
                    }
                    self.retired.push_back((self.epoch, from));
                    next = text.older;
                }
            }
            self.epoch += 1;
            self.collect();
        }
        // Restoring write access comes last. Any subsequent translation
        // must freeze the page again before it can observe the new bytes.
        self.maps.thaw(r);
    }

    fn install(&mut self, pc: u64, unit: Unit) -> Option<usize> {
        let len = unit.text.code.len();
        let Some(address) = self.arena.allocate(len) else {
            // The calling thread is already outside generated code. Retry
            // from the dispatcher after other threads can drop their epochs.
            self.invalidate(0..epitaph::translation::START);
            return None;
        };
        // SAFETY: the arena reserved a disjoint span. No lookup can name
        // it until both the copy and instruction maintenance have finished.
        unsafe { core::ptr::copy_nonoverlapping(unit.text.code.as_ptr(), address as *mut u8, len) }
        publish(address, len);
        let base = self.next;
        for &exit in &unit.stops {
            self.next += 1;
            self.stops.insert(self.next, exit);
        }
        let older = self.index.insert(pc, address);
        self.text.insert(
            address,
            Text {
                address,
                unit,
                base,
                older,
            },
        );
        let text = &self.text[&address];
        if let Some(old) = older {
            let old = &self.text[&old];
            old.patch(
                Link {
                    offset: old.unit.entry,
                    target: pc,
                },
                Some(text.entry()),
            );
        }
        if let Some(edges) = self.incoming.get(&pc) {
            for &(from, link) in edges {
                self.text[&from].patch(link, Some(text.entry()));
            }
        }
        for &link in &text.unit.links {
            self.incoming
                .entry(link.target)
                .or_default()
                .push((address, link));
            if let Some(target) = self.index.get(&link.target) {
                text.patch(link, Some(self.text[target].entry()));
            }
        }
        Some(address)
    }
    fn lookup(&mut self, pc: u64) -> Result<Option<usize>, i32> {
        let tier = match self.index.get(&pc) {
            Some(&n) if !self.text[&n].unit.promote() => return Ok(Some(n)),
            Some(_) => true,
            None => false,
        };
        let hits = |target| {
            self.index
                .get(&target)
                .map_or(0, |&i| self.text[&i].unit.visits())
        };
        let tier = if tier { Tier::Hot(&hits) } else { Tier::Cold };
        let fetch = Fetch::new(&mut self.maps, pc);
        let unit = tiered_unit(GUEST, HOST, self.features, pc, self.next, tier, |pc| {
            fetch.read(pc)
        })
        .map_err(|_| {
            let Some(bytes) = fetch.read(pc) else {
                return 11;
            };
            if self.log {
                let count = bytes.len().min(if GUEST == Arch::Arm { 4 } else { 15 });
                system::log(format_args!(
                    "translator: illegal instruction at {pc:#x}: {:02x?}\n",
                    &bytes[..count]
                ));
            }
            4
        })?;
        if !fetch.stable() {
            return Ok(None);
        }
        Ok(self.install(pc, unit))
    }
}

pub fn execute(state: &mut State, table: &Table) -> Result<Exit, i32> {
    let address = {
        let mut guard = CACHE.lock();
        let cache = guard.as_mut().unwrap();
        let pc = state.pc;
        let Some(index) = cache.enter(pc)? else {
            return Ok(Exit::Indirect);
        };
        let text = &cache.text[&index];
        // Only this thread can install a pair or read it in generated
        // code. Invalidation under the same lock only clears the target.
        // Publish it last, once both the code and the tag are ready.
        let slot = &table[(pc as usize >> 2) % SLOTS];
        slot[0].store(pc, Ordering::Relaxed);
        slot[1].store(text.entry() as u64, Ordering::Release);
        text.address
    };
    // SAFETY: only host code produced by the emitter is installed. It
    // obeys the C ABI and the table and state outlive the execution.
    let run: extern "C" fn(*mut State, *const [u64; 2]) -> usize =
        unsafe { core::mem::transmute(address) };
    // SAFETY: complete instruction synchronization on this CPU too.
    // An old prefetched jump must not survive a dispatcher round trip.
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("isb", options(nostack, preserves_flags));
    }
    let token = run(state, table.as_ptr().cast());
    let mut guard = CACHE.lock();
    let cache = guard.as_mut().unwrap();
    cache.leave();
    Ok(if token == 0 {
        Exit::Indirect
    } else {
        cache.stops[&token]
    })
}

pub fn divide(pc: u64) {
    if CACHE.lock().as_ref().unwrap().log {
        system::log(format_args!("translator: divide error at {pc:#x}\n"));
    }
}

/// A runtime fault can arrive with the cache lock held. Check the host
/// PC against the arena before trying to acquire it on the fault stack.
pub fn recover(host: u64, info: &Siginfo, context: &mut crate::recover::Ucontext) -> bool {
    let pc = host as usize;
    if pc.wrapping_sub(START.load(Ordering::Acquire)) >= CAPACITY {
        return false;
    }
    let mut guard = CACHE.lock();
    let cache = guard.as_mut().unwrap();
    let Some((_, text)) = cache.text.range(..=pc).next_back() else {
        return false;
    };
    let offset = pc - text.address;
    #[cfg(target_arch = "aarch64")]
    if info.si_signo == 7 && info.si_code == 1 {
        if let Ok(i) = text.unit.alignment.binary_search_by_key(&offset, |a| a.0) {
            // Resume the barrier-protected fallback on this thread. The
            // original ordered access remains intact for aligned callers.
            let branch = i32::from_le_bytes(text.unit.alignment[i].1);
            let delta = (branch << 6) >> 4;
            context.uc_mcontext.pc = host.wrapping_add_signed(i64::from(delta));
            return true;
        }
    }
    let Some(site) = text.unit.text.site(offset) else {
        return false;
    };
    let address = info._sifields[0];
    let retry = info.si_signo == 11 && info.si_code == 2 && cache.maps.writable(address);
    let ptr = Thread::current();
    // SAFETY: this PC is in a running unit with the state base in its
    // invariant register. The interrupted execution is abandoned. Nothing
    // in a generated frame needs dropping and no lock survives entry.
    unsafe {
        crate::recover::restore(site, &text.unit, context);
        if !retry {
            (&raw mut (*ptr).raised).write(*info);
        }
    }
    cache.leave();
    if retry {
        let p = page(address);
        cache.invalidate(p..p + system::PAGE as u64);
    } else if cache.log {
        system::log(format_args!(
            "translator: memory or arithmetic fault at {:#018x}\n",
            site.pc
        ));
    }
    let m = &mut context.uc_mcontext;
    let resume = crate::resume as *const () as u64;
    let top = Thread::stack(ptr) as u64;
    #[cfg(target_arch = "x86_64")]
    {
        m.rip = resume;
        m.rdi = ptr as u64;
        m.rsp = top - 8;
    }
    #[cfg(target_arch = "aarch64")]
    {
        m.pc = resume;
        m.regs[0] = ptr as u64;
        m.sp = top;
    }
    true
}
/// Fork copies both the cache and the allocator. All runtime allocations
/// while a guest runs happen under this lock, so both copies are idle.
pub fn fork(call: impl FnOnce() -> epitaph::Result<u64>) -> epitaph::Result<u64> {
    let mut guard = CACHE.lock();
    let result = call()?;
    if result == 0 {
        let cache = guard.as_mut().unwrap();
        cache.threads.after_fork();
        cache.active.clear();
    }
    Ok(result)
}

pub fn allocate(state: State, shared: bool) -> epitaph::Result<*mut Thread> {
    let mut guard = CACHE.lock();
    let cache = guard.as_mut().unwrap();
    if shared {
        cache.share();
    }
    cache.threads.allocate(state)
}

pub fn cancel(ptr: *mut Thread) {
    let _guard = CACHE.lock();
    crate::thread::Pool::release(ptr);
}

pub fn share() {
    CACHE.lock().as_mut().unwrap().share();
}

impl Cache {
    fn share(&mut self) {
        if self.features.private_memory {
            // No second observer exists yet. There can be no outstanding
            // return predictions or units in flight, including in vfork,
            // where every other owner of the address space is suspended.
            self.features.private_memory = false;
            self.invalidate(0..epitaph::translation::START);
        }
    }
}

pub fn change(op: abi::Sysno, nr: u64, args: [u64; 6]) -> epitaph::Result<u64> {
    let mut guard = CACHE.lock();
    let cache = guard.as_mut().unwrap();
    for r in Maps::changes(op, args) {
        if !r.is_empty() {
            cache.invalidate(r);
        }
    }
    cache.maps.change(op, nr, args)
}

pub fn unprotect(address: u64, len: u64) -> bool {
    let mut guard = CACHE.lock();
    let cache = guard.as_mut().unwrap();
    let all = page(address)..address.saturating_add(len);
    if !cache.maps.frozen(all.clone()) {
        return false;
    }
    cache.invalidate(all);
    true
}
