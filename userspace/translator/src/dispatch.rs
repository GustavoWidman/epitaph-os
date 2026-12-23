//! Readers announce an epoch before following a bucket or a generated
//! link. Writers unlink first, advance the epoch and defer reclamation
//! until no reader from the old generation can still reach the text.
use crate::{
    access,
    archive::Archive,
    arena::{Arena, CAPACITY},
    mappings::{self, page, Fetch, Images, Maps, LENT},
    process::World,
    Thread,
};
use crate::{
    lock::Lock,
    system::{self, EXEC, READ, WRITE},
    thread::{Table, Trap, SLOTS},
    GUEST, HOST,
};
use abi::Siginfo;
use alloc::{
    collections::{BTreeMap, VecDeque},
    sync::Arc,
    vec::Vec,
};
use core::{
    mem::MaybeUninit,
    ptr,
    sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicU64, AtomicUsize, Ordering},
};
use order::store_first;
use translate::{tiered_unit, Arch, Exit, Features, Incoming, Link, Site, State, Tier, Unit};

// The arena begins with the gate, which stays for good.
static START: AtomicUsize = AtomicUsize::new(0);
static CACHE: Lock<Option<Cache>> = Lock::new(None);

// An odd generation has at least one compiler waiting on an output.
// Register under CACHE so a return between unlock and FUTEX_WAIT
// changes the expected value and the wait fails immediately.
static OUTPUTS: AtomicU32 = AtomicU32::new(0);

fn wait_output(sequence: u32) {
    // Recheck pending signals and mapping replacements even if the
    // syscall holding the old page never returns.
    let timeout = [0u64, 10_000_000];
    let args = [
        OUTPUTS.as_ptr() as u64,
        128,
        sequence.into(),
        timeout.as_ptr() as u64,
        0,
        0,
    ];
    // SAFETY: the aligned futex is static and the relative timespec
    // remains on this thread's stack through the wait.
    unsafe {
        let _ = epitaph::call(system::number(abi::Sysno::futex), args);
    }
}

static GENERATE: Lock<()> = Lock::new(());
static EPOCH: AtomicU64 = AtomicU64::new(1);
const BUCKETS: usize = 16384;
/// An ordered access that was at a misaligned address this often uses
/// barriers from then on, as each time costs a signal.
const MISALIGNED: u32 = 16;
static ROOTS: [AtomicPtr<Text>; BUCKETS] = [const { AtomicPtr::new(ptr::null_mut()) }; BUCKETS];

fn slot(pc: u64) -> usize {
    (pc.wrapping_mul(0x9e3779b97f4a7c15) >> (64 - BUCKETS.ilog2())) as usize
}
fn bucket(pc: u64) -> &'static AtomicPtr<Text> {
    &ROOTS[slot(pc)]
}

// Exit tokens are the allocation address plus a one-based stop index.
// An aligned allocation leaves five low bits for up to 31 exits.
#[repr(align(32))]
struct Text {
    pc: u64,
    live: AtomicBool,
    next: AtomicPtr<Text>,
    address: usize,
    len: usize,
    unit: Unit,
    older: Option<usize>,
    /// The source can change unseen. Only the dispatcher enters this
    /// text, after a comparison.
    checked: bool,
    /// Its page was writable only for the time of a system call. Counts
    /// entries, as looking for the end of the call at each one could keep
    /// a program from ever getting on.
    lent: Option<AtomicU32>,
}
impl Text {
    /// Whether to try for a unit that write protection keeps correct.
    fn outlives_call(&self) -> bool {
        const PATIENCE: u32 = 64;
        self.lent.as_ref().is_some_and(|entries| {
            LENT.load(Ordering::Relaxed) == 0
                && entries.fetch_add(1, Ordering::Relaxed) % PATIENCE == PATIENCE - 1
        })
    }
    fn current(&self) -> bool {
        let mut scratch = [0; mappings::NODE];
        !self.checked
            || self.unit.sources.iter().all(|(pc, bytes)| {
                let dst = &mut scratch[..bytes.len()];
                access::read(*pc, dst) == bytes.len() && dst == bytes
            })
    }
    fn entry(&self) -> usize {
        self.address + self.unit.entry
    }
    fn patch(&self, link: Link, target: Option<usize>) {
        let displacement = usize::from(HOST == Arch::X86);
        let Some(end) = link.offset.checked_add(displacement + size_of::<u32>()) else {
            return;
        };
        let Some(from) = self.address.checked_add(link.offset) else {
            return;
        };
        if end > self.len {
            return;
        }
        let field = from + displacement;
        if !field.is_multiple_of(4) {
            return;
        }
        let Some(bytes) = link.field(HOST, from, target) else {
            return;
        };
        let word = u32::from_le_bytes(bytes);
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
    /// Where to look for the archive once the program's memory is readable.
    directory: Option<Vec<u8>>,
    archive: Option<Archive>,
    maps: Maps,
    images: Option<Images>,
    arena: Arena,
    /// The address of the way out of the gate.
    leave: usize,
    retired: VecDeque<(u64, usize)>,
    incoming: Incoming,
    text: BTreeMap<usize, Arc<Text>>,
    /// Faults of ordered accesses at a misaligned address, by guest PC.
    misaligned: BTreeMap<u64, u32>,
}

pub fn initialize(
    features: Features,
    log: bool,
    first: *mut Thread,
    images: Images,
    directory: Option<Vec<u8>>,
) {
    let start = system::map(CAPACITY, READ | WRITE | EXEC).unwrap();
    let mut arena = Arena::new(start);
    let gate = translate::gate(GUEST, HOST, features);
    assert_eq!(arena.allocate(gate.code.len()), Some(start));
    // SAFETY: the arena reserved the span, and nothing runs there yet.
    unsafe { ptr::copy_nonoverlapping(gate.code.as_ptr(), start as *mut u8, gate.code.len()) }
    publish(start, gate.code.len());
    START.store(start, Ordering::Release);
    *CACHE.lock() = Some(Cache {
        threads: crate::thread::Pool::new(first),
        features,
        log,
        directory,
        archive: None,
        maps: Maps::default(),
        images: Some(images),
        arena,
        leave: start + gate.leave,
        retired: VecDeque::new(),
        incoming: Incoming::default(),
        text: BTreeMap::new(),
        misaligned: BTreeMap::new(),
    });
}
pub fn initial() {
    let mut guard = CACHE.lock();
    let cache = guard.as_mut().unwrap();
    if let Some(images) = cache.images.take() {
        if let Some(path) = cache.directory.take() {
            let features = Features {
                relocatable: true,
                ..cache.features
            };
            cache.archive = Archive::open(&path, features);
            cache.features.relocatable = cache.archive.is_some();
        }
        let files = cache.maps.initial(images);
        if let Some(archive) = &mut cache.archive {
            archive.start(files.program, b"/proc/self/exe\0");
            if let Some((range, path)) = files.interpreter {
                archive.start(range, &path);
            }
        }
    }
}

// Writers can use the same bucket chains as epoch readers. Holding
// CACHE excludes both unlink and reclamation for the entire borrow.
fn find(_owner: &BTreeMap<usize, Arc<Text>>, pc: u64) -> Option<&Text> {
    let mut node = bucket(pc).load(Ordering::Relaxed);
    while !node.is_null() {
        // SAFETY: the owner has every reachable allocation under CACHE.
        let text = unsafe { &*node };
        if text.pc == pc {
            return Some(text);
        }
        node = text.next.load(Ordering::Relaxed);
    }
    None
}

impl Cache {
    fn find(&self, pc: u64) -> Option<&Text> {
        find(&self.text, pc)
    }

    fn unlink(&self, pc: u64, address: usize) {
        let target = &self.text[&address];
        target.live.store(false, Ordering::SeqCst);
        let mut link = bucket(pc);
        loop {
            let current = link.load(Ordering::Acquire);
            assert!(!current.is_null());
            // SAFETY: publication and removal are serialized. Every
            // reachable allocation has a strong owner in self.text.
            let node = unsafe { &*current };
            if ptr::eq(node, Arc::as_ptr(target)) {
                link.store(node.next.load(Ordering::Relaxed), Ordering::Release);
                break;
            }
            link = &node.next;
        }
    }

    fn collect(&mut self) {
        if self.retired.is_empty() {
            return;
        }
        let oldest = self.threads.oldest();
        while let Some(&(epoch, address)) = self.retired.front() {
            if epoch >= oldest {
                break;
            }
            self.retired.pop_front();
            let old = self.text.remove(&address).unwrap();
            self.arena.free(address, old.len);
        }
    }

    fn invalidate(&mut self, r: core::ops::Range<u64>) {
        let victims = self.maps.sources.take(r.clone());
        self.retire(victims);
        // Restoring write access comes last. Any subsequent translation
        // must freeze the page again before it can observe the new bytes.
        self.maps.thaw(r);
    }

    fn retire(&mut self, victims: impl IntoIterator<Item = u64>) {
        let mut victims = victims.into_iter().peekable();
        if victims.peek().is_some() {
            // No dispatcher can install another edge under this lock.
            // Remove the roots first, then tables and every incoming edge.
            // A CPU which has sampled an old target still owns its epoch.
            let mut dead = Vec::new();
            for pc in victims {
                if let Some(text) = self.find(pc) {
                    dead.push((pc, text.address));
                }
            }
            for &(pc, address) in &dead {
                self.unlink(pc, address);
                self.threads.clear(pc);
                for (from, link) in self.incoming.to(pc) {
                    self.text[&from].patch(link, None);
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
                        self.incoming.remove(from, *link);
                        // A suspended old caller must miss even if a successor
                        // is removed and reused in a later generation.
                        text.patch(*link, None);
                    }
                    self.retired
                        .push_back((EPOCH.load(Ordering::Relaxed), from));
                    next = text.older;
                }
            }
            EPOCH.fetch_add(1, Ordering::SeqCst);
            self.collect();
            if !self.retired.is_empty() {
                // A thread can be in a loop that never leaves its unit.
                self.threads.interrupt();
            }
        }
    }

    fn install(
        &mut self,
        pc: u64,
        mut unit: Unit,
        mut storage: Arc<MaybeUninit<Text>>,
        checked: bool,
    ) -> Option<usize> {
        let len = unit.text.code.len();
        let Some(address) = self.arena.allocate(len) else {
            // The calling thread is already outside generated code. Retry
            // from the dispatcher after other threads can drop their epochs.
            self.invalidate(0..epitaph::translation::START);
            if !self.retired.is_empty() {
                self.threads.interrupt();
            }
            return None;
        };
        for &(at, branch) in &unit.alignment {
            let site = Site::find(&unit.text.sites, at).unwrap();
            if self.misaligned.get(&site.pc) >= Some(&MISALIGNED) {
                unit.text.code[at..at + branch.len()].copy_from_slice(&branch);
            }
        }
        for &at in &unit.exits {
            let from = address + at;
            // A jump inside the arena reaches all of it.
            let exit = Link {
                offset: at,
                target: 0,
            };
            let field = exit.field(HOST, from, Some(self.leave)).unwrap();
            let at = at + usize::from(HOST == Arch::X86);
            unit.text.code[at..at + field.len()].copy_from_slice(&field);
        }
        // SAFETY: the arena reserved a disjoint span. No lookup can name
        // it until both the copy and instruction maintenance have finished.
        unsafe { core::ptr::copy_nonoverlapping(unit.text.code.as_ptr(), address as *mut u8, len) }
        publish(address, len);
        // The arena owns the executable bytes. Recovery only needs
        // their bounds and the per-instruction metadata.
        unit.text.code = Vec::new();
        if !checked {
            unit.discard_inputs();
        }
        let older = self.find(pc).map(|text| text.address);
        if let Some(old) = older {
            self.unlink(pc, old);
        }
        assert!(unit.stops.len() < align_of::<Text>());
        Arc::get_mut(&mut storage).unwrap().write(Text {
            address,
            len,
            unit,
            older,
            checked,
            lent: (checked && !self.maps.marked(pc)).then(|| AtomicU32::new(0)),
            pc,
            live: AtomicBool::new(true),
            next: AtomicPtr::new(bucket(pc).load(Ordering::Relaxed)),
        });
        // SAFETY: the unique allocation was initialized above. The cache
        // owns it until the retirement epoch has passed.
        let text = unsafe { storage.assume_init() };
        self.text.insert(address, Arc::clone(&text));
        bucket(pc).store(Arc::as_ptr(&text).cast_mut(), Ordering::Release);
        if !checked {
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
            for (from, link) in self.incoming.to(pc) {
                self.text[&from].patch(link, Some(text.entry()));
            }
        }
        for &link in &text.unit.links {
            self.incoming.insert(address, link);
            if let Some(target) = self.find(link.target).filter(|t| !t.checked) {
                text.patch(link, Some(target.entry()));
            }
        }
        Some(address)
    }
}

// A single compiler keeps fork's heap snapshot consistent. The reverse
// index tracks this root from its first fetch through publication.
fn compile(pc: u64) -> Result<(), i32> {
    let _generator = GENERATE.lock();
    let storage = Arc::<Text>::new_uninit();
    let base = Arc::as_ptr(&storage) as usize;
    let (features, hot, log) = {
        let mut guard = CACHE.lock();
        let cache = guard.as_mut().unwrap();
        cache.collect();
        let checked = cache.maps.shared(pc);
        let hot = match cache.find(pc) {
            Some(text) if !text.current() || text.lent.is_some() && !checked => {
                cache.retire([pc]);
                false
            }
            Some(text) if !text.unit.promote() => return Ok(()),
            Some(_) => true,
            None => false,
        };
        cache.maps.sources.begin(pc);
        let mut features = cache.features;
        features.checked = checked;
        if let Some(archive) = &mut cache.archive {
            let entered = |pc| find(&cache.text, pc).is_some_and(|text| text.unit.visits() != 0);
            let private = features.private_memory;
            if let Some(unit) = archive.lookup(&mut cache.maps, pc, base, private, hot, entered) {
                cache.install(pc, unit, storage, false);
                return Ok(());
            }
            features.relocatable = cache.maps.cacheable(pc);
        }
        (features, hot, cache.log)
    };
    let observed = core::cell::RefCell::new(Vec::new());
    let hits = |target| {
        let guard = CACHE.lock();
        let cache = guard.as_ref().unwrap();
        let count = cache.find(target).map_or(0, |text| text.unit.visits());
        if features.relocatable {
            observed
                .borrow_mut()
                .push((target.wrapping_sub(pc), count != 0));
        }
        count
    };
    let tier = if hot { Tier::Hot(&hits) } else { Tier::Cold };
    let blocked = core::cell::Cell::new(None);
    let stable = core::cell::Cell::new(true);
    let read = |address| {
        let mut guard = CACHE.lock();
        let cache = guard.as_mut().unwrap();
        let fetch = Fetch::new(&mut cache.maps, pc, features.checked);
        let bytes = fetch.read(address);
        if fetch.blocked() {
            blocked.set(Some(OUTPUTS.fetch_or(1, Ordering::Relaxed) | 1));
        }
        if !fetch.stable() {
            stable.set(false);
        }
        bytes
    };
    let result = tiered_unit(GUEST, HOST, features, pc, base, tier, read);
    if let Some(sequence) = blocked.get() {
        drop(observed);
        drop(result);
        drop(storage);
        drop(_generator);
        if log {
            system::log(format_args!("translator: waiting for syscall output\n"));
        }
        wait_output(sequence);
        return Ok(());
    }
    let failed = result.is_err().then(|| read(pc));
    let mut guard = CACHE.lock();
    let cache = guard.as_mut().unwrap();
    if !stable.get()
        || !cache.maps.sources.valid()
        || cache.features.private_memory != features.private_memory
    {
        return Ok(());
    }
    let mut unit = result.map_err(|_| {
        let Some(bytes) = failed.flatten() else {
            return 11;
        };
        if log {
            let count = bytes.len().min(mappings::LONGEST as usize);
            system::log(format_args!(
                "translator: illegal instruction at {pc:#x}: {:02x?}\n",
                &bytes[..count]
            ));
        }
        4
    })?;
    if let Some(archive) = &mut cache.archive {
        archive.record(
            &cache.maps,
            &mut unit,
            features.private_memory,
            hot.then_some(&observed.borrow()),
        );
    }
    cache.install(pc, unit, storage, features.checked);
    Ok(())
}

struct Active<'a>(&'a AtomicU64);
impl Drop for Active<'_> {
    fn drop(&mut self) {
        self.0.store(0, Ordering::Release);
    }
}
impl Active<'_> {
    fn lookup(&self, pc: u64, table: &Table) -> Option<usize> {
        let epoch = EPOCH.load(Ordering::SeqCst);
        store_first(self.0, epoch);
        // A collector that missed the announcement must have advanced
        // the epoch before this check. No pointer has been read yet.
        if EPOCH.load(Ordering::SeqCst) != epoch {
            return None;
        }
        let mut node = bucket(pc).load(Ordering::Acquire);
        while !node.is_null() {
            // SAFETY: the epoch covers this traversal and execution.
            // Unlink leaves each retired node's successor intact.
            let text = unsafe { &*node };
            if text.pc == pc {
                if text.unit.promote() {
                    return None;
                }
                if text.checked {
                    if text.outlives_call() {
                        return None;
                    }
                    // No table entry, so that the next one compares too.
                    return text.current().then_some(text.entry());
                }
                let slot = &table[(pc as usize >> 2) % SLOTS];
                slot[0].store(pc, Ordering::Relaxed);
                store_first(&slot[1], text.entry() as u64);
                // Either the writer sees and clears this entry, or we
                // see the retirement and clear the racing publication.
                if !text.live.load(Ordering::SeqCst) {
                    slot[1].store(0, Ordering::Release);
                    return None;
                }
                return Some(text.entry());
            }
            node = text.next.load(Ordering::Acquire);
        }
        None
    }
}

pub fn execute(state: &mut State, table: &Table, epoch: &AtomicU64) -> Result<Exit, i32> {
    let active = Active(epoch);
    let Some(target) = active.lookup(state.pc, table) else {
        drop(active);
        compile(state.pc)?;
        return Ok(Exit::Indirect);
    };
    state.target = target as u64;
    // SAFETY: only host code produced by the emitter is installed. It
    // obeys the C ABI and the table and state outlive the execution.
    let run: extern "C" fn(*mut State, *const [u64; 2]) -> usize =
        unsafe { core::mem::transmute(START.load(Ordering::Relaxed)) };
    // SAFETY: complete instruction synchronization on this CPU too.
    // An old prefetched jump must not survive a dispatcher round trip.
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("isb", options(nostack, preserves_flags));
    }
    let token = run(state, table.as_ptr().cast());
    let result = if token == 0 {
        Exit::Indirect
    } else {
        let index = token % align_of::<Text>();
        // SAFETY: only generated exits return nonzero tokens. All direct
        // and indirect targets share this thread's active epoch, including
        // the allocation that owns the exit record.
        let text = unsafe { &*((token - index) as *const Text) };
        text.unit.stops[index - 1]
    };
    drop(active);
    Ok(result)
}

pub fn exit_thread() {
    let last = {
        let guard = CACHE.lock();
        guard.as_ref().unwrap().threads.exit(Thread::current())
    };
    if last {
        flush(true);
    }
}

pub fn cancel_exit() {
    let _guard = CACHE.lock();
    crate::thread::Pool::cancel_exit(Thread::current());
}

/// Saves the new translations before the process ends or tries to become
/// another program. A sibling could close the descriptors in use here, or
/// find the number of one under its own next file. The end of a process gets
/// a table of its own for that. After an execve that fails the program goes
/// on, so then nothing is saved while there is a sibling. That includes the
/// child of a vfork, whose parent saves what the two have in common.
pub fn flush(ends: bool) {
    let _generator = GENERATE.lock();
    let mut guard = CACHE.lock();
    let cache = guard.as_mut().unwrap();
    let Some(archive) = &mut cache.archive else {
        return;
    };
    if !cache.threads.alone() && !(ends && system::separate_descriptors()) {
        return;
    }
    archive.flush(cache.log);
}

/// Makes a call after which the translator would open files as someone else,
/// or other files under the same names. It neither reads nor writes any from
/// then on. No other thread saves something in the middle of the call.
pub fn depart(call: impl FnOnce() -> epitaph::Result<u64>) -> epitaph::Result<u64> {
    let mut guard = CACHE.lock();
    let result = call()?;
    guard.as_mut().unwrap().depart();
    Ok(result)
}

pub fn divide(pc: u64) {
    if CACHE.lock().as_ref().unwrap().log {
        system::log(format_args!("translator: divide error at {pc:#x}\n"));
    }
}

/// The error code of an x86 program's #GP. Every address raises one whose
/// upper bits differ from bit 47, among them those that units put in the
/// place of a misaligned one. Arm may strip the top byte.
fn protection_fault(info: &Siginfo) -> Option<u64> {
    const UPPER: u64 = 0x1ff << 47;
    const PAGE: u64 = system::PAGE as u64;
    let address = info._sifields[0];
    let upper = address & UPPER;
    if GUEST != Arch::X86 || info.si_signo != 11 || upper == 0 || upper == UPPER {
        return None;
    }
    let synthetic = (address ^ translate::GENERAL_PROTECTION) & UPPER == 0;
    let error = address % PAGE;
    Some(if synthetic && error & 7 == 2 {
        error
    } else {
        0
    })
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
    if offset >= text.len {
        return false;
    }
    #[cfg_attr(target_arch = "x86_64", allow(unused_mut))]
    let mut settled = false;
    #[cfg(target_arch = "aarch64")]
    if info.si_signo == 7 && info.si_code == 1 {
        if let Ok(i) = text.unit.alignment.binary_search_by_key(&offset, |a| a.0) {
            // Resume the barrier-protected fallback on this thread. The
            // original ordered access remains intact for aligned callers.
            let site = Site::find(&text.unit.text.sites, offset).unwrap();
            let faults = cache.misaligned.entry(site.pc).or_insert(0);
            *faults += 1;
            settled = *faults >= MISALIGNED;
            if !settled {
                let branch = i32::from_le_bytes(text.unit.alignment[i].1);
                let delta = (branch << 6) >> 4;
                context.uc_mcontext.pc = host.wrapping_add_signed(i64::from(delta));
                return true;
            }
        }
    }
    let Some(site) = Site::find(&text.unit.text.sites, offset) else {
        return false;
    };
    let address = info._sifields[0];
    let root = text.pc;
    let live = text.live.load(Ordering::Relaxed);
    let store = info.si_signo == 11 && info.si_code == 2 && cache.maps.writable(address);
    let ptr = Thread::current();
    // SAFETY: this PC is in a running unit with the state base in its
    // invariant register. The interrupted execution is abandoned. Nothing
    // in a generated frame needs dropping and no lock survives entry.
    unsafe {
        crate::recover::restore(site, &text.unit, context);
        if !store && !settled {
            let mut fault = *info;
            #[cfg(target_arch = "aarch64")]
            {
                // The host PC lies in the text of this unit.
                let write = translate::arm_writes((host as *const u32).read());
                let present = info.si_signo == 11 && info.si_code == crate::SEGV_ACCERR;
                (*ptr).trap = Trap::access(present, write);
            }
            // A guest #GP carries SI_KERNEL and a null fault address.
            if let Some(error) = protection_fault(info) {
                fault.si_code = 128;
                fault._sifields[0] = 0;
                (*ptr).trap = Trap::protection(error);
            }
            (&raw mut (*ptr).raised).write(fault);
        }
    }
    // SAFETY: the interrupted frame will not resume. Its epoch guard
    // cannot run Drop on the abandoned stack.
    unsafe {
        (*ptr).epoch.store(0, Ordering::Release);
    }
    if settled {
        // The next unit with this access has the fallback in its place.
        // A thread can still be in the one before.
        if live {
            cache.retire([root]);
            if cache.log {
                system::log(format_args!(
                    "translator: access at {:#018x} uses barriers\n",
                    site.pc
                ));
            }
        }
    } else if store {
        let p = page(address);
        if cache.maps.sources.reads(p, root) {
            cache.maps.mark(p);
        }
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
pub fn fork(world: World, call: impl FnOnce() -> epitaph::Result<u64>) -> epitaph::Result<u64> {
    let _generator = GENERATE.lock();
    let mut guard = CACHE.lock();
    let result = call()?;
    let cache = guard.as_mut().unwrap();
    if world.both || world.child && result == 0 {
        cache.depart();
    }
    if result == 0 {
        cache.threads.after_fork();
        cache.maps.outputs.clear();
        LENT.store(0, Ordering::Relaxed);
    }
    Ok(result)
}

pub fn allocate(state: State, shared: bool, world: World) -> epitaph::Result<*mut Thread> {
    let mut guard = CACHE.lock();
    let cache = guard.as_mut().unwrap();
    if world.both {
        cache.depart();
    }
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
    fn depart(&mut self) {
        if let Some(archive) = &mut self.archive {
            archive.close();
        }
    }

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
    for r in cache.maps.changes(op, args) {
        if !r.is_empty() {
            cache.invalidate(r);
        }
    }
    let result = cache.maps.change(op, nr, args)?;
    if op == abi::Sysno::mmap && cache.maps.cacheable(result) {
        if let Some(archive) = &mut cache.archive {
            let range = mappings::range(result, args[1]);
            archive.map(range, args[4], cache.threads.alone());
        }
    }
    Ok(result)
}

/// The program names one line of its instruction cache. Units made from
/// other lines of the page stay.
pub fn flush_line(address: u64) {
    const LINE: u64 = 64;
    let line = address & !(LINE - 1);
    let mut guard = CACHE.lock();
    let cache = guard.as_mut().unwrap();
    let mut roots = cache.maps.sources.touch(page(address));
    roots.retain(|&pc| {
        cache.find(pc).is_some_and(|text| {
            let sites = &text.unit.text.sites;
            sites.iter().any(|s| s.pc & !(LINE - 1) == line)
        })
    });
    cache.retire(roots);
}

pub fn unprotect(address: u64, len: u64) -> bool {
    if address >= epitaph::translation::START || len == 0 {
        return false;
    }
    CACHE
        .lock()
        .as_mut()
        .unwrap()
        .unprotect(page(address)..address.saturating_add(len))
}

/// A thread can have one kernel call in flight. Record the destination
/// before releasing the lock that thaws it. A blocking call holds no lock.
#[derive(Default)]
pub struct Outputs {
    held: bool,
    lent: bool,
}

impl Outputs {
    pub fn hold(&mut self, address: u64, len: u64) {
        if address >= epitaph::translation::START || len == 0 {
            return;
        }
        let mut guard = CACHE.lock();
        let cache = guard.as_mut().unwrap();
        let range = page(address)..address.saturating_add(len);
        cache.unprotect(range.clone());
        cache
            .maps
            .outputs
            .entry(Thread::current() as usize)
            .or_default()
            .push(range);
        self.held = true;
    }

    /// The call can write to any page, for as long as it takes. Code that
    /// other threads run from such pages meanwhile checks its source.
    pub fn lend(&mut self) {
        let mut guard = CACHE.lock();
        LENT.fetch_add(1, Ordering::Relaxed);
        guard
            .as_mut()
            .unwrap()
            .unprotect(0..epitaph::translation::START);
        self.lent = true;
    }
}

impl Drop for Outputs {
    fn drop(&mut self) {
        if self.lent {
            let _guard = CACHE.lock();
            LENT.fetch_sub(1, Ordering::Relaxed);
        }
        if self.held {
            let mut guard = CACHE.lock();
            guard
                .as_mut()
                .unwrap()
                .maps
                .outputs
                .remove(&(Thread::current() as usize));
            if OUTPUTS.load(Ordering::Relaxed) & 1 != 0 {
                OUTPUTS.fetch_add(1, Ordering::Release);
                drop(guard);
                let args = [OUTPUTS.as_ptr() as u64, 129, i32::MAX as u64, 0, 0, 0];
                // SAFETY: wake uses only the static, aligned futex word.
                unsafe {
                    let _ = epitaph::call(system::number(abi::Sysno::futex), args);
                }
            }
        }
    }
}

impl Cache {
    fn unprotect(&mut self, all: core::ops::Range<u64>) -> bool {
        let mut changed = false;
        while let Some(p) = self.maps.first_frozen(all.clone()) {
            self.invalidate(p..p + system::PAGE as u64);
            changed = true;
        }
        changed
    }
}
