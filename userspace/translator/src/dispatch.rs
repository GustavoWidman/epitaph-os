//! Code and its exit tokens have the same lifetime. Only the entry
//! lookup and publication run under the lock. Linked execution does not.
use crate::Thread;
use crate::{
    lock::Lock,
    system::{self, EXEC, READ, WRITE},
    thread::{Table, SLOTS},
    GUEST, HOST,
};
use abi::Siginfo;
use alloc::{collections::BTreeMap, vec::Vec};
use core::sync::atomic::{AtomicUsize, Ordering};
use translate::{tiered_unit, Arch, Exit, Features, Link, State, Tier, Unit};

const CAPACITY: usize = 128 << 20;
const ALIGNMENT: usize = 64;
static START: AtomicUsize = AtomicUsize::new(0);
static CACHE: Lock<Option<Cache>> = Lock::new(None);

struct Text {
    address: usize,
    unit: Unit,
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
    start: usize,
    used: usize,
    index: BTreeMap<u64, usize>,
    waiting: BTreeMap<u64, Vec<(usize, Link)>>,
    text: Vec<Text>,
    stops: Vec<Exit>,
}

pub fn initialize(features: Features, log: bool, first: *mut Thread) {
    let start = system::map(CAPACITY, READ | WRITE | EXEC).unwrap();
    START.store(start, Ordering::Release);
    *CACHE.lock() = Some(Cache {
        threads: crate::thread::Pool::new(first),
        features,
        log,
        start,
        used: 0,
        index: BTreeMap::new(),
        waiting: BTreeMap::new(),
        text: Vec::new(),
        stops: Vec::new(),
    });
}

impl Cache {
    fn resolve(&mut self, pc: u64) {
        let Some(&i) = self.index.get(&pc) else {
            return;
        };
        let target = self.text[i].entry();
        if let Some(incoming) = self.waiting.remove(&pc) {
            for (from, link) in incoming {
                self.text[from].patch(link, Some(target));
            }
        }
    }

    fn install(&mut self, pc: u64, unit: Unit) -> usize {
        let index = self.text.len();
        let address = self.start + self.used;
        let len = unit.text.code.len();
        self.used += len.next_multiple_of(ALIGNMENT);
        assert!(self.used <= CAPACITY);
        // SAFETY: the bump pointer reserves this disjoint part of the
        // mapping before any entry, link or lookup can refer to it.
        unsafe { core::ptr::copy_nonoverlapping(unit.text.code.as_ptr(), address as *mut u8, len) }
        publish(address, len);
        self.stops.extend_from_slice(&unit.stops);
        for &edge in &unit.links {
            self.waiting
                .entry(edge.target)
                .or_default()
                .push((index, edge));
        }
        self.text.push(Text { address, unit });
        if let Some(old) = self.index.insert(pc, index) {
            let text = &self.text[old];
            text.patch(
                Link {
                    offset: text.unit.entry,
                    target: pc,
                },
                Some(self.text[index].entry()),
            );
        }
        self.resolve(pc);
        for i in 0..self.text[index].unit.links.len() {
            self.resolve(self.text[index].unit.links[i].target);
        }
        index
    }

    fn lookup(&mut self, pc: u64) -> Result<usize, i32> {
        let tier = match self.index.get(&pc) {
            Some(&n) if !self.text[n].unit.promote() => return Ok(n),
            Some(_) => true,
            None => false,
        };
        let hits = |target| {
            self.index
                .get(&target)
                .map_or(0, |&i| self.text[i].unit.visits())
        };
        let tier = if tier { Tier::Hot(&hits) } else { Tier::Cold };
        let unit = tiered_unit(
            GUEST,
            HOST,
            self.features,
            pc,
            self.stops.len(),
            tier,
            fetch,
        )
        .map_err(|_| {
            let Some(bytes) = fetch(pc) else { return 11 };
            if self.log {
                let count = bytes.len().min(if GUEST == Arch::Arm { 4 } else { 15 });
                system::log(format_args!(
                    "translator: illegal instruction at {pc:#x}: {:02x?}\n",
                    &bytes[..count]
                ));
            }
            4
        })?;
        Ok(self.install(pc, unit))
    }
}

fn fetch(pc: u64) -> Option<Vec<u8>> {
    // One block holds at most 64 instructions. A cross-page read may
    // return a prefix. Only a failed decode at the entry raises a fault.
    let mut bytes = alloc::vec![0;64*if GUEST==Arch::Arm{4}else{15}];
    let n = crate::access::read(pc, &mut bytes);
    bytes.truncate(n);
    (n != 0).then_some(bytes)
}

pub fn execute(state: &mut State, table: &Table) -> Result<Exit, i32> {
    let address = {
        let mut guard = CACHE.lock();
        let cache = guard.as_mut().unwrap();
        let pc = state.pc;
        let index = cache.lookup(pc)?;
        let text = &cache.text[index];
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
    Ok(match run(state, table.as_ptr().cast()) {
        0 => Exit::Indirect,
        n => CACHE.lock().as_ref().unwrap().stops[n - 1],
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
    let guard = CACHE.lock();
    let cache = guard.as_ref().unwrap();
    let i = cache.text.partition_point(|t| t.address <= pc);
    if i == 0 {
        return false;
    }
    let text = &cache.text[i - 1];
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
    let ptr = Thread::current();
    // SAFETY: this PC is in a running unit with the state base in its
    // invariant register. The interrupted execution is abandoned. Nothing
    // in a generated frame needs dropping and no lock survives entry.
    unsafe {
        crate::recover::restore(site, &text.unit, context);
        (&raw mut (*ptr).raised).write(*info);
    }
    if cache.log {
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
        guard.as_mut().unwrap().threads.after_fork();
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
            self.index.clear();
            self.waiting.clear();
            self.threads.clear_tables();
            self.stops.clear();
            self.text.clear();
            self.used = 0;
        }
    }
}
