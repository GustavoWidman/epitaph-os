//! Code and its exit tokens have the same lifetime. Only the entry
//! lookup and publication run under the lock. Linked execution does not.
use crate::{
    lock::Lock,
    system::{self, EXEC, READ, WRITE},
    thread::{Table, SLOTS},
    GUEST, HOST,
};
use alloc::{collections::BTreeMap, vec::Vec};
use translate::{tiered_unit, Arch, Exit, Features, Link, State, Tier, Unit};

const CAPACITY: usize = 128 << 20;
const ALIGNMENT: usize = 64;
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
        // SAFETY: the emitter reserves the jump field inside this unit.
        // All targets have completed instruction cache maintenance.
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), from as *mut u8, bytes.len()) }
        publish(from, bytes.len());
    }
}
fn publish(_addr: usize, _len: usize) {
    #[cfg(target_arch = "aarch64")]
    crate::cache::publish(_addr, _addr, _len);
}

struct Cache {
    features: Features,
    log: bool,
    start: usize,
    used: usize,
    index: BTreeMap<u64, usize>,
    waiting: BTreeMap<u64, Vec<(usize, Link)>>,
    text: Vec<Text>,
    stops: Vec<Exit>,
}

pub fn initialize(features: Features, log: bool) {
    *CACHE.lock() = Some(Cache {
        features,
        log,
        start: system::map(CAPACITY, READ | WRITE | EXEC).unwrap(),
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

    fn lookup(&mut self, pc: u64) -> usize {
        let tier = match self.index.get(&pc) {
            Some(&n) if !self.text[n].unit.promote() => return n,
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
        .unwrap_or_else(|_| {
            let Some(bytes) = fetch(pc) else {
                raise(11, pc)
            };
            if self.log {
                let count = bytes.len().min(if GUEST == Arch::Arm { 4 } else { 15 });
                system::log(format_args!(
                    "translator: illegal instruction at {pc:#x}: {:02x?}\n",
                    &bytes[..count]
                ));
            }
            raise(4, pc)
        });
        self.install(pc, unit)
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

pub fn execute(state: &mut State, table: &mut Table) -> Exit {
    let address = {
        let mut guard = CACHE.lock();
        let cache = guard.as_mut().unwrap();
        let pc = state.pc;
        let index = cache.lookup(pc);
        let text = &cache.text[index];
        table[(pc as usize >> 2) % SLOTS] = [pc, text.entry() as u64];
        text.address
    };
    // SAFETY: only host code produced by the emitter is installed. It
    // obeys the C ABI and the table and state outlive the execution.
    let run: extern "C" fn(*mut State, *const [u64; 2]) -> usize =
        unsafe { core::mem::transmute(address) };
    match run(state, table.as_ptr()) {
        0 => Exit::Indirect,
        n => CACHE.lock().as_ref().unwrap().stops[n - 1],
    }
}

pub fn raise(signo: i32, pc: u64) -> ! {
    use abi::{Pod, Siginfo};
    let mut info = Siginfo {
        si_signo: signo,
        si_code: 1,
        ..Siginfo::zeroed()
    };
    info._sifields[0] = pc;
    let _ = epitaph::translation::signal(Some(&info), 0);
    system::exit(128 + signo as u64)
}
