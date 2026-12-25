//! The spinlocks that each CPU has, for a kernel that checks what goes on under
//! them.

use core::{
    panic::Location,
    ptr::null_mut,
    sync::atomic::{AtomicPtr, Ordering::Relaxed},
};

use crate::percpu;

type Place = Location<'static>;

/// Where a CPU took the locks that it has.
pub(crate) struct Locks([AtomicPtr<Place>; MOST]);

/// The most locks a CPU has at once that are known here.
const MOST: usize = 12;

impl Locks {
    pub(crate) const fn new() -> Locks {
        Locks([const { AtomicPtr::new(null_mut()) }; MOST])
    }

    fn all(&self) -> impl Iterator<Item = &'static Place> + '_ {
        // SAFETY: only `Held::new` stores there, what is there for good.
        self.0
            .iter()
            .filter_map(|at| unsafe { at.load(Relaxed).as_ref() })
    }
}

/// A lock that is held, by its place among those of the CPU.
pub(super) struct Held(usize);

impl Held {
    /// The CPU has a lock, which it took where this was called.
    #[track_caller]
    #[inline]
    pub(super) fn new() -> Held {
        if !percpu::ready() {
            return Held(MOST);
        }
        let place = Location::caller();
        let locks = &percpu::this().locks.0;
        // An interrupt on the way leaves the places as it finds them.
        let free = locks.iter().position(|at| at.load(Relaxed).is_null());
        let free = free.unwrap_or(MOST);
        if let Some(at) = locks.get(free) {
            at.store(core::ptr::from_ref(place).cast_mut(), Relaxed);
        }
        Held(free)
    }

    /// The same CPU is about to let go of the lock.
    #[inline]
    pub(super) fn end(&self) {
        if self.0 < MOST {
            percpu::this().locks.0[self.0].store(null_mut(), Relaxed);
        }
    }
}

// ---- the list ----
use core::sync::atomic::{AtomicU32, AtomicU64};

const CALLS: usize = 24;
struct Entry {
    key: AtomicU64,
    count: AtomicU32,
    size: AtomicU32,
    places: [AtomicPtr<Place>; 3],
    calls: [AtomicU64; CALLS],
}
static TABLE: [Entry; 4096] = [const {
    Entry {
        key: AtomicU64::new(0),
        count: AtomicU32::new(0),
        size: AtomicU32::new(0),
        places: [const { AtomicPtr::new(null_mut()) }; 3],
        calls: [const { AtomicU64::new(0) }; CALLS],
    }
}; 4096];

fn entry(key: u64) -> Option<(&'static Entry, bool)> {
    let start = (key >> 20) as usize;
    for step in 0..256 {
        let entry = &TABLE[(start + step) % TABLE.len()];
        match entry.key.compare_exchange(0, key, Relaxed, Relaxed) {
            Ok(_) => return Some((entry, true)),
            Err(found) if found == key => return Some((entry, false)),
            Err(_) => {}
        }
    }
    None
}

fn mix(hash: u64, word: u64) -> u64 {
    (hash.rotate_left(5) ^ word).wrapping_mul(0x9e37_79b9_7f4a_7c15)
}

/// Memory of `size` is asked for.
pub(crate) fn note(size: usize) {
    if !percpu::ready() {
        return;
    }
    let locks = &percpu::this().locks;
    if locks.all().next().is_none() {
        return;
    }
    let quick = locks.all().fold(1, |hash, place| {
        mix(hash, core::ptr::from_ref(place).addr() as u64)
    });
    let quick = mix(quick, size as u64) | 1;
    // How often these locks were held at this size.
    let Some((all, _)) = entry(quick) else { return };
    if all.count.fetch_add(1, Relaxed) > 24 {
        return;
    }
    let mut calls = [0u64; CALLS];
    let marker = 0u64;
    let found = crate::calls::from((&raw const marker).addr(), &mut calls);
    let stack = calls[..found.min(8)]
        .iter()
        .fold(quick, |hash, call| mix(hash, *call))
        & !1;
    let Some((one, is_new)) = entry(stack) else {
        return;
    };
    one.count.fetch_add(1, Relaxed);
    if is_new {
        one.size.store(size as u32, Relaxed);
        for (to, place) in one.places.iter().zip(locks.all()) {
            to.store(core::ptr::from_ref(place).cast_mut(), Relaxed);
        }
        for (to, call) in one.calls.iter().zip(calls) {
            to.store(call, Relaxed);
        }
    }
}

/// Prints the list.
pub(crate) fn tell() {
    let found = TABLE.iter().filter(|entry| {
        let key = entry.key.load(Relaxed);
        key != 0 && key & 1 == 0
    });
    found.for_each(|entry| crate::kprintln!("HELD {entry}"));
}

impl core::fmt::Display for Entry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "{} {}",
            self.count.load(Relaxed),
            self.size.load(Relaxed)
        )?;
        for place in &self.places {
            // SAFETY: as above.
            if let Some(place) = unsafe { place.load(Relaxed).as_ref() } {
                write!(f, " {}:{}", place.file(), place.line())?;
            }
        }
        write!(f, " |")?;
        for call in &self.calls {
            write!(f, " {:x}", call.load(Relaxed))?;
        }
        Ok(())
    }
}
