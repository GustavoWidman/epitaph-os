//! Random bytes fit for keys.
//!
//! One pool hashes whatever comes in that nobody outside can know: the
//! loader's seed, the CPU's generator, a virtio device's bytes, the times
//! of interrupts, what programs write to the devices. Once that is worth
//! [`NEEDED`] bits, [`reseed`] extracts a key from the pool, and again
//! every minute and whenever it is asked to. Each of these keys starts a
//! generation. A CPU that serves a request under another generation than
//! its own generator's first derives a key for it, so on the fast path CPUs
//! share only a read of the generation.
//!
//! What a hardware source gives is only ever mixed in: nothing hands it out.

mod interrupt;
mod jitter;
mod schedule;
pub mod virtio_rng;

use core::{
    slice,
    sync::atomic::{AtomicU32, AtomicU64, Ordering},
};

use abi::Errno;
use alloc::sync::Arc;
use epitaph_boot::BootInfo;
use handover::parts::Machine;
use random::{wipe, Generator, Key, Pool, BATCH};
use spin::Once;
use vfs::PollEvents;

pub(crate) use interrupt::Timing;
pub use schedule::start;

use crate::{
    arch::{CurrentArch, Platform},
    dev::in_pieces,
    kprintln,
    mm::{PhysAddr, PAGE_SIZE},
    percpu,
    poll::Head,
    process::signal::Restart,
    sync::{get_or_make, IrqSpinLock},
    time, vdso,
};

/// How many bits nobody can guess the pool must hold before anyone gets
/// bytes that are promised to be good.
pub const NEEDED: u32 = 256;

static POOL: IrqSpinLock<Pool> = IrqSpinLock::new(Pool::new());
/// What the pool's input is worth so far, up to [`NEEDED`].
static BITS: AtomicU32 = AtomicU32::new(0);
/// What the CPUs derive their keys from, of the current generation.
static BASE: IrqSpinLock<Key> = IrqSpinLock::new(Key::new([0; 32]));
/// Counts the keys taken from the pool; 0 until the pool is worth one.
static GENERATION: AtomicU64 = AtomicU64::new(0);
/// The last generation of the last kernel, if this one goes on from it.
static LAST: AtomicU64 = AtomicU64::new(0);

/// Takes what the machine has at boot: the loader's seed and the CPU's
/// generator, which count, and what merely tells machines and boots apart.
pub(crate) fn init(boot_info: &BootInfo) {
    let seed = PhysAddr::new(boot_info.seed_phys).to_virt().as_ptr::<u8>();
    // SAFETY: the loader left that many bytes there for this function, in
    // frames that the allocator never gets.
    let seed = unsafe { slice::from_raw_parts_mut(seed, boot_info.seed_len as usize) };
    let mut hardware = [0; 64];
    let from_cpu = CurrentArch::hardware_random(&mut hardware);

    mix(seed);
    mix(&hardware);
    mix(&time::realtime().as_nanos().to_le_bytes());
    mix(&boot_info.memory_map_len.to_le_bytes());
    mix(&boot_info.kernel_phys_base.to_le_bytes());
    let from_loader = 8 * seed.len() as u32;
    let from_cpu = if from_cpu { NEEDED } else { 0 };
    wipe(seed);
    wipe(&mut hardware);
    kprintln!("Epitaph random seed_bits={from_loader} cpu_bits={from_cpu}");
    credit(from_loader + from_cpu);
}

/// Adds `bytes` to the pool. Input is never harmful, whoever gives it.
pub fn mix(bytes: &[u8]) {
    // A page at a time, as the lock masks interrupts.
    for page in bytes.chunks(PAGE_SIZE) {
        let now = CurrentArch::timing();
        let mut pool = POOL.lock();
        pool.mix(&now.to_le_bytes());
        pool.mix(page);
    }
}

/// Makes the pool worth nothing again, and returns the generation to give
/// [`restore_generation`].
#[cfg(feature = "ktest")]
pub(crate) fn forget_seed() -> u64 {
    BITS.store(0, Ordering::Release);
    GENERATION.swap(0, Ordering::AcqRel)
}

/// Goes on counting after `generation`, so that none comes twice.
#[cfg(feature = "ktest")]
pub(crate) fn restore_generation(generation: u64) {
    BITS.store(NEEDED, Ordering::Release);
    GENERATION.fetch_max(generation, Ordering::AcqRel);
    reseed();
}

/// Counts `bits` of what was mixed in as unknown to everyone. Bytes are
/// good from the moment there are [`NEEDED`].
pub fn credit(bits: u32) {
    let add = |had: u32| Some(had.saturating_add(bits).min(NEEDED));
    let had = BITS.try_update(Ordering::AcqRel, Ordering::Acquire, add);
    let had = had.expect("the sum is always taken");
    if had < NEEDED && had.saturating_add(bits) >= NEEDED {
        reseed();
        kprintln!(
            "Epitaph random seeded ms={}",
            time::now().as_nanos() / 1_000_000
        );
        seeded_head().notify(PollEvents::IN | PollEvents::RDNORM);
    }
}

/// What the pool was worth when it was last too little, or [`NEEDED`].
pub fn bits() -> u32 {
    BITS.load(Ordering::Relaxed)
}

/// Whether bytes are good for keys.
pub fn seeded() -> bool {
    generation() != 0
}

/// Goes on from what the last kernel left: its boot, and generations that
/// come after its last one, so that no program takes a new key for an old one.
/// Before the pool is seeded.
pub fn go_on_from(left: &Machine) {
    BOOT_ID.call_once(|| left.boot_id);
    LAST.store(left.random_generation, Ordering::Relaxed);
}

static BOOT_ID: Once<[u8; 16]> = Once::new();

/// The random bytes that tell this boot from any other.
pub fn boot_id() -> [u8; 16] {
    *BOOT_ID.call_once(|| {
        let mut id = [0; 16];
        fill(&mut id);
        id
    })
}

/// Counts the keys taken from the pool; 0 until it is seeded.
pub fn generation() -> u64 {
    GENERATION.load(Ordering::Acquire)
}

/// Where the pool announces that it is seeded.
pub fn seeded_head() -> &'static Arc<Head> {
    static HEAD: Once<Arc<Head>> = Once::new();
    get_or_make(&HEAD, || Arc::new(Head::new()))
}

/// Blocks until the pool is seeded, or a signal arrives.
pub fn wait_until_seeded() -> Result<(), Errno> {
    if !seeded() {
        let ready = || seeded().then_some(());
        seeded_head().wait(PollEvents::IN, None, Restart::Sys, ready)?;
    }
    Ok(())
}

/// Starts a generation with a key that depends on all the pool got.
pub fn reseed() {
    let mut seed = extract();
    let mut base = BASE.lock();
    *base = Key::new(seed);
    wipe(&mut seed);
    let last = LAST.load(Ordering::Relaxed);
    let generation = GENERATION.load(Ordering::Relaxed).max(last) + 1;
    GENERATION.store(generation, Ordering::Release);
    vdso::set_random_generation(generation);
}

/// The virtual machine runs as a copy that `id` tells from all the others,
/// with the pool and the keys that each of them has.
pub fn on_copy(id: &[u8]) {
    mix(id);
    if seeded() {
        reseed();
        crate::log!(Notice, "Epitaph random reseeded in a copy of the machine");
    }
}

/// A seed from the pool and from what the CPU's generator says now.
fn extract() -> [u8; 32] {
    let mut fresh = [0; 32];
    CurrentArch::hardware_random(&mut fresh);
    let now = CurrentArch::timing();
    let mut pool = POOL.lock();
    pool.mix(&now.to_le_bytes());
    let seed = pool.extract(&fresh);
    drop(pool);
    wipe(&mut fresh);
    seed
}

/// Runs `request` on the calling CPU's generator, once the pool is seeded.
#[inline]
fn with_generator<T>(request: impl FnOnce(&mut Generator) -> T) -> Option<T> {
    let current = generation();
    if current == 0 {
        return None;
    }
    let mut generator = percpu::this().random.lock();
    if generator.generation() != current {
        let mut base = BASE.lock();
        generator.reseed(base.derive(), generation());
    }
    Some(request(&mut generator))
}

/// Fills `bytes`. Until the pool is seeded they come from it as it is, good
/// enough to tell things apart.
pub fn fill(bytes: &mut [u8]) {
    if bytes.len() > BATCH {
        return key().expand(bytes);
    }
    if with_generator(|generator| generator.fill(bytes)).is_none() {
        key().expand(bytes);
    }
}

/// A key for one caller.
fn key() -> Key {
    with_generator(Generator::derive).unwrap_or_else(|| {
        let mut seed = extract();
        let key = Key::new(seed);
        wipe(&mut seed);
        key
    })
}

/// Hands `len` bytes to `sink` a piece at a time, as to a user buffer. They
/// all come from one key that only this call has, and nothing is held while
/// `sink` runs. It stops early where `sink` takes less than it got, and at a
/// signal after a whole number of pages. Returns how many bytes `sink` took,
/// and its error if it took none.
pub fn give(
    len: usize,
    sink: &mut dyn FnMut(&[u8]) -> Result<usize, Errno>,
) -> Result<usize, Errno> {
    if len <= BATCH {
        let mut bytes = [0; BATCH];
        fill(&mut bytes[..len]);
        let taken = sink(&bytes[..len]);
        wipe(&mut bytes[..len]);
        return taken;
    }
    let mut key = key();
    let mut page = [0; PAGE_SIZE];
    let taken = in_pieces(len, |size| {
        key.expand(&mut page[..size]);
        sink(&page[..size])
    });
    wipe(&mut page);
    taken
}
