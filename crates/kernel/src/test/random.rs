//! The random number generator: the published vectors on the kernel's own
//! target, a stream of its own for each CPU, what interrupts and the virtio
//! device add, and how requests fare before there is a seed. The machine has
//! a virtio entropy device.

use alloc::{sync::Arc, vec::Vec};
use core::{
    sync::atomic::{compiler_fence, Ordering},
    time::Duration,
};

use abi::{Errno, OpenFlags};
use random::{chacha, Blake2s};
use vfs::{OpenFile, PollEvents};

use super::{check, sched::Join, Test, TestResult};
use crate::{
    arch::{CurrentArch, Platform},
    dev::random::Random,
    percpu::{self, CpuSet},
    random::{self as kernel, virtio_rng, NEEDED},
    sched,
    sync::IrqSpinLock,
    time,
};

const PATIENCE: Duration = Duration::from_secs(1);

pub(super) const TESTS: &[Test] = &[
    ("published_vectors", published_vectors),
    ("a_stream_for_each_cpu", a_stream_for_each_cpu),
    ("device_answers", device_answers),
    ("interrupts_count", interrupts_count),
    ("before_a_seed", before_a_seed),
    #[cfg(target_arch = "x86_64")]
    ("a_copy_of_the_machine", a_copy_of_the_machine),
];

/// The first words of vectors 1 and 2 of RFC 8439, appendix A.1, and the
/// hash of RFC 7693, appendix B. The host's tests go further, on the host's
/// CPU.
fn published_vectors() -> TestResult {
    let mut stream = [0; chacha::PASS];
    chacha::stream(&[0; 32], 0, &mut stream);
    let first = [0x76, 0xb8, 0xe0, 0xad, 0xa0, 0xf1, 0x3d, 0x90];
    let second = [0x9f, 0x07, 0xe7, 0xbe, 0x55, 0x51, 0x38, 0x7a];
    check(stream[..8] == first, "ChaCha20's first block is wrong")?;
    check(stream[64..72] == second, "ChaCha20's second block is wrong")?;
    // Each block of a pass is made in a lane of its own.
    for at in (0..chacha::PASS).step_by(chacha::BLOCK) {
        let mut pass = [0; chacha::PASS];
        chacha::stream(&[0; 32], (at / chacha::BLOCK) as u64, &mut pass);
        check(
            pass[..64] == stream[at..at + 64],
            "the blocks of a ChaCha20 pass disagree",
        )?;
    }
    let mut hash: Blake2s = Blake2s::new();
    hash.update(b"abc");
    let abc = [0x50, 0x8c, 0x5e, 0x8c, 0x32, 0x7c, 0x14, 0xe2];
    check(hash.finish()[..8] == abc, "BLAKE2s is wrong")
}

/// Under one generation, and after a new one.
fn a_stream_for_each_cpu() -> TestResult {
    let all = Arc::new(IrqSpinLock::new(Vec::new()));
    let cpus = percpu::online();
    for _ in 0..2 {
        kernel::reseed();
        let join = Join::new();
        for cpu in cpus.iter() {
            let all = all.clone();
            join.spawn_on(CpuSet(1 << cpu), move || {
                for _ in 0..40 {
                    let mut bytes = [0u8; 16];
                    kernel::fill(&mut bytes);
                    all.lock().push(bytes);
                }
                Ok(())
            })?;
        }
        join.wait(cpus.len())?;
    }
    let mut all = all.lock();
    let count = all.len();
    all.sort_unstable();
    all.dedup();
    check(all.len() == count, "two requests got the same bytes")
}

fn device_answers() -> TestResult {
    for _ in 0..3 {
        let before = virtio_rng::answers();
        virtio_rng::refresh();
        let deadline = time::now() + PATIENCE;
        while virtio_rng::answers() == before {
            if time::now() >= deadline {
                return Err("the virtio entropy device does not answer");
            }
            sched::sleep(Duration::from_millis(1));
        }
    }
    Ok(())
}

/// The machine has QEMU's `vmgenid` device, whose ID makes a key of its own
/// each time that it is another one.
#[cfg(target_arch = "x86_64")]
fn a_copy_of_the_machine() -> TestResult {
    use crate::arch::x86_64::vmgenid::become_copy;
    let started = |id| {
        let before = kernel::generation();
        check(become_copy([id; 16]), "no vmgenid device")?;
        // A timer may take a key too, but none of two in a row.
        Ok::<_, &'static str>(kernel::generation() - before)
    };
    check(started(1)? != 0, "a copy goes on with the old key")?;
    check(
        started(1)? == 0 || started(1)? == 0,
        "the same machine takes a key for a copy",
    )?;
    check(started(2)? != 0, "the copy of a copy keeps its key")
}

/// The interrupt is one that the CPU sends itself. One that ends a sleep may
/// never come: a CPU that is late finds the time over before it waits.
fn interrupts_count() -> TestResult {
    let cpu = percpu::this();
    let before = cpu.timing.state();
    CurrentArch::send_kick(cpu.hardware_id);
    let deadline = time::now() + PATIENCE;
    while cpu.timing.state() == before {
        check(time::now() < deadline, "an interrupt left no trace")?;
        // The interrupt writes to what the loop reads.
        compiler_fence(Ordering::SeqCst);
    }
    Ok(())
}

/// Without a seed there are still bytes that differ, but no one who wants
/// good ones gets any until the pool has enough.
fn before_a_seed() -> TestResult {
    let generation = kernel::forget_seed();
    let result = unseeded();
    kernel::restore_generation(generation);
    result
}

fn unseeded() -> TestResult {
    let mut bytes = [[0; 32]; 2];
    bytes.iter_mut().for_each(|bytes| kernel::fill(bytes));
    check(bytes[0] != bytes[1], "the unseeded pool repeats itself")?;

    let open = |waits| {
        let flags = OpenFlags::O_RDWR | OpenFlags::O_NONBLOCK;
        OpenFile::anonymous(Arc::new(Random { waits }), flags).map_err(|_| "no open file")
    };
    let (random, urandom) = (open(true)?, open(false)?);
    let reads = |file: &OpenFile| file.read(&mut [0; 8]);
    check(
        reads(&random) == Err(Errno::EAGAIN),
        "/dev/random does not say EAGAIN",
    )?;
    let writable = PollEvents::OUT | PollEvents::WRNORM;
    check(random.poll() == writable, "/dev/random looks readable")?;
    check(
        reads(&urandom) == Ok(8) && urandom.poll().intersects(PollEvents::IN),
        "/dev/urandom waits for a seed",
    )?;

    let join = Join::new();
    join.spawn_on(CpuSet::ALL, || {
        let deadline = time::now() + PATIENCE;
        let seeded = || kernel::seeded().then_some(());
        let waited = kernel::seeded_head().wait_kernel(PollEvents::IN, Some(deadline), seeded);
        waited.ok_or("who waited for the seed was not woken")
    })?;
    sched::sleep(Duration::from_millis(2));
    kernel::credit(NEEDED - 1);
    // An interrupt may have added the last bit.
    check(
        !kernel::seeded() || kernel::bits() == NEEDED,
        "seeded too early",
    )?;
    kernel::credit(1);
    check(kernel::seeded(), "not seeded with enough bits")?;
    join.wait(1)?;
    check(reads(&random) == Ok(8), "/dev/random refuses with a seed")
}
