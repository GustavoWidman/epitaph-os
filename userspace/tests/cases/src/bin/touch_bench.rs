//! What memory costs a program that uses much of it: the first touch of each
//! page, giving it back, copying it on a write after `fork`, and reading all
//! over a range that is larger than what the TLB holds. Each prints one line
//! `bench <name> <value> <unit>` to /dev/console, where it lands in the
//! boot's log on any kernel. The numbers are not judged: the test passes
//! whenever it runs to the end.

use std::hint::black_box;
use std::time::Instant;

use cases::bench;
use cases::memory::{kib, Region, MADV_DONTNEED, MAP_PRIVATE, PAGE};
use cases::sys;

const MIB: usize = 1 << 20;
const PAGES_PER_MIB: usize = MIB / PAGE;
const TIMES: usize = 5;

fn main() {
    let mut report = bench::report();

    for mib in [1, 64] {
        let pages = mib * PAGES_PER_MIB;
        let (mut touch, mut free) = (f64::INFINITY, f64::INFINITY);
        for _ in 0..TIMES {
            let region = Region::anonymous(pages, MAP_PRIVATE);
            touch = touch.min(nanos_per(pages, || touch_each(&region, 1)));
            free = free.min(nanos_per(pages, || region.unmap(0..pages)));
        }
        report(&format!("touch_{mib}_mib"), touch, "ns/page");
        report(&format!("unmap_{mib}_mib"), free, "ns/page");
    }

    // An allocator's arena: small pieces of it at a time, given back.
    let arena = Region::anonymous(PAGES_PER_MIB, MAP_PRIVATE);
    let touch = least(|| {
        nanos_per(PAGES_PER_MIB, || {
            for first in (0..PAGES_PER_MIB).step_by(32) {
                (first..first + 32).for_each(|page| arena.set(page, 1));
                let given = arena.advise(first..first + 32, MADV_DONTNEED);
                given.expect("MADV_DONTNEED");
            }
        })
    });
    report("touch_and_give_back_128_kib", touch, "ns/page");

    // One page in 16, as thread stacks and sparse tables are used.
    let before = kib("status", "VmRSS");
    let sparse = Region::anonymous(64 * PAGES_PER_MIB, MAP_PRIVATE);
    let touched = sparse.pages / 16;
    let touch = nanos_per(touched, || touch_each(&sparse, 16));
    report("touch_one_in_16", touch, "ns/page");
    let kept = kib("status", "VmRSS") - before;
    report(
        "memory_for_one_in_16",
        kept as f64 / touched as f64,
        "KiB/page",
    );
    drop(sparse);

    let region = Region::anonymous(64 * PAGES_PER_MIB, MAP_PRIVATE);
    touch_each(&region, 1);
    let fork = least(|| {
        let start = Instant::now();
        let child = sys::spawn(|| 0);
        let took = start.elapsed().as_secs_f64() * 1e6;
        sys::wait(child);
        took
    });
    report("fork_with_64_mib", fork, "us");
    let copy = least(|| {
        let child = sys::spawn(|| {
            // SAFETY: sleeps until the signal that ends it.
            unsafe { sys::pause() }
        });
        let took = nanos_per(region.pages, || touch_each(&region, 1));
        // SAFETY: ends a child of this test.
        unsafe { sys::kill(child, sys::SIGKILL) };
        sys::wait(child);
        took
    });
    report("copy_on_write", copy, "ns/page");
    drop(region);

    for mib in [16, 256] {
        let region = Region::anonymous(mib * PAGES_PER_MIB, MAP_PRIVATE);
        touch_each(&region, 1);
        let read = least(|| read_all_over(&region));
        report(&format!("read_all_over_{mib}_mib"), read, "ns");
    }
}

fn touch_each(region: &Region, step: usize) {
    (0..region.pages)
        .step_by(step)
        .for_each(|page| region.set(page, 1));
}

fn nanos_per(count: usize, work: impl FnOnce()) -> f64 {
    let start = Instant::now();
    work();
    start.elapsed().as_nanos() as f64 / count as f64
}

fn least(mut round: impl FnMut() -> f64) -> f64 {
    (0..TIMES).map(|_| round()).fold(f64::INFINITY, f64::min)
}

/// How long one read takes whose place depends on the one before.
fn read_all_over(region: &Region) -> f64 {
    const READS: usize = 500_000;
    let mask = region.pages * PAGE - 1;
    let mut at = 1usize;
    let took = nanos_per(READS, || {
        for _ in 0..READS {
            // SAFETY: within the region, whose size is a power of two.
            let value = unsafe { region.at.wrapping_add(at & mask).read_volatile() };
            at = at
                .wrapping_mul(0x5851_f42d_4c95_7f2d)
                .wrapping_add(0x1405_7b7e_f767_814f + usize::from(value));
            at = at.rotate_right(29);
        }
    });
    black_box(at);
    took
}
