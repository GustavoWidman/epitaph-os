use alloc::sync::{Arc, Weak};
use core::{
    hint::spin_loop,
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};

use cred::UserNs;

use super::{check, sched::Join, Test, TestResult};
use crate::{
    mm::{
        user::{Access, AddressSpace, Advice, Backing, Placement, Protection, Sharing, VmaName},
        VirtAddr, PAGE_SIZE,
    },
    percpu::{self, CpuSet},
    process::{
        pid::{self, FIRST_REUSED, PID_MAX},
        Mm,
    },
    time,
};

pub(super) const TESTS: &[Test] = &[
    ("pid_reuse", pid_reuse),
    ("shared_counts_go_with_mm", shared_counts_go_with_mm),
    ("walk_keeps_no_space_alive", walk_keeps_no_space_alive),
];

/// Ids start over past the highest and skip every one still in use, given
/// out in turn or asked for.
fn pid_reuse() -> TestResult {
    let start = pid::set_next(PID_MAX - 1);
    let allocate = || pid::allocate().map_err(|_| "no id is free");
    let last = allocate()?;
    let kept = pid::claim(FIRST_REUSED + 1).map_err(|_| "a free id cannot be claimed")?;
    let first = allocate()?;
    let second = allocate()?;
    check(last.get() == PID_MAX - 1, "the last id is not the highest")?;
    check(first.get() == FIRST_REUSED, "ids do not start over")?;
    check(
        second.get() == kept.get() + 1,
        "an id in use was given out, or a free one skipped",
    )?;
    check(
        pid::claim(second.get()).is_err(),
        "an id in use was claimed",
    )?;
    drop(second);
    let ahead = pid::claim(FIRST_REUSED + 5).map_err(|_| "a free id cannot be claimed")?;
    for expected in [3, 4, 6] {
        let next = allocate()?.get();
        check(
            next == FIRST_REUSED + expected,
            "an id claimed ahead was given out",
        )?;
    }
    drop(ahead);
    pid::set_next(start);
    Ok(())
}

/// Pages of the address space that `shared_counts_go_with_mm` maps.
const PAGES: u64 = 16;
/// How long each CPU takes the lock of the address space over and over once
/// all of them are there, which makes them wait for each other far more
/// often than it takes to split it.
const CROWDED: Duration = Duration::from_millis(20);

/// What CPUs count on the side while they share the lock of an address
/// space is counted by the time it goes, also if nobody took the lock alone
/// since: its drop checks the count against its tables. With one CPU the
/// lock is never shared.
fn shared_counts_go_with_mm() -> TestResult {
    let space = AddressSpace::new().map_err(|_| "no memory for an address space")?;
    let mm = Mm::new(space, UserNs::INITIAL);
    let len = PAGES * PAGE_SIZE as u64;
    let start = mm
        .with(|space| {
            space.map(
                Placement::Anywhere,
                len as usize,
                Protection::READ.union(Protection::WRITE),
                Sharing::Private,
                Backing::Anonymous,
                VmaName::Anonymous,
            )
        })
        .map_err(|_| "mmap failed")?
        .as_u64();
    for page in (start..start + len).step_by(PAGE_SIZE) {
        mm.with(|space| space.handle_fault(VirtAddr::new(page), Access::Write))
            .map_err(|_| "a write to new memory failed")?;
    }
    let online = percpu::online();
    let join = Join::new();
    let ready = Arc::new(AtomicUsize::new(0));
    for cpu in online.iter() {
        let (mm, ready) = (mm.clone(), ready.clone());
        join.spawn_on(CpuSet(1 << cpu), move || {
            ready.fetch_add(1, Ordering::AcqRel);
            while ready.load(Ordering::Acquire) < online.len() {
                spin_loop();
            }
            let end = time::now() + CROWDED;
            while time::now() < end {
                mm.with(|_| (0..200).for_each(|_| spin_loop()));
                // Long enough for another CPU to take it in between.
                (0..200).for_each(|_| spin_loop());
            }
            Ok(())
        })?;
    }
    join.wait(online.len())?;
    // With the lock shared, the pages that go are counted on the side.
    mm.advise(start..start + len, Advice::Discard { locked: false })
        .map_err(|_| "MADV_DONTNEED failed")?;
    drop(mm);
    Ok(())
}

/// A walk of every address space holds only the one it looks at: one that
/// its last user lets go of while the walk looks at another goes then, with
/// its pages and its slots in swap, not once the walk ends.
fn walk_keeps_no_space_alive() -> TestResult {
    let new = || {
        AddressSpace::new()
            .map(|space| Mm::new(space, UserNs::INITIAL))
            .map_err(|_| "no memory for an address space")
    };
    let (first, second) = (new()?, new()?);
    let weak: [Weak<Mm>; 2] = [Arc::downgrade(&first), Arc::downgrade(&second)];
    let mut held = [Some(first), Some(second)];
    let mut left = None;
    crate::process::for_each_mm(|mm| {
        let Some(at) = weak
            .iter()
            .position(|w| core::ptr::eq(w.as_ptr(), Arc::as_ptr(mm)))
        else {
            return;
        };
        if left.is_none() {
            // The other one's last user lets go of it.
            let other = 1 - at;
            held[other] = None;
            left = Some(weak[other].strong_count());
        }
    });
    check(
        left.is_some(),
        "the walk did not come to the address spaces",
    )?;
    check(
        left == Some(0),
        "an address space let go of during a walk stayed until the walk ended",
    )?;
    drop(held);
    check(
        weak.iter().all(|w| w.strong_count() == 0),
        "an address space outlived its users",
    )
}
