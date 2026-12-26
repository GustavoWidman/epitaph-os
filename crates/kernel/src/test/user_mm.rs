use alloc::{vec, vec::Vec};
use core::sync::atomic::Ordering;

use abi::Errno;

use super::{check, memory::Memory, Test, TestResult};
use crate::cgroup::memory::Choice;
use crate::mm::{
    frame,
    paging::{self, shortage},
    promise,
    user::{
        layout::{Layout, RANDOM_BITS, RANDOM_BITS_RANGE, STACK_GUARD, STACK_LIMIT},
        Access, AddressSpace, Backing, Fault, Placement, Protection, Sharing, Traits, Vma, VmaName,
    },
    VirtAddr, PAGE_SIZE, USER_END,
};

const PAGE: u64 = PAGE_SIZE as u64;
const RW: Protection = Protection::READ.union(Protection::WRITE);

pub(super) const TESTS: &[Test] = &[
    ("demand_zero", || in_new_space(demand_zero)),
    ("unmap_splits", || in_new_space(unmap_splits)),
    ("protect_splits", || in_new_space(protect_splits)),
    ("brk", || in_new_space(brk)),
    ("copies", || in_new_space(copies)),
    ("stack_guard", || in_new_space(stack_guard)),
    ("layouts", layouts),
    ("fork", fork),
    ("returns_memory", returns_memory),
    ("cow_returns_memory", cow_returns_memory),
    ("scan_skips_holes", || in_new_space(scan_skips_holes)),
    ("move_without_tables", || in_new_space(move_without_tables)),
    ("uncounted_zeroes", || in_new_space(uncounted_zeroes)),
    ("asked", || in_new_space(asked)),
];

fn returns_memory() -> TestResult {
    let before = Memory::at_rest()?;
    {
        let mut space = AddressSpace::new().map_err(|_| "no memory for an address space")?;
        demand_zero(&mut space)?;
        unmap_splits(&mut space)?;
        protect_splits(&mut space)?;
        brk(&mut space)?;
        copies(&mut space)?;
    }
    fork()?;
    before.is_back()
}

fn in_new_space(test: fn(&mut AddressSpace) -> TestResult) -> TestResult {
    test(&mut AddressSpace::new().map_err(|_| "no memory for an address space")?)
}

fn at(base: VirtAddr, offset: u64) -> VirtAddr {
    VirtAddr::new(base.as_u64() + offset)
}

fn before(base: VirtAddr, offset: u64) -> VirtAddr {
    VirtAddr::new(base.as_u64() - offset)
}

fn anonymous(
    space: &mut AddressSpace,
    placement: Placement,
    pages: u64,
    protection: Protection,
    sharing: Sharing,
) -> Result<VirtAddr, &'static str> {
    space
        .map(
            placement,
            (pages * PAGE) as usize,
            protection,
            sharing,
            Backing::Anonymous,
            VmaName::Anonymous,
        )
        .map_err(|_| "mmap failed")
}

fn read<const N: usize>(space: &mut AddressSpace, addr: VirtAddr) -> Result<[u8; N], Errno> {
    let mut bytes = [0u8; N];
    space.copy_from_user(addr, &mut bytes).map(|()| bytes)
}

/// The `(start, end, protection)` of every mapping in `start..end`.
fn layout(space: &AddressSpace, start: VirtAddr, end: VirtAddr) -> Vec<(u64, u64, Protection)> {
    space
        .vmas()
        .filter(|vma| vma.end > start && vma.start < end)
        .map(|vma| (vma.start.as_u64(), vma.end.as_u64(), vma.protection))
        .collect()
}

fn demand_zero(space: &mut AddressSpace) -> TestResult {
    let base = anonymous(space, Placement::Anywhere, 3, RW, Sharing::Private)?;
    check(
        base.is_page_aligned() && base.as_u64() + 3 * PAGE <= space.layout().mmap_top,
        "anywhere mapping is misplaced",
    )?;
    let mut zeroes = vec![0xffu8; 3 * PAGE_SIZE];
    space
        .copy_from_user(base, &mut zeroes)
        .map_err(|_| "reading new memory failed")?;
    check(zeroes.iter().all(|&b| b == 0), "new memory is not zeroed")?;

    let message = b"across a page";
    space
        .copy_to_user(at(base, PAGE - 6), message)
        .map_err(|_| "cross-page write failed")?;
    check(
        read::<13>(space, at(base, PAGE - 6)) == Ok(*message),
        "cross-page write did not read back",
    )?;
    check(
        read::<1>(space, at(base, 2 * PAGE)) == Ok([0]),
        "untouched page is not zeroed",
    )?;

    let second = anonymous(space, Placement::Anywhere, 1, RW, Sharing::Private)?;
    check(
        second.as_u64() + PAGE <= base.as_u64(),
        "second anywhere mapping is not below the first",
    )?;

    let read_only = anonymous(
        space,
        Placement::Anywhere,
        1,
        Protection::READ,
        Sharing::Private,
    )?;
    check(
        space.handle_fault(read_only, Access::Write) == Err(Fault::Forbidden),
        "write to a read-only mapping did not fault as forbidden",
    )?;
    check(
        space.handle_fault(read_only, Access::Read) == Ok(()),
        "read of a read-only mapping faulted",
    )?;
    let above = VirtAddr::new(space.layout().mmap_top + PAGE);
    check(
        space.handle_fault(above, Access::Read) == Err(Fault::Unmapped),
        "fault outside every mapping was not reported as unmapped",
    )
}

fn unmap_splits(space: &mut AddressSpace) -> TestResult {
    let base = VirtAddr::new(0x4000_0000);
    anonymous(space, Placement::Fixed(base), 4, RW, Sharing::Private)?;
    for page in 0..4u8 {
        space
            .copy_to_user(at(base, u64::from(page) * PAGE), &[page + 1])
            .map_err(|_| "writing a page marker failed")?;
    }

    space
        .unmap(at(base, PAGE), PAGE_SIZE)
        .map_err(|_| "munmap failed")?;
    check(
        layout(space, base, at(base, 4 * PAGE))
            == [
                (base.as_u64(), base.as_u64() + PAGE, RW),
                (base.as_u64() + 2 * PAGE, base.as_u64() + 4 * PAGE, RW),
            ],
        "munmap in the middle did not split the mapping in two",
    )?;
    check(
        read::<1>(space, at(base, PAGE)) == Err(Errno::EFAULT),
        "unmapped page is still readable",
    )?;
    check(
        read::<1>(space, base) == Ok([1]) && read::<1>(space, at(base, 3 * PAGE)) == Ok([4]),
        "pages around the hole lost their contents",
    )?;
    check(
        space.map(
            Placement::FixedNoReplace(at(base, 2 * PAGE)),
            PAGE_SIZE,
            RW,
            Sharing::Private,
            Backing::Anonymous,
            VmaName::Anonymous,
        ) == Err(Errno::EEXIST),
        "MAP_FIXED_NOREPLACE over a mapping did not fail with EEXIST",
    )?;

    anonymous(
        space,
        Placement::Fixed(at(base, 3 * PAGE)),
        1,
        RW,
        Sharing::Private,
    )?;
    check(
        read::<1>(space, at(base, 3 * PAGE)) == Ok([0]),
        "MAP_FIXED did not replace the old page",
    )
}

fn protect_splits(space: &mut AddressSpace) -> TestResult {
    let base = VirtAddr::new(0x5000_0000);
    anonymous(space, Placement::Fixed(base), 3, RW, Sharing::Private)?;
    space
        .copy_to_user(at(base, PAGE), b"kept")
        .map_err(|_| "writing the middle page failed")?;

    space
        .protect(at(base, PAGE), PAGE_SIZE, Protection::READ)
        .map_err(|_| "mprotect failed")?;
    check(
        layout(space, base, at(base, 3 * PAGE))
            == [
                (base.as_u64(), base.as_u64() + PAGE, RW),
                (
                    base.as_u64() + PAGE,
                    base.as_u64() + 2 * PAGE,
                    Protection::READ,
                ),
                (base.as_u64() + 2 * PAGE, base.as_u64() + 3 * PAGE, RW),
            ],
        "mprotect of the middle page did not split the mapping in three",
    )?;
    check(
        space.copy_to_user(at(base, PAGE), b"x") == Err(Errno::EFAULT),
        "write to a page made read-only succeeded",
    )?;
    check(
        space.handle_fault(at(base, PAGE), Access::Write) == Err(Fault::Forbidden),
        "write fault on a page made read-only was not forbidden",
    )?;
    check(
        read::<4>(space, at(base, PAGE)) == Ok(*b"kept"),
        "read-only page lost its contents",
    )?;
    check(
        space.copy_to_user(at(base, 2 * PAGE), b"x").is_ok(),
        "write to the writable page after the split failed",
    )?;

    space
        .protect(base, 3 * PAGE_SIZE, Protection::NONE)
        .map_err(|_| "mprotect to PROT_NONE failed")?;
    check(
        read::<1>(space, at(base, PAGE)) == Err(Errno::EFAULT),
        "PROT_NONE page is readable",
    )?;
    space
        .protect(base, 3 * PAGE_SIZE, RW)
        .map_err(|_| "mprotect back to read-write failed")?;
    check(
        read::<4>(space, at(base, PAGE)) == Ok(*b"kept"),
        "page lost its contents across PROT_NONE",
    )?;
    check(
        space.copy_to_user(at(base, PAGE), b"new!").is_ok()
            && read::<4>(space, at(base, PAGE)) == Ok(*b"new!"),
        "page made writable again does not take writes",
    )?;

    check(
        space.protect(at(base, 2 * PAGE), 2 * PAGE_SIZE, RW) == Err(Errno::ENOMEM),
        "mprotect over a hole did not fail with ENOMEM",
    )
}

fn brk(space: &mut AddressSpace) -> TestResult {
    let start = VirtAddr::new(0x6000_0000);
    space.init_brk(start);
    check(space.brk() == start, "initial break is not the heap start")?;

    let grown = at(start, 3 * PAGE + 10);
    check(space.set_brk(grown) == grown, "brk did not grow")?;
    check(
        read::<1>(space, at(start, 3 * PAGE + 5)) == Ok([0]),
        "new heap memory is not zeroed",
    )?;
    space
        .copy_to_user(at(start, 50), b"heap")
        .map_err(|_| "writing the heap failed")?;
    check(
        space
            .vma_at(start)
            .map(|vma| (vma.end.as_u64(), vma.name.clone()))
            == Some((start.as_u64() + 4 * PAGE, VmaName::Heap)),
        "heap mapping does not end at the rounded break",
    )?;

    let shrunk = at(start, 100);
    check(space.set_brk(shrunk) == shrunk, "brk did not shrink")?;
    check(
        read::<1>(space, at(start, 2 * PAGE)) == Err(Errno::EFAULT),
        "memory above a shrunk break is still mapped",
    )?;
    check(
        read::<4>(space, at(start, 50)) == Ok(*b"heap"),
        "heap below a shrunk break lost its contents",
    )?;
    check(
        space.set_brk(VirtAddr::new(start.as_u64() - PAGE)) == shrunk,
        "brk below the heap start moved the break",
    )?;

    anonymous(
        space,
        Placement::Fixed(at(start, 8 * PAGE)),
        1,
        RW,
        Sharing::Private,
    )?;
    check(
        space.set_brk(at(start, 16 * PAGE)) == shrunk,
        "brk grew over another mapping",
    )
}

fn copies(space: &mut AddressSpace) -> TestResult {
    let base = anonymous(
        space,
        Placement::Fixed(VirtAddr::new(0x7000_0000)),
        2,
        RW,
        Sharing::Private,
    )?;
    let boundary = at(base, PAGE);

    space
        .copy_to_user(before(boundary, 3), b"hello\0")
        .map_err(|_| "writing a string failed")?;
    check(
        space.read_c_string(before(boundary, 3), 64).as_deref() == Ok(b"hello".as_slice()),
        "string across a page boundary read back wrong",
    )?;
    check(
        space.read_c_string(before(boundary, 3), 5) == Err(Errno::ENAMETOOLONG),
        "string longer than its cap was not ENAMETOOLONG",
    )?;

    space
        .copy_to_user(before(boundary, 8), &[0xaa; 16])
        .map_err(|_| "filling across the boundary failed")?;
    space
        .clear_user(before(boundary, 4), 8)
        .map_err(|_| "clear_user failed")?;
    check(
        read::<16>(space, before(boundary, 8))
            == Ok([
                0xaa, 0xaa, 0xaa, 0xaa, 0, 0, 0, 0, 0, 0, 0, 0, 0xaa, 0xaa, 0xaa, 0xaa,
            ]),
        "clear_user across a page boundary cleared the wrong bytes",
    )?;

    let unmapped = VirtAddr::new(space.layout().mmap_top + 16 * PAGE);
    check(
        read::<8>(space, unmapped) == Err(Errno::EFAULT),
        "copy_from_user of an unmapped address did not fail with EFAULT",
    )?;
    check(
        space.copy_to_user(unmapped, b"x") == Err(Errno::EFAULT),
        "copy_to_user to an unmapped address did not fail with EFAULT",
    )?;
    check(
        read::<16>(space, at(base, 2 * PAGE - 8)) == Err(Errno::EFAULT),
        "copy running off the end of a mapping did not fail with EFAULT",
    )?;
    check(
        space.read_c_string(VirtAddr::new(0xffff_8000_0000_0000), 16) == Err(Errno::EFAULT),
        "reading a kernel address did not fail with EFAULT",
    )
}

/// What stays free below a stack stays so when the stack grows, wherever the
/// last search for room ended.
fn stack_guard(space: &mut AddressSpace) -> TestResult {
    let stack = anonymous(space, Placement::Anywhere, 1, RW, Sharing::Private)?;
    let (start, end) = (stack.as_u64(), stack.as_u64() + PAGE);
    space.change_traits(start..end, Traits::GROWS_DOWN, Traits::NONE);
    for depth in [0, 16, 400] {
        let start = start - depth * PAGE;
        check(
            space.handle_fault(VirtAddr::new(start), Access::Write) == Ok(()),
            "a stack did not grow",
        )?;
        let below = anonymous(space, Placement::Anywhere, 4, RW, Sharing::Private)?;
        check(
            below.as_u64() + 4 * PAGE == start - STACK_GUARD,
            "a mapping is not right below what a stack needs",
        )?;
        check(
            space.handle_fault(before(VirtAddr::new(start), PAGE), Access::Write)
                == Err(Fault::Unmapped),
            "a stack grew too close to a mapping",
        )?;
        space
            .unmap(below, 4 * PAGE_SIZE)
            .map_err(|_| "could not unmap")?;
    }
    Ok(())
}

/// Every program has room for its stack and for its mappings, however random
/// their places.
fn layouts() -> TestResult {
    const TIB: u64 = 1 << 40;
    let bits = RANDOM_BITS.load(Ordering::Relaxed);
    let mut result = Ok(());
    for bits in [*RANDOM_BITS_RANGE.start(), *RANDOM_BITS_RANGE.end()] {
        RANDOM_BITS.store(bits, Ordering::Relaxed);
        for limit in [0, STACK_LIMIT, 1 << 30, 1 << 45, u64::MAX] {
            for _ in 0..100 {
                let layout = Layout::new(limit);
                let room = layout.stack_top - layout.mmap_top;
                let fits = room >= limit.min(USER_END / 4 * 3)
                    && layout.stack_top <= USER_END
                    && layout.mmap_top > 8 * TIB
                    && layout.program + layout.before_heap < USER_END - 8 * TIB;
                result = result.and(check(fits, "a layout leaves too little room"));
            }
        }
    }
    RANDOM_BITS.store(bits, Ordering::Relaxed);
    result
}

fn fork() -> TestResult {
    let mut parent = AddressSpace::new().map_err(|_| "no memory for an address space")?;
    let private = anonymous(&mut parent, Placement::Anywhere, 2, RW, Sharing::Private)?;
    let shared = anonymous(&mut parent, Placement::Anywhere, 1, RW, Sharing::Shared)?;
    let untouched = anonymous(&mut parent, Placement::Anywhere, 1, RW, Sharing::Private)?;
    let spot = at(private, PAGE - 3);
    parent
        .copy_to_user(spot, b"parent")
        .map_err(|_| "writing the parent failed")?;
    parent
        .copy_to_user(shared, b"before")
        .map_err(|_| "writing the shared page failed")?;

    let mut child = parent.fork().map_err(|_| "fork failed")?;
    child
        .copy_to_user(spot, b"child!")
        .map_err(|_| "writing the child failed")?;
    check(
        read::<6>(&mut parent, spot) == Ok(*b"parent"),
        "child's write reached the parent",
    )?;
    check(
        read::<6>(&mut child, spot) == Ok(*b"child!"),
        "child does not see its own write",
    )?;

    parent
        .copy_to_user(at(private, PAGE + 100), b"later")
        .map_err(|_| "writing the parent after the fork failed")?;
    check(
        read::<5>(&mut child, at(private, PAGE + 100)) == Ok([0; 5]),
        "parent's write after the fork reached the child",
    )?;
    child
        .copy_to_user(untouched, b"own")
        .map_err(|_| "writing an untouched page in the child failed")?;
    check(
        read::<3>(&mut parent, untouched) == Ok([0; 3]),
        "child's write to an untouched page reached the parent",
    )?;

    child
        .copy_to_user(shared, b"after!")
        .map_err(|_| "writing the shared page in the child failed")?;
    check(
        read::<6>(&mut parent, shared) == Ok(*b"after!"),
        "shared page is not shared after fork",
    )?;
    drop(child);
    check(
        read::<6>(&mut parent, spot) == Ok(*b"parent"),
        "parent lost its page when the child went away",
    )
}

/// Copy-on-write accounting across a chain of forks: each generation
/// copies some shared pages and leaves others shared, and the parent goes
/// away before its children, as when a forking process exits before the
/// children it leaves to init. Every frame comes back once all are gone.
fn cow_returns_memory() -> TestResult {
    // A first fork allocates the intermediate tables of the dynamic region
    // that stay for good, so it runs before the baseline is taken.
    drop(AddressSpace::new().map_err(|_| "no memory for an address space")?);
    let before = Memory::at_rest()?;
    {
        let mut parent = AddressSpace::new().map_err(|_| "no memory for an address space")?;
        let pages = anonymous(&mut parent, Placement::Anywhere, 4, RW, Sharing::Private)?;
        for page in 0..4 {
            parent
                .copy_to_user(at(pages, page * PAGE), b"parent")
                .map_err(|_| "writing the parent failed")?;
        }
        let mut child = parent.fork().map_err(|_| "fork failed")?;
        for page in 0..2 {
            child
                .copy_to_user(at(pages, page * PAGE), b"child!")
                .map_err(|_| "writing the child failed")?;
        }
        let mut grandchild = child.fork().map_err(|_| "second fork failed")?;
        grandchild
            .copy_to_user(at(pages, 2 * PAGE), b"grand!")
            .map_err(|_| "writing the grandchild failed")?;
        drop(parent);
        drop(child);
        check(
            read::<6>(&mut grandchild, at(pages, 3 * PAGE)) == Ok(*b"parent"),
            "the last holder of a shared page lost it",
        )?;
        grandchild
            .copy_to_user(at(pages, 3 * PAGE), b"mine!!")
            .map_err(|_| "writing the last holder of a shared page failed")?;
    }
    before.is_back()
}

/// A look for pages to send to swap takes as long as the tables are many,
/// however much a program reserves around them.
fn scan_skips_holes(space: &mut AddressSpace) -> TestResult {
    const RESERVED: u64 = 1 << 40;
    const BUDGET: u64 = 512;
    let pages = RESERVED / PAGE;
    let base = anonymous(space, Placement::Anywhere, pages, RW, Sharing::Private)?;
    for offset in [0, RESERVED / 2 + 5 * PAGE, RESERVED - PAGE] {
        space
            .copy_to_user(at(base, offset), b"here")
            .map_err(|_| "writing to a page failed")?;
    }
    let mut out = Vec::new();
    let (mut from, mut looks) = (0, 1);
    while !space
        .scan(&mut from, BUDGET, &Choice::all(), &mut out)
        .is_over
    {
        looks += 1;
        check(looks < 10, "a scan went through addresses without tables")?;
    }
    check(out.is_empty(), "a page went to swap at the first look")
}

/// However many entries have the page of zeroes, nobody counts them, and a
/// store still gets a copy of it.
fn uncounted_zeroes(space: &mut AddressSpace) -> TestResult {
    let base = anonymous(space, Placement::Anywhere, 64, RW, Sharing::Private)?;
    let owners = |space: &AddressSpace, page: u64| {
        let mapped = paging::query(space.root().table(), at(base, page * PAGE));
        mapped.map(|(frame, _)| (frame, frame::page_info(frame).refcount()))
    };
    let touch = |space: &mut AddressSpace, page: u64, access| {
        let touched = space.handle_fault(at(base, page * PAGE), access);
        touched.map_err(|_| "a fault failed")
    };
    touch(space, 0, Access::Read)?;
    let first = owners(space, 0);
    for page in 1..64 {
        touch(space, page, Access::Read)?;
    }
    check(
        first.is_some() && owners(space, 0) == first && owners(space, 63) == first,
        "the owners of the page of zeroes are counted",
    )?;
    touch(space, 0, Access::Write)?;
    let copy = owners(space, 0);
    check(
        copy.is_some_and(|(frame, owners)| {
            Some(frame) != first.map(|(zero, _)| zero) && owners == 1
        }),
        "a store got to the page of zeroes",
    )?;
    space
        .unmap(base, 64 * PAGE_SIZE)
        .map_err(|_| "unmapping failed")?;
    touch_again(space, first.map(|(_, owners)| owners))
}

/// The page of zeroes has as many owners as `expected` once those that had
/// it are gone.
fn touch_again(space: &mut AddressSpace, expected: Option<u32>) -> TestResult {
    let page = anonymous(space, Placement::Anywhere, 1, RW, Sharing::Private)?;
    space
        .handle_fault(page, Access::Read)
        .map_err(|_| "a fault failed")?;
    let zero = paging::query(space.root().table(), page).map(|(frame, _)| frame);
    check(
        zero.map(|zero| frame::page_info(zero).refcount()) == expected,
        "the end of a mapping took owners from the page of zeroes",
    )
}

/// A mapping whose tables there is no memory for where it is to go stays where
/// it is, with all of its pages.
fn move_without_tables(space: &mut AddressSpace) -> TestResult {
    const PAGES: u64 = 3 * 512;
    const LEN: usize = (PAGES * PAGE) as usize;
    let places = [0x40_0000_0000, 0x80_0010_0000].map(VirtAddr::new);
    anonymous(
        space,
        Placement::Fixed(places[0]),
        PAGES,
        RW,
        Sharing::Private,
    )?;
    let written: Vec<u64> = (0..PAGES).step_by(100).collect();
    for &page in &written {
        space
            .copy_to_user(at(places[0], page * PAGE), &page.to_ne_bytes())
            .map_err(|_| "writing to a page failed")?;
    }
    let whole = |space: &mut AddressSpace, base: VirtAddr| {
        let is_there = |space: &mut AddressSpace, page: u64| {
            read::<8>(space, at(base, page * PAGE)) == Ok(page.to_ne_bytes())
        };
        layout(space, base, at(base, PAGES * PAGE)).len() == 1
            && written.iter().all(|&page| is_there(space, page))
    };
    let resident = space.resident();
    let mut refused = 0;
    for tables in 0.. {
        shortage::LEFT.store(tables, Ordering::Relaxed);
        let to = Some(Placement::Fixed(places[1]));
        let moved = space.remap(places[0], LEN, LEN, to, false);
        shortage::LEFT.store(u64::MAX, Ordering::Relaxed);
        if moved == Ok(places[1]) {
            break;
        }
        refused += 1;
        check(moved == Err(Errno::ENOMEM), "a move failed for no reason")?;
        check(whole(space, places[0]), "a move that failed lost pages")?;
        check(
            space.vma_at(places[1]).is_none() && space.resident() == resident,
            "a move that failed left something",
        )?;
    }
    check(refused > 1, "a move needed fewer tables than it has")?;
    check(whole(space, places[1]), "a move lost pages")?;
    // Tables that are there already need no memory.
    shortage::LEFT.store(0, Ordering::Relaxed);
    let back = space.remap(
        places[1],
        LEN,
        LEN,
        Some(Placement::Fixed(places[0])),
        false,
    );
    shortage::LEFT.store(u64::MAX, Ordering::Relaxed);
    check(
        back == Ok(places[0]) && whole(space, places[0]),
        "a move back needed memory",
    )
}

/// What a program asked for is the sum over its mappings after every change of
/// them, and all programs together asked for what each did.
fn asked(space: &mut AddressSpace) -> TestResult {
    const PAGES: u64 = 48;
    const STEPS: usize = 20_000;
    let others = promise::asked();
    let same = |spaces: &[&AddressSpace]| {
        for space in spaces {
            let walked: u64 = space.vmas().map(Vma::asked).sum();
            check(space.asked() == walked, "not the sum over the mappings")?;
        }
        let all: u64 = spaces.iter().map(|space| space.asked()).sum();
        check(
            promise::asked() - others == all as i64,
            "not the sum over the programs",
        )
    };
    let base = VirtAddr::new(0x40_0000_0000);
    let heap = VirtAddr::new(0x80_0000_0000);
    space.init_brk(heap);
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut below = |end: u64| {
        state = state
            .wrapping_mul(0x5851_f42d_4c95_7f2d)
            .wrapping_add(0x1405_7b7e_f767_814f);
        (state >> 33) % end
    };
    let traits = [
        Traits::NO_RESERVE,
        Traits::GROWS_DOWN,
        Traits::DONT_FORK,
        Traits::WIPE_ON_FORK,
        Traits::LOCKED,
    ];
    let mut changes = [0; 9];
    let mut failed_forks = 0;
    for _ in 0..STEPS {
        let (start, pages) = (at(base, below(PAGES) * PAGE), 1 + below(8));
        let (len, end) = ((pages * PAGE) as usize, start.as_u64() + pages * PAGE);
        let protection = [Protection::NONE, Protection::READ, RW, RW][below(4) as usize];
        let kind = below(9) as usize;
        // Many of them find nothing mapped, or half of it, and change nothing.
        let is_done = match kind {
            0 | 1 => {
                let sharing = [Sharing::Private, Sharing::Shared][(below(4) == 0) as usize];
                let place = Placement::Fixed(start);
                anonymous(space, place, pages, protection, sharing).is_ok()
            }
            2 => space.unmap(start, len).is_ok(),
            3 => space.protect(start, len, protection).is_ok(),
            4 => {
                let some = traits[below(5) as usize];
                let (add, remove) = match below(2) {
                    0 => (some, Traits::NONE),
                    _ => (Traits::NONE, some),
                };
                space.change_traits(start.as_u64()..end, add, remove);
                true
            }
            5 => {
                let old_len = below(pages + 1) * PAGE;
                let to = match below(3) {
                    0 => None,
                    1 => Some(Placement::Anywhere),
                    _ => Some(Placement::Fixed(at(base, below(PAGES) * PAGE))),
                };
                space.remap(start, old_len as usize, len, to, false).is_ok()
            }
            6 => {
                let to = Some(Placement::Fixed(at(base, below(PAGES) * PAGE)));
                space.remap(start, len, len, to, true).is_ok()
            }
            7 => {
                let brk = at(heap, below(PAGES * PAGE));
                space.set_brk(brk) == brk
            }
            // A stack may grow for it.
            _ => space.handle_fault(start, Access::Write).is_ok(),
        };
        changes[kind] += is_done as usize;
        same(&[space])?;
        if below(16) == 0 {
            // Some forks run out of memory for tables.
            shortage::LEFT.store(below(8), Ordering::Relaxed);
            let child = space.fork();
            shortage::LEFT.store(u64::MAX, Ordering::Relaxed);
            match &child {
                Ok(child) => same(&[space, child])?,
                Err(_) => failed_forks += 1,
            }
            drop(child);
            same(&[space])?;
        }
        // What moved to where there was room stays out of the way.
        if below(64) == 0 {
            let moved: Vec<_> = space
                .vmas()
                .filter(|vma| vma.start > heap)
                .map(|vma| (vma.start, vma.pages()))
                .collect();
            for (start, pages) in moved {
                let _ = space.unmap(start, (pages * PAGE) as usize);
            }
            same(&[space])?;
        }
    }
    check(
        changes.iter().all(|&count| count > 50) && failed_forks > 50,
        "too few of the changes were made",
    )?;
    space.clear();
    same(&[space])
}
