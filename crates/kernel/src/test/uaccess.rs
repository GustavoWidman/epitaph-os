//! Copies through user addresses with the address space loaded on the
//! CPU: a fault inside one resolves as a fault from user mode would, or
//! ends the copy at the first byte out of reach.

use alloc::{sync::Arc, vec, vec::Vec};
use core::{
    array,
    sync::atomic::{AtomicUsize, Ordering},
};

use abi::Errno;
use vfs::{PollEvents, Watcher};

use super::{check, sched::Join, smp::without_memory, Test, TestResult};
use crate::{
    futex::{self, Key},
    mm::user::{
        self, Access, AddressSpace, Advice, Backing, Placement, Protection, Sharing, VmaName,
    },
    mm::{VirtAddr, PAGE_SIZE, USER_END},
    percpu::{self, CpuSet},
    uaccess,
};

const PAGE: u64 = PAGE_SIZE as u64;
const RW: Protection = Protection::READ.union(Protection::WRITE);

pub(super) const TESTS: &[Test] = &[
    ("partial_copy", partial_copy),
    ("short_copies", short_copies),
    ("every_distance", every_distance),
    ("read_only", read_only),
    ("no_access", no_access),
    ("copy_on_write", copy_on_write),
    ("forks_during_copy", forks_during_copy),
    ("limited", limited),
    ("halves", halves),
    ("halves_cut_off", halves_cut_off),
    ("halves_at_the_end", halves_at_the_end),
    ("futex_without_memory", futex_without_memory),
];

/// What bounds the address of a copy where the CPU runs ahead of the check
/// leaves those of programs as they are, and none of the kernel's.
fn limited() -> TestResult {
    #[cfg(target_arch = "aarch64")]
    use crate::arch::aarch64::uaccess::limited;
    #[cfg(target_arch = "x86_64")]
    use crate::arch::x86_64::uaccess::limited;

    for address in [0, 1, PAGE, USER_END - 1, USER_END] {
        check(limited(address) == address, "a user address changed")?;
    }
    let of_kernel = TESTS.as_ptr() as u64;
    for address in [of_kernel, u64::MAX] {
        // Bit 55 chooses the half on both, whatever the CPU ignores above it.
        check(
            limited(address) & 1 << 55 == 0,
            "an address of the kernel stayed one",
        )?;
    }
    Ok(())
}

/// An entry of an array of which only two bytes are written, and where those
/// are.
type Entry = [u8; 8];
const FIELD: usize = 6;

/// `N` entries that all differ in their field.
fn entries<const N: usize>() -> [Entry; N] {
    array::from_fn(|i| {
        let [low, high] = (i as u16 + 1).to_le_bytes();
        [1, 2, 3, 4, 5, 6, low, high]
    })
}

/// Whether of the entries in `found`, which were zero, the first `written`
/// have the field of their one in `from`, and nothing else is there.
fn has_fields(found: &[u8], from: &[Entry], written: usize) -> bool {
    let (found, _) = found.as_chunks::<{ size_of::<Entry>() }>();
    found
        .iter()
        .zip(from)
        .enumerate()
        .all(|(i, (found, from))| {
            let field = match i < written {
                true => &from[FIELD..],
                false => &[0, 0],
            };
            found[..FIELD] == [0; FIELD] && &found[FIELD..] == field
        })
}

fn closed() -> TestResult {
    #[cfg(target_arch = "aarch64")]
    use crate::arch::aarch64::uaccess::is_open;
    #[cfg(target_arch = "x86_64")]
    use crate::arch::x86_64::uaccess::is_open;

    check(!is_open(), "user pages stayed open to the kernel")
}

/// The fields of all entries arrive and nothing between them changes, on pages
/// that are not there before, at odd addresses too, where a field may lie in
/// two pages. No entries write nothing.
fn halves() -> TestResult {
    const COUNT: usize = PAGE_SIZE / size_of::<Entry>();
    let from = entries::<COUNT>();
    for shift in 0..8 {
        let mut space = new_space()?;
        let base = map(&mut space, 2, RW)?;
        loaded(space, |mm| {
            check(
                uaccess::write_halves_in::<8, FIELD>(mm, base, &[]) == 0,
                "no entries were some",
            )?;
            let at = base + 64 + shift;
            check(
                uaccess::write_halves_in::<8, FIELD>(mm, at, &from) == COUNT,
                "a field was not written",
            )?;
            closed()?;
            let mut found = [0xee; PAGE_SIZE];
            check(
                uaccess::copy_from_user_in(mm, at, &mut found) == PAGE_SIZE,
                "the entries cannot be read",
            )?;
            check(
                has_fields(&found, &from, COUNT),
                "the entries have something else than their fields",
            )
        })?;
    }
    Ok(())
}

/// A page that is not mapped, in the middle of the entries, ends the writing:
/// those before it have their fields, those in it and behind it have not.
fn halves_cut_off() -> TestResult {
    const BEFORE: usize = 3;
    const COUNT: usize = PAGE_SIZE / size_of::<Entry>() + 2 * BEFORE;
    const BYTES: usize = BEFORE * size_of::<Entry>();
    let from = entries::<COUNT>();
    // At the second one the hole begins between the two bytes of a field.
    for (shift, written) in [(0, BEFORE), (1, BEFORE - 1)] {
        let mut space = new_space()?;
        let base = map(&mut space, 3, RW)?;
        let hole = base + PAGE;
        space
            .unmap(VirtAddr::new(hole), PAGE_SIZE)
            .map_err(|_| "munmap failed")?;
        loaded(space, |mm| {
            let at = hole - BYTES as u64 + shift;
            check(
                uaccess::write_halves_in::<8, FIELD>(mm, at, &from) == written,
                "the writing did not end at the hole",
            )?;
            closed()?;
            let mut found = [0xee; BYTES];
            let whole = written * size_of::<Entry>();
            check(
                uaccess::copy_from_user_in(mm, at, &mut found[..whole]) == whole
                    && has_fields(&found[..whole], &from, written),
                "the entries before the hole are wrong",
            )?;
            let mut behind = [0xee; BYTES + 8];
            check(
                uaccess::copy_from_user_in(mm, hole + PAGE, &mut behind) == behind.len()
                    && behind.iter().all(|&byte| byte == 0),
                "something was written behind the hole",
            )
        })?;
    }
    Ok(())
}

/// Entries may go up to the end of the addresses of programs, and none is
/// written if the last one goes past it.
fn halves_at_the_end() -> TestResult {
    const BYTES: u64 = 2 * size_of::<Entry>() as u64;
    let from = entries::<2>();
    let last = USER_END - PAGE;
    let mut space = new_space()?;
    space
        .map(
            Placement::Fixed(VirtAddr::new(last)),
            PAGE_SIZE,
            RW,
            Sharing::Private,
            Backing::Anonymous,
            VmaName::Anonymous,
        )
        .map_err(|_| "the last page cannot be mapped")?;
    loaded(space, |mm| {
        for past in 1..=BYTES {
            check(
                uaccess::write_halves_in::<8, FIELD>(mm, USER_END - BYTES + past, &from) == 0,
                "entries past the end were written",
            )?;
        }
        let of_kernel = from.as_ptr() as u64;
        check(
            uaccess::write_halves_in::<8, FIELD>(mm, of_kernel, &from) == 0,
            "entries of the kernel were written",
        )?;
        let mut found = [0xee; BYTES as usize];
        check(
            uaccess::copy_from_user_in(mm, USER_END - BYTES, &mut found) == found.len()
                && has_fields(&found, &from, 0),
            "entries that were refused left something",
        )?;
        check(
            uaccess::write_halves_in::<8, FIELD>(mm, USER_END - BYTES, &from) == 2,
            "the last entries were refused",
        )?;
        closed()
    })
}

/// Runs `test` with `space` loaded on this CPU.
fn loaded(
    mut space: AddressSpace,
    test: impl FnOnce(&mut AddressSpace) -> TestResult,
) -> TestResult {
    space.root().activate();
    let result = test(&mut space);
    user::deactivate();
    result
}

fn map(space: &mut AddressSpace, pages: u64, protection: Protection) -> Result<u64, &'static str> {
    space
        .map(
            Placement::Anywhere,
            (pages * PAGE) as usize,
            protection,
            Sharing::Private,
            Backing::Anonymous,
            VmaName::Anonymous,
        )
        .map(VirtAddr::as_u64)
        .map_err(|_| "mmap failed")
}

fn new_space() -> Result<AddressSpace, &'static str> {
    AddressSpace::new().map_err(|_| "no memory for an address space")
}

/// A copy that runs into an unmapped page stops at it, both ways, and a
/// copy that starts there copies nothing.
fn partial_copy() -> TestResult {
    let mut space = new_space()?;
    let base = map(&mut space, 2, RW)?;
    space
        .unmap(VirtAddr::new(base + PAGE), PAGE_SIZE)
        .map_err(|_| "munmap failed")?;
    loaded(space, |mm| {
        let data = [0x5a; 3 * PAGE_SIZE];
        check(
            uaccess::copy_to_user_in(mm, base + PAGE - 100, &data) == 100,
            "a copy to user memory across an unmapped page did not stop at it",
        )?;
        let mut back = [0u8; 3 * PAGE_SIZE];
        check(
            uaccess::copy_from_user_in(mm, base + PAGE - 100, &mut back) == 100,
            "a copy from user memory across an unmapped page did not stop at it",
        )?;
        check(
            back[..100] == data[..100],
            "the bytes before the hole came back wrong",
        )?;
        check(
            uaccess::copy_to_user_in(mm, base + PAGE, &data[..10]) == 0,
            "a copy into an unmapped page copied something",
        )
    })
}

/// Copies of every short length, whatever steps they take, move all their
/// bytes and no other, and one that an unmapped page cuts off moves those
/// before it.
fn short_copies() -> TestResult {
    const MOST: usize = 45;
    const FILL: u8 = 0xee;
    let mut space = new_space()?;
    let base = map(&mut space, 2, RW)?;
    let hole = base + PAGE;
    space
        .unmap(VirtAddr::new(hole), PAGE_SIZE)
        .map_err(|_| "munmap failed")?;
    let data: [u8; MOST] = array::from_fn(|i| i as u8 + 1);
    let is_copy = |found: &[u8], copied: usize| {
        found[..copied] == data[..copied] && found[copied..].iter().all(|&byte| byte == FILL)
    };
    loaded(space, |mm| {
        for len in 1..=MOST {
            for room in 0..=len + 1 {
                let (at, reachable) = (hole - room as u64, room.min(len));
                let mut found = [FILL; MOST + 1];
                uaccess::copy_to_user_in(mm, at, &found[..room]);
                check(
                    uaccess::copy_to_user_in(mm, at, &data[..len]) == reachable,
                    "a short copy to user memory has the wrong length",
                )?;
                check(
                    uaccess::copy_from_user_in(mm, at, &mut found[..room]) == room,
                    "a copy from user memory has the wrong length",
                )?;
                check(
                    is_copy(&found, reachable),
                    "a short copy to user memory left other bytes",
                )?;
                let mut found = [FILL; MOST + 1];
                check(
                    uaccess::copy_from_user_in(mm, at, &mut found[..len]) == reachable,
                    "a short copy from user memory has the wrong length",
                )?;
                check(
                    is_copy(&found, reachable),
                    "a short copy from user memory brought other bytes",
                )?;
            }
        }
        Ok(())
    })
}

/// Copies that meet a page out of reach at every distance from their start,
/// however either side is aligned, stop at its first byte, which is the
/// address they report. Once that page is there they go on from it.
fn every_distance() -> TestResult {
    const BEFORE: usize = PAGE_SIZE;
    /// Less and more than what x86_64 leaves to `rep movsb`.
    const BEHIND: [usize; 2] = [100, 4200];
    const PAGES_BEHIND: u64 = BEHIND[1].div_ceil(PAGE_SIZE) as u64;
    let discard = Advice::Discard { locked: false };
    let data: Vec<u8> = (0..BEFORE + BEHIND[1] + 8)
        .map(|at| (at % 251) as u8)
        .collect();
    let mut back = vec![0; data.len()];
    let mut space = new_space()?;
    let base = map(&mut space, 1 + PAGES_BEHIND, RW)?;
    let border = base + PAGE;
    loaded(space, |mm| {
        // One byte at a time near the ends of what a round takes, and in steps
        // that are no multiple of anything further away.
        for before in (0..=300).chain((301..=BEFORE).step_by(61)) {
            let from = before % 8;
            let start = border - before as u64;
            for (behind, is_there) in BEHIND
                .into_iter()
                .flat_map(|len| [(len, false), (len, true)])
            {
                let bytes = &data[from..from + before + behind];
                mm.advise(border..border + PAGES_BEHIND * PAGE, discard)
                    .map_err(|_| "madvise failed")?;
                let mut faults = Vec::new();
                let mut resolve = |address: VirtAddr| {
                    let is_first = address.as_u64() < border;
                    if !is_first {
                        faults.push(address.as_u64());
                    }
                    (is_first || is_there) && mm.handle_fault(address, Access::Write).is_ok()
                };
                let whole = if is_there { bytes.len() } else { before };
                let wrote = uaccess::copy_to_user_with(start, bytes, &mut resolve);
                check(wrote == whole, "a copy to user memory ended elsewhere")?;
                check(
                    faults
                        .iter()
                        .all(|&address| address == border || is_there && address == border + PAGE),
                    "a copy to user memory reported another address",
                )?;
                back[from..].fill(0);
                faults.clear();
                let read = &mut back[from..from + bytes.len()];
                let mut resolve = |address: VirtAddr| {
                    faults.push(address.as_u64());
                    false
                };
                let took = uaccess::copy_from_user_with(start, read, &mut resolve);
                check(took == whole, "a copy from user memory ended elsewhere")?;
                check(
                    faults.iter().all(|&address| address == border),
                    "a copy from user memory reported another address",
                )?;
                check(read[..whole] == bytes[..whole], "a copy changed the bytes")?;
                check(
                    read[whole..].iter().all(|&byte| byte == 0),
                    "a copy wrote past what it says",
                )?;
            }
        }
        Ok(())
    })
}

/// A read-only page takes no write, and still reads.
fn read_only() -> TestResult {
    let mut space = new_space()?;
    let base = map(&mut space, 1, Protection::READ)?;
    loaded(space, |mm| {
        check(
            uaccess::copy_to_user_in(mm, base, b"x") == 0,
            "a copy into a read-only page succeeded",
        )?;
        let mut byte = [1u8];
        check(
            uaccess::copy_from_user_in(mm, base, &mut byte) == 1 && byte == [0],
            "a read-only page did not read as zero",
        )
    })
}

/// A `PROT_NONE` page that holds data keeps it from the kernel's copies
/// too, and gives it back once readable again.
fn no_access() -> TestResult {
    let mut space = new_space()?;
    let base = map(&mut space, 1, RW)?;
    space
        .copy_to_user(VirtAddr::new(base), b"kept")
        .map_err(|_| "writing the page failed")?;
    space
        .protect(VirtAddr::new(base), PAGE_SIZE, Protection::NONE)
        .map_err(|_| "mprotect failed")?;
    loaded(space, |mm| {
        let mut bytes = [0u8; 4];
        check(
            uaccess::copy_from_user_in(mm, base, &mut bytes) == 0,
            "a copy from a PROT_NONE page succeeded",
        )?;
        check(
            uaccess::copy_to_user_in(mm, base, b"lost") == 0,
            "a copy into a PROT_NONE page succeeded",
        )?;
        mm.protect(VirtAddr::new(base), PAGE_SIZE, Protection::READ)
            .map_err(|_| "mprotect back failed")?;
        check(
            uaccess::copy_from_user_in(mm, base, &mut bytes) == 4 && bytes == *b"kept",
            "a PROT_NONE page lost its contents",
        )
    })
}

/// A copy into a page that `fork` made copy-on-write gives the loaded
/// address space its own copy and leaves the other one's alone.
fn copy_on_write() -> TestResult {
    let mut parent = new_space()?;
    let base = map(&mut parent, 1, RW)?;
    parent
        .copy_to_user(VirtAddr::new(base), b"parent")
        .map_err(|_| "writing the parent failed")?;
    let mut child = parent.fork().map_err(|_| "fork failed")?;
    loaded(parent, |mm| {
        check(
            uaccess::copy_to_user_in(mm, base, b"after!") == 6,
            "a copy into a copy-on-write page failed",
        )?;
        let mut bytes = [0u8; 6];
        check(
            uaccess::copy_from_user_in(mm, base, &mut bytes) == 6 && bytes == *b"after!",
            "the loaded address space does not see its own copy",
        )
    })?;
    let mut bytes = [0u8; 6];
    child
        .copy_from_user(VirtAddr::new(base), &mut bytes)
        .map_err(|_| "reading the child failed")?;
    check(
        bytes == *b"parent",
        "a copy after fork reached the other address space",
    )
}

/// A copy gets through even when other threads fork each time it has made
/// the page writable, before it stores.
fn forks_during_copy() -> TestResult {
    let mut space = new_space()?;
    let base = map(&mut space, 1, RW)?;
    space
        .copy_to_user(VirtAddr::new(base), b"before")
        .map_err(|_| "writing the page failed")?;
    let mut children = Vec::from([space.fork().map_err(|_| "fork failed")?]);
    loaded(space, |mm| {
        let mut resolve = |address| {
            let resolved = mm.handle_fault(address, Access::Write).is_ok();
            if children.len() < 5 {
                children.extend(mm.fork());
            }
            resolved
        };
        check(
            uaccess::copy_to_user_with(base, b"after!", &mut resolve) == 6,
            "a copy gave up on a page that forks kept copy-on-write",
        )?;
        check(children.len() == 5, "the page was not shared again")
    })
}

/// One that is to be told of a futex.
struct Told(AtomicUsize);

impl Watcher for Told {
    fn wake(self: Arc<Self>, _events: PollEvents) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

/// Without memory no waiter is lost: each of many that come to one futex is
/// refused or is there for a wake, and those that are to be moved to another
/// are moved or woken.
fn futex_without_memory() -> TestResult {
    // Another CPU may have memory still.
    let join = Join::new();
    join.spawn_on(CpuSet(1 << percpu::this().id), many_on_one_futex)?;
    join.wait(1)
}

fn many_on_one_futex() -> TestResult {
    const MANY: usize = 2000;
    let told = Arc::new(Told(AtomicUsize::new(0)));
    let mut space = new_space()?;
    let base = map(&mut space, 1, RW)?;
    loaded(space, |mm| {
        let written = uaccess::copy_to_user_in(mm, base, &[0; 8]);
        check(written == 8, "the word cannot be written")?;
        // No address space has this number.
        let mm = u64::MAX;
        let [from, to] = [base, base + 4].map(|address| Key::Private { mm, address });
        let enlist = || futex::enlist(base, from, 0, futex::MATCH_ANY, told.clone());
        let mut enlisted = 0;
        let mut result = Ok(());
        without_memory(|taken| {
            for _ in 0..MANY {
                // What a waiter itself is made of.
                taken.give_some(48..=128);
                match enlist() {
                    Ok(_) => enlisted += 1,
                    Err(Errno::ENOMEM) => break,
                    Err(_) => result = Err("another error than ENOMEM"),
                }
            }
        })?;
        result?;
        check(enlisted < MANY, "there was memory for every waiter")?;
        for _ in enlisted..MANY {
            enlist().map_err(|_| "refused with memory")?;
        }
        let mut moved = Ok(0);
        without_memory(|_| moved = futex::requeue(base, from, to, 1, u32::MAX, Some(0)))?;
        check(
            moved == Ok(MANY as u64),
            "some were neither moved nor woken",
        )?;
        let woken = told.0.load(Ordering::Relaxed);
        check(woken > 1, "there was memory to move all")?;
        let left = futex::wake(to, u32::MAX, futex::MATCH_ANY);
        check(left == Ok((MANY - woken) as u64), "a waiter is gone")?;
        check(told.0.load(Ordering::Relaxed) == MANY, "one was not told")
    })
}
