//! Copies through user addresses with the address space loaded on the
//! CPU: a fault inside one resolves as a fault from user mode would, or
//! ends the copy at the first byte out of reach.

use alloc::vec::Vec;
use core::array;

use super::{check, Test, TestResult};
use crate::{
    mm::user::{self, Access, AddressSpace, Backing, Placement, Protection, Sharing, VmaName},
    mm::{VirtAddr, PAGE_SIZE, USER_END},
    uaccess,
};

const PAGE: u64 = PAGE_SIZE as u64;
const RW: Protection = Protection::READ.union(Protection::WRITE);

pub(super) const TESTS: &[Test] = &[
    ("partial_copy", partial_copy),
    ("short_copies", short_copies),
    ("read_only", read_only),
    ("no_access", no_access),
    ("copy_on_write", copy_on_write),
    ("forks_during_copy", forks_during_copy),
    ("limited", limited),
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
