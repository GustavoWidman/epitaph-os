//! Rings of `io_uring`.

use alloc::sync::Arc;

use abi::{
    uring::{IORING_SETUP_CQE32, IORING_SETUP_DEFER_TASKRUN, IORING_SETUP_SINGLE_ISSUER},
    OpenFlags,
};
use handover::parts::{IoRing, KeptResult, RingMemory};
use vfs::FdTable;

use super::process;
use crate::{
    mm::{
        user::{
            AddressSpace, Backing, KernelPages, MemoryObject, Placement, Protection,
            SharedAnonymous, Sharing, VmaName,
        },
        VirtAddr, PAGE_SIZE,
    },
    test::{check, TestResult},
    uring::Ring,
};

/// The pages of the ring of [`left`], and those of its requests.
const PAGES: [u32; 2] = [2, 1];

/// A ring that wrapped around, with results that found no place.
fn left(user: u32, is_privileged: bool) -> IoRing {
    let memory = |object, pages| RingMemory {
        object,
        first_page: 0,
        pages,
    };
    let kept = |user_data| KeptResult {
        user_data,
        result: -(user_data as i32),
        flags: 2,
    };
    IoRing {
        number: 4,
        flags: IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN | IORING_SETUP_CQE32,
        entries: 64,
        results: 128,
        shared: memory(1, PAGES[0]),
        requests: memory(2, PAGES[1]),
        next_request: u32::MAX - 1,
        next_result: 3,
        is_enabled: true,
        issuer: 0,
        had_silent: true,
        user,
        is_privileged,
        kept: [kept(1 << 40 | 5), kept(6)].into(),
    }
}

fn pages(count: u32) -> Result<Arc<KernelPages>, &'static str> {
    let pages = KernelPages::new_ring(count as usize);
    pages.map(Arc::new).ok_or("no memory")
}

fn arrived(left: &IoRing) -> Result<Arc<Ring>, &'static str> {
    let ring = Ring::arrived(left, pages(PAGES[0])?, pages(PAGES[1])?);
    ring.map_err(|_| "a ring did not come back")
}

/// Gives `files` one with memory of its own.
pub fn add(files: &FdTable) -> TestResult {
    let ops = arrived(&left(5, false))?.into_ops();
    process::add(files, ops, OpenFlags::O_RDWR).map(drop)
}

/// The number of an object is its place among `known`.
fn recorded(ring: &Ring, known: &[u64]) -> Result<IoRing, &'static str> {
    let number = |object: &dyn MemoryObject| {
        let place = known.iter().position(|&serial| serial == object.serial());
        place.map(|place| place as u32 + 1)
    };
    let left = ring.recorded(4, number);
    left.map_err(|_| "it was refused")
}

/// A ring that arrived leaves what it was made of, for whichever user, and
/// wherever its program has the memory.
pub fn rings_come_back() -> TestResult {
    for (user, is_privileged) in [(1000, false), (1000, true), (7, false)] {
        let given = left(user, is_privileged);
        let (memory, entries) = (pages(PAGES[0])?, pages(PAGES[1])?);
        let known = [memory.serial(), entries.serial()];
        let ring = Ring::arrived(&given, memory, entries);
        let ring = ring.map_err(|_| "a ring did not come back")?;
        check(
            recorded(&ring, &known)? == given,
            "it came back as another one",
        )?;
    }
    in_memory_of_its_program()
}

/// The ring has pages 1 and 2 of its program's memory, and its requests page 4.
fn in_memory_of_its_program() -> TestResult {
    const MAPPED: usize = 6;
    let mut space = AddressSpace::new().map_err(|_| "no memory for an address space")?;
    let object = Arc::new(SharedAnonymous::new(MAPPED as u64));
    let start = space.map(
        Placement::Anywhere,
        MAPPED * PAGE_SIZE,
        Protection::READ.union(Protection::WRITE),
        Sharing::Shared,
        Backing::Object {
            object: object.clone(),
            first_page: 0,
        },
        VmaName::Anonymous,
    );
    let start = start.map_err(|_| "no shared memory")?.as_u64();
    let mut shared = |page: u64, count: u32| {
        let mut spare = KernelPages::new_ring(count as usize);
        let place = VirtAddr::new(start + page * PAGE_SIZE as u64);
        let pages = space.share(place, &mut spare);
        pages.map_err(|_| "a program does not share its memory")
    };
    let given = left(1000, false);
    let ring = Ring::arrived(&given, shared(1, PAGES[0])?, shared(4, PAGES[1])?);
    let ring = ring.map_err(|_| "a ring did not come back")?;
    let known = [object.serial()];
    let again = recorded(&ring, &known)?;
    let places = [&again.shared, &again.requests].map(|it| (it.object, it.first_page, it.pages));
    check(
        places == [(1, 1, PAGES[0]), (1, 4, PAGES[1])],
        "its memory is somewhere else",
    )?;
    // What the program sees there from here on is not what the ring has.
    object.punch(4..5).map_err(|_| "a page stays")?;
    check(
        ring.why_not_left() == Some("whose memory its program gave back"),
        "a ring goes on without its memory",
    )
}
