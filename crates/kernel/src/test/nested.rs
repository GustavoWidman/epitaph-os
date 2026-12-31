//! The memory of a virtual machine beside what its owner does with it. The
//! test plays the CPU of the guest: it looks in the machine's tables, has a
//! fault resolved where they have nothing for it, and reaches the frame that
//! they name.

use alloc::{sync::Arc, vec::Vec};
use core::{
    ops::Range,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::Duration,
};

use abi::Errno;
use cred::UserNs;
use kvm::slots::Slot;
use vfs::PageSet;

use super::{
    check,
    file_map::{create_in, tree},
    memory::Memory as Free,
    rounds_of_race,
    sched::Join,
    Test, TestResult,
};
use crate::{
    cgroup::memory::Choice,
    mm::{
        nested::{Filled, Memory},
        paging::{self, shortage},
        user::{
            AddressSpace, Advice, Backing, FileObject, Placement, Protection, Sharing, Traits,
            VmaName,
        },
        PhysAddr, VirtAddr, PAGE_SIZE,
    },
    percpu,
    process::Mm,
    sched, time,
};

const PAGE: u64 = PAGE_SIZE as u64;
const RW: Protection = Protection::READ.union(Protection::WRITE);
/// Where the guest has its memory: not where its owner has it, and across
/// the end of a table.
const START: u64 = 0x4000_0000 - 256 * PAGE;
/// How many pages that is.
const PAGES: u64 = 600;

pub(super) const TESTS: &[Test] = &[
    ("follows_its_owner", follows_its_owner),
    ("follows_a_file", follows_a_file),
    ("maps_around", maps_around),
    ("slots", slots),
    ("late_fault", late_fault),
    ("counts_as_use", counts_as_use),
    ("several", several),
    ("beside_changes", beside_changes),
    ("early_visitor", early_visitor),
    ("slot_beside_changes", slot_beside_changes),
];

/// A machine with one slot, and the program that owns it.
struct Machine {
    mm: Arc<Mm>,
    memory: Memory,
    /// Where the program has the memory.
    base: u64,
}

const fn slot(number: u32, guest: u64, owner: u64, pages: u64) -> Slot {
    Slot {
        number,
        guest,
        owner,
        size: pages * PAGE,
        is_read_only: false,
        is_logged: false,
    }
}

impl Machine {
    fn new() -> Result<Machine, &'static str> {
        Machine::with(Backing::Anonymous, Sharing::Private, PAGES)
    }

    fn with(backing: Backing, sharing: Sharing, pages: u64) -> Result<Machine, &'static str> {
        let mut space = AddressSpace::new().map_err(|_| "no memory for an address space")?;
        let len = (pages * PAGE) as usize;
        let (place, name) = (Placement::Anywhere, VmaName::Anonymous);
        let base = space
            .map(place, len, RW, sharing, backing, name)
            .map_err(|_| "mmap failed")?
            .as_u64();
        let mm = Mm::new(space, UserNs::INITIAL);
        let memory = machine_of(&mm)?;
        memory
            .set_slot(slot(0, START, base, pages))
            .map_err(|_| "a slot was refused")?;
        Ok(Machine { mm, memory, base })
    }

    /// Has a fault of the guest resolved.
    fn fault(&self, page: u64, is_store: bool) -> Result<Filled, Errno> {
        let guest = START + page * PAGE;
        self.memory.fill(&self.mm, guest, is_store, |at, access| {
            self.mm.with_faults(|space| space.handle_fault(at, access))
        })
    }

    /// The frame that an access of the guest gets to.
    fn reach(&self, page: u64, is_store: bool) -> Result<PhysAddr, Errno> {
        loop {
            match self.memory.frame_at(START + page * PAGE) {
                Some((frame, takes_stores)) if takes_stores || !is_store => return Ok(frame),
                _ => {}
            }
            if self.fault(page, is_store)? == Filled::Device {
                return Err(Errno::ENXIO);
            }
        }
    }

    fn load(&self, page: u64) -> Result<u64, Errno> {
        let frame = self.reach(page, false)?;
        // SAFETY: the owner has the frame mapped, and no other thread
        // changes that in the tests that load.
        Ok(unsafe { frame.to_virt().as_ptr::<u64>().read_volatile() })
    }

    fn store(&self, page: u64, number: u64) -> Result<(), Errno> {
        let frame = self.reach(page, true)?;
        // SAFETY: as for a load, and the owner may store there.
        unsafe { frame.to_virt().as_ptr::<u64>().write_volatile(number) };
        Ok(())
    }

    /// Whether the guest has something at each of `pages` without a fault.
    fn has(&self, pages: Range<u64>) -> bool {
        self.count(pages.clone()) == pages.end - pages.start
    }

    fn count(&self, pages: Range<u64>) -> u64 {
        let is_there = |page: &u64| self.memory.frame_at(START + page * PAGE).is_some();
        pages.filter(is_there).count() as u64
    }

    /// Where the owner has a page.
    fn own(&self, page: u64) -> VirtAddr {
        VirtAddr::new(self.base + page * PAGE)
    }

    /// Fails unless the guest has nothing but what its owner has.
    fn is_true(&self) -> TestResult {
        let is_true = self.memory.is_true(&self.mm);
        check(is_true, "a guest has something that its owner has not")
    }
}

fn machine_of(mm: &Mm) -> Result<Memory, &'static str> {
    let root = mm.look(|space| space.root().clone());
    Memory::new(&root).map_err(|_| "no memory for a machine")
}

/// The number at `at` as a program finds it.
fn number_in(mm: &Mm, at: VirtAddr) -> Option<u64> {
    let mut bytes = [0; 8];
    let read = mm.with_faults(|space| space.copy_from_user(at, &mut bytes));
    read.ok().map(|()| u64::from_ne_bytes(bytes))
}

/// The guest and its owner see the same memory through whatever the owner does
/// to it, and what one mapping loses leaves the rest where it is.
fn follows_its_owner() -> TestResult {
    // The list of address spaces has room from then on. It keeps those that
    // went until the next one comes.
    follow_owner()?;
    let before = Free::at_rest()?;
    follow_owner()?;
    before.is_back()
}

fn follow_owner() -> TestResult {
    let machine = Machine::new()?;
    let mm = &machine.mm;
    check(machine.load(3) == Ok(0), "new memory is not zero")?;
    for page in 0..PAGES {
        check(machine.store(page, page) == Ok(()), "a store failed")?;
    }
    check(
        number_in(mm, machine.own(3)) == Some(3),
        "the owner does not see what the guest stored",
    )?;
    machine.is_true()?;

    // Both write to a page that a child has as well.
    let child = mm.fork().map_err(|_| "no fork")?;
    machine.is_true()?;
    check(machine.store(4, 400) == Ok(()), "a store failed")?;
    check(
        number_in(&child, machine.own(4)) == Some(4),
        "a guest stored to the memory of a child",
    )?;
    let stored = mm.with_faults(|space| space.copy_to_user(machine.own(5), &500_u64.to_ne_bytes()));
    check(
        stored.is_ok() && machine.load(5) == Ok(500),
        "the guest does not see what its owner stored",
    )?;
    drop(child);
    for page in 0..PAGES {
        check(machine.load(page).is_ok(), "a load failed")?;
    }

    // Only this goes, though more than a flush names.
    let gone = machine.base + 32 * PAGE..machine.base + 64 * PAGE;
    mm.advise(gone, Advice::Discard { locked: false })
        .map_err(|_| "madvise failed")?;
    check(machine.count(32..64) == 0, "the guest has what is gone")?;
    check(
        machine.has(0..32) && machine.has(64..PAGES),
        "the guest lost what is there",
    )?;
    check(machine.load(33) == Ok(0), "memory that went is not zero")?;

    let protect = |page: u64, protection: Protection| {
        let changed = mm.with(|space| space.protect(machine.own(page), PAGE_SIZE, protection));
        changed.map_err(|_| "mprotect failed")
    };
    protect(70, Protection::READ)?;
    check(
        machine.load(70) == Ok(70) && machine.store(70, 1) == Err(Errno::EFAULT),
        "a guest stored where its owner may not",
    )?;
    protect(70, Protection::NONE)?;
    check(
        machine.load(70) == Err(Errno::EFAULT),
        "a guest reads what its owner may not",
    )?;
    protect(70, RW)?;
    check(machine.store(70, 71) == Ok(()), "a store failed")?;

    // The old place stays, without its page.
    let moved = mm.with(|space| {
        let to = Some(Placement::Anywhere);
        space.remap(machine.own(80), PAGE_SIZE, PAGE_SIZE, to, true)
    });
    check(
        moved.is_ok_and(|to| to != machine.own(80)) && machine.load(80) == Ok(0),
        "a guest has a page that its owner moved",
    )?;
    machine.is_true()?;

    // With all of its tables.
    let len = (PAGES * PAGE) as usize;
    mm.with(|space| space.unmap(machine.own(0), len))
        .map_err(|_| "munmap failed")?;
    check(machine.count(0..PAGES) == 0, "the guest has what is gone")?;
    check(
        machine.load(9) == Err(Errno::EFAULT),
        "a guest reads what nobody has",
    )
}

/// A guest that has a file of its owner's faults for a store after a
/// writeback, and has no page that the file lost.
fn follows_a_file() -> TestResult {
    let file = create_in(&tree(), b"file")?;
    let mut object = FileObject::new(file.clone(), true).map_err(|_| "a file has no pages")?;
    object.hold_writes().map_err(|_| "no stores to a file")?;
    let backing = Backing::Object {
        object: Arc::new(object),
        first_page: 0,
    };
    let machine = Machine::with(backing, Sharing::Shared, 2)?;
    let inode = file.path().ok_or("a file has no path")?.inode().clone();
    for page in 0..2 {
        check(machine.store(page, 7 + page) == Ok(()), "a store failed")?;
    }
    let mut bytes = [0; 8];
    let read = inode.read_at(PAGE, &mut bytes);
    check(
        read.is_ok() && u64::from_ne_bytes(bytes) == 8,
        "the file does not have what the guest stored",
    )?;

    let mut pages = PageSet::default();
    pages.insert(0..1);
    machine
        .mm
        .with(|space| space.write_protect_file(&inode, &pages));
    machine.is_true()?;
    check(machine.store(0, 9) == Ok(()), "a store failed")?;
    machine.mm.with(|space| space.file_punched(&inode, 1..2));
    check(machine.has(0..1), "the guest lost what is there")?;
    check(machine.count(1..2) == 0, "the guest has what is gone")
}

/// A fault brings the pages of its owner around it, more once the guest goes
/// in order, and none that is not in the slot.
fn maps_around() -> TestResult {
    let machine = Machine::new()?;
    let touched = machine.mm.with(|space| {
        let mut pages = 0..PAGES;
        pages.all(|page| space.copy_to_user(machine.own(page), &[1]).is_ok())
    });
    check(touched, "a store of the owner failed")?;
    let steps = [
        (17, 16..32),
        (0, 0..32),
        // The last of the first table and the first of the next.
        (255, 240..256),
        (256, 256..272),
        (319, 304..320),
        (290, 288..304),
        (272, 272..288),
        (320, 320..384),
        (384, 384..448),
        // Past the group that comes next in order.
        (513, 512..528),
        (PAGES - 1, 592..PAGES),
    ];
    for (page, wanted) in steps {
        let before = machine.count(0..PAGES);
        let had = machine.count(wanted.clone());
        let filled = machine.fault(page, false);
        check(filled == Ok(Filled::Page), "a fault failed")?;
        let is_right = machine.has(wanted.clone())
            && machine.count(0..PAGES) - before == wanted.end - wanted.start - had;
        if !is_right {
            crate::log!(Error, "a fault at page {page} does not bring {wanted:?}");
            return Err("a fault brought other pages than it should");
        }
    }
    machine.is_true()?;

    // Without memory for a table nothing changes.
    let machine = machine_of(&machine.mm).map(|memory| Machine { memory, ..machine })?;
    let base = machine.base;
    let placed = machine.memory.set_slot(slot(0, START, base, PAGES));
    check(placed.is_ok(), "a slot was refused")?;
    for tables in 0..3 {
        shortage::LEFT.store(tables, Ordering::Relaxed);
        let filled = machine.fault(1, false);
        shortage::LEFT.store(u64::MAX, Ordering::Relaxed);
        // The tables that there was memory for stay.
        let wanted = match tables {
            0 | 1 => Err(Errno::ENOMEM),
            _ => Ok(Filled::Page),
        };
        check(filled == wanted, "a fault without memory went another way")?;
    }
    check(machine.load(1).is_ok(), "a load failed")
}

/// What a guest has follows its slots.
fn slots() -> TestResult {
    let machine = Machine::new()?;
    let memory = &machine.memory;
    let refused = memory.set_slot(slot(1, START, machine.base, 1));
    check(refused == Err(Errno::EEXIST), "two slots have a page")?;
    check(
        machine.fault(PAGES, false) == Ok(Filled::Device),
        "a guest has memory outside its slots",
    )?;

    // The same memory again, which takes no stores there.
    let second = Slot {
        is_read_only: true,
        ..slot(1, START + PAGES * PAGE, machine.base, PAGES)
    };
    memory.set_slot(second).map_err(|_| "a slot was refused")?;
    check(
        machine.store(2, 22) == Ok(()) && machine.load(PAGES + 2) == Ok(22),
        "two slots of the same memory differ",
    )?;
    check(
        machine.fault(PAGES + 2, true) == Ok(Filled::Device),
        "a store to a read-only slot is no store to a device",
    )?;
    machine.is_true()?;
    let gone = machine.base + 2 * PAGE..machine.base + 3 * PAGE;
    machine
        .mm
        .advise(gone, Advice::Discard { locked: false })
        .map_err(|_| "madvise failed")?;
    check(
        machine.count(2..3) + machine.count(PAGES + 2..PAGES + 3) == 0,
        "one of two slots kept what is gone",
    )?;

    // Has the next store to each page fault again.
    check(machine.store(5, 55) == Ok(()), "a store failed")?;
    let seen = memory.changes();
    let logged = Slot {
        is_logged: true,
        ..slot(0, START, machine.base, PAGES)
    };
    memory.set_slot(logged).map_err(|_| "a slot was refused")?;
    check(
        memory.changes() != seen && machine.count(0..PAGES) == 0,
        "a guest stores on without a fault",
    )?;
    check(machine.load(5) == Ok(55), "a guest lost what it stored")?;

    let none = slot(0, 0, 0, 0);
    memory
        .set_slot(none)
        .map_err(|_| "a slot cannot be removed")?;
    check(
        machine.count(0..PAGES) == 0 && machine.fault(5, false) == Ok(Filled::Device),
        "a guest has what was in a slot that is gone",
    )?;
    machine.is_true()
}

/// A fault that something changed since does not write what it found.
fn late_fault() -> TestResult {
    let machine = Machine::new()?;
    let filled = machine.memory.fill(&machine.mm, START, true, |at, access| {
        machine.mm.with_faults(|space| {
            space.handle_fault(at, access)?;
            // What it was about stays, but nobody can know.
            let other = space.protect(machine.own(0), PAGE_SIZE, Protection::READ);
            other.map_err(|_| crate::mm::user::Fault::Forbidden)
        })
    });
    check(filled == Ok(Filled::Page), "a fault failed")?;
    check(
        machine.count(0..1) == 0,
        "a fault wrote what it found before a change",
    )?;
    check(machine.load(0) == Ok(0), "the next fault failed")
}

/// A page that only the guest uses is used. One that nobody does goes, and
/// from the guest as well.
fn counts_as_use() -> TestResult {
    let machine = Machine::new()?;
    let (mm, end) = (&machine.mm, machine.own(PAGES).as_u64());
    // Their pages go without swap.
    mm.with(|space| space.give_traits(machine.base..end, Traits::DROPPABLE, Traits::NONE));
    for page in 0..2 {
        check(machine.store(page, 1) == Ok(()), "a store failed")?;
    }
    let scan = || {
        let (mut from, mut out) = (0, Vec::new());
        let (all, budget) = (Choice::all(), 1 << 20);
        while !mm.with(|space| space.scan(&mut from, budget, &all, &mut out).is_over) {}
    };
    let top = machine.memory.top();
    scan();
    check(machine.has(0..2), "a page that was used went")?;
    for _ in 0..3 {
        paging::make_young(top, VirtAddr::new(START));
        scan();
        check(machine.has(0..1), "a page that the guest uses went")?;
    }
    check(machine.count(1..2) == 0, "a page that nobody uses stayed")?;
    machine.is_true()
}

/// Each machine of a program hears of a change, whichever came and went
/// before, and none leaves anything behind.
fn several() -> TestResult {
    let machine = Machine::new()?;
    // Then the owner has its tables, and the list has room for all.
    all_hear(&machine)?;
    let before = Free::at_rest()?;
    all_hear(&machine)?;
    before.is_back()
}

fn all_hear(machine: &Machine) -> TestResult {
    let mut others = Vec::new();
    for round in 0..12_usize {
        let memory = machine_of(&machine.mm)?;
        memory
            .set_slot(slot(0, START, machine.base, PAGES))
            .map_err(|_| "a slot was refused")?;
        others.push(memory);
        if round % 3 == 2 {
            others.swap_remove(round / 3);
        }
    }
    let fault = |memory: &Memory| {
        memory.fill(&machine.mm, START, true, |at, access| {
            machine
                .mm
                .with_faults(|space| space.handle_fault(at, access))
        })
    };
    let filled = others.iter().all(|memory| fault(memory).is_ok());
    check(filled, "a fault failed")?;
    let has_some = |memory: &Memory| memory.frame_at(START).is_some();
    check(others.iter().all(has_some), "a machine has no page")?;
    machine
        .mm
        .advise(
            machine.base..machine.base + PAGE,
            Advice::Discard { locked: false },
        )
        .map_err(|_| "madvise failed")?;
    check(!others.iter().any(has_some), "a machine heard of nothing")
}

/// What `look` finds once it does, for which others have the CPU meanwhile, or
/// `None` if that takes long.
pub(super) fn wait_for<T>(look: impl Fn() -> Option<T>) -> Option<T> {
    let deadline = time::now() + Duration::from_secs(10);
    loop {
        let found = look();
        if found.is_some() || time::now() >= deadline {
            return found;
        }
        sched::yield_now();
    }
}

/// While the CPUs of a guest fault, its owner takes pages and rights away. The
/// guest has nothing left of that at any time.
fn beside_changes() -> TestResult {
    let machine = Arc::new(Machine::new()?);
    let (join, is_over) = (Join::new(), Arc::new(AtomicBool::new(false)));
    let filled = Arc::new(AtomicU64::new(0));
    let guests = percpu::online().len().max(2) - 1;
    for guest in 0..guests as u64 {
        let (machine, is_over) = (machine.clone(), is_over.clone());
        let filled = filled.clone();
        join.spawn(move || {
            let mut step = guest;
            while !is_over.load(Ordering::Acquire) {
                for _ in 0..64 {
                    step = step.wrapping_mul(25).wrapping_add(7);
                    let page = step % 64;
                    match machine.fault(page, step % 3 == 0) {
                        Ok(_) => filled.fetch_add(1, Ordering::Relaxed),
                        // What the owner may not have for now.
                        Err(Errno::EFAULT) => 0,
                        Err(_) => return Err("a fault failed"),
                    };
                }
                sched::yield_now();
            }
            Ok(())
        })?;
    }
    let owner = || {
        let mm = &machine.mm;
        wait_for(|| (filled.load(Ordering::Relaxed) > 0).then_some(()))
            .ok_or("no fault was resolved")?;
        for round in 0..rounds_of_race(2000) as u64 {
            let page = round * 5 % 64;
            let start = machine.own(page).as_u64();
            let protect = |protection: Protection| {
                mm.with(|space| space.protect(machine.own(page), PAGE_SIZE, protection))
            };
            let changed = match round % 4 {
                0 | 1 => mm.advise(start..start + PAGE, Advice::Discard { locked: false }),
                2 => protect(Protection::READ).and_then(|()| {
                    let is_true = machine.memory.is_true(mm);
                    protect(RW).and(if is_true { Ok(()) } else { Err(Errno::EIO) })
                }),
                _ => mm.fork().map(drop),
            };
            check(changed.is_ok(), "a change failed or missed the guest")?;
            machine.is_true()?;
        }
        Ok(())
    };
    let owner = owner();
    is_over.store(true, Ordering::Release);
    join.wait(guests)?;
    owner
}

/// A CPU may come to the guest while its owner takes memory away, and find
/// some of that in the tables. The count that it came with is not the last
/// one then, so it keeps nothing in its TLB.
fn early_visitor() -> TestResult {
    const LAST: u64 = PAGES - 1;
    #[derive(Default)]
    struct Visits {
        is_over: AtomicBool,
        count: AtomicU64,
        /// The machine's count at the last visit that found the last page.
        found_at: AtomicU64,
    }
    let machine = Arc::new(Machine::new()?);
    let (join, visits) = (Join::new(), Arc::new(Visits::default()));
    let visitor = (machine.clone(), visits.clone());
    join.spawn(move || {
        let (machine, visits) = visitor;
        while !visits.is_over.load(Ordering::Acquire) {
            for _ in 0..64 {
                let changes = machine.memory.changes();
                if machine.has(LAST..PAGES) {
                    visits.found_at.store(changes, Ordering::Relaxed);
                }
                visits.count.fetch_add(1, Ordering::Release);
            }
            sched::yield_now();
        }
        Ok(())
    })?;
    let owner = || {
        let all = machine.own(0).as_u64()..machine.own(PAGES).as_u64();
        for _ in 0..rounds_of_race(200) {
            for page in (0..PAGES).step_by(16).chain([LAST]) {
                check(machine.fault(page, true).is_ok(), "a fault failed")?;
            }
            let gone = machine
                .mm
                .advise(all.clone(), Advice::Discard { locked: false });
            check(gone.is_ok(), "madvise failed")?;
            // Whoever found the page before that has said so by then.
            let before = visits.count.load(Ordering::Acquire);
            wait_for(|| (visits.count.load(Ordering::Acquire) > before + 1).then_some(()))
                .ok_or("nobody visits")?;
            check(
                visits.found_at.load(Ordering::Relaxed) != machine.memory.changes(),
                "a CPU keeps what is gone",
            )?;
        }
        Ok(())
    };
    let owner = owner();
    visits.is_over.store(true, Ordering::Release);
    join.wait(1)?;
    owner
}

/// A slot goes while the owner takes its memory away. Whoever of the two comes
/// first, the guest has none of it once the memory is gone.
fn slot_beside_changes() -> TestResult {
    let machine = Arc::new(Machine::new()?);
    let (join, is_over) = (Join::new(), Arc::new(AtomicBool::new(false)));
    let other = (machine.clone(), is_over.clone());
    join.spawn(move || {
        let (machine, is_over) = other;
        while !is_over.load(Ordering::Acquire) {
            for new in [slot(0, 0, 0, 0), slot(0, START, machine.base, PAGES)] {
                let set = machine.memory.set_slot(new);
                check(set.is_ok(), "a slot was refused")?;
                sched::yield_now();
            }
        }
        Ok(())
    })?;
    let owner = || {
        let all = machine.own(0).as_u64()..machine.own(PAGES).as_u64();
        for _ in 0..rounds_of_race(500) {
            for page in (0..PAGES).step_by(16) {
                // Without the slot there is a device.
                check(machine.fault(page, true).is_ok(), "a fault failed")?;
            }
            let gone = machine
                .mm
                .advise(all.clone(), Advice::Discard { locked: false });
            check(gone.is_ok(), "madvise failed")?;
            check(machine.count(0..PAGES) == 0, "a guest has what is gone")?;
            sched::yield_now();
        }
        Ok(())
    };
    let owner = owner();
    is_over.store(true, Ordering::Release);
    join.wait(1)?;
    owner
}
