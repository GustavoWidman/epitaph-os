//! The kernel goes on with the last pages of the machine alone: what it takes
//! of them is given back by the time it has done what it was asked.

use alloc::{format, sync::Arc, vec, vec::Vec};
use core::{
    array,
    mem::{self, ManuallyDrop},
    ptr,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    time::Duration,
};

use abi::{EpollEvent, EpollFlags, Errno, FallocFlags, OpenFlags, Signal};
use buffer::Buffer;
use cred::UserNs;
use ext4::craft::{Builder, Options};
use vfs::{
    FileSystem, Inode, NodeKind, OpenFile, Page, PollEvents, SetAttr, Watcher, WriteAt,
    XATTR_CREATE,
};

use super::{
    cairn, check,
    process::{Gone, Lone},
    sched::Join,
    storage::{
        new_node, ram_device_with,
        rest::{holds, on_a_loop, Stack},
        vfs_in_memory, Holding, RamDisk, Spare,
    },
    Test, TestResult,
};
use crate::{
    block::{filled::Filled, pages::Pages, BlockDevice},
    cgroup::memory::{self, Choice, Holds, Waited},
    epoll::{self, Control, Epoll},
    eventfd::EventFd,
    fs::{
        caches, cairn as cairnfs,
        ext4::{self as ext4fs, Ext4Fs},
    },
    futex, kprintln,
    mm::{
        self,
        frame::{self, Purpose},
        swap,
        user::{Access, AddressSpace, Backing, Placement, Protection, Sharing, VmaName},
        PhysAddr, PAGE_SIZE,
    },
    percpu::{self, CpuSet},
    pipe,
    process::{signal, Mm},
    sched::{
        self,
        timer::{self, Expiry, TimerKey},
    },
    sync::{IrqSpinLock, Mutex},
    time::{self, skip},
    uaccess,
};

pub(super) const TESTS: &[Test] = &[
    ("work_goes_on", work_goes_on),
    ("no_reclaim_with_interrupts_masked", taken_at_once),
    ("reclaims_that_give_little_rest", few_reclaims),
    ("memory_back_in_a_rest", back_in_a_rest),
    ("large_buffers", large_buffers),
    ("files_are_noted_without_memory", files_are_noted),
    ("commit_waits_for_memory", commit_waits),
    ("changes_wait_for_a_commit_without_memory", changes_wait),
    ("room_waits_for_a_commit_without_memory", room_waits),
    ("start_does_not_wait_for_memory", start_does_not_wait),
    ("last_process_gives_up_on_memory", last_gives_up),
    ("reclaim_gets_files_of_loop_disks", gets_files_of_loop_disks),
    ("reclaim_waits_for_other_writers", gets_files_others_write),
    ("writer_of_swap_rests", writer_rests),
    ("writer_of_swap_wakes_in_time", writer_wakes_in_time),
    // After the other, which would find the time over that this one waits.
    ("reclaim_leaves_loop_disks", leaves_loop_disks),
];

/// All memory that the kernel gets as long as it may wait for more.
struct Held {
    pages: Vec<PhysAddr>,
    objects: Arc<IrqSpinLock<Objects>>,
}

/// Objects of the heap, of [`LINK`] bytes or more. Each has in it where the one
/// before is and how long that is, so there may be any number of them.
#[derive(Default)]
struct Objects {
    /// Of no length if there is none.
    last: Vec<u8>,
}

const WORD: usize = size_of::<usize>();
const LINK: usize = 2 * WORD;

impl Objects {
    fn push(&mut self, mut object: Vec<u8>) {
        assert!(object.capacity() >= LINK, "no room for a link");
        let before = ManuallyDrop::new(mem::take(&mut self.last));
        object.clear();
        object.extend_from_slice(&before.as_ptr().expose_provenance().to_ne_bytes());
        object.extend_from_slice(&before.capacity().to_ne_bytes());
        self.last = object;
    }

    fn pop(&mut self) -> Option<Vec<u8>> {
        let word = |at: usize| Some(usize::from_ne_bytes(*self.last[at..].first_chunk()?));
        let (start, room) = (word(0)?, word(WORD)?);
        let len = if room == 0 { 0 } else { LINK };
        // SAFETY: `push` had them from a vector that it did not drop, which was
        // empty or had a link.
        let before =
            unsafe { Vec::from_raw_parts(ptr::with_exposed_provenance_mut(start), len, room) };
        Some(mem::replace(&mut self.last, before))
    }
}

impl Drop for Objects {
    fn drop(&mut self) {
        while self.pop().is_some() {}
    }
}

impl Held {
    fn new() -> Result<Held, &'static str> {
        let mut held = Held {
            pages: Vec::with_capacity(mm::stats().total_bytes as usize / PAGE_SIZE),
            objects: Arc::new(IrqSpinLock::new(Objects::default())),
        };
        // The threads that take what the heap has on each CPU start while there
        // is memory, and take turns after it is gone.
        let (join, turn) = (Join::new(), Arc::new(AtomicUsize::new(0)));
        let cpus = percpu::online();
        for (at, cpu) in (1..).zip(cpus.iter()) {
            let (objects, turn) = (held.objects.clone(), turn.clone());
            join.spawn_on(CpuSet(1 << cpu), move || {
                while turn.load(Ordering::Acquire) != at {
                    sched::yield_now();
                }
                take_objects(&objects);
                turn.store(at + 1, Ordering::Release);
                Ok(())
            })?;
        }
        // What the caches of files can give goes first.
        while let Some(page) = frame::alloc_frame(Purpose::Spare) {
            held.pages.push(page);
        }
        held.take_rest();
        turn.store(1, Ordering::Release);
        join.wait(cpus.len())?;
        // The stacks of those threads are free again.
        held.take_rest();
        Ok(held)
    }

    fn take_rest(&mut self) {
        while let Some(page) = frame::alloc_row(0, Purpose::Kernel) {
            self.pages.push(page);
        }
    }
}

/// Takes what the heap has left of slabs of any size, and what this CPU has.
fn take_objects(objects: &IrqSpinLock<Objects>) {
    for size in (LINK..3072).step_by(16) {
        while let Some(object) = mm::object_if_left(size) {
            objects.lock().push(object);
        }
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        let objects = mem::take(&mut *self.objects.lock());
        drop(objects);
        for page in self.pages.drain(..) {
            frame::free_frames(page, 0);
        }
    }
}

const PER_CPU: usize = 4;
const ROUNDS: usize = 40;
const TIMERS: usize = 32;
const MESSAGES: usize = 8;
const CALL: Signal = Signal(40);
const DISK_PAGES: usize = 64;

/// What all threads of [`work_goes_on`] meet at.
struct Shared {
    lock: Mutex<usize>,
    disk: Arc<BlockDevice>,
    page: Vec<u8>,
    /// The fewest pages that were free.
    least: AtomicUsize,
}

struct Counts(AtomicUsize);

impl Expiry for Counts {
    fn expire(self: Arc<Self>, _: TimerKey) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

impl Watcher for Counts {
    fn wake(self: Arc<Self>, _: PollEvents) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

/// With the last pages alone, threads on every CPU arm timers, send and take
/// signals, wake futexes, wait for each other's locks, tell epolls of events,
/// fill pipes and write to a disk, all of which takes memory where nobody may
/// wait for it. Some of the last pages are left all the while.
fn work_goes_on() -> TestResult {
    epoll::init();
    let (disk, _ram) = ram_device_with(
        vec![0; DISK_PAGES * PAGE_SIZE],
        (DISK_PAGES * PAGE_SIZE) as u64,
        |_| (),
    );
    let shared = Arc::new(Shared {
        lock: Mutex::new(0),
        disk,
        page: vec![7; PAGE_SIZE],
        least: AtomicUsize::new(usize::MAX),
    });
    let (gone, join) = (Arc::new(Gone::default()), Join::new());
    let mut threads = Vec::new();
    for cpu in percpu::online().iter() {
        for _ in 0..PER_CPU {
            let (mm, word) = space_with_a_word()?;
            let number = threads.len();
            let (shared, ends) = (shared.clone(), join.clone());
            let lone = Lone::in_space(&gone, mm, move || {
                let rounds = (0..ROUNDS).try_for_each(|_| shared.round(number, word));
                ends.end(rounds);
            })?;
            sched::set_affinity(&lone.task, CpuSet(1 << cpu));
            threads.push(lone);
        }
    }
    let count = threads.len();
    let held = Held::new()?;
    threads.iter().for_each(|lone| sched::wake(&lone.task));
    let result = join.wait(count);
    drop(held);
    threads.into_iter().for_each(Lone::end);
    result?;
    check(
        *shared.lock.lock() == count * ROUNDS,
        "a thread went missing",
    )?;
    let least = shared.least.load(Ordering::Relaxed);
    kprintln!("{least} of the last {} pages were left", frame::kept() / 8);
    check(least > 0, "nothing was left")
}

/// Memory of a program with one word in use.
pub(super) fn space_with_a_word() -> Result<(Arc<Mm>, u64), &'static str> {
    let mut space = AddressSpace::new().map_err(|_| "no memory for an address space")?;
    let page = space.map(
        Placement::Anywhere,
        PAGE_SIZE,
        Protection::READ.union(Protection::WRITE),
        Sharing::Private,
        Backing::Anonymous,
        VmaName::Anonymous,
    );
    let page = page.map_err(|_| "no memory for a word")?;
    let faulted = space.handle_fault(page, Access::Write);
    faulted.map_err(|_| "no memory for a word")?;
    Ok((Mm::new(space, UserNs::INITIAL), page.as_u64()))
}

impl Shared {
    fn round(&self, number: usize, word: u64) -> TestResult {
        let counts = Arc::new(Counts(AtomicUsize::new(0)));
        self.arm(&counts)?;
        self.signal()?;
        self.wake(word)?;
        self.pipe()?;
        self.watch()?;
        let at = (number % DISK_PAGES * PAGE_SIZE) as u64;
        let written = self.disk.cache.write_many(&self.disk, &[(at, &self.page)]);
        written.map_err(|_| "a write failed")?;
        let mut rounds = self.lock.lock();
        sched::sleep(Duration::from_micros(20));
        *rounds += 1;
        Ok(())
    }

    /// Notes how much memory is left.
    fn look(&self) {
        let free = frame::kept().saturating_sub(frame::shortage());
        self.least.fetch_min(free, Ordering::Relaxed);
    }

    fn arm(&self, counts: &Arc<Counts>) -> TestResult {
        let later = time::now() + Duration::from_secs(1000);
        let armed: [_; TIMERS] = array::from_fn(|_| timer::arm(later, counts.clone()));
        self.look();
        let cancelled = armed.into_iter().filter(|&key| timer::cancel(key)).count();
        check(cancelled == TIMERS, "a timer was not there")
    }

    fn signal(&self) -> TestResult {
        let process = crate::process::current().process().clone();
        for _ in 0..MESSAGES {
            let sent = signal::send_process(&process, signal::info(CALL, signal::SI_USER));
            sent.map_err(|_| "a signal was not sent")?;
        }
        self.look();
        let taken = core::iter::from_fn(|| signal::dequeue(0)).count();
        check(taken == MESSAGES, "a signal was lost")
    }

    fn wake(&self, word: u64) -> TestResult {
        uaccess::write(word, &1u32).map_err(|_| "the word is not there")?;
        let key = futex::key(word, true).map_err(|_| "no key")?;
        let counts = Arc::new(Counts(AtomicUsize::new(0)));
        for _ in 0..MESSAGES {
            let queued = futex::enlist(word, key, 1, futex::MATCH_ANY, counts.clone());
            queued.map_err(|_| "a waiter was not queued")?;
        }
        self.look();
        let woken = futex::wake(key, MESSAGES as u32, futex::MATCH_ANY);
        check(woken == Ok(MESSAGES as u64), "a waiter was not woken")
    }

    fn pipe(&self) -> TestResult {
        let (reader, writer) = pipe::new().map_err(|_| "no pipe")?;
        let open = |ops, flags| OpenFile::anonymous(ops, flags).map_err(|_| "no file");
        let reader = open(reader, OpenFlags::O_RDONLY)?;
        let writer = open(writer, OpenFlags::O_WRONLY)?;
        let mut read = [0; 300];
        for _ in 0..MESSAGES {
            let written = writer.write(&self.page[..read.len()]);
            check(written == Ok(read.len()), "a pipe took no bytes")?;
        }
        self.look();
        for _ in 0..MESSAGES {
            check(reader.read(&mut read) == Ok(read.len()), "bytes were lost")?;
        }
        Ok(())
    }

    fn watch(&self) -> TestResult {
        let epoll = Epoll::new(0);
        let open = |ops| OpenFile::anonymous(ops, OpenFlags::O_RDWR).map_err(|_| "no file");
        let own = open(epoll.clone())?;
        let counters: [_; MESSAGES] = array::from_fn(|_| open(EventFd::new(0, false)));
        for (fd, counter) in (0..).zip(&counters) {
            let counter = counter.as_ref().map_err(|&why| why)?;
            let events = EpollFlags::EPOLLIN.0;
            let added = epoll.control(
                &own,
                fd,
                counter,
                Control::Add(EpollEvent { events, data: 0 }),
            );
            added.map_err(|_| "an epoll does not watch a file")?;
            let told = counter.write(&1u64.to_ne_bytes());
            check(told == Ok(8), "an eventfd does not count")?;
        }
        self.look();
        let told = epoll.collect(2 * MESSAGES, |_| Ok(()));
        check(told == Ok(MESSAGES), "an event was lost")
    }
}

/// How often memory was to be reclaimed.
static RECLAIMS: AtomicUsize = AtomicUsize::new(0);
/// How long that takes each time.
const TAKES: Duration = Duration::from_micros(100);

fn finds_nothing(_: usize) -> usize {
    finds_nothing_in(TAKES)
}

fn finds_nothing_in(takes: Duration) -> usize {
    RECLAIMS.fetch_add(1, Ordering::Relaxed);
    let end = time::now() + takes;
    while time::now() < end {
        core::hint::spin_loop();
    }
    0
}

/// Has this CPU reclaim again from now on. It may rest for long after a reclaim
/// that [`Held::new`] asked for, which takes its time on a busy host.
fn end_rest() {
    percpu::this().next_reclaim.store(0, Ordering::Relaxed);
}

/// Runs `work` with the last pages alone and nothing to reclaim, and returns
/// for how many reclaims it asked.
fn reclaims_of(work: impl FnOnce() -> TestResult) -> Result<usize, &'static str> {
    let held = Held::new()?;
    frame::set_reclaim(finds_nothing);
    end_rest();
    let before = RECLAIMS.load(Ordering::Relaxed);
    let result = work();
    let after = RECLAIMS.load(Ordering::Relaxed);
    frame::set_reclaim(caches::reclaim_at_once);
    drop(held);
    result.map(|()| after - before)
}

const TAKEN: usize = 50;

/// Takes pages and objects that the kernel has to have.
fn take_some() -> TestResult {
    let mut pages: [Option<PhysAddr>; TAKEN] = [None; TAKEN];
    let mut objects: [Vec<u8>; TAKEN] = array::from_fn(|_| Vec::new());
    for (page, object) in pages.iter_mut().zip(&mut objects) {
        *page = frame::alloc_frame(Purpose::Kernel);
        let _ = object.try_reserve_exact(1000);
    }
    let has_all = pages.iter().all(Option::is_some) && objects.iter().all(|o| o.capacity() > 0);
    for page in pages.into_iter().flatten() {
        frame::free_frames(page, 0);
    }
    check(has_all, "the kernel did not get its last pages")
}

/// Where the kernel may not wait, it gets of its last pages at once.
fn taken_at_once() -> TestResult {
    let lock = IrqSpinLock::new(());
    let reclaims = reclaims_of(|| {
        let _held = lock.lock();
        take_some()
    })?;
    check(reclaims == 0, "it reclaimed with interrupts masked")
}

/// Where it may, a reclaim that finds nothing is the last one for a while.
fn few_reclaims() -> TestResult {
    let mut took = Duration::ZERO;
    let reclaims = reclaims_of(|| {
        let began = time::now();
        let result = take_some();
        took = time::now().saturating_duration_since(began);
        result
    })?;
    check(reclaims > 0, "it did not try to reclaim")?;
    // One that takes 100 us rests for 1600.
    let most = 1 + took.as_micros() / (16 * TAKES.as_micros());
    check(reclaims as u128 <= most, "it went on with reclaims")
}

/// How long a reclaim takes in [`back_in_a_rest`], so that nothing else there
/// lasts as long as the rest that follows it.
const TAKES_LONG: Duration = Duration::from_millis(50);

fn finds_nothing_for_long(_: usize) -> usize {
    finds_nothing_in(TAKES_LONG)
}

/// Memory that comes back while a CPU does without reclaims, as when a process
/// exits, is there for the next that asks. Who took of the last pages before
/// owes nothing any more, and nobody ends for them.
fn back_in_a_rest() -> TestResult {
    let (gone, join) = (Arc::new(Gone::default()), Join::new());
    let took = Arc::new(AtomicBool::new(false));
    let is_back = Arc::new(AtomicBool::new(false));
    let lone = {
        let (ends, took, is_back) = (join.clone(), took.clone(), is_back.clone());
        Lone::new(&gone, move || {
            end_rest();
            let taken = take_some();
            took.store(true, Ordering::Release);
            while !is_back.load(Ordering::Acquire) {
                sched::sleep(Duration::from_micros(100));
            }
            ends.end(taken.and_then(|()| goes_on_in_a_rest()));
        })?
    };
    sched::set_affinity(&lone.task, CpuSet(1 << percpu::this().id));
    let held = Held::new()?;
    frame::set_reclaim(finds_nothing_for_long);
    sched::wake(&lone.task);
    while !took.load(Ordering::Acquire) {
        sched::sleep(Duration::from_micros(100));
    }
    drop(held);
    is_back.store(true, Ordering::Release);
    let result = join.wait(1);
    frame::set_reclaim(caches::reclaim_at_once);
    lone.end();
    result
}

/// Runs `test` with an area of swap on, once the writer sleeps until free memory
/// runs low.
fn with_writer(test: fn() -> TestResult) -> TestResult {
    let vfs = vfs_in_memory();
    let spare = Spare::new(&vfs)?;
    spare.on(&vfs, 1)?;
    let result = rests().and_then(|()| test());
    spare.off(&vfs)?;
    result
}

/// Waits until the writer of swap sleeps, or is about to: it looks once more
/// after it asked to be woken.
fn rests() -> TestResult {
    let end = time::now() + Duration::from_secs(5);
    while !frame::is_watched() {
        check(time::now() < end, "the writer has no rest")?;
        sched::sleep(Duration::from_millis(1));
    }
    Ok(())
}

fn looks() -> u64 {
    swap::LOOKS.load(Ordering::Relaxed)
}

/// The writer of swap does not look at the free memory while there is plenty,
/// whatever others take and give back.
fn writer_rests() -> TestResult {
    with_writer(|| {
        let before = looks();
        let end = time::now() + Duration::from_millis(100);
        while time::now() < end {
            let taken: Vec<_> = (0..256).map_while(|_| frame::alloc_frames(0)).collect();
            taken.iter().for_each(|&page| frame::free_frames(page, 0));
            sched::sleep(Duration::from_millis(1));
        }
        // The last look before it sleeps may be yet to come.
        check(
            looks() <= before + 1,
            "the writer looked at plenty of memory",
        )
    })
}

/// Whoever takes the frame with which free memory runs low wakes the writer of
/// swap, while the machine still has more than it keeps, and again once that has
/// slept.
fn writer_wakes_in_time() -> TestResult {
    with_writer(|| (0..2).try_for_each(|_| rests().and_then(|()| wakes_writer())))
}

/// Takes memory as fast as it can until the writer is woken. When that runs is up
/// to the host too, which may have no CPU for it just then.
fn wakes_writer() -> TestResult {
    const ORDER: usize = 4;
    let told = || swap::TOLD.load(Ordering::Relaxed);
    let mut pages = Vec::with_capacity(frame::free_pages());
    while frame::missing(3) == 0 {
        let row = frame::alloc_row(ORDER, Purpose::Program).ok_or("no memory")?;
        let first = row.pfn();
        pages.extend((first..first + (1 << ORDER)).map(PhysAddr::from_pfn));
    }
    let before = (told(), looks());
    check(frame::is_watched(), "the writer woke too early")?;
    while told() == before.0 && frame::shortage() == 0 {
        pages.push(frame::alloc_frames(0).ok_or("no memory")?);
    }
    let is_in_time = told() != before.0 && frame::shortage() == 0;
    let end = time::now() + Duration::from_secs(1);
    while looks() == before.1 && time::now() < end {
        sched::sleep(Duration::from_micros(100));
    }
    let is_awake = looks() != before.1;
    pages.iter().for_each(|&page| frame::free_frames(page, 0));
    check(is_in_time, "the writer is woken too late")?;
    check(is_awake, "nobody woke the writer")
}

/// Pages that [`gives_little`] can give.
static GIVEN: IrqSpinLock<Vec<PhysAddr>> = IrqSpinLock::new(Vec::new());
/// The size of a large buffer.
const LARGE: usize = 4 << 20;
/// The fewest pages that were free when memory was to be reclaimed, before
/// there were enough for a buffer of [`LARGE`]. One that has them may ask for
/// more while it takes them.
static LEAST_FREE: AtomicUsize = AtomicUsize::new(0);
/// The most pages that were free after a reclaim.
static MOST_FREE: AtomicUsize = AtomicUsize::new(0);

/// Gives 64 pages at a time.
fn gives_little(_: usize) -> usize {
    if MOST_FREE.load(Ordering::Relaxed) < LARGE / PAGE_SIZE {
        LEAST_FREE.fetch_min(frame::free_pages(), Ordering::Relaxed);
    }
    let pages = core::iter::from_fn(|| GIVEN.lock().pop());
    let given = pages
        .take(64)
        .map(|page| frame::free_frames(page, 0))
        .count();
    MOST_FREE.fetch_max(frame::free_pages(), Ordering::Relaxed);
    given
}

/// Whether `alloc` gets [`LARGE`] with the last pages alone, where reclaims give
/// `given` pages in all. It has to leave what is free until there is enough.
fn gets_large_buffer(
    given: usize,
    alloc: fn(usize) -> Option<Vec<u8>>,
) -> Result<bool, &'static str> {
    // Others may take a page or two meanwhile.
    const OTHERS: usize = 32;
    *GIVEN.lock() = Vec::with_capacity(given);
    let mut held = Held::new()?;
    let kept = held.pages.len() - given;
    GIVEN.lock().extend(held.pages.drain(kept..));
    let before = frame::free_pages();
    LEAST_FREE.store(before, Ordering::Relaxed);
    MOST_FREE.store(before, Ordering::Relaxed);
    frame::set_reclaim(gives_little);
    let buffer = alloc(LARGE);
    frame::set_reclaim(caches::reclaim_at_once);
    held.pages.append(&mut GIVEN.lock());
    let fits = buffer.is_some();
    drop((buffer, held));
    check(
        LEAST_FREE.load(Ordering::Relaxed) + OTHERS >= before,
        "a large buffer took pages before there were enough",
    )?;
    Ok(fits)
}

/// A large buffer has as many reclaims as it takes, if they make enough room.
fn large_buffers() -> TestResult {
    let for_program = |len| mm::asked::room(len).ok();
    let for_kernel = |len| {
        let mut buffer = Vec::new();
        buffer.try_reserve_exact(len).ok().map(|()| buffer)
    };
    for alloc in [for_program, for_kernel] {
        check(
            gets_large_buffer(2048, alloc)?,
            "a large buffer had no memory",
        )?;
        check(!gets_large_buffer(512, alloc)?, "a buffer without pages")?;
    }
    Ok(())
}

/// Makes links in `root`, whose names begin with `name`. Their blocks begin with
/// the number that marks those of the journal, so the commit makes a copy of
/// each. That is more than it takes without leaving some.
fn large_change(root: &dyn Inode, name: u8) -> TestResult {
    const LINKS: usize = 200;
    let mut target = [b'x'; 200];
    target[..4].copy_from_slice(&0xC03B_3998u32.to_be_bytes());
    (0..LINKS).try_for_each(|at| {
        let name = format!("{}{at}", name as char);
        let link = new_node(NodeKind::Symlink { target: &target });
        let made = root.create(name.as_bytes(), link);
        made.map(drop).map_err(|_| "no link")
    })
}

/// A filesystem with a commit due that takes more than the last pages. Once it is
/// dropped nothing has it mounted, and its memory is free.
struct Changed {
    fs: Arc<Ext4Fs>,
    /// An empty one.
    file: Arc<dyn Inode>,
    _disk: LastOf,
}

/// The disk of a filesystem. Dropped after that, it waits for the thread of the
/// filesystem, which lets go of it a little later than the unmount.
struct LastOf(Arc<RamDisk>);

impl Drop for LastOf {
    fn drop(&mut self) {
        let end = time::now() + Duration::from_secs(5);
        while Arc::strong_count(&self.0) > 1 {
            if time::now() > end {
                kprintln!("something still has the disk of a test");
                return;
            }
            sched::sleep(Duration::from_micros(100));
        }
    }
}

/// A filesystem whose journal has room for a few of [`large_change`].
fn image_for_large() -> Vec<u8> {
    let mut image = Builder::new(Options {
        blocks: 4096,
        inodes_per_group: 2048,
        ..Options::default()
    });
    image.journal(1300);
    image.finish()
}

fn large_commit() -> Result<Changed, &'static str> {
    let image = image_for_large();
    let size = image.len() as u64;
    let (device, ram) = ram_device_with(image, size, |_| ());
    let disk = LastOf(ram);
    let fs = ext4fs::mount(device, b"ram".to_vec(), false).map_err(|_| "no mount")?;
    let root = fs.root();
    large_change(&*root, b'a')?;
    let file = root.create(b"file", new_node(NodeKind::Regular));
    let file = file.map_err(|_| "no file")?;
    Ok(Changed {
        fs,
        file,
        _disk: disk,
    })
}

/// Drops all that a reclaim finds without a disk.
fn empty_caches() {
    while caches::drop_all_unused(&Choice::all(), 1 << 20) > 0 {}
}

/// Runs `work` with the last pages alone until it is over, or for `limit`, and
/// has the memory back after that. Returns whether it was over before.
fn is_over_without_memory(
    limit: Duration,
    work: impl FnOnce() -> TestResult + Send + 'static,
) -> Result<bool, &'static str> {
    let state = Arc::new(AtomicUsize::new(0));
    let (at, join) = (state.clone(), Join::new());
    join.spawn(move || {
        while at.load(Ordering::Acquire) == 0 {
            sched::sleep(Duration::from_micros(100));
        }
        if at.load(Ordering::Acquire) == 2 {
            return Ok(());
        }
        let result = work();
        at.store(2, Ordering::Release);
        result
    })?;
    let held = match Held::new() {
        Ok(held) => held,
        Err(why) => {
            // The thread lets go of what `work` has.
            state.store(2, Ordering::Release);
            join.wait(1)?;
            return Err(why);
        }
    };
    state.store(1, Ordering::Release);
    let end = time::now() + limit;
    while state.load(Ordering::Acquire) == 1 && time::now() < end {
        sched::sleep(Duration::from_millis(1));
    }
    let is_over = state.load(Ordering::Acquire) == 2;
    drop(held);
    join.wait(1).map(|()| is_over)
}

/// The first page of a file comes when only the last pages are left, and
/// reclaim still knows of the file: to note it takes memory of its own.
fn files_are_noted() -> TestResult {
    const FILES: u64 = 64;
    // Each is far from the others, so that none is noted beside another.
    const APART: u64 = 1 << 16;
    let filled = Arc::<Filled>::default();
    let mut files = Vec::new();
    for number in 0..FILES {
        let page = Page::new().map_err(|_| "no memory for a page")?;
        files.push((Pages::of_file(&filled, number * APART), Arc::new(page)));
    }
    let is_over = is_over_without_memory(Duration::from_secs(2), move || {
        for (pages, page) in &files {
            check(pages.insert(0, page.clone()), "a slot was taken")?;
        }
        let is_known = |(pages, _): &(Pages, Arc<Page>)| pages.is_known();
        check(
            files.iter().all(is_known),
            "reclaim does not know of a file with a page",
        )
    })?;
    check(is_over, "a page waited for memory")
}

/// An `fsync` whose commit takes more than the last pages waits until there is
/// memory, and then has the file on the disk.
fn commit_waits() -> TestResult {
    let Changed { fs, file, .. } = &large_commit()?;
    let file = file.clone();
    let is_over = is_over_without_memory(Duration::from_millis(50), move || {
        let synced = file.fsync(false);
        synced.map_err(|_| "an fsync failed for want of memory")
    })?;
    check(!is_over, "a commit had more than the last pages")?;
    fs.sync().map_err(|_| "the filesystem failed")
}

/// Takes all blocks and inodes of `fs` with more of `files`, and removes the
/// last of them, so that only a commit gives its blocks back.
fn leave_no_room(fs: &Ext4Fs, files: &mut Vec<Arc<dyn Inode>>) -> TestResult {
    let name = |number: usize| format!("full-{number}");
    let root = fs.root();
    loop {
        match root.create(name(files.len()).as_bytes(), new_node(NodeKind::Regular)) {
            Ok(file) => files.push(file),
            Err(Errno::ENOSPC) => break,
            Err(_) => return Err("a file was not made"),
        }
    }
    let free = || fs.stats().map_or(0, |stats| stats.free_blocks);
    let last = files.pop().ok_or("no inode was free")?;
    let (mut at, mut pages) = (0, free());
    while pages > 0 {
        let len = pages * PAGE_SIZE as u64;
        match last.fallocate(FallocFlags(0), at, len) {
            Ok(()) => at += len,
            Err(Errno::ENOSPC) => pages /= 2,
            Err(_) => return Err("a file got no blocks"),
        }
    }
    check(at > 0, "no block was free")?;
    fs.sync().map_err(|_| "a sync failed")?;
    // Some stay back for the extents of files. An attribute that does not fit
    // in its inode takes one.
    for (number, file) in files.iter().enumerate() {
        if free() == 0 {
            break;
        }
        let value = [number as u8; 1000];
        match file.setxattr(b"user.large", &value, XATTR_CREATE) {
            Ok(()) | Err(Errno::EEXIST) => {}
            Err(_) => return Err("an attribute got no block"),
        }
    }
    check(free() == 0, "blocks are free on a full disk")?;
    fs.sync().map_err(|_| "a sync failed")?;
    // One that nobody has would be free at once.
    let removed = root.unlink(name(files.len()).as_bytes());
    drop(last);
    removed.map_err(|_| "a file was not removed")
}

/// Runs `work` while no commit finds memory, for a tenth of a second, and has
/// it end after that. Returns whether it was over before, and its result.
fn without_commits(
    work: impl FnOnce() -> Result<(), Errno> + Send + 'static,
) -> Result<(bool, Result<(), Errno>), &'static str> {
    let (came_to, join) = (Arc::new(IrqSpinLock::new(None)), Join::new());
    let result = came_to.clone();
    ext4fs::COMMITS_LACK_MEMORY.store(true, Ordering::Release);
    let started = join.spawn(move || {
        let ended = work();
        *result.lock() = Some(ended);
        Ok(())
    });
    sched::sleep(Duration::from_millis(100));
    let was_over = came_to.lock().is_some();
    ext4fs::COMMITS_LACK_MEMORY.store(false, Ordering::Release);
    started?;
    join.wait(1)?;
    let result = came_to.lock().take();
    Ok((was_over, result.ok_or("a thread did nothing")?))
}

/// On a full disk a new directory and a write wait for the memory of the commit
/// that gives them the blocks of a removed file. A store to a mapped file does
/// not: its fault waits, which holds nothing.
fn room_waits() -> TestResult {
    let image = Builder::new(Options {
        blocks: 768,
        inodes_per_group: 128,
        ..Options::default()
    });
    let image = image.finish();
    let size = image.len() as u64;
    let (device, ram) = ram_device_with(image, size, |_| {});
    let _disk = LastOf(ram);
    let fs = ext4fs::mount(device, b"ram".to_vec(), false).map_err(|_| "no mount")?;
    let root = fs.root();
    let file = root.create(b"file", new_node(NodeKind::Regular));
    let file = file.map_err(|_| "no file")?;
    let sized = file.setattr(&SetAttr {
        size: Some(4 * PAGE_SIZE as u64),
        ..SetAttr::default()
    });
    sized.map_err(|_| "a file did not grow")?;

    let (names, writes, stores) = (root.clone(), file.clone(), file.clone());
    let mut files = Vec::new();
    leave_no_room(&fs, &mut files)?;
    let made = without_commits(move || {
        let made = names.create(b"mine", new_node(NodeKind::Directory));
        made.map(drop)
    })?;
    check(made.1.is_ok(), "a new directory failed for want of memory")?;
    check(!made.0, "a new directory needed no commit")?;
    // The next file to remove needs its inode.
    root.rmdir(b"mine").map_err(|_| "a directory stayed")?;
    leave_no_room(&fs, &mut files)?;
    let written = without_commits(move || writes.write_at(WriteAt::Offset(0), b"x").map(drop))?;
    check(written.1.is_ok(), "a write failed for want of memory")?;
    check(!written.0, "a write needed no commit")?;
    leave_no_room(&fs, &mut files)?;
    let stored = without_commits(move || stores.page_mkwrite(1))?;
    check(
        stored == (true, Err(Errno::ENOMEM)),
        "a store waited for memory with the lock of its file",
    )?;
    fs.unmounted();
    Ok(())
}

/// Changes go on while there is no memory for a commit, until the transaction
/// has half of the journal. Then they wait, and so does an `fsync` in the
/// middle of its writeback, but a reclaim that writes files back does not.
/// Once there is memory all of it is on the disk. In one transaction it would
/// be more than the journal holds.
fn changes_wait() -> TestResult {
    const LARGE: [u8; 6] = *b"bcdefg";
    let Changed { fs, file, .. } = &large_commit()?;
    let file = file.clone();
    ext4fs::COMMITS_LACK_MEMORY.store(true, Ordering::Release);
    let root = fs.root();
    let (made, over) = (Arc::new(AtomicUsize::new(0)), Join::new());
    let count = made.clone();
    let changes = over.spawn(move || {
        LARGE.iter().try_for_each(|&name| {
            large_change(&*root, name)?;
            count.fetch_add(1, Ordering::Release);
            Ok(())
        })
    });
    sched::sleep(Duration::from_millis(200));
    let some = made.load(Ordering::Acquire);
    let writes = over.spawn(move || {
        let written = file.write_at(WriteAt::Offset(0), &[1; 3 * PAGE_SIZE]);
        written.map_err(|_| "no write")?;
        file.fsync(false).map_err(|_| "an fsync failed")
    });
    sched::sleep(Duration::from_millis(50));
    let (reclaimed, reclaim) = (Arc::new(AtomicBool::new(false)), Join::new());
    let is_through = reclaimed.clone();
    let reclaims = reclaim.spawn(move || {
        caches::write_back_of(None);
        is_through.store(true, Ordering::Release);
        Ok(())
    });
    sched::sleep(Duration::from_millis(200));
    let was_through = reclaimed.load(Ordering::Acquire);
    let all = made.load(Ordering::Acquire);
    ext4fs::COMMITS_LACK_MEMORY.store(false, Ordering::Release);
    changes.and(writes).and(reclaims)?;
    over.wait(2)?;
    reclaim.wait(1)?;
    check(some > 0, "no change went on without memory")?;
    check(all < LARGE.len(), "changes did not wait for a commit")?;
    check(was_through, "a reclaim waited for one who waits for memory")?;
    fs.sync().map_err(|_| "the filesystem failed")
}

/// Before another kernel starts, a commit without memory fails at once, since
/// no program runs that could give any back. The filesystem goes on, and a
/// freeze has all on the disk once there is memory.
fn start_does_not_wait() -> TestResult {
    let Changed { fs, .. } = &large_commit()?;
    let shared = fs.clone();
    let is_over = is_over_without_memory(Duration::from_secs(2), move || {
        let came_to = shared.come_to_rest();
        check(
            came_to == [Err(Errno::ENOMEM); 2],
            "a start did not fail for want of memory",
        )
    })?;
    check(is_over, "a start waited for memory")?;
    let file = fs.root().create(b"later", new_node(NodeKind::Regular));
    file.map_err(|_| "the filesystem takes no changes")?;
    let (came_to, thawed) = (fs.come_to_rest(), fs.thaw());
    check(
        came_to == [Ok(()); 2],
        "the filesystem does not come to rest",
    )?;
    thawed.map_err(|_| "it was not frozen")
}

/// The first process ends the system when it has ended all others, and nobody
/// can kill it. What it writes out then comes to an end without memory, for the
/// second filesystem at once. While another process is there it waits. What was
/// not written is there once there is memory.
fn last_gives_up() -> TestResult {
    let _skips = skip::idle_time();
    let all = [large_commit()?, large_commit()?];
    let of = |at: usize| all[at].fs.clone();
    let gone = Arc::new(Gone::default());
    let other = Lone::new(&gone, || ())?;
    other.process.publish();
    other.process.begin_with(&other.task);
    let (first, [second, third]) = (of(0), [of(0), of(1)]);
    ext4fs::ALL_ARE_FIRST.store(true, Ordering::Relaxed);
    let beside = is_over_without_memory(Duration::from_millis(1500), move || {
        first
            .sync()
            .map_err(|_| "it gave up beside another process")
    });
    sched::wake(&other.task);
    other.end();
    let changed = all.iter().try_for_each(|Changed { fs, .. }| {
        fs.sync().map_err(|_| "a filesystem failed")?;
        large_change(&*fs.root(), b'b')
    });
    let took = Arc::new(AtomicUsize::new(0));
    let last = took.clone();
    let alone = is_over_without_memory(Duration::from_secs(10), move || {
        let came_to = second.sync();
        let began = time::now();
        let came_to = [came_to, third.sync()];
        let ms = time::now().saturating_duration_since(began).as_millis();
        last.store(ms as usize, Ordering::Relaxed);
        check(
            came_to == [Err(Errno::ENOMEM); 2],
            "the last process did not fail for want of memory",
        )
    });
    ext4fs::ALL_ARE_FIRST.store(false, Ordering::Relaxed);
    changed?;
    check(!beside?, "a commit had more than the last pages")?;
    check(alone?, "the last process waited without an end")?;
    check(
        took.load(Ordering::Relaxed) < 250,
        "it waited for each filesystem",
    )?;
    for Changed { fs, .. } in &all {
        fs.sync().map_err(|_| "a filesystem failed")?;
    }
    Ok(())
}

/// Does `work` with a filesystem on a loop disk whose file is on one that has
/// room for [`large_change`], and waits until their memory is free.
fn with_stack(work: impl FnOnce(&Stack) -> TestResult) -> TestResult {
    let stack = Stack::on(image_for_large())?;
    let disk = LastOf(stack.disk.clone());
    let result = work(&stack);
    drop(stack);
    drop(disk);
    result
}

/// A process that is short of memory does not wait for a filesystem on a loop
/// disk, whose worker waits for memory itself: here for a commit of the
/// filesystem that has the file of the disk.
fn leaves_loop_disks() -> TestResult {
    with_stack(|stack| {
        large_change(&*stack.lower.root(), b'a')?;
        // Its pages can only go with a commit, which flushes the loop disk.
        let above = stack.upper.root();
        let file = above.create(b"gone", new_node(NodeKind::Regular));
        let file = file.map_err(|_| "no file")?;
        let written = file.write_at(WriteAt::Offset(0), &[7; 8 * PAGE_SIZE]);
        written.map_err(|_| "a write failed")?;
        above.unlink(b"gone").map_err(|_| "no unlink")?;
        drop(file);

        let gone = Arc::new(Gone::default());
        let is_through = Arc::new(AtomicBool::new(false));
        let told = is_through.clone();
        let lone = Lone::new(&gone, move || {
            memory::wait_for_some(Holds::Nothing);
            told.store(true, Ordering::Release);
        })?;
        let task = lone.task.clone();
        // What a reclaim finds there would do for the commit.
        empty_caches();
        let is_over = is_over_without_memory(Duration::from_secs(5), move || {
            sched::wake(&task);
            while !is_through.load(Ordering::Acquire) {
                sched::sleep(Duration::from_micros(100));
            }
            Ok(())
        });
        lone.end();
        check(is_over?, "a process waited for the worker of a loop disk")?;
        for fs in [&stack.upper, &stack.lower] {
            fs.sync().map_err(|_| "a filesystem failed")?;
        }
        Ok(())
    })
}

/// Files that changed on a loop disk go for a process that is short of memory,
/// once the flusher of their filesystem has written them back.
fn gets_files_of_loop_disks() -> TestResult {
    with_stack(|stack| gets_files_of(&*stack.upper))?;

    let lower = large_commit()?;
    let volume = on_a_loop(lower.fs.clone(), cairn::format_in, |device| {
        let mounted = cairnfs::mount(device, b"loop".to_vec(), false);
        mounted.map_err(|_| "the volume did not mount")
    })?;
    let result = gets_files_of(&*volume);
    volume.unmounted();
    result
}

/// Files that changed go for a process that is short of memory also while
/// somebody else writes them back, once the disk has them.
fn gets_files_others_write() -> TestResult {
    let image = image_for_large();
    let size = image.len() as u64;
    let disk = Holding::before(image);
    let fs = ext4fs::mount(disk.device(size), b"ram".to_vec(), false).map_err(|_| "no mount")?;
    let (writer, writers) = (fs.clone(), Join::new());
    gets_files_beside(
        &*fs,
        || {
            disk.holds.store(true, Ordering::Relaxed);
            writers.spawn(move || writer.sync().map_err(|_| "a filesystem failed"))?;
            disk.wait(1);
            Ok(())
        },
        || {
            // Long enough for some looks of the process.
            sched::sleep(Duration::from_millis(20));
            disk.end();
        },
    )?;
    writers.wait(1)
}

/// Whether a process that lacks a few pages gets those of a file on `fs` that
/// has changed.
fn gets_files_of(fs: &dyn FileSystem) -> TestResult {
    gets_files_beside(fs, || Ok(()), || ())
}

/// [`gets_files_of`], with `before` once the file has changed and `beside` while
/// the process looks for memory.
fn gets_files_beside(
    fs: &dyn FileSystem,
    before: impl FnOnce() -> TestResult,
    beside: impl FnOnce(),
) -> TestResult {
    const SHORT: usize = 64;
    let file = fs.root().create(b"file", new_node(NodeKind::Regular));
    let file = file.map_err(|_| "no file")?;
    let data = vec![7; 4 * SHORT * PAGE_SIZE];
    let written = file.write_at(WriteAt::Offset(0), &data);
    written.map_err(|_| "a write failed")?;
    before()?;

    let (gone, join) = (Arc::new(Gone::default()), Join::new());
    let ends = join.clone();
    let lone = Lone::new(&gone, move || {
        let waited = memory::wait_for_some(Holds::Nothing);
        ends.end(check(
            waited == Waited::Enough,
            "it got none of the memory of the files",
        ));
    })?;
    empty_caches();
    let mut held = Held::new()?;
    while frame::shortage() > SHORT {
        let page = held.pages.pop().ok_or("the last pages are too many")?;
        frame::free_frames(page, 0);
    }
    memory::say_again();
    sched::wake(&lone.task);
    beside();
    let result = join.wait(1);
    drop(held);
    lone.end();
    result?;
    holds(&file, &data)
}

/// What the process of [`back_in_a_rest`] does once there is memory.
fn goes_on_in_a_rest() -> TestResult {
    let before = RECLAIMS.load(Ordering::Relaxed);
    let rests = || {
        let until = percpu::this().next_reclaim.load(Ordering::Relaxed);
        time::now().as_nanos() < until
    };
    check(rests(), "no reclaim gave little")?;
    check(Buffer::try_new(1000).is_some(), "there is no memory")?;
    take_some()?;
    let settled = memory::settle(Holds::Nothing);
    check(settled.is_ok(), "it owes for memory that is back")?;
    check(
        !signal::caller_is_killed(),
        "it ended for memory that is back",
    )?;
    check(rests(), "all of this took too long")?;
    let reclaims = RECLAIMS.load(Ordering::Relaxed) - before;
    check(reclaims == 0, "it reclaimed with memory at hand")
}
