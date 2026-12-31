//! What control groups use of memory: the `memory` controller.
//!
//! A page is charged to the group of the process that first uses it, which
//! its frame notes, until it is free. Each CPU charges pages ahead and takes
//! from that stock, so that a page fault touches nothing other CPUs use but
//! once in a while.
//!
//! Charging never waits and never fails, since it happens under the locks of
//! whatever the page is for. A thread that takes its group past a limit
//! settles that where it holds nothing: before a fault from user mode gets
//! its page, between the pieces of a long write, and on its way back to
//! user mode. The group gives back what it has cached of files, and when
//! that is not enough, a process of it ends.
//!
//! Of the kernel's own memory, stacks, page tables, large buffers and what it
//! shares with a program are charged to the group of the process that has them
//! made, and so are heap objects. A CPU takes the bytes of those from a page
//! that it charged ahead, and each object keeps who paid for it. What an
//! interrupt or a thread of the kernel takes is charged to nobody, and so is
//! what a disk filesystem keeps besides the contents of files, which the
//! machine takes back when it needs to and a group could not.
//!
//! A machine that runs short of memory is settled the same way, by whoever
//! took some of the last pages, over all that there is.

use alloc::{
    boxed::Box,
    string::String,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    cell::Cell,
    marker::PhantomData,
    ptr::{self, null_mut},
    sync::atomic::{
        AtomicBool, AtomicI32, AtomicI64, AtomicPtr, AtomicU32, AtomicU64, AtomicUsize, Ordering,
    },
    time::Duration,
};

use abi::{Errno, Signal};
use cgroup::{
    memory::{
        Batch, Bytes, Event, Loose, Protection, Reclaimed, Reclaims, Settings, SwapEvent, BATCH,
        NO_LIMIT,
    },
    Id,
};
use klog::RateLimit;
use refault::{Dropped, Look, Memory, Need};

use super::with_tree;
use crate::{
    fs::caches,
    irq, log,
    mm::{
        self, frame, swap,
        user::{AddressSpace, Fault},
        PhysAddr, PAGE_SIZE,
    },
    percpu,
    process::{
        self,
        signal::{self, Restart, SI_KERNEL},
        Mm, Process, Thread,
    },
    sched::{self, Task, WaitQueue},
    sync::{IrqSpinLock, Mutex, SpinLock},
    time::{self, Instant},
};

pub use cgroup::memory::{Kind, Looks, Reclaimer};

/// The pages of one group.
pub type Account = cgroup::memory::Account<Owner>;

pub struct Owner {
    /// The account's place in [`ACCOUNTS`], by which frames and stocks know
    /// it.
    number: AtomicU32,
    group: Id,
    /// The group that what is written of the account's pages counts for, 0 for
    /// none, or [`ABOVE`].
    io_group: AtomicU64,
    /// How many [`Payer`]s have the account.
    payers: AtomicU32,
    /// What the account's pages have beside its objects.
    loose: Loose,
    /// Whether it counts in [`CLAIMS`].
    claims: AtomicBool,
    /// Where the look for its pages to send to swap goes on.
    pub hand: swap::Hand,
    /// The place of the file, among those of its filesystem, that gave the
    /// account's last pages back.
    pub files: AtomicU64,
}

/// [`Owner::io_group`] of an account whose group is gone or counts no memory any
/// more: what is left of its pages counts as those of the account above it.
const ABOVE: Id = Id::MAX;

impl Owner {
    pub fn number(&self) -> u32 {
        self.number.load(Ordering::Relaxed)
    }
}

/// The accounts that have pages or a group, by number. Number 0 is nobody.
static ACCOUNTS: [AtomicPtr<[AtomicPtr<Account>; PART]>; PARTS] =
    [const { AtomicPtr::new(null_mut()) }; PARTS];
const PARTS: usize = 256;
const PART: usize = 1024;
/// The number given out last. Its lock keeps every account that is in
/// [`ACCOUNTS`] there.
static LAST: IrqSpinLock<u32> = IrqSpinLock::new(0);

fn place(number: u32) -> Option<&'static AtomicPtr<Account>> {
    let number = number as usize;
    let part = ACCOUNTS[number / PART].load(Ordering::Acquire);
    // SAFETY: a part is never freed once it is in the table.
    unsafe { part.as_ref() }.map(|part| &part[number % PART])
}

/// The account `number`, of which the caller holds a charged page, so that
/// it stays.
fn held(number: u32) -> &'static Account {
    let account = place(number).map_or(null_mut(), |place| place.load(Ordering::Acquire));
    // SAFETY: the table has a reference to the account while it has pages.
    // No caller keeps it for longer than the page.
    unsafe { account.as_ref() }.expect("an account with a page is in the table")
}

/// The account `number` like [`held`], for longer than the page.
fn kept(number: u32) -> Arc<Account> {
    let account: *const Account = held(number);
    // SAFETY: the pointer in the table came from `Arc::into_raw`, and the
    // table's own reference stays while the caller holds the page.
    unsafe {
        Arc::increment_strong_count(account);
        Arc::from_raw(account)
    }
}

/// The account `number`, if it is still there.
fn find(number: u32) -> Option<Arc<Account>> {
    let _last = LAST.lock();
    let account = place(number)?.load(Ordering::Acquire);
    if account.is_null() {
        return None;
    }
    // SAFETY: the table's own reference stays while the lock is held.
    unsafe {
        Arc::increment_strong_count(account);
        Some(Arc::from_raw(account))
    }
}

/// How many accounts there are. The look at all numbers takes a while, and a
/// test that waits looks again and again. It does without the lock, which it
/// would leave to no CPU that has to share one of the host's with it.
#[cfg(feature = "ktest")]
pub fn accounts() -> usize {
    let places = (0..(PARTS * PART) as u32).filter_map(place);
    places
        .filter(|place| !place.load(Ordering::Relaxed).is_null())
        .count()
}

/// Opens the account of `group`, which is below that of `above`. `None` if
/// there is no number left for it; nothing is charged to the group then.
pub fn open(group: Id, above: Option<Arc<Account>>) -> Option<Arc<Account>> {
    let owner = Owner {
        number: AtomicU32::new(0),
        group,
        io_group: AtomicU64::new(ABOVE),
        payers: AtomicU32::new(0),
        loose: Loose::new(),
        claims: AtomicBool::new(false),
        hand: swap::Hand::default(),
        files: AtomicU64::new(0),
    };
    let account = Account::new(owner, above, percpu::all().count());
    loop {
        let part = match enter(&account) {
            Entry::Done => return Some(account),
            Entry::Full => return None,
            Entry::Missing(part) => &ACCOUNTS[part],
        };
        // Without the lock, as a page that goes to make room for it may
        // take the lock.
        let fresh = Box::into_raw(Box::new([const { AtomicPtr::new(null_mut()) }; PART]));
        let entered = part.compare_exchange(null_mut(), fresh, Ordering::AcqRel, Ordering::Relaxed);
        if entered.is_err() {
            // SAFETY: nobody else has seen it.
            drop(unsafe { Box::from_raw(fresh) });
        }
    }
}

enum Entry {
    Done,
    /// This part of the table is not there yet.
    Missing(usize),
    Full,
}

/// Gives `account` the next free number.
fn enter(account: &Arc<Account>) -> Entry {
    let mut last = LAST.lock();
    let total = (PARTS * PART) as u32;
    for step in 1..=total {
        let number = (*last + step) % total;
        let Some(place) = place(number) else {
            return Entry::Missing(number as usize / PART);
        };
        if number != 0 && place.load(Ordering::Relaxed).is_null() {
            account.owner.number.store(number, Ordering::Relaxed);
            place.store(Arc::into_raw(account.clone()).cast_mut(), Ordering::Release);
            *last = number;
            return Entry::Done;
        }
    }
    Entry::Full
}

/// Ends the account of a group that is gone, or is counted no more, and
/// that no [`Payer`] has any longer. Its pages stay charged to it, and to
/// those above it.
pub fn close(account: &Account) {
    debug_assert_eq!(account.owner.payers.load(Ordering::Relaxed), 0);
    account.owner.io_group.store(ABOVE, Ordering::Relaxed);
    empty_stocks(account);
    let number = account.owner.number();
    mm::empty_bytes(|ahead| ahead == number);
    note_claims(account, false);
    if account.retire() {
        forget(account);
    }
}

/// Takes `account`, which nothing uses any more, out of the table.
fn forget(account: &Account) {
    let account = {
        let _last = LAST.lock();
        let place = place(account.owner.number()).expect("the account is in the table");
        place.swap(null_mut(), Ordering::AcqRel)
    };
    assert!(!account.is_null(), "an account ends once");
    // SAFETY: the table's reference came from `Arc::into_raw`, and nobody
    // else took it out.
    drop(unsafe { Arc::from_raw(account) });
}

/// Who pays for the pages that a process comes to use.
pub struct Payer {
    /// The number of `account`, or 0.
    number: AtomicU32,
    /// The account stays that of a live group while the lock is held.
    account: IrqSpinLock<Option<Arc<Account>>>,
}

impl Payer {
    pub const fn nobody() -> Payer {
        Payer {
            number: AtomicU32::new(0),
            account: IrqSpinLock::new(None),
        }
    }

    pub fn set(&self, account: Option<Arc<Account>>) {
        let number = account.as_ref().map_or(0, |account| account.owner.number());
        if let Some(account) = &account {
            account.owner.payers.fetch_add(1, Ordering::Relaxed);
        }
        let mut now = self.account.lock();
        self.number.store(number, Ordering::Relaxed);
        let before = core::mem::replace(&mut *now, account);
        drop(now);
        if let Some(before) = before {
            before.owner.payers.fetch_sub(1, Ordering::Relaxed);
        }
    }

    fn account(&self) -> Option<Arc<Account>> {
        if self.number.load(Ordering::Relaxed) == 0 {
            return None;
        }
        self.account.lock().clone()
    }

    /// Charges pages for this CPU to take: `least`, and up to [`BATCH`] if
    /// the limits let it. Returns the number of the account whose limit is in
    /// the way of even the least, unless `must`. A limit that the group is
    /// past then is for `thread`, the caller, to settle.
    fn charge(&self, thread: &Thread, least: u32, must: bool) -> Result<Charged, u32> {
        let guard = self.account.lock();
        let Some(account) = &*guard else {
            return Ok(Charged::Nobody);
        };
        let most = least.max(BATCH);
        let makes = ptr::eq(self, MAKES.load(Ordering::Relaxed));
        if makes && account.room() < LEFT_FREE + u64::from(most) {
            return Err(account.owner.number());
        }
        let pages = match account.try_charge(most.into()) {
            Ok(()) => most,
            Err(_) => {
                match account.try_charge(least.into()) {
                    Ok(()) => {}
                    Err(_) if must => account.charge(least.into()),
                    Err(full) => return Err(full.owner.number()),
                }
                least
            }
        };
        owe_past_limits(thread, account);
        Ok(Charged::Pages(account.owner.number(), pages))
    }

    /// Charges exactly `pages`, from what this CPU charged ahead if it has
    /// them. Returns the number of the account, 0 if nobody pays; `None` if
    /// a limit is in the way.
    fn charge_all(&self, thread: &Thread, pages: u32) -> Option<u32> {
        let number = self.number.load(Ordering::Relaxed);
        if percpu::this().stock.take_all(number, pages) {
            return Some(number);
        }
        let guard = self.account.lock();
        let Some(account) = &*guard else {
            return Some(0);
        };
        account.try_charge(pages.into()).ok()?;
        owe_past_limits(thread, account);
        Some(account.owner.number())
    }
}

/// The payer of the process that makes the programs of the last kernel. That
/// one leaves [`LEFT_FREE`] below each limit, and nobody pays for what does not
/// fit. The pages that a program runs from come from the disk again, for its
/// group to pay for. In a full group without room for one of them the program
/// would have to end.
static MAKES: AtomicPtr<Payer> = AtomicPtr::new(null_mut());
/// 1 MiB, in pages.
const LEFT_FREE: u64 = (1 << 20) / PAGE_SIZE as u64;
/// The bytes that nobody paid for, for [`pay_for`] to take.
static UNPAID: AtomicU64 = AtomicU64::new(0);

/// Has `account` pay for what the calling thread takes from now on, well within
/// its limits, while that makes the programs of the last kernel. Returns how many
/// bytes the one before did not pay for. A thread of the kernel takes all for
/// nobody.
pub(super) fn pay_for(account: Option<Arc<Account>>) -> u64 {
    sched::with_current(|task| {
        let Some(thread) = task.user() else {
            return;
        };
        let payer = thread.process().membership().payer();
        let makes = match account.is_some() {
            true => ptr::from_ref(payer).cast_mut(),
            false => null_mut(),
        };
        MAKES.store(makes, Ordering::Relaxed);
        payer.set(account);
    });
    UNPAID.swap(0, Ordering::Relaxed)
}

/// Leaves it to `thread` to settle what `account` or one above it is past
/// its limits.
fn owe_past_limits(thread: &Thread, account: &Account) {
    let past = |account: &Account| account.pages() > account.max().min(account.high());
    if account.upward().any(past) {
        thread.owe_memory();
    }
}

enum Charged {
    Nobody,
    /// So many pages of that account.
    Pages(u32, u32),
}

/// Runs `f` on the calling thread if a group pays for its memory.
#[inline(always)]
fn with_paying<R>(f: impl FnOnce(&Thread) -> R) -> Option<R> {
    sched::with_current(|task| {
        let pays = |thread: &&Thread| {
            let payer = thread.process().membership().payer();
            payer.number.load(Ordering::Relaxed) != 0
        };
        task.user().filter(pays).map(f)
    })
}

/// What the kernel notes of a page: its kind plus one, and above that the
/// number of the account it is charged to, or 0.
const fn note(number: u32, kind: Kind) -> u32 {
    number << 3 | (kind as u32 + 1)
}

/// The number of the account in a [`note`].
const fn number_in(note: u32) -> u32 {
    note >> 3
}

/// What the page at `frame` holds; `None` for memory of the kernel's own
/// that nobody pays for.
pub fn kind_of(frame: PhysAddr) -> Option<Kind> {
    kind_in(frame::page_info(frame).note())
}

const fn kind_in(note: u32) -> Option<Kind> {
    match note & 7 {
        0 => None,
        1 => Some(Kind::Private),
        2 => Some(Kind::File),
        3 => Some(Kind::Shared),
        4 => Some(Kind::Stack),
        5 => Some(Kind::Table),
        6 => Some(Kind::Buffer),
        _ => Some(Kind::Object),
    }
}

/// The pages in use of each [`Kind`] that programs and files have, whoever
/// they are charged to, as one CPU counts them. [`crate::mm::tally`] counts
/// those of the kernel's own.
pub(crate) struct Pages([AtomicI64; Kind::ALL.len()]);

impl Pages {
    pub(crate) const fn new() -> Pages {
        Pages([const { AtomicI64::new(0) }; Kind::ALL.len()])
    }

    #[inline]
    fn add(&self, kind: Kind, pages: i64) {
        self.0[kind as usize].fetch_add(pages, Ordering::Relaxed);
    }
}

/// How many pages of `kind` are in use on the machine.
pub fn in_use(kind: Kind) -> u64 {
    let counted = percpu::all().map(|cpu| cpu.pages.0[kind as usize].load(Ordering::Relaxed));
    u64::try_from(counted.sum::<i64>()).unwrap_or(0)
}

/// How many pages programs could have before one of them has to end: those
/// that are free and not kept back, those of files but for what programs run
/// of them and what waits for a server that does not answer, and what
/// filesystems can read again.
pub fn available() -> u64 {
    let free = mm::stats().free_bytes / PAGE_SIZE as u64;
    let files = in_use(Kind::File).saturating_sub(caches::stuck_pages() as u64);
    let running = Short::Machine.spared().min(files / 2);
    free.saturating_sub(frame::kept() as u64) + files - running + caches::Known::now().all()
}

/// Notes what the new page at `frame` holds, and charges it to the group of
/// the calling process.
#[inline]
pub fn charge(frame: PhysAddr, kind: Kind) {
    begin(frame, kind);
    with_paying(|thread| pay(thread, frame, kind));
}

/// [`charge`] as `thread`, whoever calls.
#[cfg(feature = "ktest")]
pub(crate) fn charge_to(thread: &Thread, frame: PhysAddr, kind: Kind) {
    begin(frame, kind);
    pay(thread, frame, kind);
}

#[inline]
fn begin(frame: PhysAddr, kind: Kind) {
    frame::page_info(frame).set_note(note(0, kind));
    percpu::this().pages.add(kind, 1);
}

#[inline(never)]
fn pay(thread: &Thread, frame: PhysAddr, kind: Kind) {
    let number = take(thread, kind, 1);
    if number != 0 {
        frame::page_info(frame).set_note(note(number, kind));
    }
}

/// Charges `pages` of `kind` to the group of `thread`, the caller, whatever
/// its limits. Returns the number of the account, 0 if nobody pays.
fn take(thread: &Thread, kind: Kind, pages: u32) -> u32 {
    let payer = thread.process().membership().payer();
    let mut number = payer.number.load(Ordering::Relaxed);
    if number == 0 {
        return 0;
    }
    let cpu = percpu::this();
    if !cpu.stock.take_all(number, pages) {
        let (account, charged) = match payer.charge(thread, pages, true) {
            Ok(Charged::Pages(account, charged)) => (account, charged),
            Ok(Charged::Nobody) => return 0,
            Err(_) => {
                if kind != Kind::Object {
                    UNPAID.fetch_add(u64::from(pages) * PAGE_SIZE as u64, Ordering::Relaxed);
                }
                return 0;
            }
        };
        number = account;
        if charged > pages {
            give_back(cpu.stock.put(account, charged - pages));
        }
    }
    held(number).add(cpu.id, kind, pages.into());
    number
}

/// Gives back what [`take`] charged to account `number`.
fn give(number: u32, kind: Kind, pages: u32) {
    let cpu = percpu::this();
    held(number).remove(cpu.id, kind, pages.into());
    give_back(cpu.stock.put_back(number, pages));
}

/// [`take`] for memory of the kernel's own, as whoever runs on this CPU:
/// nobody pays for what an interrupt does, whoever it interrupts.
fn take_for_kernel(kind: Kind, pages: u32) -> u32 {
    if !percpu::ready() {
        return 0;
    }
    with_payer(|thread| take(thread, kind, pages)).unwrap_or(0)
}

/// Runs `f` on the thread whose group pays for what the kernel allocates on
/// this CPU, if there is one.
#[inline(always)]
fn with_payer<R>(f: impl FnOnce(&Thread) -> R) -> Option<R> {
    let task = percpu::this().current.load(Ordering::Relaxed);
    // SAFETY: the scheduler keeps the running task. There is none yet while
    // the first ones are made.
    let task = unsafe { task.as_ref() }?;
    let thread = task.user().filter(|_| !task.works_for_all())?;
    (!irq::on_stack()).then(|| f(thread))
}

/// Takes the `size` bytes of a small object from what this CPU has `ahead`,
/// whatever the limits. Returns the number of the account that pays, which the
/// object keeps, or 0.
#[inline(always)]
pub fn take_bytes(ahead: &Bytes, size: u32) -> u32 {
    with_payer(|thread| take_bytes_of(thread, ahead, size)).unwrap_or(0)
}

#[inline(always)]
fn take_bytes_of(thread: &Thread, ahead: &Bytes, size: u32) -> u32 {
    let payer = thread.process().membership().payer();
    match payer.number.load(Ordering::Relaxed) {
        0 => 0,
        number if ahead.take(number, size) => number,
        _ => take_of_page(thread, ahead, size),
    }
}

#[inline(never)]
fn take_of_page(thread: &Thread, ahead: &Bytes, size: u32) -> u32 {
    let number = take(thread, Kind::Object, 1);
    if number == 0 {
        UNPAID.fetch_add(size.into(), Ordering::Relaxed);
    } else if let Some((other, bytes)) = ahead.take_of_page(number, size) {
        loosen(other, bytes);
    }
    number
}

/// Gives back the `size` bytes of an object that account `number` paid for,
/// to what this CPU has `ahead` if the caller may change that.
#[inline(always)]
pub fn give_bytes(ahead: Option<&Bytes>, number: u32, size: u32) {
    match ahead.and_then(|ahead| ahead.put(number, size)) {
        Some(0) => {}
        Some(pages) => give(number, Kind::Object, pages),
        None => loosen(number, size),
    }
}

/// [`take_bytes`] as `thread`, whoever calls.
#[cfg(feature = "ktest")]
pub(crate) fn take_object_of(thread: &Thread, size: u32) -> u32 {
    mm::with_bytes(|ahead| take_bytes_of(thread, ahead, size)).unwrap_or(0)
}

/// Gives back what [`take_object_of`] took.
#[cfg(feature = "ktest")]
pub(crate) fn give_object(number: u32, size: u32) {
    if number != 0 && mm::with_bytes(|ahead| give_bytes(Some(ahead), number, size)).is_none() {
        give_bytes(None, number, size);
    }
}

/// Gives back `bytes` of account `number` that no CPU keeps. Whole pages do
/// not stay with this CPU either, as the group may be gone.
#[inline(never)]
pub fn loosen(number: u32, bytes: u32) {
    let account = held(number);
    let pages = account.owner.loose.add(bytes);
    if pages > 0 {
        account.remove(percpu::this().id, Kind::Object, pages.into());
        give_back(Some((number, pages)));
    }
}

/// While it is there, nobody pays for what the kernel allocates for the
/// calling thread. For what works for everyone and that a group could not give
/// back, such as what a filesystem on a disk keeps besides the contents of
/// files. It stays with the thread.
pub struct ForAll(PhantomData<*const ()>);

impl ForAll {
    pub fn begin() -> ForAll {
        sched::with_current(|task| task.work_for_all(true));
        ForAll(PhantomData)
    }
}

impl Drop for ForAll {
    fn drop(&mut self) {
        sched::with_current(|task| task.work_for_all(false));
    }
}

/// Charges the block at `first`, `pages` pages of the kernel's own memory,
/// to the group of the calling process until it is free.
pub fn charge_block(first: PhysAddr, kind: Kind, pages: u32) {
    let number = take_for_kernel(kind, pages);
    if number != 0 {
        frame::page_info(first).set_note(note(number, kind));
    }
}

/// Takes back what [`charge_block`] noted at `first`, for `pages` pages that
/// are not a block of the frame allocator, or are about to lose the note.
pub fn uncharge_block(first: PhysAddr, pages: u32) {
    let info = frame::page_info(first);
    if info.note() != 0 {
        uncharge(info.note(), pages);
        info.set_note(0);
    }
}

/// Pages of the kernel's own memory that are charged to the group of the
/// process that had them made, for as long as this is there.
#[derive(Default)]
pub struct Charge {
    /// The account, or 0.
    number: u32,
    pages: u32,
    kind: Option<Kind>,
}

impl Charge {
    pub fn new(kind: Kind, pages: usize) -> Charge {
        let pages = pages as u32;
        Charge {
            number: take_for_kernel(kind, pages),
            pages,
            kind: Some(kind),
        }
    }

    /// Takes over what [`charge_block`] noted of the single page at `frame`.
    /// It comes back with the rest.
    pub fn take_over(&mut self, frame: PhysAddr) {
        let info = frame::page_info(frame);
        let (number, kind) = (number_in(info.note()), kind_in(info.note()));
        info.set_note(0);
        if number == 0 {
            return;
        }
        if (self.number, self.kind) != (number, kind) {
            *self = Charge {
                number,
                pages: 0,
                kind,
            };
        }
        self.pages += 1;
    }
}

impl Drop for Charge {
    fn drop(&mut self) {
        if let (Some(kind), 1..) = (self.kind, self.number) {
            give(self.number, kind, self.pages);
        }
    }
}

/// [`charge`] for `pages` new pages in a row from `first`, or for none of
/// them and `false` if a limit of the group is in the way.
pub fn charge_row(first: PhysAddr, pages: u32, kind: Kind) -> bool {
    let charge = |thread: &Thread| {
        let payer = thread.process().membership().payer();
        payer.charge_all(thread, pages)
    };
    let Some(number) = with_paying(charge).unwrap_or(Some(0)) else {
        return false;
    };
    for pfn in first.pfn()..first.pfn() + pages as usize {
        frame::page_info(PhysAddr::from_pfn(pfn)).set_note(note(number, kind));
    }
    let cpu = percpu::this();
    cpu.pages.add(kind, pages.into());
    if number != 0 {
        held(number).add(cpu.id, kind, pages.into());
    }
    true
}

/// Takes back what [`charge`] or [`charge_block`] noted of `pages` pages,
/// which are free.
pub fn uncharge(note: u32, pages: u32) {
    let number = number_in(note);
    let kind = kind_in(note).expect("a noted page is of some kind");
    if matches!(kind, Kind::Private | Kind::File | Kind::Shared) {
        percpu::this().pages.add(kind, -i64::from(pages));
    }
    if number != 0 {
        give(number, kind, pages);
    }
}

/// Charges a page of swap to whom the page of a program at `frame` is
/// charged to, as it goes there. Returns the number of the account, 0 for
/// nobody, by which [`uncharge_swap`] and [`charge_back`] know it; `None`
/// if `memory.swap.max` of it or above it is in the way.
pub fn charge_swap(frame: PhysAddr) -> Option<u32> {
    match number_in(frame::page_info(frame).note()) {
        0 => Some(0),
        number => {
            let account = held(number);
            match account.try_charge_swap() {
                Ok(()) => Some(number),
                Err(_) => {
                    account.count_swap(SwapEvent::Fail);
                    None
                }
            }
        }
    }
}

/// Gives back the page of swap that [`charge_swap`] charged to `number`.
pub fn uncharge_swap(number: u32) {
    if number != 0 {
        held(number).uncharge_swap(forget);
    }
}

/// Notes that the new page at `frame` holds again what was in swap, and
/// charges it to account `number` as that was, whatever the limits: the
/// page of swap keeps the account until the caller gives it back.
pub fn charge_back(frame: PhysAddr, number: u32) {
    begin(frame, Kind::Private);
    if number != 0 {
        let account = held(number);
        account.charge(1);
        account.add(percpu::this().id, Kind::Private, 1);
        frame::page_info(frame).set_note(note(number, Kind::Private));
    }
}

/// [`charge`] to `account`, which has charged the page already, or to nobody.
pub(super) fn charge_ahead(account: Option<&Account>, frame: PhysAddr, kind: Kind) {
    begin(frame, kind);
    if let Some(account) = account {
        account.add(percpu::this().id, kind, 1);
        frame::page_info(frame).set_note(note(account.owner.number(), kind));
    }
}

/// Has `account` pay for `pages` that are still to come, whatever its limits.
pub(super) fn expect(account: &Account, pages: u64) {
    account.charge(pages);
}

/// Gives back `pages` that did not come.
pub(super) fn expect_no_more(account: &Account, pages: u64) {
    account.uncharge(pages, forget);
}

/// The group that pays for the pages of account `number`, which has one: the
/// nearest that is there still and is counted, or 0.
pub fn group_of(number: u32) -> Id {
    let pays = |account: &&Account| {
        let dir = with_tree(|tree| tree.find(account.owner.group));
        let own = dir.and_then(|dir| dir.memory());
        own.is_some_and(|own| ptr::eq(&*own, *account))
    };
    let mut upward = held(number).upward();
    upward.find(pays).map_or(0, |account| account.owner.group)
}

/// What the pages of `group` itself are charged to, as [`group_of`] gave it.
pub fn account_of(group: Id) -> Option<Arc<Account>> {
    with_tree(|tree| tree.find(group))?.memory()
}

/// Whether the account of the page at `frame` is `account` or below it,
/// for a page that is charged by number `number`.
pub fn is_number_within(number: u32, account: &Account) -> bool {
    number != 0 && held(number).is_within(account)
}

/// The number of the account that the page at `frame` is charged to.
pub fn number_of(frame: PhysAddr) -> u32 {
    number_in(frame::page_info(frame).note())
}

/// Has what is written of the pages of `account` count for `group`, or for none
/// if that is 0. It is called with the hierarchy, while the account's group is
/// there.
pub(super) fn count_io_for(account: &Account, group: Id) {
    account.owner.io_group.store(group, Ordering::Relaxed);
}

/// The group that writing the page at `frame`, which the caller holds, counts
/// for, or 0.
pub fn io_group_of(frame: PhysAddr) -> Id {
    let number = number_of(frame);
    if number == 0 {
        return 0;
    }
    let groups = held(number).upward();
    let mut groups = groups.map(|account| account.owner.io_group.load(Ordering::Relaxed));
    groups.find(|&group| group != ABOVE).unwrap_or(0)
}

/// The accounts that the pages of one file were ever charged to, in short:
/// none, one, or any.
#[derive(Default)]
pub struct Payers(AtomicU32);

/// [`Payers`] of more than one account.
const MANY: u32 = u32::MAX;

impl Payers {
    /// Charges the new page at `frame` as one of the file.
    pub fn charge(&self, frame: PhysAddr) {
        charge(frame, Kind::File);
        let number = number_in(frame::page_info(frame).note());
        let known = self.0.load(Ordering::Relaxed);
        if number == 0 || known == number || known == MANY {
            return;
        }
        let first = self
            .0
            .compare_exchange(0, number, Ordering::Relaxed, Ordering::Relaxed);
        if first.is_err_and(|known| known != number) {
            self.0.store(MANY, Ordering::Relaxed);
        }
    }

    /// Whether a page may be charged to `account` or below it.
    pub fn has(&self, account: &Account) -> bool {
        match self.0.load(Ordering::Relaxed) {
            0 => false,
            MANY => true,
            number => find(number).is_some_and(|found| found.is_within(account)),
        }
    }
}

/// Gives pages that a stock has no room for back to their account.
fn give_back(spilled: Option<(u32, u32)>) {
    if let Some((number, pages)) = spilled {
        let account = find(number).expect("an account with pages is in the table");
        account.uncharge(pages.into(), forget);
    }
}

/// The accounts with something in `memory.min` or `memory.low`.
static CLAIMS: AtomicUsize = AtomicUsize::new(0);

/// Gives `account` the limits of its group.
pub fn configure(account: &Account, settings: Settings) {
    account.configure(settings);
    note_claims(account, settings.min | settings.low != 0);
}

/// Notes in [`CLAIMS`] whether `account` has something in `memory.min` or
/// `memory.low`. Called with the lock of the groups.
fn note_claims(account: &Account, claims: bool) {
    if account.owner.claims.swap(claims, Ordering::Relaxed) != claims {
        match claims {
            true => CLAIMS.fetch_add(1, Ordering::Relaxed),
            false => CLAIMS.fetch_sub(1, Ordering::Relaxed),
        };
    }
}

/// Which pages one pass over them takes back: those of a group and of the
/// ones below it, or of all, but for what `memory.min` and `memory.low`
/// protect.
pub struct Choice<'a> {
    account: Option<&'a Account>,
    /// `None` where no group protects anything.
    protection: Option<Protection<'a, Owner>>,
    /// Who takes the pages. `None` if that does not count as reclaim.
    by: Option<Reclaimer>,
    /// What it did with them, by their notes.
    looks: Batch<Payee>,
    /// See [`Choice::found_used`].
    found_used: Cell<bool>,
}

/// Where [`Choice::count`] adds what became of some pages of one kind.
struct Payee {
    /// `None` if nobody pays for them.
    account: Option<Arc<Account>>,
    all: &'static Reclaims,
}

impl Payee {
    /// For a page with `note`, which the caller keeps from becoming free.
    fn of(note: u32) -> Payee {
        let number = number_in(note);
        Payee {
            account: (number != 0).then(|| kept(number)),
            all: match kind_in(note) {
                Some(Kind::Private) => &RECLAIMED_PRIVATE,
                _ => &RECLAIMED_FILES,
            },
        }
    }

    fn add(&self, by: Reclaimer, looks: Looks) {
        self.all.add(by, looks);
        if let Some(account) = &self.account {
            account.reclaimed(percpu::this().id, by, looks);
        }
    }
}

/// What reclaim did on the whole machine with pages of programs and with those
/// of files.
static RECLAIMED_PRIVATE: Reclaims = Reclaims::new();
static RECLAIMED_FILES: Reclaims = Reclaims::new();

/// What reclaim did since boot with pages of programs, and with those of files.
pub fn reclaimed() -> [Reclaimed; 2] {
    [&RECLAIMED_PRIVATE, &RECLAIMED_FILES].map(|all| Reclaims::sum([all].into_iter()))
}

impl<'a> Choice<'a> {
    /// For a shortage of `account`, or of the machine, that `by` ends.
    /// Allocates nothing and waits for nothing.
    pub fn new(account: Option<&'a Account>, by: Reclaimer) -> Choice<'a> {
        let protects = CLAIMS.load(Ordering::Relaxed) != 0;
        Choice {
            account,
            protection: protects.then(|| Protection::new(account, super::files::is_recursive())),
            by: Some(by),
            looks: Batch::new(),
            found_used: Cell::new(false),
        }
    }

    /// Every page there is, as for a filesystem that is unmounted.
    pub const fn all() -> Choice<'static> {
        Choice {
            account: None,
            protection: None,
            by: None,
            looks: Batch::new(),
            found_used: Cell::new(false),
        }
    }

    /// The same for a look that comes before the one that takes the pages,
    /// so that they count once.
    pub fn ahead(&self) -> Choice<'a> {
        Choice {
            account: self.account,
            protection: self.protection.as_ref().map(Protection::again),
            by: None,
            looks: Batch::new(),
            found_used: Cell::new(false),
        }
    }

    pub fn account(&self) -> Option<&'a Account> {
        self.account
    }

    /// Whether the page at `frame` may go. The caller keeps it from becoming
    /// free.
    #[inline]
    pub fn has(&self, frame: PhysAddr) -> bool {
        self.account
            .is_none_or(|account| is_charged_to(frame, account))
            && self.protection.as_ref().is_none_or(|protection| {
                payer_of(frame)
                    .is_none_or(|account| protection.may_take(account.owner.group, account))
            })
    }

    /// Counts that the page at `frame`, which [`Choice::has`], goes.
    #[inline]
    pub fn take(&self, frame: PhysAddr) {
        if let Some(protection) = &self.protection {
            if let Some(account) = payer_of(frame) {
                protection.take(account.owner.group, account);
            }
        }
    }

    /// Whether the page at `frame` may go, which then counts as one that
    /// does.
    pub fn takes(&self, frame: PhysAddr) -> bool {
        let has = self.has(frame);
        if has {
            self.take(frame);
        }
        has
    }

    /// Counts what became of the page at `frame`, which [`Choice::has`], for
    /// whoever pays for it. The caller keeps it from becoming free.
    #[inline]
    pub fn count(&self, frame: PhysAddr, looks: Looks) {
        if let Some(by) = self.by {
            let note = frame::page_info(frame).note();
            let add = |payee: &Payee, looks| payee.add(by, looks);
            self.looks.count(note, looks, || Payee::of(note), add);
        }
    }

    /// Notes that a look took the mark of use from something, which can go the
    /// next time.
    pub fn note_used(&self) {
        self.found_used.set(true);
    }

    /// Whether a look did so since the last call. Without that another look
    /// finds no more than the last.
    pub fn found_used(&self) -> bool {
        self.found_used.take()
    }

    /// Goes on to what `memory.low` protects, once nothing else is left.
    /// `false` if that would find nothing more.
    pub fn deepen(&self) -> bool {
        self.protection.as_ref().is_some_and(Protection::deepen)
    }

    /// Whether [`Choice::deepen`] would find something more.
    pub fn may_deepen(&self) -> bool {
        self.protection.as_ref().is_some_and(Protection::may_deepen)
    }

    /// Ends the pass, and counts whose `memory.low` did not hold. Called
    /// without the lock of the groups.
    fn tell(self) {
        drop(self);
        tell_breaches();
    }
}

impl Drop for Choice<'_> {
    /// Adds what [`Choice::count`] still has, and notes whose `memory.low`
    /// did not hold. The lock of the groups may be held here, so that
    /// [`tell_breaches`] counts it.
    fn drop(&mut self) {
        if let Some(by) = self.by {
            self.looks.flush(|payee, looks| payee.add(by, looks));
        }
        for group in self.protection.iter().flat_map(Protection::breached) {
            for place in &BREACHES {
                let noted = place.compare_exchange(0, group, Ordering::Relaxed, Ordering::Relaxed);
                if noted.is_ok() || noted == Err(group) {
                    break;
                }
            }
        }
    }
}

/// The groups that gave up what `memory.low` protects, and were not told.
static BREACHES: [AtomicU64; 16] = [const { AtomicU64::new(0) }; 16];

/// Counts in `memory.events` whose `memory.low` did not hold. Called with
/// nothing held.
fn tell_breaches() {
    for place in &BREACHES {
        if place.load(Ordering::Relaxed) != 0 {
            let group = place.swap(0, Ordering::Relaxed);
            if group != 0 {
                count_in(group, Event::Low);
            }
        }
    }
}

/// Runs `take`, which returns how many pages went, for a shortage of
/// `account` or of the machine that `by` ends, and once more without regard
/// to `memory.low` if there was nothing else.
pub fn in_depth(
    account: Option<&Account>,
    by: Reclaimer,
    mut take: impl FnMut(&Choice) -> u64,
) -> u64 {
    let choice = Choice::new(account, by);
    let taken = loop {
        let taken = take(&choice);
        if taken > 0 || !choice.deepen() {
            break taken;
        }
    };
    choice.tell();
    taken
}

/// Runs `take`, which returns how many pages went, for the machine ahead of a
/// shortage, and leaves what `memory.low` protects.
pub fn above_low(take: impl FnOnce(&Choice) -> u64) -> u64 {
    let choice = Choice::new(None, Reclaimer::Background);
    take(&choice)
}

/// The account that pays for the page at `frame`, for as long as that is not
/// free.
fn payer_of<'a>(frame: PhysAddr) -> Option<&'a Account> {
    match number_in(frame::page_info(frame).note()) {
        0 => None,
        number => Some(held(number)),
    }
}

/// Whether the page at `frame` is charged to `account` or below it. The
/// caller keeps the page from becoming free.
pub fn is_charged_to(frame: PhysAddr, account: &Account) -> bool {
    match number_in(frame::page_info(frame).note()) {
        0 => false,
        number => held(number).is_within(account),
    }
}

/// Gives what CPUs charged ahead to `account` and below it back.
fn empty_stocks(account: &Account) {
    let within = |number| find(number).is_some_and(|found| found.is_within(account));
    for cpu in percpu::all() {
        give_back(cpu.stock.empty(within));
    }
}

/// The pages that are in use of `account` and below it.
pub fn used(account: &Account) -> u64 {
    let stocked = percpu::all().map(|cpu| match cpu.stock.get() {
        (_, 0) => 0,
        (number, pages) => match find(number) {
            Some(found) if found.is_within(account) => u64::from(pages),
            _ => 0,
        },
    });
    account.pages().saturating_sub(stocked.sum())
}

/// Resolves a page fault of the calling process with `resolve` and counts it.
/// A page it gets fits its group's limits: what is in the way goes first. If
/// nothing is left that could go, only a fault that takes no new page is
/// resolved. Where the thread has to wait for one, or has something else to
/// do first, such as to end for that limit, the fault is left as it is and
/// comes again. Called from user mode with nothing held.
#[inline]
pub fn within_limits(resolve: impl FnOnce() -> Result<(), Fault>) -> Result<(), Fault> {
    match with_paying(before_fault).unwrap_or(Ahead::Room) {
        Ahead::Room => resolve(),
        Ahead::NoRoom => without_room(resolve),
        Ahead::Other => Ok(()),
    }
}

/// What a thread finds before its fault.
enum Ahead {
    /// There is room for a page.
    Room,
    /// There is none, and nothing that could go.
    NoRoom,
    /// The thread has something else to do.
    Other,
}

#[cold]
fn without_room(resolve: impl FnOnce() -> Result<(), Fault>) -> Result<(), Fault> {
    let set = |lacks| sched::with_current(|task| task.user().map(|me| me.set_lacks_room(lacks)));
    set(true);
    let resolved = resolve();
    set(false);
    match resolved {
        // Like a machine without memory: the thread tries until something is
        // free.
        Err(Fault::OutOfMemory) => {
            sched::with_current(|task| task.user().map(|me| rest(me, LATER)));
            Ok(())
        }
        resolved => resolved,
    }
}

/// Whether the calling process may have a new page: always, unless it is in
/// [`without_room`] and nobody made some since.
#[inline]
pub fn may_grow() -> bool {
    sched::with_current(|task| match task.user() {
        Some(thread) if thread.lacks_room() => has_room(thread),
        _ => true,
    })
}

/// Whether a page more fits the limits of the group of `thread`, the caller.
#[cold]
fn has_room(thread: &Thread) -> bool {
    match thread
        .process()
        .membership()
        .payer()
        .charge(thread, 1, false)
    {
        Ok(Charged::Pages(number, pages)) => {
            give_back(percpu::this().stock.put(number, pages));
            true
        }
        Ok(Charged::Nobody) => true,
        Err(_) => false,
    }
}

#[inline(never)]
fn before_fault(thread: &Thread) -> Ahead {
    let payer = thread.process().membership().payer();
    let mut servers = None;
    loop {
        let number = payer.number.load(Ordering::Relaxed);
        if number == 0 {
            return Ahead::Room;
        }
        let cpu = percpu::this();
        if cpu.stock.take(number) {
            held(number).faulted(cpu.id);
            give_back(cpu.stock.put_back(number, 1));
            return Ahead::Room;
        }
        let full = match payer.charge(thread, 1, false) {
            Ok(Charged::Pages(number, pages)) => {
                give_back(cpu.stock.put(number, pages));
                continue;
            }
            Ok(Charged::Nobody) => return Ahead::Room,
            Err(full) => full,
        };
        // Others may take what it makes room for each time, and it needs no
        // page to end.
        if signal::ends(thread) {
            return Ahead::Other;
        }
        let Some(full) = find(full) else {
            continue;
        };
        match make_room(Short::Group(&full), 1, false, &mut servers) {
            Room::Made => {}
            Room::Soon if rest(thread, SOON) => {}
            Room::Soon => return Ahead::Other,
            Room::Never => {
                held(number).faulted(cpu.id);
                return Ahead::NoRoom;
            }
        }
    }
}

/// Counts a page fault of the calling process that read from a disk.
pub fn fault_read() {
    sched::with_current(|task| {
        let payer = task.user().map(|user| user.process().membership().payer());
        if let Some(account) = payer.and_then(Payer::account) {
            account.read(percpu::this().id);
        }
    });
}

const SOON: Duration = Duration::from_millis(1);
const LATER: Duration = Duration::from_millis(10);

/// Blocks `thread`, which is the caller, for `time`; `false` once it ends.
fn rest(thread: &Thread, time: Duration) -> bool {
    !sched::sleep_until_woken(Some(time::now() + time), || signal::ends(thread))
}

/// Has the calling thread, which took some of the machine's last pages,
/// settle that before it is in user mode again. Called wherever the kernel
/// needs memory.
#[cold]
pub fn owe() {
    if !percpu::ready() {
        return;
    }
    let task = percpu::this().current.load(Ordering::Acquire);
    // SAFETY: the scheduler keeps the running task.
    if let Some(thread) = unsafe { task.as_ref() }.and_then(Task::user) {
        thread.owe_memory();
    }
}

/// Settles what the calling thread took past the limits of its group, or of
/// the machine's last pages, with nothing held: on its way to user mode, or
/// in between two steps of a long system call. `ENOMEM` if nothing is left
/// that could go, and `EINTR` if the thread ends first.
#[inline]
pub fn settle(holds: Holds) -> Result<(), Errno> {
    sched::with_current(|task| match task.user() {
        Some(thread) if thread.take_owed_memory() => settle_for(thread, holds),
        _ => Ok(()),
    })
}

/// [`settle`] before a sleep that lasts for as long as a program likes: it may
/// be in user mode again only after many others took as much. The caller holds
/// nothing, and either nobody is to wake it yet or it looks again afterwards
/// at what it waits for. What cannot be settled is left.
#[inline]
pub fn settle_before_sleep() {
    let _ = settle(Holds::Nothing);
}

#[cold]
fn settle_for(thread: &Thread, holds: Holds) -> Result<(), Errno> {
    tell_breaches();
    relieve(thread, Short::Machine, holds)?;
    let Some(account) = thread.process().membership().payer().account() else {
        return Ok(());
    };
    for above in account.upward() {
        relieve(thread, Short::Group(above), holds)?;
    }
    slow_down(thread, &account);
    Ok(())
}

/// What [`wait_for_some`] came to.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Waited {
    /// The machine has memory that a program may have.
    Enough,
    /// The thread is to end or stop, and did not wait for that.
    Ends,
    /// Nothing is left that could go.
    Never,
}

/// Waits until the machine has memory again that a program may have.
pub fn wait_for_some(holds: Holds) -> Waited {
    sched::with_current(|task| {
        let relieved = task.user().map(|me| relieve(me, Short::Machine, holds));
        match relieved {
            Some(Ok(())) => Waited::Enough,
            Some(Err(Errno::EINTR)) => Waited::Ends,
            Some(Err(_)) | None => Waited::Never,
        }
    })
}

/// Has a call wait, before it takes `bytes` for as much as its program asked
/// for, until the machine has memory again that a program may have. Threads
/// that do so at once would otherwise take its last pages between them, as
/// each settles only after it took its own. The caller holds nothing. `ENOMEM`
/// if nothing is left that could go, and `EINTR` if the thread is to end or
/// stop first, for a call that has done nothing yet and starts again.
#[inline]
pub fn wait_for_room(bytes: usize) -> Result<(), Errno> {
    if bytes <= PAGE_SIZE || !sched::may_wait() {
        return Ok(());
    }
    match wait_for_some(Holds::Nothing) {
        Waited::Enough => Ok(()),
        Waited::Ends => Err(signal::interrupted(Restart::Always)),
        Waited::Never => Err(Errno::ENOMEM),
    }
}

/// What `get` returns, for a call that holds nothing. If that is nothing, for
/// want of memory that it may have, the call waits for the machine to have some
/// again and tries once more. `ENOMEM` and `EINTR` as for [`wait_for_room`].
#[inline]
pub fn with_room<T>(mut get: impl FnMut() -> Option<T>) -> Result<T, Errno> {
    get().map_or_else(|| after_waiting(get), Ok)
}

#[cold]
fn after_waiting<T>(mut get: impl FnMut() -> Option<T>) -> Result<T, Errno> {
    if !sched::may_wait() {
        return Err(Errno::ENOMEM);
    }
    match wait_for_some(Holds::Nothing) {
        Waited::Enough => get().ok_or(Errno::ENOMEM),
        Waited::Ends => Err(signal::interrupted(Restart::Always)),
        Waited::Never => Err(Errno::ENOMEM),
    }
}

/// Waits a little for the machine to have memory again, in a thread that may
/// hold something that a process needs to end: not past `until`, which the
/// first wait sets to [`PATIENCE`] from then. `false` if that is over. A
/// thread of the kernel waits as well: what could go may just have been in
/// the hands of another.
pub fn wait_a_little(until: &mut Option<Instant>) -> bool {
    let now = time::now();
    now < *until.get_or_insert(now + PATIENCE)
        && sched::with_current(|task| match task.user() {
            Some(thread) => rest(thread, SOON),
            None => {
                sched::sleep(SOON);
                true
            }
        })
}

/// How long such a thread goes on waiting.
const PATIENCE: Duration = Duration::from_secs(1);

/// What `get` returns once there is the memory it takes, or `ENOMEM` if that
/// takes too long or the calling process is to end instead. For a thread that
/// may hold something that a process needs to end.
pub fn patiently<T>(mut get: impl FnMut() -> Result<T, Errno>) -> Result<T, Errno> {
    let mut until = None;
    loop {
        match get() {
            Err(Errno::ENOMEM) if settle_later() && wait_a_little(&mut until) => {}
            got => return got,
        }
    }
}

/// Whether a thread may hold a lock, or anything else that others wait for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Holds {
    /// It holds nothing.
    Nothing,
    /// It may hold something.
    Something,
}

/// How many threads make room for the machine at a time. More find the same
/// pages, and wait for each other's locks.
const MOST_TURNS: usize = 1;

/// The turns that are taken, and who waits for one.
struct Turns {
    taken: AtomicUsize,
    waiting: WaitQueue,
}

static TURNS: Turns = Turns {
    taken: AtomicUsize::new(0),
    waiting: WaitQueue::new(),
};

/// A turn at making room for the machine, which comes before every lock.
struct Turn;

impl Turn {
    /// Waits for a turn; `None` once the machine has enough memory without
    /// one, or `thread`, the caller, ends. The caller holds nothing, as the
    /// one whose turn it is may need any lock of an address space or a file.
    fn wait(thread: &Thread) -> Option<Turn> {
        TURNS.waiting.wait_until(|| {
            if signal::ends(thread) || Short::Machine.excess(0) == 0 {
                return Some(None);
            }
            let more = |taken: usize| (taken < MOST_TURNS).then_some(taken + 1);
            let taken = TURNS
                .taken
                .try_update(Ordering::Acquire, Ordering::Relaxed, more);
            taken.is_ok().then(|| Some(Turn))
        })
    }

    /// Gives the turn back, and has those that waited for one run first. A
    /// program that never rests would otherwise take what it freed before they
    /// have a CPU.
    fn give_back(self) {
        let others_wait = TURNS.waiting.any_queued();
        drop(self);
        if others_wait {
            sched::yield_now();
        }
    }
}

impl Drop for Turn {
    /// Wakes all that wait, as most of them find enough memory.
    fn drop(&mut self) {
        TURNS.taken.fetch_sub(1, Ordering::Release);
        TURNS.waiting.wake_all();
    }
}

/// Has the caller take a turn, do `work` and give the turn back.
#[cfg(feature = "ktest")]
pub(crate) fn with_turn(work: impl FnOnce()) {
    TURNS.taken.fetch_add(1, Ordering::Acquire);
    let turn = Turn;
    work();
    turn.give_back();
}

/// Has the caller wait among those that want a turn, until `is_over`.
#[cfg(feature = "ktest")]
pub(crate) fn wait_for_turn(is_over: impl Fn() -> bool) {
    TURNS.waiting.wait_until(|| is_over().then_some(()));
}

/// Whether somebody waits for a turn.
#[cfg(feature = "ktest")]
pub(crate) fn turn_is_awaited() -> bool {
    TURNS.waiting.any_queued()
}

/// Has memory of `short` go until it has enough, or `thread`, the caller,
/// ends, which is `EINTR`. `ENOMEM` if nothing is left that could go. For
/// the machine, a caller that holds nothing waits for its turn.
fn relieve(thread: &Thread, short: Short, holds: Holds) -> Result<(), Errno> {
    let takes_turns = holds == Holds::Nothing && matches!(short, Short::Machine);
    let mut turn = None;
    let mut servers = None;
    let mut is_waiting = false;
    let relieved = loop {
        if short.excess(0) == 0 {
            break Ok(());
        }
        if signal::ends(thread) {
            break Err(Errno::EINTR);
        }
        if takes_turns && turn.is_none() {
            turn = sched::memory_stall(|| Turn::wait(thread));
            continue;
        }
        let room = make_room(short, 0, false, &mut servers);
        is_waiting = !matches!(room, Room::Made);
        match room {
            Room::Made => {}
            Room::Never => break Err(Errno::ENOMEM),
            Room::Soon if rest(thread, SOON) => {}
            Room::Soon => break Err(Errno::EINTR),
        }
    };
    // Others may have given back what it waited for.
    if is_waiting && short.is_for_need() {
        let mut need = NEED.lock();
        match relieved {
            Ok(()) => {
                let now = time::now().as_nanos();
                need.asked(now, now, true);
            }
            Err(_) => need.gave_up(),
        }
    }
    if let (Ok(()), Some(turn)) = (relieved, turn) {
        turn.give_back();
    }
    relieved
}

/// Has the calling thread, which may hold something that a process of its
/// group needs to end, go on past a limit without a wait. `false` if it is
/// to end for that limit, and needs no more memory.
pub fn settle_later() -> bool {
    sched::with_current(|task| {
        let Some(thread) = task.user().filter(|thread| thread.owes_memory()) else {
            return true;
        };
        let account = thread.process().membership().payer().account();
        let groups = account.iter().flat_map(|account| account.upward());
        let full = [Short::Machine]
            .into_iter()
            .chain(groups.map(Short::Group))
            .find(|short| short.excess(0) > 0);
        if let Some(full) = full {
            make_room(full, 0, true, &mut None);
        }
        full.is_none() || !signal::is_ending(thread.process())
    })
}

/// Has the calling thread, which may hold something that a process needs to
/// end, make room for what it took of the machine's last pages or past the
/// limits of its groups, before it sleeps for as long as some program likes.
/// It waits for no more than [`PATIENCE`] in all, as the one that is to end
/// may wait for what it holds. `ENOMEM` if there is too little memory after
/// that, or nothing is left that could go, and `EINTR` if nobody needs the
/// thread any more. A thread of the kernel has nothing to settle.
#[inline]
pub fn settle_holding() -> Result<(), Errno> {
    sched::with_current(|task| match task.user() {
        Some(thread) if thread.owes_memory() => settle_in_time(thread),
        _ => Ok(()),
    })
}

/// The thread still counts as one that owes afterwards: on its way to user
/// mode it is slowed down for what its groups have past `memory.high`.
#[cold]
fn settle_in_time(thread: &Thread) -> Result<(), Errno> {
    let until = time::now() + PATIENCE;
    let account = thread.process().membership().payer().account();
    let groups = account.iter().flat_map(|account| account.upward());
    let mut all = [Short::Machine].into_iter().chain(groups.map(Short::Group));
    all.try_for_each(|short| {
        while short.excess(0) > 0 {
            if signal::gives_up(thread) {
                return Err(Errno::EINTR);
            }
            if time::now() >= until {
                return Err(Errno::ENOMEM);
            }
            match make_room(short, 0, true, &mut None) {
                Room::Made => {}
                Room::Never => return Err(Errno::ENOMEM),
                Room::Soon => {
                    let soon = time::now() + SOON;
                    sched::sleep_until_woken(Some(soon), || signal::gives_up(thread));
                }
            }
        }
        Ok(())
    })
}

/// How many pages the calling process may use, by the least limit of its group
/// and those above it. `None` without a limit.
pub fn least_limit() -> Option<u64> {
    let limit = with_paying(|thread| {
        let account = thread.process().membership().payer().account()?;
        account.upward().map(|above| above.max()).min()
    });
    limit.flatten().filter(|&limit| limit != u64::MAX)
}

/// `ENOMEM` if the calling process may not use more memory, because its
/// group is past its limit and has nothing that could go.
#[inline]
pub fn check() -> Result<(), Errno> {
    with_paying(check_for).unwrap_or(Ok(()))
}

#[inline(never)]
fn check_for(thread: &Thread) -> Result<(), Errno> {
    let Some(account) = thread.process().membership().payer().account() else {
        return Ok(());
    };
    let mut above = account.upward();
    above.try_for_each(|above| relieve(thread, Short::Group(above), Holds::Something))
}

/// What has too little memory.
#[derive(Clone, Copy)]
enum Short<'a> {
    Group(&'a Account),
    Machine,
}

impl<'a> Short<'a> {
    /// How many pages it has too many in use, if it is to take `pages` more.
    fn excess(self, pages: u64) -> u64 {
        match self {
            Short::Group(account) => (account.pages() + pages).saturating_sub(account.max()),
            Short::Machine => frame::shortage() as u64,
        }
    }

    /// Gives what CPUs charged ahead to it back.
    fn empty_stocks(self) {
        if let Short::Group(account) = self {
            empty_stocks(account);
        }
    }

    /// Its pages of files.
    fn files(self) -> u64 {
        match self {
            Short::Group(account) => account.tally().files,
            Short::Machine => in_use(Kind::File),
        }
    }

    /// How many of them are what the processes run, and go back to at once:
    /// with fewer it is out of memory, not slow.
    fn spared(self) -> u64 {
        match self {
            Short::Group(account) => (account.max() / 8).min(RUNNING),
            Short::Machine => (all_pages() / 64).min(RUNNING_ALL),
        }
    }

    fn group(self) -> Id {
        match self {
            Short::Group(account) => account.owner.group,
            Short::Machine => cgroup::ROOT,
        }
    }

    fn account(self) -> Option<&'a Account> {
        match self {
            Short::Group(account) => Some(account),
            Short::Machine => None,
        }
    }

    /// Whether [`NEED`] tells when it is out of memory.
    fn is_for_need(self) -> bool {
        matches!(self, Short::Machine) && swap::stats().total > 0
    }

    fn count(self, event: Event) {
        if let Short::Group(account) = self {
            count(account, event);
        }
    }
}

/// What [`make_room`] came to.
enum Room {
    Made,
    /// A process is ending.
    Soon,
    /// Nothing is left that could go.
    Never,
}

/// Makes room for `pages` more in `short`, which has too little memory:
/// takes back what it has cached, or else ends a process. `busy` says that
/// the caller may hold something that others wait for, and `servers` is what
/// [`may_come_back`] keeps for it from one call to the next. The caller is
/// stalled on memory meanwhile.
fn make_room(short: Short, pages: u64, busy: bool, servers: &mut Option<Instant>) -> Room {
    sched::memory_stall(|| {
        let began = time::now().as_nanos();
        let room = room_for(short, pages, busy, servers, began);
        // One that may hold something gets less than there is.
        if !busy && short.is_for_need() {
            let got = matches!(room, Room::Made);
            NEED.lock().asked(began, time::now().as_nanos(), got);
        }
        room
    })
}

/// Whether memory of `short` may come free because a server or a loop disk
/// takes pages of files, or somebody else writes them back. Any may be slow for
/// good, or wait for memory itself, so that counts only for a while: for a group
/// up to `until`, which the first look sets, and for the machine as [`NEED`]
/// says. What was left to others since [`caches::left_written`] returned
/// `before` counts as well: the caller, whose round began at `began`, may have
/// looked for pages too early to find it. For who would end a process next, and
/// holds nothing.
fn may_come_back(short: Short, until: &mut Option<Instant>, before: usize, began: u64) -> bool {
    /// How long a group waits. Linux waits as long for what is being written.
    const WITHIN: Duration = Duration::from_millis(100);
    if !caches::may_go_soon(short.account(), before) {
        return false;
    }
    let now = time::now();
    match short {
        Short::Machine => NEED.lock().waits_for_server(began, now.as_nanos()),
        Short::Group(_) => now < *until.get_or_insert(now + WITHIN),
    }
}

/// One round: goes through what is protected less and less until something
/// went, or else ends a process.
fn room_for(
    short: Short,
    pages: u64,
    busy: bool,
    servers: &mut Option<Instant>,
    began: u64,
) -> Room {
    let areas = swap::opened();
    short.empty_stocks();
    if short.excess(pages) == 0 {
        return Room::Made;
    }
    short.count(Event::Max);
    let written = caches::left_written();
    let need = look_at_need(short);
    // The time that servers get runs from the first round that may count.
    let waits = need.is_some() && !busy && may_come_back(short, servers, written, began);
    let is_over = need.is_some_and(|need| need.is_over) && !busy && !waits;
    let kept = need.map_or(0, |need| need.kept);
    let choice = Choice::new(short.account(), Reclaimer::Direct);
    let room = loop {
        let room = match is_over {
            true => take_rest(&choice, short, pages),
            false => take_back(&choice, short, pages, busy, kept),
        };
        if room.is_some() || !choice.deepen() {
            break room;
        }
    };
    choice.tell();
    if let Some(room) = room {
        return room;
    }
    if !busy && may_come_back(short, servers, written, began) {
        return Room::Soon;
    }
    // One that is killed needs no room, and may have broken its look off.
    if signal::caller_is_killed() {
        return Room::Soon;
    }
    end_for(short, pages, areas)
}

/// What the rounds so far say of a machine whose swap is full. `None` for a
/// group, and as long as swap has room.
fn look_at_need(short: Short) -> Option<Look> {
    let is_full = !swap::may_take(None) || swap::is_full();
    if !short.is_for_need() || !is_full && !swap::is_scarce() {
        return None;
    }
    let now = time::now().as_nanos();
    let memory = Memory {
        all: all_pages(),
        files: short.files(),
        programs: in_use(Kind::Private),
    };
    let look = NEED.lock().look(now, memory, DROPPED.counts());
    is_full.then_some(look)
}

/// Notes that a look for the machine found all it wanted among pages that
/// nobody used.
fn found_enough() {
    let mut need = NEED.lock();
    match swap::stats().total {
        0 => need.end(),
        _ => need.found_enough(),
    }
}

/// How many pages of files go beyond those that are missing: a good part of
/// `files` at a time, as each time looks at all of them.
fn ahead(files: u64) -> u64 {
    (files / 16).clamp(BATCH.into(), 1024)
}

/// The pass of [`room_for`] before a process ends. The last of swap may still
/// do. Pages of files do not: those there are would only be read again.
fn take_rest(choice: &Choice, short: Short, pages: u64) -> Option<Room> {
    let want = short.excess(pages) + ahead(short.files());
    (swap::reclaim_rest(choice, want) >= want).then_some(Room::Made)
}

/// One pass of [`room_for`] over what `choice` has. `None` if nothing is left
/// of that, so that `memory.low` gives way or a process ends. `kept` pages of
/// files stay for the programs of a machine with swap.
fn take_back(choice: &Choice, short: Short, pages: u64, busy: bool, kept: u64) -> Option<Room> {
    let spared = short.spared();
    let ahead = ahead(short.files());
    let swap_first = swap_first(short);
    let is_machine = matches!(short, Short::Machine);
    let want = short.excess(pages) + ahead;
    // Pages of programs go to swap, if there is room for them. A caller that
    // may hold what the writer needs leaves the work to it, and all of it
    // for as long as the writer needs no lock of a file.
    let swaps = swap::may_take(short.account());
    if busy && swap_first {
        swap::wake_writer();
        return Some(Room::Soon);
    }
    let swappiness = swap::swappiness();
    let idle = match busy {
        true => 0,
        false => swap::reclaim_idle(choice, swappiness.before_files(want)),
    };
    let left = want.saturating_sub(idle);
    let mut gone = idle + reclaim(choice, short, left, spared, busy, swap_first);
    if gone == 0 && swap_first && swappiness.spares_programs() && short.files() > spared {
        gone = caches::drop_idle(choice, usize::try_from(want).unwrap_or(usize::MAX)) as u64;
    }
    if is_machine && gone >= want {
        found_enough();
    }
    // With swap, a few pages are no reason to look for a few more: what is
    // missing comes from the programs, or it shows that nothing is left.
    let has_swap = short.is_for_need();
    let is_enough =
        || !has_swap || !swaps && short.excess(pages) == 0 || swappiness.spares_programs() && !busy;
    if gone >= want || gone > 0 && is_enough() {
        return Some(Room::Made);
    }
    if busy && swaps {
        swap::wake_writer();
        return Some(Room::Soon);
    }
    let to_swap = || {
        let want = short.excess(pages) + ahead;
        let gone = swap::reclaim(choice, want);
        if is_machine && gone >= want {
            if swap::was_full() {
                found_enough();
            } else if !swap::is_scarce() {
                NEED.lock().end();
            }
        }
        short.empty_stocks();
        gone > 0
    };
    if !busy && (swaps || !is_machine) && to_swap() {
        return Some(Room::Made);
    }
    if swap_first {
        let want = short.excess(pages) + ahead;
        if reclaim(choice, short, want, spared, busy, false) > 0 {
            return Some(Room::Made);
        }
    }
    // Then even the files that programs use. A machine with swap keeps a part
    // of them for as long as another process could end instead, or something
    // could go that only `memory.low` protects.
    if is_machine && short.files() > spared {
        if short.files() > kept.max(spared) {
            let want = usize::try_from(short.excess(pages) + ahead).unwrap_or(usize::MAX);
            let mut dropped = caches::drop_all_unused(choice, want);
            if dropped < want {
                dropped += caches::drop_used(choice, want - dropped);
            }
            if dropped > 0 {
                return Some(Room::Made);
            }
        }
        if has_swap {
            return match gone {
                0 if choice.may_deepen() => None,
                0 => Some(Room::Soon),
                _ => Some(Room::Made),
            };
        }
    }
    // What a disk must have first may still go.
    if busy && short.files() > spared {
        return (!choice.may_deepen()).then_some(Room::Soon);
    }
    // With swap full a look at all of memory finds next to nothing, so only
    // who is about to end a process takes one.
    if !busy && !swaps && is_machine && swap::reclaim_rest(choice, want) > 0 {
        return Some(Room::Made);
    }
    // The looks at files so far may have been at a part of them, and what a
    // disk did not have yet is there now.
    if is_machine {
        let want = usize::try_from(short.excess(pages) + ahead).unwrap_or(usize::MAX);
        let mut gone = caches::drop_all_unused(choice, want);
        if gone < want && !busy {
            caches::write_back_of(None);
            gone += caches::drop_all_unused(choice, want - gone);
        }
        if gone >= want || gone > 0 && !has_swap {
            found_enough();
            return Some(Room::Made);
        }
    }
    None
}

/// Ends a process for `pages` more in `short`, unless there is room by now or
/// an area of swap opened since [`swap::opened`] returned `areas`.
fn end_for(short: Short, pages: u64, areas: u32) -> Room {
    static ENDING: Mutex<()> = Mutex::new(());
    let _ending = ENDING.lock();
    short.empty_stocks();
    if short.excess(pages) == 0 {
        return Room::Made;
    }
    // What `swapoff` brings back is not worth a process.
    if matches!(short, Short::Machine) && swap::reopens(areas) {
        return Room::Soon;
    }
    end_one(short, pages)
}

/// Whether pages of programs go to swap before the pages of files that
/// programs map do: for the machine, for as long as swap has plenty of room. A
/// program comes back to what it runs at once, and to much of its memory
/// never. The last of swap goes beside the files that nobody used for a
/// while, so that those are known once it is full.
fn swap_first(short: Short) -> bool {
    matches!(short, Short::Machine) && swap::may_take(None) && !swap::is_scarce()
}

/// The time in which the machine is short of memory while swap is scarce.
static NEED: SpinLock<Need> = SpinLock::new(Need::new());

/// The pages of files that went lately for want of memory. Only kept while
/// swap is scarce, as nobody asks for them otherwise.
static DROPPED: Dropped<4096> = Dropped::new();

fn one_in() -> u32 {
    Dropped::<4096>::one_in(all_pages())
}

/// Notes that the page `key` of a file goes for want of memory.
pub fn file_page_dropped(key: [u64; 2]) {
    if swap::was_scarce() {
        DROPPED.drop_page(key, one_in());
    }
}

/// Notes that the page `key` of a file is read from its disk.
pub fn file_page_read(key: [u64; 2]) {
    if swap::was_scarce() {
        DROPPED.read_page(key, one_in(), || in_use(Kind::File));
    }
}

/// The most pages of files that a group at its limit keeps mapped.
const RUNNING: u64 = 128;
/// The most that a machine short of memory does: 64 MiB.
const RUNNING_ALL: u64 = 16 << 10;

fn count(account: &Account, event: Event) {
    count_in(account.owner.group, event);
}

fn count_in(group: Id, event: Event) {
    with_tree(|tree| {
        if !tree.is_removed(group) {
            tree.count_memory_event(group, event);
        }
    });
}

/// Takes `pages` back of the files that `short` has cached, and returns how
/// many went. Pages that nobody uses go first, then what is known of files
/// that nobody uses. Then, if there are more than `spared` pages of files,
/// so do those that are mapped and those that a disk must have first. `busy`
/// leaves out the latter, and for the machine the look at all of the cache.
/// There a page that is mapped goes only if no program used it for a while;
/// [`caches::drop_used`] takes the others. With `swap_first`, only as many of
/// those that are mapped go as `vm.swappiness` says. Of pages, only those that
/// `choice` has go, which is one for `short`.
fn reclaim(
    choice: &Choice,
    short: Short,
    pages: u64,
    spared: u64,
    busy: bool,
    swap_first: bool,
) -> u64 {
    let want = usize::try_from(pages).unwrap_or(usize::MAX);
    let more = || !swap_first && short.files() > spared;
    let Some(account) = short.account() else {
        let mut taken = caches::drop_unused(choice, want);
        let left = want.saturating_sub(taken);
        let mapped = match swap_first {
            true => swap::swappiness().from_mapped_files(left as u64) as usize,
            false => left,
        };
        if mapped > 0 && short.files() > spared {
            taken += caches::drop_mapped(choice, mapped);
        }
        // The rest takes long, so it waits until swap has no room.
        if taken > 0 || busy || !more() || swap::may_take(None) {
            return taken as u64;
        }
        taken = caches::drop_all_unused(choice, want);
        if taken == 0 {
            caches::write_back_of(None);
            taken = caches::drop_mapped(choice, want);
        }
        if taken == 0 {
            taken = caches::drop_all_unused(choice, want);
        }
        return taken as u64;
    };
    // A group without files would have it pass those of all others.
    let unused = || match short.files() {
        0 => 0,
        _ => caches::reclaim_of(choice, want) as u64,
    };
    let mapped = || match caches::unmap_of(&choice.ahead(), want) {
        0 => 0,
        _ => unused(),
    };
    let mut taken = unused();
    if taken == 0 && more() {
        taken = mapped();
    }
    if taken == 0 && more() && !busy {
        caches::write_back_of(Some(account));
        taken = mapped();
        if taken == 0 {
            taken = unused();
        }
    }
    if taken > 0 {
        empty_stocks(account);
    }
    taken
}

/// Takes up to `pages` of files of `choice`, which is one for the machine,
/// back, and returns how many went: what the swap writer frees first, for a
/// bounded cost. Those that programs map only go while swap has no room, down
/// to what the processes run, or as `vm.swappiness` says.
pub fn reclaim_files(choice: &Choice, pages: u64) -> u64 {
    let short = Short::Machine;
    let swap_first = swap_first(short);
    let gone = reclaim(choice, short, pages, short.spared(), true, swap_first);
    if gone > 0 || !swap::swappiness().spares_programs() || short.files() <= short.spared() {
        return gone;
    }
    caches::drop_idle(choice, usize::try_from(pages).unwrap_or(usize::MAX)) as u64
}

/// Takes `pages` back for `memory.reclaim`, of files and then to swap:
/// `EAGAIN` if there are fewer that could go.
pub fn reclaim_asked(account: &Account, pages: u64) -> Result<(), Errno> {
    let mut taken = 0;
    while taken < pages {
        let left = pages - taken;
        let taken_now = in_depth(Some(account), Reclaimer::Asked, |choice| {
            match reclaim(choice, Short::Group(account), left, 0, false, false) {
                0 => swap::reclaim(choice, left),
                some => some,
            }
        });
        match taken_now {
            0 => return Err(Errno::EAGAIN),
            some => taken += some,
        }
    }
    Ok(())
}

/// Takes `pages` of files back of a group past `memory.high`.
fn reclaim_files_of(account: &Account, pages: u64) -> u64 {
    in_depth(Some(account), Reclaimer::Direct, |choice| {
        reclaim(choice, Short::Group(account), pages, 0, false, false)
    })
}

/// Has `account` keep the limits that the caller gave it, who waits until it
/// does, if it can.
pub fn enforce(account: &Account) {
    empty_stocks(account);
    let excess = account.pages().saturating_sub(account.high());
    if excess > 0 {
        sched::memory_stall(|| reclaim_files_of(account, excess));
    }
    let _ = relieve(
        process::current().thread(),
        Short::Group(account),
        Holds::Something,
    );
}

/// Slows `thread`, the caller, down for being in a group past
/// `memory.high`, once the group gave back what it could: by more the
/// further the group is past it, as Linux does. It is stalled on memory
/// meanwhile.
fn slow_down(thread: &Thread, account: &Account) {
    sched::memory_stall(|| slow_down_now(thread, account));
}

fn slow_down_now(thread: &Thread, account: &Account) {
    const LONGEST: u64 = 2000;
    const SHORTEST: u64 = 10;

    let mut furthest = 0;
    for above in account.upward() {
        let high = above.high();
        if high == NO_LIMIT {
            continue;
        }
        // With what CPUs hold in stock: the thread has used the one it got
        // before it comes here again.
        let excess = above.pages().saturating_sub(high);
        if excess == 0 {
            continue;
        }
        count(above, Event::High);
        reclaim_files_of(above, excess);
        let excess = above.pages().saturating_sub(high);
        furthest = furthest.max((excess << 20) / high.max(1));
    }
    // A second for an excess of an eighth, for each 64 pages, and by the
    // square of it.
    let wait = (u128::from(furthest).pow(2) * 1000) >> 34;
    let wait = (wait * u128::from(BATCH) / 64).min(LONGEST.into()) as u64;
    if wait > SHORTEST {
        rest(thread, Duration::from_millis(wait));
    }
}

/// How much sooner a process ends than its memory says when there is too
/// little, in thousandths of what there is: `/proc/<pid>/oom_score_adj`.
#[derive(Default)]
pub struct Preference {
    value: AtomicI32,
    /// The least that a process without privilege may set.
    least: AtomicI32,
    end: End,
}

/// What [`end_one`] knows of a process that ends. Only written under its lock.
#[derive(Default)]
struct End {
    /// The process was to end for its memory.
    chosen: AtomicBool,
    /// When it was first seen to end, in nanoseconds since boot; 0 before.
    seen: AtomicU64,
}

/// How long a process that ends has to let go of its memory before another
/// has to end, which is what Linux gives one: its tracer may hold it for good,
/// or it waits for what needs memory itself. More than [`PATIENCE`], for which
/// a thread that is to end may go on.
const TIME_TO_END: Duration = Duration::from_secs(3);

/// The value that spares a process altogether.
const SPARED: i32 = -1000;

impl Preference {
    pub fn get(&self) -> i32 {
        self.value.load(Ordering::Relaxed)
    }

    /// It in the form that the next kernel reads, with the least value.
    pub fn recorded(&self) -> [i32; 2] {
        let Preference {
            value,
            least,
            // For a process that ends.
            end: _,
        } = self;
        [value, least].map(|value| value.load(Ordering::Relaxed))
    }

    /// The opposite of [`Preference::recorded`]. None for values that no
    /// process has.
    pub fn arrived(values: [i32; 2]) -> Option<Preference> {
        let are_values = values.iter().all(|value| (SPARED..=1000).contains(value));
        let [value, least] = values.map(AtomicI32::new);
        are_values.then(|| Preference {
            value,
            least,
            end: End::default(),
        })
    }

    /// Takes a new value. `EACCES` for one that takes privilege.
    pub fn set(&self, value: i32, privileged: bool) -> Result<(), Errno> {
        if !(SPARED..=1000).contains(&value) {
            return Err(Errno::EINVAL);
        }
        if privileged {
            self.least.store(value, Ordering::Relaxed);
        } else if value < self.least.load(Ordering::Relaxed) {
            return Err(Errno::EACCES);
        }
        self.value.store(value, Ordering::Relaxed);
        Ok(())
    }

    /// Takes that of the process that makes this one.
    pub fn inherit(&self, from: &Preference) {
        for (to, from) in [(&self.value, &from.value), (&self.least, &from.least)] {
            to.store(from.load(Ordering::Relaxed), Ordering::Relaxed);
        }
    }
}

/// The pages there are to gain from the end of `process`, those of its page
/// tables among them, when `total` are
/// too few, shifted by its preference; `None` for one that is spared.
fn badness(process: &Process, total: u64) -> Option<i64> {
    let preference = process.oom.get();
    let mm = memory_of(process).filter(|_| preference != SPARED)?;
    let taken =
        |space: &mut AddressSpace| space.resident().total() + space.swapped() + space.table_pages();
    let pages = mm.with(taken) as i64;
    Some(pages + i64::from(preference) * total as i64 / 1000)
}

/// The pages of the machine.
fn all_pages() -> u64 {
    mm::stats().total_bytes / PAGE_SIZE as u64
}

/// What `/proc/<pid>/oom_score` says: 0 for a process that is spared, and
/// more the sooner it ends when the machine runs out of memory.
pub fn score(process: &Process) -> i64 {
    let all = all_pages();
    badness(process, all).map_or(0, |pages| (1000 + pages * 1000 / all as i64) * 2 / 3)
}

/// Whether `process` may end for the memory of its group.
fn may_end(process: &Process) -> bool {
    process.pid() != 1 && process.oom.get() != SPARED
}

fn memory_of(process: &Process) -> Option<Arc<Mm>> {
    process.with_threads(|threads| {
        let mut users = threads.iter().filter_map(|task| task.user());
        users.find_map(Thread::live_mm)
    })
}

/// The address spaces of the processes in the group of `account` and below
/// it, in the order of their addresses. Pages of the group may be in others,
/// too, as they stay charged to it when a process goes to another.
pub fn users_of(account: &Account) -> Vec<Weak<Mm>> {
    let group = account.owner.group;
    let within = with_tree(|tree| match tree.is_removed(group) {
        true => Vec::new(),
        false => super::processes_within(tree, group),
    });
    let spaces = within.iter().filter_map(|process| memory_of(process));
    let mut spaces: Vec<Weak<Mm>> = spaces.map(|mm| Arc::downgrade(&mm)).collect();
    spaces.sort_unstable_by_key(Weak::as_ptr);
    spaces.dedup_by_key(|mm| mm.as_ptr());
    spaces
}

/// How a process counts for [`end_one`].
#[derive(PartialEq, Eq)]
enum Standing {
    /// It may have to end.
    Lives,
    /// It ends by itself, and has its memory yet.
    Ends,
    /// Its memory is about to be free.
    Frees,
    /// It ends, but was given long enough for that, or has gone.
    Lost,
}

/// Where `process` is at `now`. One that dumps core lives until it is killed,
/// as that may take as long as whoever takes the dump likes.
fn standing(process: &Process, now: Instant) -> Standing {
    if !signal::is_ending(process) || process.keeps_dumping_core() {
        return Standing::Lives;
    }
    // The last thread leaves its process once the memory is free.
    if process.with_threads(|threads| threads.is_empty()) {
        return Standing::Lost;
    }
    let End { chosen, seen } = &process.oom.end;
    let since = match seen.load(Ordering::Relaxed) {
        0 => {
            seen.store(now.as_nanos().max(1), Ordering::Relaxed);
            now
        }
        since => Instant::from_nanos(since),
    };
    if now.saturating_duration_since(since) >= TIME_TO_END {
        Standing::Lost
    } else if chosen.load(Ordering::Relaxed) || memory_of(process).is_none() {
        Standing::Frees
    } else {
        Standing::Ends
    }
}

/// `/proc/sys/vm/panic_on_oom`: 1 has the machine panic rather than end a
/// process when it is out of memory, and 2 also when a group is at its limit.
pub static PANIC: AtomicU32 = AtomicU32::new(0);

/// `/proc/sys/vm/oom_kill_allocating_task`: whether a machine out of memory ends
/// who asks for more, and not whose end frees the most.
pub static END_CALLER: AtomicU32 = AtomicU32::new(0);

fn panic_if_asked(short: Short) {
    match (PANIC.load(Ordering::Relaxed), short) {
        (0, _) | (1, Short::Group(_)) => {}
        (1, Short::Machine) => panic!("Out of memory: system-wide panic_on_oom is enabled"),
        _ => panic!("Out of memory: compulsory panic_on_oom is enabled"),
    }
}

/// Ends the process of `short` whose end frees the most, and with it the
/// group that says it ends as a whole. Waits for nothing, and ends nobody
/// while the memory of another is on its way back, or once there is room for
/// `pages` more.
fn end_one(short: Short, pages: u64) -> Room {
    let group = short.group();
    let within = with_tree(|tree| match tree.is_removed(group) {
        true => Vec::new(),
        false => super::processes_within(tree, group),
    });
    let now = time::now();
    // Looks at each, so that the time of all that end runs from now on.
    let within = within.into_iter().map(|one| (standing(&one, now), one));
    let within: Vec<_> = within.collect();
    if within
        .iter()
        .any(|(standing, _)| *standing == Standing::Frees)
    {
        return Room::Soon;
    }
    let all = all_pages();
    let total = short
        .account()
        .map_or(all, |account| account.max().min(all));
    let candidates = within
        .iter()
        .filter(|(standing, process)| *standing != Standing::Lost && may_end(process));
    let scored = candidates.filter_map(|one| Some((badness(&one.1, total)?, one)));
    let ends_caller = matches!(short, Short::Machine) && END_CALLER.load(Ordering::Relaxed) != 0;
    let caller = (ends_caller && sched::current().user().is_some())
        .then(|| process::current().process().pid());
    let order = |&(score, (_, process)): &(i64, &(Standing, Arc<Process>))| {
        (caller == Some(process.pid()), score)
    };
    let Some((_, (standing, victim))) = scored.max_by_key(order) else {
        say_what_is_left(short, pages);
        panic_if_asked(short);
        short.count(Event::Out);
        return Room::Never;
    };
    if *standing == Standing::Ends {
        victim.oom.end.chosen.store(true, Ordering::Relaxed);
        return Room::Soon;
    }
    // One that was already gone at the look at the processes may have given
    // its memory back since the caller found too little.
    short.empty_stocks();
    if short.excess(pages) == 0 {
        return Room::Made;
    }
    say_what_is_left(short, pages);
    panic_if_asked(short);
    short.count(Event::Out);
    let (path, whole) = with_tree(|tree| {
        let of = victim.membership().group();
        let whole = match tree.is_within(of, group) {
            true => tree.ends_whole(of, group),
            false => None,
        };
        let whole = whole.map(|whole| {
            let mut processes = super::processes_within(tree, whole);
            processes.retain(|process| may_end(process));
            // Those that one of them is making come here only later.
            for process in &processes {
                process.membership().condemn(process.pid());
            }
            (whole, processes)
        });
        (tree.path(group, cgroup::ROOT).unwrap_or_default(), whole)
    });
    let mm = memory_of(victim);
    if let Short::Group(_) = short {
        let path = String::from_utf8_lossy(&path);
        log!(Info, "Epitaph memory: {path} is at its limit");
    }
    say_killed(short, victim, mm.as_deref());
    if matches!(short, Short::Machine) {
        NEED.lock().end();
    }
    end(victim);
    // Who shares its memory keeps it, too, but is not counted.
    if let Some(mm) = mm {
        let shares = |process: &&Arc<Process>| {
            let other = memory_of(process);
            other.is_some_and(|other| Arc::ptr_eq(&other, &mm))
                && process.pid() != 1
                && !Arc::ptr_eq(process, victim)
        };
        // Outside the lock of the process table, as the last reference to
        // the memory of one that ends meanwhile may be the one taken here.
        let mut all = Vec::new();
        process::for_each(|process| all.push(process.clone()));
        all.iter().filter(shares).for_each(kill);
    }
    if let Some((whole, processes)) = whole {
        count_in(whole, Event::KillWhole);
        processes
            .iter()
            .filter(|process| !Arc::ptr_eq(process, victim))
            .for_each(|process| {
                say_killed(short, process, memory_of(process).as_deref());
                end(process);
            });
    }
    Room::Soon
}

/// How often [`say_what_is_left`] spoke.
static SAID: SpinLock<RateLimit> = SpinLock::new(RateLimit::new());

/// Has the next look that finds nothing say so, whatever was said before.
#[cfg(feature = "ktest")]
pub(crate) fn say_again() {
    *SAID.lock() = RateLimit::new();
}

/// Tells the kernel's log why nothing could go for `short`, which is to take
/// `pages` more: what it lacks and has of files, and what of all files has yet
/// to be written. Once a second at most, and takes no memory for that.
fn say_what_is_left(short: Short, pages: u64) {
    const PERIOD: u64 = 1_000_000_000;
    let now = time::now().as_nanos();
    if !SAID.lock().admits(now, PERIOD, 1) {
        return;
    }
    let of = match short {
        Short::Group(_) => "a group",
        Short::Machine => "the machine",
    };
    let kib = |pages: u64| pages * PAGE_SIZE as u64 / 1024;
    log!(
        Error,
        "Epitaph memory: nothing of {of} can go, short:{}kB files:{}kB spared:{}kB, \
         of all files changed:{}kB on-the-way:{}kB, flushers due:{}",
        kib(short.excess(pages)),
        kib(short.files()),
        kib(short.spared()),
        kib(caches::dirty_pages() as u64),
        kib(caches::writeback_pages() as u64),
        caches::flushers_due(),
    );
}

/// Tells the kernel's log that `victim`, which has `mm`, ends for the memory
/// of `short`, in the words of Linux, which people and programs look for.
fn say_killed(short: Short, victim: &Process, mm: Option<&Mm>) {
    let kib = |pages: u64| pages * PAGE_SIZE as u64 / 1024;
    let sizes =
        mm.map(|mm| mm.with(|space| (space.mapped(), space.resident(), space.table_pages())));
    let (mapped, resident, tables) = sizes.unwrap_or_default();
    let why = match short {
        Short::Group(_) => "Memory cgroup out of memory",
        Short::Machine => "Out of memory",
    };
    log!(
        Error,
        "{why}: Killed process {} ({}) total-vm:{}kB, anon-rss:{}kB, file-rss:{}kB, \
         shmem-rss:{}kB, UID:{} pgtables:{}kB oom_score_adj:{}",
        victim.pid(),
        String::from_utf8_lossy(&victim.comm()),
        kib(mapped),
        kib(resident.anonymous),
        kib(resident.file),
        kib(resident.shared),
        victim.cred().uid,
        kib(tables),
        victim.oom.get(),
    );
}

/// Has the group that pays for `process` run out of memory, as if it were to
/// take more than it may ever have.
#[cfg(feature = "ktest")]
pub(crate) fn run_out(process: &Process) {
    if let Some(account) = process.membership().payer().account() {
        end_one(Short::Group(&account), account.max() + 1);
    }
}

/// Ends `process`, and counts that for its group.
fn end(process: &Arc<Process>) {
    count_in(process.membership().group(), Event::Kill);
    kill(process);
}

/// Ends `process` and what it is forking, which may share its memory.
fn kill(process: &Arc<Process>) {
    process.membership().condemn(process.pid());
    process.oom.end.chosen.store(true, Ordering::Relaxed);
    let _ = signal::send_process(process, signal::info(Signal::SIGKILL, SI_KERNEL));
}
