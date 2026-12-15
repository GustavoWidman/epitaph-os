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
//! The kernel's own memory, such as page tables and what a disk filesystem
//! keeps besides the contents of files, is charged to nobody.

use alloc::{boxed::Box, string::String, sync::Arc, vec::Vec};
use core::{
    ptr::null_mut,
    sync::atomic::{AtomicI32, AtomicPtr, AtomicU32, Ordering},
    time::Duration,
};

use abi::{Errno, Signal};
use cgroup::{
    memory::{Event, Kind, BATCH, NO_LIMIT},
    Id,
};

use super::with_tree;
use crate::{
    fs::ext4,
    kprintln,
    mm::{frame, PhysAddr, PAGE_SIZE},
    percpu,
    process::{
        self,
        signal::{self, SI_KERNEL},
        Mm, Process, Thread,
    },
    sched,
    sync::{IrqSpinLock, Mutex},
    time,
};

/// The pages of one group.
pub type Account = cgroup::memory::Account<Owner>;

pub struct Owner {
    /// The account's place in [`ACCOUNTS`], by which frames and stocks know
    /// it.
    number: AtomicU32,
    group: Id,
    /// How many [`Payer`]s have the account.
    payers: AtomicU32,
}

impl Owner {
    fn number(&self) -> u32 {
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

/// How many accounts there are.
#[cfg(feature = "ktest")]
pub fn accounts() -> usize {
    let _last = LAST.lock();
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
        payers: AtomicU32::new(0),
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
    empty_stocks(account);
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

    /// Charges pages for this CPU to take: one, and as many more as the
    /// limits let it. Returns the number of the account whose limit is in
    /// the way of even one, unless `must`. A limit that the group is past
    /// then is for `thread`, the caller, to settle.
    fn charge(&self, thread: &Thread, must: bool) -> Result<Charged, u32> {
        let guard = self.account.lock();
        let Some(account) = &*guard else {
            return Ok(Charged::Nobody);
        };
        let pages = match account.try_charge(BATCH.into()) {
            Ok(()) => BATCH,
            Err(_) => {
                match account.try_charge(1) {
                    Ok(()) => {}
                    Err(_) if must => account.charge(1),
                    Err(full) => return Err(full.owner.number()),
                }
                1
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
    number << 2 | (kind as u32 + 1)
}

/// Whether a page with this note is charged to an account.
#[inline]
pub const fn is_charge(note: u32) -> bool {
    note >> 2 != 0
}

/// What the page at `frame` holds; `None` for memory of the kernel's own.
pub fn kind_of(frame: PhysAddr) -> Option<Kind> {
    kind_in(frame::page_info(frame).note())
}

const fn kind_in(note: u32) -> Option<Kind> {
    match note & 3 {
        0 => None,
        1 => Some(Kind::Private),
        2 => Some(Kind::File),
        _ => Some(Kind::Shared),
    }
}

/// Notes what the new page at `frame` holds, and charges it to the group of
/// the calling process.
#[inline]
pub fn charge(frame: PhysAddr, kind: Kind) {
    frame::page_info(frame).set_note(note(0, kind));
    with_paying(|thread| charge_to(thread, frame, kind));
}

/// [`charge`] as `thread`, which is the caller but in a test.
#[inline(never)]
pub(crate) fn charge_to(thread: &Thread, frame: PhysAddr, kind: Kind) {
    let payer = thread.process().membership().payer();
    let mut number = payer.number.load(Ordering::Relaxed);
    if number == 0 {
        return;
    }
    let cpu = percpu::this();
    if !cpu.stock.take(number) {
        match payer.charge(thread, true) {
            Ok(Charged::Pages(account, pages)) => {
                number = account;
                if pages > 1 {
                    give_back(cpu.stock.put(account, pages - 1));
                }
            }
            Ok(Charged::Nobody) | Err(_) => return,
        }
    }
    held(number).add(cpu.id, kind, 1);
    frame::page_info(frame).set_note(note(number, kind));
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
    if number != 0 {
        held(number).add(percpu::this().id, kind, pages.into());
    }
    true
}

/// Takes back what [`charge`] noted of a page, which is free.
pub fn uncharge(note: u32) {
    let number = note >> 2;
    let kind = kind_in(note).expect("a charged page is of some kind");
    let cpu = percpu::this();
    held(number).remove(cpu.id, kind);
    give_back(cpu.stock.put_back(number));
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
        let number = frame::page_info(frame).note() >> 2;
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

/// Whether the page at `frame` is charged to `account` or below it. The
/// caller keeps the page from becoming free.
pub fn is_charged_to(frame: PhysAddr, account: &Account) -> bool {
    match frame::page_info(frame).note() >> 2 {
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

/// Counts a page fault of the calling process, and makes sure that a page it
/// gets fits its group's limits: what is in the way goes first. Called from
/// user mode with nothing held. `false` if the thread has something else to
/// do first, such as to end for that limit: the fault is then left as it is.
#[inline]
pub fn before_fault() -> bool {
    with_paying(before_fault_of).unwrap_or(true)
}

#[inline(never)]
fn before_fault_of(thread: &Thread) -> bool {
    let payer = thread.process().membership().payer();
    loop {
        let number = payer.number.load(Ordering::Relaxed);
        if number == 0 {
            return true;
        }
        let cpu = percpu::this();
        if cpu.stock.take(number) {
            held(number).faulted(cpu.id);
            give_back(cpu.stock.put_back(number));
            return true;
        }
        let full = match payer.charge(thread, false) {
            Ok(Charged::Pages(number, pages)) => {
                give_back(cpu.stock.put(number, pages));
                continue;
            }
            Ok(Charged::Nobody) => return true,
            Err(full) => full,
        };
        let Some(full) = find(full) else {
            continue;
        };
        // Nothing that could go is like a machine without memory: the
        // thread tries until something is free.
        let wait = match make_room(&full, 1, false) {
            Room::Made => continue,
            Room::Soon => SOON,
            Room::Never => LATER,
        };
        if !rest(thread, wait) {
            return false;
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

/// Settles what the calling thread took past the limits of its group, with
/// nothing held: on its way to user mode, or in between two steps of a long
/// system call. `ENOMEM` if nothing is left that could go, and `EINTR` if
/// the thread ends first.
#[inline]
pub fn settle() -> Result<(), Errno> {
    sched::with_current(|task| match task.user() {
        Some(thread) if thread.take_owed_memory() => settle_for(thread),
        _ => Ok(()),
    })
}

#[cold]
fn settle_for(thread: &Thread) -> Result<(), Errno> {
    let Some(account) = thread.process().membership().payer().account() else {
        return Ok(());
    };
    for above in account.upward() {
        keep_below_max(thread, above)?;
    }
    slow_down(thread, &account);
    Ok(())
}

/// Has `account` give memory back until it keeps its limit, or `thread`,
/// the caller, ends, which is `EINTR`. `ENOMEM` if nothing is left that
/// could go.
fn keep_below_max(thread: &Thread, account: &Account) -> Result<(), Errno> {
    while account.pages() > account.max() {
        match make_room(account, 0, false) {
            Room::Made => {}
            Room::Never => return Err(Errno::ENOMEM),
            Room::Soon if rest(thread, SOON) => {}
            Room::Soon => return Err(Errno::EINTR),
        }
    }
    Ok(())
}

/// Has the calling thread, which may hold something that a process of its
/// group needs to end, go on past a limit without a wait. `false` if it is
/// to end for that limit, and needs no more memory.
pub fn settle_later() -> bool {
    sched::with_current(|task| {
        let Some(thread) = task.user().filter(|thread| thread.owes_memory()) else {
            return true;
        };
        let Some(account) = thread.process().membership().payer().account() else {
            return true;
        };
        let full = |account: &&Account| account.pages() > account.max();
        let full = account.upward().find(full);
        if let Some(full) = full {
            make_room(full, 0, true);
        }
        full.is_none() || !signal::is_ending(thread.process())
    })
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
    above.try_for_each(|above| keep_below_max(thread, above))
}

/// What [`make_room`] came to.
enum Room {
    Made,
    /// A process is ending.
    Soon,
    /// Nothing is left that could go.
    Never,
}

/// Makes room for `pages` more in `account`, which is at its limit: takes
/// back what it has cached, or else ends a process. `busy` says that the
/// caller may hold something that others wait for.
fn make_room(account: &Account, pages: u64, busy: bool) -> Room {
    empty_stocks(account);
    let excess = || (account.pages() + pages).saturating_sub(account.max());
    if excess() == 0 {
        return Room::Made;
    }
    count(account, Event::Max);
    // What is left of files is what the processes run, and go back to at
    // once: the group is out of memory, not slow.
    let spared = (account.max() / 8).min(RUNNING);
    // A good part of them at a time, as each time looks at all of them.
    let files = account.tally().files;
    let ahead = (files / 16).clamp(BATCH.into(), 1024);
    if reclaim(account, excess() + ahead, spared, busy) > 0 {
        return Room::Made;
    }
    if busy && files > spared {
        return Room::Soon;
    }
    static ENDING: Mutex<()> = Mutex::new(());
    let _ending = ENDING.lock();
    empty_stocks(account);
    if excess() == 0 {
        return Room::Made;
    }
    end_one(account)
}

/// The most pages of files that a group at its limit keeps mapped.
const RUNNING: u64 = 128;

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

/// Takes `pages` back of the files that `account` has cached, and returns
/// how many went. Pages that nobody uses go first. Then, if there are more
/// than `spared` of them, so do those that are mapped and, unless `busy`,
/// those that a disk must have first.
fn reclaim(account: &Account, pages: u64, spared: u64, busy: bool) -> u64 {
    let want = usize::try_from(pages).unwrap_or(usize::MAX);
    let unused = || ext4::reclaim_of(account, want) as u64;
    let more = || account.tally().files > spared;
    let mut taken = unused();
    if taken == 0 && more() && ext4::unmap_of(account, want) > 0 {
        taken = unused();
    }
    if taken == 0 && more() && !busy {
        ext4::write_back_of(account);
        ext4::unmap_of(account, want);
        taken = unused();
    }
    if taken > 0 {
        account.reclaimed(percpu::this().id, taken);
        empty_stocks(account);
    }
    taken
}

/// Takes `pages` back for `memory.reclaim`: `EAGAIN` if there are fewer
/// that could go.
pub fn reclaim_asked(account: &Account, pages: u64) -> Result<(), Errno> {
    let mut taken = 0;
    while taken < pages {
        match reclaim(account, pages - taken, 0, false) {
            0 => return Err(Errno::EAGAIN),
            some => taken += some,
        }
    }
    Ok(())
}

/// Has `account` keep the limits that the caller gave it, who waits until it
/// does, if it can.
pub fn enforce(account: &Account) {
    empty_stocks(account);
    let excess = account.pages().saturating_sub(account.high());
    if excess > 0 {
        reclaim(account, excess, 0, false);
    }
    let _ = keep_below_max(process::current().thread(), account);
}

/// Slows `thread`, the caller, down for being in a group past
/// `memory.high`, once the group gave back what it could: by more the
/// further the group is past it, as Linux does.
fn slow_down(thread: &Thread, account: &Account) {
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
        reclaim(above, excess, 0, false);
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
}

/// The value that spares a process altogether.
const SPARED: i32 = -1000;

impl Preference {
    pub fn get(&self) -> i32 {
        self.value.load(Ordering::Relaxed)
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

/// The pages there are to gain from the end of `process` when `total` are
/// too few, shifted by its preference; `None` for one that is spared.
fn badness(process: &Process, total: u64) -> Option<i64> {
    let preference = process.oom.get();
    let mm = memory_of(process).filter(|_| preference != SPARED)?;
    let pages = mm.with(|space| space.resident().total()) as i64;
    Some(pages + i64::from(preference) * total as i64 / 1000)
}

/// The pages of the machine.
fn all_pages() -> u64 {
    crate::mm::stats().total_bytes / PAGE_SIZE as u64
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

/// Ends the process of `account` whose end frees the most, and with it the
/// group that says it ends as a whole. Waits for nothing, and ends nobody
/// while another is still on its way out.
fn end_one(account: &Account) -> Room {
    let group = account.owner.group;
    let within = with_tree(|tree| match tree.is_removed(group) {
        true => Vec::new(),
        false => super::processes_within(tree, group),
    });
    let ending =
        |process: &Arc<Process>| signal::is_ending(process) && memory_of(process).is_some();
    if within.iter().any(ending) {
        return Room::Soon;
    }
    count(account, Event::Out);
    let total = account.max().min(all_pages());
    let candidates = within.iter().filter(|process| may_end(process));
    let scored = candidates.filter_map(|process| Some((badness(process, total)?, process)));
    let Some((_, victim)) = scored.max_by_key(|&(score, _)| score) else {
        return Room::Never;
    };
    let (path, whole) = with_tree(|tree| {
        let of = victim.membership().group();
        let whole = match tree.is_within(of, group) {
            true => tree.ends_whole(of, group),
            false => None,
        };
        let whole = whole.map(|whole| (whole, super::processes_within(tree, whole)));
        (tree.path(group, cgroup::ROOT), whole)
    });
    let mm = memory_of(victim);
    let kib = mm
        .as_ref()
        .map_or(0, |mm| mm.with(|space| space.resident().total()))
        * PAGE_SIZE as u64
        / 1024;
    kprintln!(
        "Epitaph memory: {} is at its limit, ending process {} with {kib} KiB",
        String::from_utf8_lossy(&path),
        victim.pid(),
    );
    end(victim);
    // Who shares its memory keeps it, too, but is not counted.
    if let Some(mm) = mm {
        let mut sharing = Vec::new();
        process::for_each(|process| {
            let shares = memory_of(process).is_some_and(|other| Arc::ptr_eq(&other, &mm));
            if shares && process.pid() != 1 && !Arc::ptr_eq(process, victim) {
                sharing.push(process.clone());
            }
        });
        sharing.iter().for_each(kill);
    }
    if let Some((whole, processes)) = whole {
        count_in(whole, Event::KillWhole);
        processes
            .iter()
            .filter(|process| may_end(process) && !Arc::ptr_eq(process, victim))
            .for_each(end);
    }
    Room::Soon
}

/// Ends `process`, and counts that for its group.
fn end(process: &Arc<Process>) {
    count_in(process.membership().group(), Event::Kill);
    kill(process);
}

fn kill(process: &Arc<Process>) {
    let _ = signal::send_process(process, signal::info(Signal::SIGKILL, SI_KERNEL));
}
