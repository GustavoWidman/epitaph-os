//! TLB shootdown: after a translation changes, no CPU may keep using the
//! old one, and the frame it named stays allocated until none can.
//!
//! Each CPU records the user root it translates through. A CPU that
//! switches to a kernel thread keeps the root it had (the kernel thread
//! never touches user addresses), so switching back to the same address
//! space costs nothing; it stays a target of that root's shootdowns
//! meanwhile, until it halts: see [`rest`]. It also stays one while it
//! switches to another root, until it has left the old one: see
//! [`CpuTlb::switch`].
//!
//! The entries of an address space carry its tag, so a CPU keeps them while
//! it runs another one. A root knows on which CPUs they are current: there,
//! whatever the TLB holds under the tag is still true. A CPU that enters a
//! root whose entries are not current drops what it has under the tag
//! first, which also clears out the last address space that had the tag. An
//! address space beyond the last tag shares tag 0, under which nothing
//! stays current.
//!
//! On `x86_64` a flush reaches another CPU through an IPI: the sender
//! leaves a request in a slot of the target's block, one slot per sender,
//! interrupts it, and waits until every target has flushed. While it
//! waits, and while any CPU spins on a lock, it serves requests sent to
//! itself, so two CPUs that shoot at each other, or a target spinning on a
//! lock the sender holds, cannot deadlock. It takes no interrupts meanwhile:
//! the handler of one may shoot as well, for a large buffer that it frees,
//! and would put its request in the slots of the one that waits. Only the
//! CPUs that translate through a user root get a request for it. On the
//! others its entries stop being current.
//!
//! A CPU that the host of a virtual machine has off its own answers only once
//! it is back. If the host offers to flush such a CPU before it runs on, that
//! takes the place of the request: see [`running`].
//!
//! On `aarch64` the TLB maintenance instructions can broadcast to every CPU,
//! so only leaving a root that is about to be freed needs a request. They
//! stay on this CPU when no other has current entries.
//!
//! The virtual machines of a program reach its memory by tables of their own,
//! which are told of what changed before any CPU is: see [`nested`].

use alloc::vec::Vec;
use core::{
    hint::spin_loop,
    ops::Range,
    ptr::null_mut,
    sync::atomic::{fence, AtomicPtr, AtomicU64, AtomicUsize, Ordering},
};

use super::{frame, nested, paging::kernel_root, PhysAddr, VirtAddr, PAGE_SIZE};
use crate::{
    arch::{Arch, Cpu, CurrentArch, Entries, Paging, Reach},
    fatal,
    percpu::{self, CpuSet, MAX_CPUS},
    process::rseq,
    sched::stolen_time,
    smp,
    sync::IrqSpinLock,
    trial,
};

/// Pages one flush names one by one; more flush the whole TLB.
const BATCH_PAGES: usize = 16;
/// Frames a batch holds back before it flushes early to free them.
const BATCH_FRAMES: usize = 512;

/// The most tags any CPU has.
const MAX_TAGS: usize = 1 << 16;

/// The tags of the address spaces that exist. Tag 0 belongs to none.
static TAGS: IrqSpinLock<Tags> = IrqSpinLock::new(Tags {
    used: [0; MAX_TAGS / 64],
    next: 0,
});

struct Tags {
    used: [u64; MAX_TAGS / 64],
    /// The word of `used` the next search starts at.
    next: usize,
}

impl Tags {
    /// A tag that no address space has, or 0 when every tag is taken.
    fn take(&mut self) -> u16 {
        self.used[0] |= 1;
        let words = CurrentArch::user_tags().div_ceil(64);
        for step in 0..words {
            let word = (self.next + step) % words;
            let bit = self.used[word].trailing_ones() as usize;
            let tag = word * 64 + bit;
            if bit < 64 && tag < CurrentArch::user_tags() {
                self.used[word] |= 1 << bit;
                self.next = word;
                return tag as u16;
            }
        }
        0
    }

    fn give_back(&mut self, tag: u16) {
        if tag != 0 {
            self.used[tag as usize / 64] &= !(1 << (tag % 64));
        }
    }
}

/// A table root and what the TLBs hold of it.
pub struct Root {
    table: PhysAddr,
    /// No other root has it, even one whose table is in the same page later.
    number: u64,
    /// What its entries carry in the TLBs, for a user root.
    tag: u16,
    /// Bit `n` is set while whatever CPU `n` holds under the tag is true.
    current: AtomicU64,
    /// How many tables a user root leads to.
    tables: AtomicU64,
    /// The virtual machines whose memory is that of a user root.
    pub(super) nested: nested::Machines,
}

impl Root {
    /// The root whose top table is `table`, which must stay until
    /// [`Root::release`] returns.
    pub fn new(table: PhysAddr) -> Self {
        static NUMBERS: AtomicU64 = AtomicU64::new(1);
        Self {
            table,
            number: NUMBERS.fetch_add(1, Ordering::Relaxed),
            tag: TAGS.lock().take(),
            current: AtomicU64::new(0),
            tables: AtomicU64::new(0),
            nested: nested::Machines::new(),
        }
    }

    pub fn number(&self) -> u64 {
        self.number
    }

    /// Counts a table that came under the root.
    pub fn count_table(&self) {
        self.tables.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts a table that was under the root and is free.
    pub fn uncount_table(&self) {
        let before = self.tables.fetch_sub(1, Ordering::Relaxed);
        debug_assert!(before > 0, "a table went that never came");
    }

    /// How many tables the root leads to.
    pub fn tables(&self) -> u64 {
        self.tables.load(Ordering::Relaxed)
    }

    pub fn table(&self) -> PhysAddr {
        self.table
    }

    /// Makes this CPU translate user addresses through this root.
    pub fn activate(&self) {
        let interrupts = CurrentArch::cpu().disable_interrupts();
        let cpu = percpu::this();
        if cpu.tlb.active_root.load(Ordering::Relaxed) != self.table.as_u64() {
            cpu.tlb.switch(self.table.as_u64(), || {
                // A shootdown that does not see this CPU's record has made
                // the entries stale before the next line looks.
                let me = 1 << cpu.id;
                let current = self.current.fetch_or(me, Ordering::SeqCst) & me != 0;
                fence(Ordering::SeqCst);
                let keep = current && self.tag != 0;
                CurrentArch::switch_user_root(Some(self.table), self.tag, keep);
            });
        }
        CurrentArch::cpu().restore_interrupts(interrupts);
    }

    /// Whether a virtual machine used the page at `virt` since the last call,
    /// which the accessed bit of the root's own entry does not tell.
    pub fn guest_used(&self, virt: VirtAddr) -> bool {
        self.nested.take_young(virt)
    }

    /// Makes every CPU that translates through this root leave it, so its
    /// tables can be freed, and gives its tag back.
    pub fn release(&self) {
        shoot(Scope::User(self), Pages::All, &EVERYWHERE, Action::Leave);
        TAGS.lock().give_back(self.tag);
    }
}

/// One CPU's shootdown state.
pub struct CpuTlb {
    /// The user root this CPU translates through, or 0 for none.
    active_root: AtomicU64,
    /// The user root this CPU is about to leave, or 0 for none.
    leaving_root: AtomicU64,
    /// Bit `n` is set while CPU `n` has a request in `slots[n]`.
    pending: AtomicU64,
    slots: [AtomicPtr<Request<'static>>; MAX_CPUS],
}

impl CpuTlb {
    pub const fn new() -> Self {
        Self {
            active_root: AtomicU64::new(0),
            leaving_root: AtomicU64::new(0),
            pending: AtomicU64::new(0),
            slots: [const { AtomicPtr::new(null_mut()) }; MAX_CPUS],
        }
    }

    /// The user root this CPU translates through, if any.
    pub fn active_root(&self) -> Option<PhysAddr> {
        match self.active_root.load(Ordering::Relaxed) {
            0 => None,
            root => Some(PhysAddr::new(root)),
        }
    }

    fn translates_through(&self, root: &Root) -> bool {
        self.active_root.load(Ordering::SeqCst) == root.table.as_u64()
    }

    /// Whether the CPU may still walk the tables of `root`: it translates
    /// through it, or has not left it yet. Looks in the order in which
    /// [`CpuTlb::switch`] writes, so that one that has a new root and is not
    /// leaving this one is done with it.
    fn may_walk(&self, root: &Root) -> bool {
        self.translates_through(root)
            || self.leaving_root.load(Ordering::Acquire) == root.table.as_u64()
    }

    /// Has `switch` make this CPU, whose interrupts are masked, translate
    /// through the user root `to`, or 0 for none. Until that is done the CPU
    /// walks the tables of the old root, so it says that it is leaving that
    /// one before it names the new one, and stops saying so after. A request
    /// that comes in between is served once interrupts are back on.
    #[inline]
    fn switch(&self, to: u64, switch: impl FnOnce()) {
        let from = self.active_root.load(Ordering::Relaxed);
        self.leaving_root.store(from, Ordering::Relaxed);
        self.active_root.store(to, Ordering::SeqCst);
        #[cfg(feature = "ktest")]
        pause::between();
        switch();
        self.leaving_root.store(0, Ordering::Release);
    }
}

/// Holds a CPU between the two steps of [`CpuTlb::switch`], for a test.
#[cfg(feature = "ktest")]
pub(crate) mod pause {
    use core::{
        sync::atomic::{AtomicBool, AtomicUsize, Ordering},
        time::Duration,
    };

    use crate::{percpu, time};

    /// How long the CPU is held once the test has seen that it is.
    const LENGTH: Duration = Duration::from_millis(20);
    /// How long it waits for the test to see it, whose own CPU the host may
    /// have taken away.
    const PATIENCE: Duration = Duration::from_secs(1);
    /// The CPU to hold once, plus one.
    pub static CPU: AtomicUsize = AtomicUsize::new(0);
    pub static IS_HELD: AtomicBool = AtomicBool::new(false);
    /// Whether the test has seen that it is held.
    pub static IS_SEEN: AtomicBool = AtomicBool::new(false);

    pub(super) fn between() {
        let me = percpu::this().id + 1;
        if CPU.load(Ordering::Relaxed) != me {
            return;
        }
        CPU.store(0, Ordering::Relaxed);
        IS_HELD.store(true, Ordering::SeqCst);
        let until = time::now() + PATIENCE;
        while !IS_SEEN.swap(false, Ordering::SeqCst) && time::now() < until {
            core::hint::spin_loop();
        }
        let until = time::now() + LENGTH;
        while time::now() < until {
            core::hint::spin_loop();
        }
        IS_HELD.store(false, Ordering::SeqCst);
    }
}

impl Default for CpuTlb {
    fn default() -> Self {
        Self::new()
    }
}

/// Whose translations changed.
#[derive(Clone, Copy)]
pub enum Scope<'a> {
    /// The kernel half, which every CPU translates through.
    Kernel,
    User(&'a Root),
}

impl Scope<'_> {
    pub fn table(self) -> PhysAddr {
        match self {
            Self::Kernel => kernel_root(),
            Self::User(root) => root.table,
        }
    }

    fn entries(self) -> Entries {
        match self {
            Self::Kernel => Entries::Kernel,
            Self::User(root) => Entries::User(root.tag),
        }
    }
}

#[derive(Clone, Copy)]
enum Pages {
    Some([u64; BATCH_PAGES], usize),
    All,
}

impl Pages {
    const NONE: Self = Self::Some([0; BATCH_PAGES], 0);

    fn flush(&self, entries: Entries, reach: Reach) {
        match self {
            Self::Some(pages, count) => CurrentArch::flush_pages(entries, &pages[..*count], reach),
            Self::All => CurrentArch::flush_all(entries, reach),
        }
    }
}

/// A shootdown on its sender's stack, which outlives every target's use of
/// it: the sender returns only once `remaining` is zero.
struct Request<'a> {
    scope: Scope<'a>,
    pages: Pages,
    action: Action,
    remaining: AtomicUsize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Action {
    Flush,
    /// Leave the root instead of flushing it, because it is about to be
    /// freed.
    Leave,
    /// Order the memory accesses of the CPU around this.
    Order(Also),
}

/// What a CPU does for a [`barrier`] besides ordering its memory accesses.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Also {
    Nothing,
    /// See code that changed before.
    SeeCode,
    /// Have its thread leave the restartable section of code that it is in.
    /// The barrier is for these CPUs alone.
    LeaveSection(CpuSet),
}

/// Leaves no user address mapped on this CPU.
pub fn deactivate() {
    let interrupts = CurrentArch::cpu().disable_interrupts();
    let tlb = &percpu::this().tlb;
    tlb.switch(0, || CurrentArch::switch_user_root(None, 0, false));
    CurrentArch::cpu().restore_interrupts(interrupts);
}

/// Leaves the user root as this CPU, whose interrupts are masked, is about to
/// halt. A shootdown would have to wake it there and wait for its answer: in
/// a virtual machine until the host runs the CPU again.
///
/// The idle task holds no user address, so nothing here needs the root. What
/// the TLB has of it stays under its tag, and stays current until somebody
/// changes a translation, who then takes this CPU's bit in [`Root::current`]
/// instead of asking it. Whatever task runs here next activates its root,
/// the one that ran last included, and finds by that bit whether to flush.
///
/// The CPU leaves by [`CpuTlb::switch`], as for any other root. A sender that
/// still sees it on the root, or on its way from there, asks it, and the
/// interrupt ends the halt at once.
///
/// Without tags each return would cost a flush, and where flushes broadcast
/// they wait for no CPU: the root stays there.
pub fn rest() {
    if !CurrentArch::FLUSH_BROADCASTS
        && CurrentArch::user_tags() > 1
        && percpu::this().tlb.active_root().is_some()
    {
        deactivate();
    }
}

/// The other CPUs that a change to a user root has to ask.
#[cfg(feature = "ktest")]
pub(crate) fn asked(root: &Root) -> CpuSet {
    CpuSet(targets(Scope::User(root), Action::Order(Also::Nothing)))
}

/// The CPUs that would come back to a user root without a flush.
#[cfg(feature = "ktest")]
pub(crate) fn keeping(root: &Root) -> CpuSet {
    CpuSet(root.current.load(Ordering::SeqCst))
}

/// All addresses, and none.
const EVERYWHERE: Range<u64> = 0..u64::MAX;
const NOWHERE: Range<u64> = Range {
    start: u64::MAX,
    end: 0,
};

/// Changed translations of one scope, flushed together, and the frames to
/// free once they are.
pub struct Batch<'a> {
    scope: Scope<'a>,
    pages: Pages,
    /// From the first address that changed to the last, for who does not
    /// have to drop all when `pages` has too many to name.
    span: Range<u64>,
    frames: Vec<PhysAddr>,
}

impl<'a> Batch<'a> {
    pub fn new(scope: Scope<'a>) -> Self {
        Self {
            scope,
            pages: Pages::NONE,
            span: NOWHERE,
            frames: Vec::new(),
        }
    }

    /// The translation of `virt` changed.
    pub fn page(&mut self, virt: VirtAddr) {
        self.reach(virt.as_u64()..virt.as_u64().saturating_add(PAGE_SIZE as u64));
        if let Pages::Some(pages, count) = &mut self.pages {
            if *count < BATCH_PAGES {
                pages[*count] = virt.as_u64();
                *count += 1;
            } else {
                self.pages = Pages::All;
            }
        }
    }

    /// Tables of `range` went, or more translations than are worth naming.
    pub fn everything(&mut self, range: Range<u64>) {
        self.reach(range);
        self.pages = Pages::All;
    }

    fn reach(&mut self, range: Range<u64>) {
        self.span.start = self.span.start.min(range.start);
        self.span.end = self.span.end.max(range.end);
    }

    /// Drops a reference to `frame`, whose translation the batch has, once no
    /// CPU can reach it any more.
    pub fn release(&mut self, frame: PhysAddr) {
        // This gives memory back, and there may be none for the list.
        if self.frames.try_reserve(1).is_err() {
            self.flush();
            frame::put_frames(frame);
            return;
        }
        self.frames.push(frame);
        if self.frames.len() >= BATCH_FRAMES {
            self.flush();
        }
    }

    /// Flushes the changed translations from every CPU that may hold them,
    /// then frees the frames held back.
    pub fn flush(&mut self) {
        let pages = core::mem::replace(&mut self.pages, Pages::NONE);
        let span = core::mem::replace(&mut self.span, NOWHERE);
        if !matches!(pages, Pages::Some(_, 0)) {
            shoot(self.scope, pages, &span, Action::Flush);
        }
        for frame in self.frames.drain(..) {
            frame::put_frames(frame);
        }
    }
}

impl Drop for Batch<'_> {
    fn drop(&mut self) {
        self.flush();
    }
}

/// Flushes `virt` from every CPU that may hold it.
pub fn flush_page(scope: Scope, virt: VirtAddr) {
    let mut batch = Batch::new(scope);
    batch.page(virt);
    batch.flush();
}

/// Drops what this CPU holds of `virt`, whose new entry grants more than the
/// old one. Another CPU that still uses the old entry faults, and then
/// comes here too.
pub fn flush_grant(root: &Root, virt: VirtAddr) {
    flush_grants(root, &[virt.as_u64()]);
}

/// [`flush_grant`] for each page of `virts`.
pub fn flush_grants(root: &Root, virts: &[u64]) {
    CurrentArch::flush_pages(Entries::User(root.tag), virts, Reach::ThisCpu);
}

/// Every other CPU that has to carry out `action` for `scope`. Those that
/// do not walk the tables of a user root lose their claim that its entries
/// are current, unless the entries stay as they are.
fn targets(scope: Scope, action: Action) -> u64 {
    let others = percpu::online().0 & !(1 << percpu::this().id);
    let Scope::User(root) = scope else {
        return others;
    };
    let translating = || {
        CpuSet(others)
            .iter()
            .filter(|&cpu| percpu::get(cpu).is_some_and(|cpu| cpu.tlb.may_walk(root)))
            .fold(0, |cpus, cpu| cpus | 1 << cpu)
    };
    let active = translating();
    match action {
        Action::Order(Also::LeaveSection(cpus)) => return active & cpus.0,
        Action::Order(_) => return active,
        Action::Flush | Action::Leave => {}
    }
    let stale = root.current.load(Ordering::SeqCst) & others & !active;
    if stale == 0 {
        return active;
    }
    // One of them may have entered the root since, and found its entries
    // current.
    root.current.fetch_and(!stale, Ordering::SeqCst);
    active | translating()
}

/// Those of `cpus` that have to be asked to flush what they hold of a user
/// root. For the others, which the host has off its own CPUs, it drops all
/// that their TLBs hold before they run on. What such a CPU did before counts
/// as done: the host says that it is off after its last store, between two
/// instructions.
///
/// It may be off anywhere in the kernel, with its interrupts masked as well.
/// So a flush says nothing about where the other CPUs are, on any
/// architecture: who walks the tables of a user root holds the lock of the
/// address space.
///
/// After that the TLB has nothing under the root's tag that is not true, so
/// [`Root::current`] may say so.
#[inline(never)]
fn running(cpus: u64) -> u64 {
    CpuSet(cpus)
        .iter()
        .filter(|&cpu| !stolen_time::flush_on_return(cpu))
        .fold(0, |cpus, cpu| cpus | 1 << cpu)
}

/// Orders the memory accesses of every CPU that runs in `scope` around this
/// call, as if each had executed a full barrier in the middle of it, and has
/// each do what `also` says.
///
/// A CPU that enters the scope later orders its accesses as it does.
pub fn barrier(scope: Scope, also: Also) {
    let interrupts = CurrentArch::cpu().disable_interrupts();
    shoot(scope, Pages::NONE, &NOWHERE, Action::Order(also));
    fence(Ordering::SeqCst);
    CurrentArch::cpu().restore_interrupts(interrupts);
}

/// Has the CPUs do `action` for `pages`, all of which `span` has.
fn shoot(scope: Scope, pages: Pages, span: &Range<u64>, action: Action) {
    // The entries changed before this. A CPU that enters the root later than
    // what follows looks sees them, and so does a virtual machine that is
    // made later.
    fence(Ordering::SeqCst);
    if let (Scope::User(root), Action::Flush | Action::Leave) = (scope, action) {
        // Before the CPUs, so that one that leaves its guest for the request
        // finds that something changed.
        root.nested.forget(span);
    }
    if CurrentArch::FLUSH_BROADCASTS && action == Action::Flush {
        let reach = match scope {
            Scope::User(root)
                if root.current.load(Ordering::SeqCst) & !(1 << percpu::this().id) == 0 =>
            {
                Reach::ThisCpu
            }
            _ => Reach::EveryCpu,
        };
        return pages.flush(scope.entries(), reach);
    }
    let request = Request {
        scope,
        pages,
        action,
        remaining: AtomicUsize::new(0),
    };
    handle(&request);
    if !percpu::ready() {
        return;
    }
    let mut targets = targets(scope, action);
    if targets == 0 {
        return;
    }
    // The host may have a CPU off that runs a guest, which goes on without a
    // look at what changed.
    let may_wait = matches!(scope, Scope::User(root) if !root.nested.is_any());
    if action == Action::Flush && may_wait {
        targets = running(targets);
        if targets == 0 {
            return;
        }
    }
    // Until the request is out of the slots again.
    let interrupts = CurrentArch::cpu().disable_interrupts();
    let me = percpu::this().id;
    request
        .remaining
        .store(targets.count_ones() as usize, Ordering::Relaxed);
    let pointer = (&raw const request).cast::<Request<'static>>().cast_mut();
    for cpu in CpuSet(targets).iter().filter_map(percpu::get) {
        cpu.tlb.slots[me].store(pointer, Ordering::Relaxed);
        cpu.tlb.pending.fetch_or(1 << me, Ordering::Release);
        smp::kick_now(cpu);
    }
    while request.remaining.load(Ordering::Acquire) != 0 {
        poll();
        spin_loop();
    }
    CurrentArch::cpu().restore_interrupts(interrupts);
}

/// Serves the shootdowns other CPUs sent this one, stops if one of them
/// failed, and resets the machine if its time is up. The IPI handler calls it,
/// and so does every loop that spins with interrupts masked.
pub fn poll() {
    fatal::stop_if_asked();
    trial::look();
    let tlb = &percpu::this().tlb;
    if tlb.pending.load(Ordering::Relaxed) == 0 {
        return;
    }
    let mut pending = tlb.pending.swap(0, Ordering::Acquire);
    while pending != 0 {
        let sender = pending.trailing_zeros() as usize;
        pending &= pending - 1;
        let request = unsafe { &*tlb.slots[sender].load(Ordering::Relaxed) };
        handle(request);
        request.remaining.fetch_sub(1, Ordering::Release);
    }
}

/// Carries out `request` on this CPU.
fn handle(request: &Request) {
    if let Action::Order(also) = request.action {
        fence(Ordering::SeqCst);
        match also {
            Also::Nothing => {}
            Also::SeeCode => CurrentArch::cpu().synchronize_code(),
            Also::LeaveSection(_) => rseq::interrupt(),
        }
        return;
    }
    if let Scope::User(root) = request.scope {
        let cpu = percpu::this();
        let active = cpu.tlb.translates_through(root);
        if request.action == Action::Leave {
            if active {
                deactivate();
            }
            return;
        }
        if !active {
            root.current.fetch_and(!(1 << cpu.id), Ordering::SeqCst);
            return;
        }
    }
    request.pages.flush(request.scope.entries(), Reach::ThisCpu);
}
