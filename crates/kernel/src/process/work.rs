//! Work that others leave for a thread to do in its own context, with its
//! address space and its files: what is left of an asynchronous request
//! once a device, a timer or another task has done its part.
//!
//! A thread does its work on the way back to user mode and where it waits
//! for the results. Work interrupts a wait as a signal does: a call that
//! restarts by itself is made again after it, and one that does not goes
//! through [`through`].
//!
//! What comes after the thread has ended goes to a kernel thread, which has
//! none of that context: it begins a timeout that repeats again, and only says
//! of any other request that it is over.

use alloc::sync::Arc;
use core::{
    iter, mem,
    ops::Deref,
    pin::Pin,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};

use abi::Errno;
use line::Line;
use spin::Once;
use vfs::PollEvents;

use super::{current, signal};
use crate::{
    irq, kprintln,
    poll::{self, Head},
    sched::{self, Task, WaitQueue},
    sync::IrqSpinLock,
    syscall::between_steps,
    time::Instant,
};

/// Who does a piece of work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum By {
    /// The thread it was left for.
    Owner,
    /// The same as it ends or runs another program: it says what is over, and
    /// begins nothing, as others could keep it busy for good, and as the next
    /// program may have privileges that this one has not.
    Leaver,
    /// A kernel thread, as the owner has ended.
    Kernel,
}

/// Something to do, which is left for one thread at a time.
pub trait Work: Send + Sync {
    fn run(self: Arc<Self>, by: By);

    /// Where it is while it is left, so that leaving it takes no memory. Nobody
    /// else puts anything there.
    fn place(&self) -> Pin<&Place>;

    /// Whether it ends a transfer, which its thread waits for before it ends.
    /// That stays as it is while the work is left.
    fn is_transfer(&self) -> bool {
        false
    }

    /// Whether its thread sees to it before it rests, as it does to what a disk
    /// works on. That stays as it is while the work is left.
    fn comes_before_rest(&self) -> bool {
        self.is_transfer()
    }
}

/// Where work is that is left.
pub type Place = line::Place<Arc<dyn Work>>;

/// Work that is left, in the order it came.
#[derive(Default)]
pub struct Works(Line<Arc<dyn Work>>);

impl Works {
    pub const fn new() -> Works {
        Works(Line::new())
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Adds `work`, which is not left yet.
    pub fn push(&mut self, work: Arc<dyn Work>) {
        self.0.push(work.place(), work.clone());
    }

    /// Takes out the transfers.
    pub fn take_transfers(&mut self) -> Works {
        let mut transfers = Works::new();
        self.0.extract(
            u32::MAX,
            |work| work.is_transfer(),
            |work| transfers.push(work),
        );
        transfers
    }
}

impl Iterator for Works {
    type Item = Arc<dyn Work>;

    fn next(&mut self) -> Option<Arc<dyn Work>> {
        self.0.take_first()
    }
}

/// A field whose destructor may take a lock held by an interrupted task.
/// Move it to the worker only if its owner dies on the interrupt stack.
/// In particular, this needs no guess about which Arc will be the last.
pub struct DropInTask<T: Send + Sync + 'static>(Option<T>);

impl<T: Send + Sync + 'static> From<T> for DropInTask<T> {
    fn from(value: T) -> Self {
        Self(Some(value))
    }
}

impl<T: Send + Sync + 'static> Deref for DropInTask<T> {
    type Target = T;

    fn deref(&self) -> &T {
        self.0.as_ref().expect("taken only at drop")
    }
}

impl<T: Send + Sync + 'static> Drop for DropInTask<T> {
    fn drop(&mut self) {
        if irq::on_stack() {
            orphan(Arc::new(Dropped {
                _value: Self(self.0.take()),
                place: Place::new(),
            }));
        }
    }
}

/// What an interrupt would have dropped.
struct Dropped<T: Send + Sync + 'static> {
    _value: DropInTask<T>,
    place: Place,
}

impl<T: Send + Sync + 'static> Work for Dropped<T> {
    fn run(self: Arc<Self>, _: By) {
        drop(self);
    }

    fn place(&self) -> Pin<&Place> {
        // SAFETY: each is made in an `Arc`, which it never leaves.
        unsafe { Pin::new_unchecked(&self.place) }
    }
}

/// The work left for one thread.
pub(super) struct Queue {
    left: IrqSpinLock<Left>,
    /// Whether there is any, so that looking for it takes no lock.
    any: AtomicBool,
    /// Transfers under way that need the thread when they finish, which
    /// they do soon whatever happens. The thread waits for them before it
    /// ends.
    expected: AtomicUsize,
    /// The thread is [`Attending`].
    is_attended: AtomicBool,
}

struct Left {
    work: Works,
    /// The thread was told of it, wherever it is, and takes all there is by
    /// then.
    is_called: bool,
    /// The thread has ended.
    closed: bool,
}

impl Queue {
    pub(super) const fn new() -> Queue {
        Queue {
            left: IrqSpinLock::new(Left {
                work: Works::new(),
                is_called: false,
                closed: false,
            }),
            any: AtomicBool::new(false),
            expected: AtomicUsize::new(0),
            is_attended: AtomicBool::new(false),
        }
    }

    #[inline]
    pub(super) fn has_any(&self) -> bool {
        self.any.load(Ordering::Acquire)
    }

    fn take(&self) -> Works {
        let mut left = self.left.lock();
        self.any.store(false, Ordering::Relaxed);
        left.is_called = false;
        mem::take(&mut left.work)
    }

    /// Takes no more work, unless some is left or expected.
    fn close(&self) -> bool {
        let mut left = self.left.lock();
        // Whoever was expected left its work before it stopped being so.
        let idle = self.expected.load(Ordering::Acquire) == 0 && left.work.is_empty();
        left.closed |= idle;
        idle
    }
}

/// Leaves `work` for `task` to do soon, whatever it is doing. May be called
/// from an interrupt handler.
pub fn leave(task: &Arc<Task>, work: Arc<dyn Work>) {
    put(task, work, false);
}

/// [`leave`] for a thread that is in no hurry: one that runs its program does
/// the work the next time it is in the kernel.
pub fn leave_quietly(task: &Arc<Task>, work: Arc<dyn Work>) {
    put(task, work, true);
}

/// Leaves `work` and tells `task` of it, unless that has ended or has yet to
/// come for what was left before. An interrupt for each piece would cost a
/// thread that is behind more than the work itself.
fn put(task: &Arc<Task>, work: Arc<dyn Work>, is_quiet: bool) {
    let Some(thread) = task.user() else {
        return orphan(work);
    };
    {
        let mut left = thread.work.left.lock();
        if !left.closed {
            let knows = left.is_called || is_quiet && !left.work.is_empty();
            left.is_called |= !is_quiet;
            left.work.push(work);
            thread.work.any.store(true, Ordering::Release);
            drop(left);
            if knows {
                return;
            }
            thread.notify();
            task.set_woken();
            return match is_quiet || thread.work.is_attended.load(Ordering::Relaxed) {
                true => sched::wake(task),
                false => sched::interrupt(task),
            };
        }
    }
    orphan(work);
}

/// Leaves `work` for `task`, which has not run yet and does it before it goes
/// to user mode.
pub fn leave_ahead(task: &Arc<Task>, work: Arc<dyn Work>) {
    let thread = task.user().expect("a user task");
    thread.work.left.lock().work.push(work);
    thread.work.any.store(true, Ordering::Release);
    thread.notify();
}

/// Whether the thread of `task` has ended and does no more work.
pub fn is_over(task: &Task) -> bool {
    let thread = task.user();
    thread.is_none_or(|thread| thread.work.left.lock().closed)
}

/// The calling thread is in the kernel until this is dropped, and finds what
/// is left for it on its way out. Another CPU that leaves work wakes it if it
/// sleeps, and sends it no interrupt: that would cost both of them, and the
/// file that has the news is locked meanwhile.
pub struct Attending(());

impl Attending {
    pub(crate) fn new() -> Attending {
        let current = current();
        let queue = &current.thread().work;
        queue.is_attended.store(true, Ordering::Relaxed);
        Attending(())
    }
}

impl Drop for Attending {
    /// The thread takes its notice after this. Whoever gives one later than
    /// that sees that nobody attends.
    fn drop(&mut self) {
        let current = current();
        let queue = &current.thread().work;
        queue.is_attended.store(false, Ordering::Relaxed);
    }
}

/// Whether work is left for the calling thread.
pub fn is_left() -> bool {
    current().thread().work.has_any()
}

/// Does the work left for the calling thread; reports whether there was
/// any. The caller holds no lock.
pub fn run() -> bool {
    run_by(By::Owner)
}

fn run_by(by: By) -> bool {
    let current = current();
    let queue = &current.thread().work;
    if !queue.has_any() {
        return false;
    }
    let work = queue.take();
    let some = !work.is_empty();
    run_each(work, by);
    some
}

/// Does all of `work`, and lets others run after each piece. A thread that is
/// killed amid it begins nothing more. The caller holds no lock.
pub fn run_each(work: impl Iterator<Item = Arc<dyn Work>>, mut by: By) {
    let mut work = work.peekable();
    while let Some(one) = work.next() {
        one.run(by);
        match by {
            // The caller looks for signals after the last.
            By::Owner if work.peek().is_some() => {
                if between_steps() == Err(Errno::EINTR) {
                    by = By::Leaver;
                }
            }
            // It waits for no memory, as others may wait for what it has.
            _ => sched::reschedule_if_needed(),
        }
    }
}

/// Makes a call that waits, again each time that work interrupts it.
pub fn through<T>(mut call: impl FnMut() -> Result<T, Errno>) -> Result<T, Errno> {
    loop {
        let result = call();
        let interrupted = matches!(result, Err(Errno::EINTR));
        if !interrupted || signal::has_arrived() {
            return result;
        }
        current().thread().forget_restart();
        run();
    }
}

/// Keeps a thread from ending before a transfer of its has finished.
pub struct Expected(Arc<Task>);

impl Expected {
    /// For the calling thread.
    pub(crate) fn new() -> Expected {
        let current = current();
        let queue = &current.thread().work;
        queue.expected.fetch_add(1, Ordering::Relaxed);
        Expected(current.task().clone())
    }

    /// For the thread of `task`, unless it has ended.
    pub fn by(task: &Arc<Task>) -> Option<Expected> {
        let queue = &task.user()?.work;
        let left = queue.left.lock();
        if left.closed {
            return None;
        }
        queue.expected.fetch_add(1, Ordering::Relaxed);
        Some(Expected(task.clone()))
    }

    /// The thread.
    pub fn task(&self) -> &Arc<Task> {
        &self.0
    }
}

impl Drop for Expected {
    fn drop(&mut self) {
        let thread = self.0.user().expect("made for a thread");
        if thread.work.expected.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.0.set_woken();
            sched::wake(&self.0);
        }
    }
}

/// Waits until `ready` returns a value, which it checks again whenever
/// `head` announces something, and does the work that comes meanwhile. No
/// signal interrupts the wait.
pub fn attend<T>(head: &Head, mut ready: impl FnMut() -> Option<T>) -> T {
    let current = current();
    let queue = &current.thread().work;
    loop {
        run();
        let found = head.wait_kernel(PollEvents::IN, None, || match ready() {
            Some(value) => Some(Some(value)),
            None => queue.has_any().then_some(None),
        });
        if let Some(Some(value)) = found {
            return value;
        }
    }
}

/// Waits for the transfers under way that need the calling thread, and does
/// the work they leave without beginning what was to follow it.
pub fn settle() {
    settle_by(By::Leaver);
}

/// Waits for the transfers under way that need the calling thread, and does all
/// the work that is left for it.
pub fn finish_transfers() {
    settle_by(By::Owner);
}

fn settle_by(by: By) {
    let current = current();
    let queue = &current.thread().work;
    while run_by(by) || queue.expected.load(Ordering::Acquire) > 0 {
        let ready =
            || (queue.has_any() || queue.expected.load(Ordering::Acquire) == 0).then_some(());
        poll::block(None, None, ready).expect("nothing interrupts it");
    }
}

/// Does the last work of the calling thread, which ends. What comes later is
/// the kernel's to do.
pub(super) fn finish() {
    loop {
        settle();
        if current().thread().work.close() {
            return;
        }
    }
}

/// Work left for the kernel thread, including by interrupts.
struct Orphans {
    left: IrqSpinLock<LeftToKernel>,
    come: WaitQueue,
    /// Announces that the thread is done with a piece.
    done: WaitQueue,
}

struct LeftToKernel {
    work: Works,
    /// The thread is at a piece.
    is_busy: bool,
    /// How many more it may begin while somebody has it stop.
    allowed: Option<usize>,
}

static ORPHANS: Orphans = Orphans {
    left: IrqSpinLock::new(LeftToKernel {
        work: Works::new(),
        is_busy: false,
        allowed: None,
    }),
    come: WaitQueue::new(),
    done: WaitQueue::new(),
};

impl LeftToKernel {
    /// Holds what comes after the first call, once all that came before that
    /// is done. Interrupts may leave more all the time.
    fn hold(&mut self) -> Option<Held> {
        let allowed = *self.allowed.get_or_insert(self.work.len());
        // Not made if it is not returned, as its end takes the lock.
        (!self.is_busy && allowed == 0).then(|| Held(()))
    }

    fn next(&mut self) -> Option<Arc<dyn Work>> {
        let work = match &mut self.allowed {
            Some(0) => None,
            Some(allowed) => {
                *allowed -= 1;
                self.work.next()
            }
            None => self.work.next(),
        };
        self.is_busy = work.is_some();
        work
    }
}

/// Nobody does the work of threads that have ended until this is dropped.
pub struct Held(());

/// Has the kernel thread stop once all is done that is left for it by now, or
/// gives up at `deadline`. Whoever waits for some of that, as for the end of a
/// namespace, finds it done. One at a time may ask.
pub fn hold_orphans(deadline: Instant) -> Option<Held> {
    let hold = || ORPHANS.left.lock().hold();
    let held = ORPHANS.done.wait_until_deadline(Some(deadline), hold);
    if held.is_none() {
        let_go();
    }
    held
}

impl Drop for Held {
    fn drop(&mut self) {
        let_go();
    }
}

fn let_go() {
    ORPHANS.left.lock().allowed = None;
    ORPHANS.come.wake_one();
}

/// Leaves `work` for a kernel thread. May be called from an interrupt.
pub fn orphan(work: Arc<dyn Work>) {
    ORPHANS.left.lock().work.push(work);
    ORPHANS.come.wake_one();
}

/// Starts the kernel thread that does the work of threads that have ended,
/// before any thread can have some.
pub fn start_orphans() {
    static STARTED: Once<()> = Once::new();
    STARTED.call_once(|| {
        let started = sched::spawn_large("orphaned_work", || loop {
            let work = ORPHANS.come.wait_until(|| ORPHANS.left.lock().next());
            run_each(iter::once(work), By::Kernel);
            ORPHANS.left.lock().is_busy = false;
            ORPHANS.done.wake_all();
        });
        if started.is_err() {
            kprintln!("Epitaph no memory for the thread of orphaned work");
        }
    });
}
