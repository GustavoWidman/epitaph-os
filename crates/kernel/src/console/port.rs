//! The transmitter of the boot serial port. What goes out waits in one
//! [`Queue`], and the port's interrupt fills the FIFO from it, so that nobody
//! waits for the line but who asks to. Kernel messages go the same way, in
//! the order of the output around them.
//!
//! Whoever writes sends the queue itself, by polling, while no interrupt
//! does: early in the boot, with `keep_bootcon` on the command line, and from
//! the moment the machine is about to stop. So does a message that finds the
//! queue full. A report from a kernel that may hang sends what waits, and
//! then goes to the port directly. None of them waits for long: a port that
//! takes no byte for a while counts as one that is not there, until it does.
//!
//! A machine that emulates the port may take bytes as fast as they are
//! written, and interrupt for more at once. The CPU that serves that would do
//! nothing else until the queue is empty, so a thread sends the rest, which
//! lets others run after each FIFO.
//!
//! An interrupt that gets lost is made up for by a timer, which runs only
//! while there is something to send and looks whether interrupts come.
//!
//! The terminal's state is locked before the port, and the log after it.
//! A message may come with any lock held, a run queue's included, so nothing
//! here takes another lock or wakes anyone for it: [`ask`] has the CPU do so
//! in an interrupt of its own.

use alloc::sync::Arc;
use core::{
    sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering},
    time::Duration,
};

use spin::Once;
use tty::{line::Queue, Tty};

use crate::{
    arch::{Arch, Cpu, CurrentArch, Platform, Serial},
    cmdline, percpu,
    sched::{
        self,
        timer::{self, Expiry, TimerKey},
        WaitQueue,
    },
    sync::{get_or_make, relax, IrqSpinLock, IrqSpinLockGuard},
    terminal, time,
};

pub(crate) type Guard = IrqSpinLockGuard<'static, ()>;

/// Whoever holds it changes the queue and drives the transmitter.
static PORT: IrqSpinLock<()> = IrqSpinLock::new(());
static QUEUE: Queue = Queue::new();
/// The interrupt sends what is in the queue. Otherwise whoever adds to it
/// does, before anything else.
static QUEUES: AtomicBool = AtomicBool::new(false);
/// Who sends what is in the queue: one of those below.
static SENDER: AtomicU8 = AtomicU8::new(NOBODY);
/// Nothing is there to be sent.
const NOBODY: u8 = 0;
/// The transmitter's interrupt, which is on.
const INTERRUPT: u8 = 1;
/// The thread, and the interrupt is off.
const THREAD: u8 = 2;

/// The thread runs, and waits here.
static HAS_THREAD: AtomicBool = AtomicBool::new(false);
static WORK: WaitQueue = WaitQueue::new();

/// What the terminal waits for, in the bits below.
static AWAITED: AtomicU8 = AtomicU8::new(0);
/// Its writers may go on.
const ROOM: u8 = 1 << 0;
/// All of its output is sent.
const END: u8 = 1 << 1;

/// An interrupt of the CPU's own is to do what a message could not.
static ASKED: AtomicBool = AtomicBool::new(false);

/// How often the interrupt or the thread sent something.
static SERVED: AtomicU32 = AtomicU32::new(0);
/// `SERVED` when the timer last looked.
static SEEN: AtomicU32 = AtomicU32::new(0);
/// Where the timer is: not needed, to be armed, or armed.
static TIMER: AtomicU8 = AtomicU8::new(TIMER_OFF);
const TIMER_OFF: u8 = 0;
const TIMER_WANTED: u8 = 1;
const TIMER_ARMED: u8 = 2;

/// The last byte that went to the port.
static LAST: AtomicU8 = AtomicU8::new(b'\n');

/// How often the timer looks for interrupts, and how soon it comes back for
/// more once they stay away: about when a FIFO is empty again.
const LOOK: Duration = Duration::from_millis(200);
const PACE: Duration = Duration::from_millis(2);

/// How long the thread leaves the port to others after each FIFO.
const GAP: Duration = Duration::from_micros(1);

/// The longest a full FIFO takes at the speeds that consoles have.
pub(crate) const LAST_BYTES: Duration = Duration::from_millis(100);

/// How long a port may go without room before it counts as stuck. The other
/// end of an emulated one is a program, which its host may keep from reading.
const STUCK_AFTER: Duration = Duration::from_secs(1);
/// How often to look for room before there is a clock, for about as long.
const LOOKS: u32 = 1 << 20;
/// The port has had no room for longer than [`STUCK_AFTER`].
static STUCK: AtomicBool = AtomicBool::new(false);

/// How long a machine that is about to stop waits for whoever has the port.
/// Nothing hangs, but a host may pause a virtual CPU for longer than
/// [`take_over`] would wait, and what it sends then would run into the rest.
const LAST_WAIT: Duration = Duration::from_secs(2);

fn serial() -> &'static impl Serial {
    CurrentArch::serial()
}

/// What the tests ask of the port.
#[cfg(feature = "ktest")]
pub(crate) mod tap {
    use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, AtomicUsize, Ordering};

    /// How many of the next interrupts are to be lost.
    pub(crate) static LOSE: AtomicU32 = AtomicU32::new(0);
    /// The transmitter is never to have room.
    pub(crate) static CLOG: AtomicBool = AtomicBool::new(false);

    const SIZE: usize = 256 << 10;
    static BYTES: [AtomicU8; SIZE] = [const { AtomicU8::new(0) }; SIZE];
    /// How many bytes went to the port. The last ones are in `BYTES`.
    static COUNT: AtomicUsize = AtomicUsize::new(0);

    pub(super) fn take(byte: u8) {
        let at = COUNT.fetch_add(1, Ordering::Relaxed);
        BYTES[at % SIZE].store(byte, Ordering::Release);
    }

    pub(super) fn loses_interrupt() -> bool {
        let less = |left: u32| left.checked_sub(1);
        LOSE.try_update(Ordering::SeqCst, Ordering::SeqCst, less)
            .is_ok()
    }

    /// Does what the transmit interrupt does.
    pub(crate) fn interrupt() {
        super::serve();
    }

    /// Whether nothing waits that may be sent.
    pub(crate) fn is_empty() -> bool {
        super::QUEUE.is_empty()
    }

    /// Whether some CPU has the timer that looks after the port.
    pub(crate) fn is_watched() -> bool {
        super::TIMER.load(Ordering::Relaxed) != super::TIMER_OFF
    }

    /// Whether something is awaited that nobody was told of yet.
    pub(crate) fn is_awaited() -> bool {
        super::AWAITED.load(Ordering::Relaxed) != 0
    }

    /// Whether a CPU is to interrupt itself and did not yet.
    pub(crate) fn is_asked() -> bool {
        super::ASKED.load(Ordering::Relaxed)
    }

    /// Keeps the port from everyone.
    pub(crate) fn lock() -> super::Guard {
        super::lock()
    }

    /// Sends all that waits, and then `bytes`. The caller has the port.
    pub(crate) fn send(bytes: &[u8]) {
        super::drain();
        super::send(bytes.iter().copied());
    }

    /// Does what comes before the machine stops, and then has the queue back.
    pub(crate) fn finish() {
        let queues = super::QUEUES.load(Ordering::Acquire);
        super::finish();
        super::QUEUES.store(queues, Ordering::Release);
    }

    pub(crate) fn count() -> usize {
        COUNT.load(Ordering::Relaxed)
    }

    /// What went to the port after the first `start` bytes.
    pub(crate) fn since(start: usize) -> alloc::vec::Vec<u8> {
        let read = |at: usize| BYTES[at % SIZE].load(Ordering::Acquire);
        (start..count()).map(read).collect()
    }
}

/// Has the interrupt send from here on, unless the command line keeps the
/// console of the early boot or no interrupt would come.
pub(crate) fn start_queue() {
    let keeps = cmdline::options().any(|option| option == "keep_bootcon");
    if !keeps && serial().can_interrupt() {
        let has_thread = sched::spawn("serial", send_in_thread).is_ok();
        HAS_THREAD.store(has_thread, Ordering::Release);
        QUEUES.store(true, Ordering::Release);
    }
}

pub(super) fn lock() -> Guard {
    PORT.lock()
}

/// How many bytes [`put`] takes at once. It takes them all for a port that is
/// stuck, and sends none.
fn room() -> usize {
    let room = serial().room();
    #[cfg(feature = "ktest")]
    let room = match tap::CLOG.load(Ordering::Relaxed) {
        true => 0,
        false => room,
    };
    match room {
        0 if STUCK.load(Ordering::Relaxed) => usize::MAX,
        0 => 0,
        _ => {
            STUCK.store(false, Ordering::Relaxed);
            room
        }
    }
}

/// Waits until the transmitter has room, but not for one that got stuck: the
/// caller may be a panic that is to restart the machine.
fn wait_for_room() -> usize {
    let start = time::runs().then(time::now);
    let mut looks = 0;
    loop {
        let room = room();
        if room > 0 {
            return room;
        }
        looks += 1;
        let is_stuck = match start {
            Some(start) => time::now().saturating_duration_since(start) > STUCK_AFTER,
            None => looks > LOOKS,
        };
        STUCK.store(is_stuck, Ordering::Relaxed);
        relax();
    }
}

/// Fills the transmitter from the queue, with no more than `most` bytes.
fn fill(most: usize) {
    let mut left = most;
    while left > 0 {
        let room = room().min(left);
        if room == 0 {
            return;
        }
        for _ in 0..room {
            let Some(byte) = QUEUE.next() else {
                return;
            };
            put(byte);
        }
        left -= room;
    }
}

fn put(byte: u8) {
    if STUCK.load(Ordering::Relaxed) {
        return;
    }
    #[cfg(feature = "ktest")]
    tap::take(byte);
    LAST.store(byte, Ordering::Relaxed);
    serial().put(byte);
}

/// Sends all that may be sent, by polling.
fn drain() {
    loop {
        fill(usize::MAX);
        if QUEUE.is_empty() {
            return;
        }
        wait_for_room();
    }
}

/// Sends `bytes` past the queue, by polling.
pub(super) fn send(bytes: impl IntoIterator<Item = u8>) {
    let mut room = 0;
    for byte in bytes {
        if room == 0 {
            room = wait_for_room();
        }
        put(byte);
        room -= 1;
    }
}

/// Ends a line that a program left unfinished, for a report that is to start
/// one of its own.
pub(super) fn end_line() {
    if LAST.load(Ordering::Relaxed) != b'\n' {
        send(*b"\r\n");
    }
}

/// Sees to it that what was added to the queue gets sent. The caller holds
/// the port.
fn go_on() {
    if !QUEUES.load(Ordering::Acquire) {
        return drain();
    }
    if QUEUE.is_empty() || SENDER.load(Ordering::Relaxed) != NOBODY {
        return;
    }
    // Set first: an interrupt for received bytes that finds nobody sending
    // leaves the transmitter alone, and may have been the last until this one.
    SENDER.store(INTERRUPT, Ordering::SeqCst);
    if !serial().start_sending() {
        fill(serial().fifo());
        if QUEUE.is_empty() {
            serial().stop_sending();
            SENDER.store(NOBODY, Ordering::Relaxed);
            return;
        }
    }
    if moves_timer(TIMER_OFF, TIMER_WANTED) {
        ask();
    }
}

/// Sends the next bytes, and says who is to send those after them. The caller
/// holds the port.
fn send_some() -> u8 {
    fill(serial().fifo());
    let next = if QUEUE.is_empty() {
        NOBODY
    } else if is_fast() && HAS_THREAD.load(Ordering::Acquire) {
        THREAD
    } else {
        INTERRUPT
    };
    SENDER.store(next, Ordering::SeqCst);
    next
}

/// Whether the port has sent already what it just got, as no line can.
fn is_fast() -> bool {
    #[cfg(feature = "ktest")]
    if tap::LOSE.load(Ordering::Relaxed) != 0 {
        return false;
    }
    serial().is_idle()
}

/// The transmitter's part of the port's interrupt.
pub(super) fn serve() {
    if SENDER.load(Ordering::SeqCst) != INTERRUPT {
        return;
    }
    let (next, is_awaited) = {
        // A CPU that hangs with the port is not to take this one along. The
        // timer sends the rest should it let go.
        let Some(_port) = PORT.lock_patiently() else {
            return serial().stop_sending();
        };
        // The timer may have sent in its place meanwhile and turned it off.
        if SENDER.load(Ordering::Relaxed) != INTERRUPT {
            return;
        }
        #[cfg(feature = "ktest")]
        if tap::loses_interrupt() {
            return serial().stop_sending();
        }
        SERVED.fetch_add(1, Ordering::Relaxed);
        let next = send_some();
        serial().served(next == INTERRUPT);
        (next, take_awaited(QUEUE.unsent()))
    };
    if next == THREAD {
        WORK.wake_one();
    }
    if is_awaited {
        terminal::console::sent();
    }
}

/// The thread that sends to a port as fast as this one.
fn send_in_thread() {
    loop {
        WORK.wait_until(|| (SENDER.load(Ordering::Acquire) == THREAD).then_some(()));
        let is_awaited = {
            let Some(_port) = PORT.lock_patiently() else {
                sched::sleep(LOOK);
                continue;
            };
            // Someone may have sent it all since.
            if SENDER.load(Ordering::Relaxed) == THREAD {
                SERVED.fetch_add(1, Ordering::Relaxed);
                if send_some() == INTERRUPT {
                    serial().start_sending();
                }
            }
            take_awaited(QUEUE.unsent())
        };
        if is_awaited {
            terminal::console::sent();
        }
        // Whoever waits for the port gets it here, and then others the CPU.
        let end = time::now() + GAP;
        while time::now() < end {
            relax();
        }
        sched::reschedule_if_needed();
    }
}

/// Which of the things awaited have come, with `unsent` bytes of output left.
fn came(unsent: usize) -> u8 {
    let room = if unsent < tty::WAKE_BELOW { ROOM } else { 0 };
    let end = if unsent == 0 { END } else { 0 };
    AWAITED.load(Ordering::Relaxed) & (room | end)
}

/// Whether something came that was awaited, which it is no more. The caller
/// holds the port.
fn take_awaited(unsent: usize) -> bool {
    let came = came(unsent);
    if came != 0 {
        AWAITED.fetch_and(!came, Ordering::Relaxed);
    }
    came != 0
}

/// Has [`terminal::console::sent`] called once all output is sent.
pub(crate) fn await_end() {
    let port = PORT.lock_patiently();
    AWAITED.fetch_or(END, Ordering::Relaxed);
    if port.is_none() {
        leave_to_timer();
    }
}

/// How much of the terminal's output is left to send.
pub(crate) fn unsent() -> usize {
    QUEUE.unsent()
}

/// Whether the last bit has left the port.
pub(crate) fn is_idle() -> bool {
    serial().is_idle()
}

/// Takes what the terminal has for the line. Returns whether those that wait
/// for it may go on.
pub(crate) fn transmit(tty: &mut Tty) -> bool {
    let is_same =
        tty.pending_output() == 0 && !tty.has_orders() && tty.is_stopped() == QUEUE.is_held();
    if is_same {
        tty.set_unsent(QUEUE.unsent());
        return false;
    }
    let _port = PORT.lock();
    if tty.take_discard() {
        QUEUE.discard();
    }
    if let Some(byte) = tty.take_urgent() {
        QUEUE.put_first(byte);
    }
    let mut chunk = [0; 256];
    loop {
        let count = tty.transmit(&mut chunk);
        if count == 0 {
            break;
        }
        QUEUE.write(&chunk[..count]);
    }
    QUEUE.hold(tty.is_stopped());
    go_on();
    tty.set_unsent(QUEUE.unsent());
    if tty.unsent() >= tty::WAKE_BELOW {
        AWAITED.fetch_or(ROOM, Ordering::Relaxed);
    }
    take_awaited(tty.unsent())
}

/// Starts a message, which goes after all that is in the queue. The caller
/// holds the port until [`end_message`].
pub(super) fn begin_message() {
    while !QUEUE.begin() {
        make_room();
    }
}

pub(super) fn add_to_message(mut text: &[u8]) {
    loop {
        text = &text[QUEUE.say(text)..];
        if text.is_empty() {
            return;
        }
        make_room();
    }
}

/// Sends some of a full queue, by polling.
fn make_room() {
    wait_for_room();
    fill(serial().fifo());
}

pub(super) fn end_message() {
    go_on();
    ask_if_awaited();
}

/// Whether output waits for the port.
#[cfg(feature = "ktest")]
pub(crate) fn is_sending() -> bool {
    SENDER.load(Ordering::Acquire) != NOBODY
}

/// Leaves it to an interrupt to tell the terminal of what was sent.
fn ask_if_awaited() {
    if came(QUEUE.unsent()) != 0 {
        ask();
    }
}

/// Has the calling CPU interrupt itself, which [`deliver`] answers once it
/// holds no lock.
fn ask() {
    if !ASKED.swap(true, Ordering::AcqRel) {
        CurrentArch::send_kick(percpu::this().hardware_id);
    }
}

/// The interrupt of [`ask`].
pub(crate) fn deliver() {
    if !ASKED.load(Ordering::Relaxed) || !ASKED.swap(false, Ordering::AcqRel) {
        return;
    }
    let is_awaited = {
        let Some(_port) = PORT.lock_patiently() else {
            return leave_to_timer();
        };
        take_awaited(QUEUE.unsent())
    };
    if moves_timer(TIMER_WANTED, TIMER_ARMED) {
        arm_timer();
    }
    if is_awaited {
        terminal::console::sent();
    }
}

/// Whether [`TIMER`] was `from`, and is `to` from here on.
fn moves_timer(from: u8, to: u8) -> bool {
    TIMER
        .compare_exchange(from, to, Ordering::AcqRel, Ordering::Relaxed)
        .is_ok()
}

/// Has the timer look for what is awaited, for a caller that got no port: a CPU
/// that hangs with it is not to take this one along. The timer comes back
/// until it has the port.
fn leave_to_timer() {
    // One that is armed looks for it before it ends, even if that is right now.
    if TIMER.swap(TIMER_ARMED, Ordering::AcqRel) != TIMER_ARMED {
        arm_timer();
    }
}

/// Arms the timer, for who set [`TIMER`] to [`TIMER_ARMED`].
fn arm_timer() {
    static WATCH: Once<Arc<Watch>> = Once::new();
    let watch = get_or_make(&WATCH, || Arc::new(Watch)).clone();
    SEEN.store(SERVED.load(Ordering::Relaxed), Ordering::Relaxed);
    timer::arm(time::now() + LOOK, watch);
}

/// The timer that looks whether interrupts come while there is something to
/// send, and sends in place of those that do not.
struct Watch;

impl Expiry for Watch {
    fn expire(self: Arc<Self>, _: TimerKey) {
        let (sender, next, is_awaited) = {
            // A CPU that hangs with the port is not to take this one along.
            let Some(_port) = PORT.try_lock() else {
                timer::arm(time::now() + PACE, self);
                return;
            };
            let served = SERVED.load(Ordering::Relaxed);
            let comes = SEEN.swap(served, Ordering::Relaxed) != served;
            let mut sender = SENDER.load(Ordering::Relaxed);
            if !comes && sender != NOBODY {
                sender = send_some();
                // The interrupt may just be late, on a CPU that masks them. Left
                // on with nothing for it to send, it would come for ever.
                if sender == INTERRUPT {
                    serial().start_sending();
                } else {
                    serial().stop_sending();
                }
            }
            let next = match (sender, comes) {
                (NOBODY, _) => None,
                (_, true) => Some(LOOK),
                (_, false) => Some(PACE),
            };
            if next.is_none() {
                // Whoever left something to this timer without the port did so
                // before, and it is seen below, or arms it again.
                TIMER.swap(TIMER_OFF, Ordering::AcqRel);
            }
            (sender, next, take_awaited(QUEUE.unsent()))
        };
        if sender == THREAD {
            WORK.wake_one();
        }
        if let Some(next) = next {
            timer::arm(time::now() + next, self);
        }
        if is_awaited {
            terminal::console::sent();
        }
    }
}

/// Takes the port for a report, unless a CPU that hangs or stopped holds it,
/// and sends all that waits before it.
pub(super) fn take_over() -> Option<Guard> {
    let port = PORT.lock_patiently();
    drain();
    port
}

/// Gives the port back after a report.
pub(super) fn give_back(port: Option<Guard>) {
    if QUEUES.load(Ordering::Relaxed) {
        ask_if_awaited();
    }
    drop(port);
}

/// [`take_over`] for good: from here on whoever writes sends it at once.
pub(crate) fn hold() -> Option<Guard> {
    QUEUES.store(false, Ordering::Release);
    take_over()
}

/// Sends all that waits, to the last bit, before the machine goes off or
/// starts again.
pub(crate) fn finish() {
    // One that came while this gives up on the port would wait for it.
    let interrupts_enabled = CurrentArch::cpu().disable_interrupts();
    // Without a queue all that was written is sent, and the caller may hold
    // the port.
    if QUEUES.swap(false, Ordering::AcqRel) {
        let _port = PORT.lock_within(LAST_WAIT);
        drain();
    }
    if time::runs() {
        let deadline = time::now() + LAST_BYTES;
        while !serial().is_idle() && time::now() < deadline {
            relax();
        }
    }
    CurrentArch::cpu().restore_interrupts(interrupts_enabled);
}
