//! The log: what the kernel says, and what programs write to `/dev/kmsg`. A
//! message goes into a ring in memory, and to the serial console too if it is
//! bad enough. Any context may say something, with any lock held.

pub mod kmsg;
pub mod record;
pub mod syslog;

use core::{
    fmt,
    sync::atomic::{AtomicBool, AtomicU32, Ordering},
};

use alloc::sync::Arc;
pub use klog::Level;
use klog::{Priority, Ring, TEXT_MAX};
use spin::Once;
use vfs::PollEvents;

use crate::{
    arch::{CurrentArch, Platform},
    cmdline, console, percpu,
    poll::Head,
    sync::{IrqSpinLock, IrqSpinLockGuard},
    time,
};

/// How much the log holds.
pub const SIZE: usize = 128 << 10;

/// The last messages. Its lock is the last that anyone takes.
static LOG: IrqSpinLock<Ring<SIZE>> = IrqSpinLock::new(Ring::new());

/// `CONSOLE_LOGLEVEL_MOTORMOUTH`
const EVERY_LEVEL: u32 = 15;

/// How many messages programs may cause from one source, such as an opening
/// of `/dev/kmsg`, in how many nanoseconds.
pub const BURST: u32 = 10;
pub const PERIOD: u64 = 5_000_000_000;

/// Who waits for messages, once anyone ever did.
static READERS: Once<Arc<Head>> = Once::new();
/// Messages have come that `READERS` have not heard of.
static NEWS: AtomicBool = AtomicBool::new(false);

/// The levels of `/proc/sys/kernel/printk`.
pub struct Levels {
    /// The console shows what is worse than this.
    pub console: AtomicU32,
    /// What a message that names no level has.
    pub message: AtomicU32,
    /// The lowest that `syslog` sets `console` to.
    pub least: AtomicU32,
    /// What `console` was at first.
    pub first: AtomicU32,
}

pub static LEVELS: Levels = Levels {
    console: AtomicU32::new(7),
    message: AtomicU32::new(4),
    least: AtomicU32::new(1),
    first: AtomicU32::new(7),
};

impl Levels {
    /// All four, in the order in which `/proc/sys/kernel/printk` has them.
    pub fn all(&self) -> [&AtomicU32; 4] {
        [&self.console, &self.message, &self.least, &self.first]
    }

    fn shows(&self, level: Level) -> bool {
        (level as u32) < self.console.load(Ordering::Relaxed)
    }

    fn of_message(&self) -> Level {
        Level::from_number(self.message.load(Ordering::Relaxed)).unwrap_or(Level::Debug)
    }
}

/// Whether only who has `CAP_SYSLOG` reads the log:
/// `/proc/sys/kernel/dmesg_restrict`.
pub static RESTRICTED: AtomicU32 = AtomicU32::new(1);

/// Says something of a level: `log!(Warning, "disk {name} is slow")`.
#[macro_export]
macro_rules! log {
    ($level:ident, $($arg:tt)*) => {
        $crate::log::say($crate::log::Level::$level, format_args!($($arg)*))
    };
}

/// [`log!`] of what is nothing to worry about.
#[macro_export]
macro_rules! kprintln {
    ($($arg:tt)*) => {
        $crate::log!(Info, $($arg)*)
    };
}

/// Takes what the command line says about the log, as Linux names it.
pub fn init() {
    let set = |level: u32| {
        LEVELS.console.store(level, Ordering::Relaxed);
        LEVELS.first.store(level, Ordering::Relaxed);
    };
    for option in cmdline::options() {
        match option.split_once('=') {
            None if option == "quiet" => set(4),
            None if option == "debug" => set(10),
            None if option == "ignore_loglevel" => set(u32::from(u8::MAX)),
            Some(("loglevel", level)) => {
                if let Ok(level) = level.parse() {
                    set(level);
                }
            }
            Some(("printk.devkmsg", writers)) => kmsg::fix_writers(writers),
            _ => {}
        }
    }
}

pub fn say(level: Level, text: fmt::Arguments<'_>) {
    {
        let mut output = console::lock();
        let now = time::since_boot();
        LOG.lock().add(Priority::kernel(level), now, text);
        if crate::terminal::console::serial_output() && LEVELS.shows(level) {
            let _ = fmt::write(&mut output, text);
            output.write(b"\n");
        }
    }
    announce();
}

/// Adds what a program says, whose `message` may name a priority.
fn say_for_program(message: &[u8]) {
    let (priority, text) = Priority::of_program(message, LEVELS.of_message());
    {
        let mut output = console::lock();
        let now = time::since_boot();
        LOG.lock().add_bytes(priority, now, text);
        if crate::terminal::console::serial_output() && LEVELS.shows(priority.level()) {
            output.write(text.strip_suffix(b"\n").unwrap_or(text));
            output.write(b"\n");
        }
    }
    announce();
}

/// Adds a line that the console shows anyway, unless a hung CPU keeps the
/// log.
pub(crate) fn note(level: Level, line: &[u8]) {
    if let Some(mut log) = LOG.lock_patiently() {
        log.add_bytes(Priority::kernel(level), time::since_boot(), line);
    }
    announce();
}

/// Fills `text` with the last messages that fit, a line each, and returns how
/// long they are: nothing while a hung CPU keeps the log.
pub(crate) fn tail(text: &mut [u8]) -> usize {
    let Some(log) = LOG.lock_patiently() else {
        return 0;
    };
    let mut len = 0;
    let mut next = log.last(log.first(), text.len());
    while let Some((record, after)) = log.read(next, &mut text[len..]) {
        len = (len + record.len).min(text.len());
        if let Some(end) = text.get_mut(len) {
            *end = b'\n';
            len += 1;
        }
        next = after;
    }
    len
}

/// Fills `out` with the lines of the last messages that fit, as `syslog(2)`
/// gives them, and returns how long they are: nothing while a hung CPU keeps
/// the log.
pub(crate) fn last_lines(out: &mut [u8]) -> usize {
    let mut text = [0; TEXT_MAX];
    let Some(log) = LOG.lock_patiently() else {
        return 0;
    };
    let mut len = 0;
    let mut next = log.last(log.first(), out.len());
    while let Some((record, after)) = log.read(next, &mut text) {
        record.write_lines(&text[..record.len], &mut |bytes| {
            if let Some(place) = out.get_mut(len..len + bytes.len()) {
                place.copy_from_slice(bytes);
                len += bytes.len();
            }
        });
        next = after;
    }
    len
}

/// Has the readers told of a message. Whoever says one may hold locks that a
/// wakeup takes, so the calling CPU interrupts itself: it serves that once it
/// lets interrupts in, which it does not while it holds one of those.
fn announce() {
    // A reader that missed the message in the log is in `READERS` by now, as
    // it looked at the log after that.
    if READERS.get().is_some() && !NEWS.swap(true, Ordering::AcqRel) {
        CurrentArch::send_kick(percpu::this().hardware_id);
    }
}

/// The interrupt of [`announce`].
pub(crate) fn deliver() {
    if NEWS.load(Ordering::Relaxed) && NEWS.swap(false, Ordering::AcqRel) {
        if crate::terminal::console::screen_output() {
            crate::terminal::vt::log_ready();
        }
        if let Some(readers) = READERS.get() {
            readers.notify(PollEvents::IN | PollEvents::RDNORM);
        }
    }
}

fn readers() -> Arc<Head> {
    READERS.call_once(|| Arc::new(Head::new())).clone()
}

/// Register the display as a reader. Its wakeups come from the same
/// deferred interrupt as those of /dev/kmsg.
pub(crate) fn subscribe() -> klog::Cursor {
    readers();
    LOG.lock().first()
}

/// Where the messages go on that come from here on.
pub(crate) fn end() -> klog::Cursor {
    LOG.lock().end()
}

/// Waits until `ready` finds what it looks for in the log.
pub(crate) fn wait<T>(mut ready: impl FnMut() -> Option<T>) -> T {
    let news = PollEvents::IN | PollEvents::RDNORM;
    loop {
        if let Some(found) = readers().wait_kernel(news, None, &mut ready) {
            return found;
        }
    }
}

/// Copy one record without holding the ring lock while displaying it.
pub(crate) fn next(cursor: &mut klog::Cursor, text: &mut [u8]) -> Option<usize> {
    read_shown(|| Some(LOG.lock()), cursor, text).flatten()
}

/// The same for a CPU that may have the ring's lock itself: None while
/// somebody holds it.
pub(crate) fn try_next(cursor: &mut klog::Cursor, text: &mut [u8]) -> Option<Option<usize>> {
    read_shown(|| LOG.try_lock(), cursor, text)
}

/// Reads the next record that the console shows, with the lock that `lock`
/// takes for each.
fn read_shown(
    lock: impl Fn() -> Option<IrqSpinLockGuard<'static, Ring<SIZE>>>,
    cursor: &mut klog::Cursor,
    text: &mut [u8],
) -> Option<Option<usize>> {
    loop {
        let Some((record, after)) = lock()?.read(*cursor, text) else {
            return Some(None);
        };
        *cursor = after;
        if LEVELS.shows(record.priority.level()) {
            return Some(Some(record.len.min(text.len())));
        }
    }
}

/// Has the console show messages of every level from here on, as a kernel
/// that fails does, unless it is to show none at all.
pub(crate) fn show_all() {
    if LEVELS.console.load(Ordering::Relaxed) != 0 {
        LEVELS.console.store(EVERY_LEVEL, Ordering::Relaxed);
    }
}
