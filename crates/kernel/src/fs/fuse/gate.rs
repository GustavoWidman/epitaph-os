//! The gate before all filesystems with a server, for programs that are to
//! rest. A server cannot rest before those that wait for it, nor can they while
//! it does. So while all of them still run, nobody begins anything with such a
//! filesystem, until the servers have nothing left to do. Whatever a server
//! needs for that goes on, be it another program or a disk.
//!
//! Whoever comes to the closed gate waits there, and rests there: under another
//! kernel it makes its call again, or touches the page. [`vfs::gate`] tells
//! where it is. Whoever has begun something passes with all that it still does,
//! and so does everybody of whom it is not sure that they can wait: they only
//! take longer to come to an end.

use alloc::{format, string::String, sync::Arc, vec::Vec};
use core::{
    sync::atomic::{AtomicU64, AtomicUsize, Ordering},
    time::Duration,
};

use ::fuse::{proto::Opcode, queue::Owed};
use abi::Errno;
use vfs::{gate, FdTable, Path};

use super::{connections, each_connection, Connection, Device};
use crate::{
    process::{
        self, coredump,
        rest::{self, GoesOn},
        signal::{self, Like, Restart, Rested},
        Thread,
    },
    sched::{self, WaitQueue},
    syscall,
    time::{self, Instant},
};

/// How long a server that owes something may do nothing, and how long all may
/// take together. Only who waits at the gate sees any of that.
const SILENCE: Duration = Duration::from_secs(2);
const WHOLE: Duration = Duration::from_secs(10);
/// How long nothing is to happen before the servers count as done. A call that
/// needs more than one request is between two of them for less.
const QUIET: Duration = Duration::from_millis(2);
/// How long nothing happens before all who wait at the gate pass once, as a
/// server may wait for one of them.
const CIRCLE: Duration = Duration::from_millis(100);
/// How often what changed goes out, and how long to sleep between two looks.
const ROUND: Duration = Duration::from_millis(50);
const LOOK: Duration = Duration::from_millis(1);
/// How many descriptors to look at with the lock of their table held.
const TOGETHER: usize = 64;

/// How often all passed that waited.
static PASSES: AtomicU64 = AtomicU64::new(0);
static WAITING: AtomicUsize = AtomicUsize::new(0);
static PLACE: WaitQueue = WaitQueue::new();

/// The gate, closed until this is dropped.
pub struct Gate(());

impl Gate {
    /// Closes the gate, if there is a server. Only one at a time may.
    pub fn close() -> Option<Gate> {
        super::is_in_use().then(|| {
            gate::close(wait_in_call);
            Gate(())
        })
    }

    /// Waits until the servers have nothing left to do and have all that
    /// programs changed. `EBUSY` if they do not get there, with a line for each
    /// `in_the_way`, or `EINTR` if the caller is killed.
    pub fn drain(&self, in_the_way: &mut String) -> Result<(), Errno> {
        let start = time::now();
        let mut write_at = start;
        // When anything moved last, and when that brought the servers on.
        let (mut moved_at, mut got_on_at) = (start, start);
        let (mut last, mut oldest) = (moves(), oldest_owed());
        // When all who wait passed, since when the servers have not got on.
        let mut passed_at = None;
        // What only names keep is of no use to who comes next.
        super::forget_names();
        loop {
            let now = time::now();
            if now >= write_at {
                write_at = now + ROUND;
                super::write_back();
            }
            // Whoever has one may stand at the gate.
            each_connection(|connection| connection.put_locks_off());
            let (moved, owed, is_done) = (moves(), oldest_owed(), are_done());
            if owed != oldest {
                (oldest, passed_at) = (owed, None);
            }
            if moved != last {
                (last, moved_at) = (moved, now);
                // Who passed asks for more, and an answer to that says nothing
                // of what everybody waits for.
                if passed_at.is_none() {
                    got_on_at = now;
                }
            }
            if is_done && now >= moved_at + QUIET {
                return Ok(());
            }
            if signal::is_killed(process::current().thread()) {
                return Err(Errno::EINTR);
            }
            if !is_done && now >= got_on_at + SILENCE || now >= start + WHOLE {
                in_the_way.push_str(&who_owes());
                return Err(Errno::EBUSY);
            }
            let still_since = passed_at.map_or(moved_at, |at| moved_at.max(at));
            if now >= still_since + CIRCLE && WAITING.load(Ordering::Relaxed) != 0 {
                passed_at = Some(now);
                PASSES.fetch_add(1, Ordering::Relaxed);
                PLACE.wake_all();
            }
            sched::sleep(LOOK);
        }
    }
}

impl Drop for Gate {
    fn drop(&mut self) {
        gate::open();
        PLACE.wake_all();
    }
}

/// Whether no server owes anything.
pub fn are_done() -> bool {
    connections(0).all(|(_, connection)| owes(&connection).is_none())
}

fn owes(connection: &Connection) -> Option<Owed> {
    let owed = connection.with(|queue| queue.owes());
    let has_unsaved = || {
        let is_left = !connection.unsaved.is_empty();
        is_left.then_some(Owed {
            opcode: Opcode::Write,
            since: None,
        })
    };
    owed.or_else(has_unsaved)
}

/// Changes whenever a server gets or does something.
fn moves() -> u64 {
    let mut sum = 0u64;
    each_connection(|connection| {
        let (given, done) = connection.with(|queue| queue.moves());
        sum = sum.wrapping_add(given).wrapping_add(done);
    });
    sum
}

/// When the request was sent that waits longest for an answer, of all servers.
fn oldest_owed() -> Option<u64> {
    let since = |(_, connection): (u64, Arc<Connection>)| owes(&connection)?.since;
    connections(0).filter_map(since).min()
}

/// A line for each server that owes something, or one for all of them if that
/// is over by now and there will be more.
pub fn who_owes() -> String {
    let owed = |(_, connection): (u64, Arc<Connection>)| {
        let owed = owes(&connection)?;
        Some(format!("files: {}\n", line(&connection, owed.opcode)))
    };
    let lines: String = connections(0).filter_map(owed).collect();
    match lines.is_empty() {
        true => String::from("files: the servers of FUSE always get more to do\n"),
        false => lines,
    }
}

/// What keeps programs from resting while they run, a line for each server that
/// has not answered for longer than it has once they are to rest. A lock that
/// somebody waits for is no such thing before the server is asked to give it up.
pub fn in_the_way() -> Vec<String> {
    let now = time::now();
    let late = |(_, connection): (u64, Arc<Connection>)| {
        let owed = connection.with(|queue| queue.owes_soon())?;
        let since = Instant::from_nanos(owed.since?);
        let is_late = now.saturating_duration_since(since) >= SILENCE;
        is_late.then(|| line(&connection, owed.opcode))
    };
    connections(0).filter_map(late).collect()
}

fn line(connection: &Arc<Connection>, opcode: Opcode) -> String {
    let subtype = connection.rules.options.subtype.as_deref();
    let kind = subtype.map_or(String::from("fuse"), |it| format!("fuse.{it}"));
    let server = server_of(connection).map_or(String::from("the server"), |(pid, name)| {
        format!("{pid} {}", String::from_utf8_lossy(&name).escape_debug())
    });
    format!("{kind}: {server} has yet to answer {}", opcode.name())
}

/// The first process that has a device of `connection` open, and its name.
fn server_of(connection: &Arc<Connection>) -> Option<(i32, Vec<u8>)> {
    let mut last = 0;
    while let Some(process) = process::next_after(last).ok()? {
        last = process.pid();
        let main = process.thread(last);
        let files = main.and_then(|task| task.user()?.live_files());
        let is_its = |device: &Device| {
            let link = device.link();
            link.is_some_and(|link| Arc::ptr_eq(&link.connection, connection))
        };
        if files.is_some_and(|files| has_device(&files, is_its)) {
            return Some((last, process.comm()));
        }
        sched::reschedule_if_needed();
    }
    None
}

fn has_device(files: &FdTable, is_it: impl Fn(&Device) -> bool) -> bool {
    let (mut first, mut has) = (Some(0), false);
    while let Some(from) = first.filter(|_| !has) {
        first = files.look_at(from, TOGETHER, |file| {
            has |= file.ops_as::<Device>().is_some_and(|device| is_it(&device));
        });
    }
    has
}

/// Has a thread wait that is at the beginning of a call. One that writes a core
/// dump shows a call that is over, and so may one that does what a ring has left
/// for it, which never waits.
fn wait_in_call() {
    let task = sched::current();
    let Some(thread) = task.user() else {
        return;
    };
    // What a call did before it came here would be done twice.
    let begins = || {
        let frame = thread.process().frame_of_sleeping(&task);
        frame.is_some_and(|frame| syscall::begins_at_gate(&frame))
    };
    match sched::may_wait() && !coredump::goes_on(thread) && begins() {
        true => wait_to_begin(thread),
        false => thread.process().comes_to_gate(),
    }
}

/// Has a thread wait at the very beginning of a call that would pass the gate
/// later, if its process did so before. One that makes such calls without end
/// would keep its server busy.
#[cold]
pub fn wait_first() {
    let task = sched::current();
    let user = task.user();
    if let Some(thread) = user.filter(|thread| thread.process().came_to_gate()) {
        wait_to_begin(thread);
    }
}

/// Has a thread wait that makes its call again under another kernel.
fn wait_to_begin(thread: &Thread) {
    let left = signal::left().unwrap_or_default();
    let again = Restart::Rested(Rested {
        like: Like::Always,
        left,
    });
    wait(thread, GoesOn::ToUser(Some(again)));
}

/// Has a thread wait that came from user mode for a page of the file at `path`,
/// if the gate is before that.
pub fn wait_for_page(path: &Path) {
    if !gate::is_before(path) {
        return;
    }
    let task = sched::current();
    if let Some(thread) = task.user() {
        wait(thread, GoesOn::ToUser(None));
    }
}

#[cold]
fn wait(thread: &Thread, goes_on: GoesOn) {
    if !can_wait(thread) {
        return;
    }
    let passes = PASSES.load(Ordering::Relaxed);
    let is_over = || {
        !gate::is_closed() || PASSES.load(Ordering::Relaxed) != passes || signal::is_interrupted()
    };
    WAITING.fetch_add(1, Ordering::Relaxed);
    loop {
        PLACE.wait_until(|| (rest::is_due(thread) || is_over()).then_some(()));
        if !rest::is_due(thread) || signal::is_interrupted() {
            break;
        }
        rest::stand(thread, goes_on);
        if is_over() {
            break;
        }
    }
    WAITING.fetch_sub(1, Ordering::Relaxed);
}

/// Whether nobody needs the calling `thread` for a server to go on, as far as
/// can be told, and it may rest here.
fn can_wait(thread: &Thread) -> bool {
    // A helper does what a thread has begun.
    sched::may_wait()
        && !thread.is_helper
        && !signal::is_interrupted()
        && (thread.live_files())
            .is_some_and(|files| !has_device(&files, |device| device.link().is_some()))
}
