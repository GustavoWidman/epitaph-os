//! Submission: from the entries that a program writes to requests that are
//! over or wait.
//!
//! An entry is copied before anything looks at it, and so is whatever it
//! points to that says what to do, so the program may use both again as soon
//! as the submission returns.

use alloc::{boxed::Box, collections::VecDeque, sync::Arc};
use core::{cell::Cell, pin::Pin, ptr::NonNull, sync::atomic::Ordering, time::Duration};

use abi::{uring::*, Errno, Pod, Timespec};
use cred::Cred;
use uring::{
    entry::{self, Rules},
    setup::{at, submitted},
};
use vfs::{FdTable, PollEvents};

use super::{
    completion::Completion,
    ops::{self, Action, Context, Flow, Outcome, Stage},
    request::{Ended, Name},
    resources::FileRef,
    Nature, Result, Ring, RingFile, Room,
};
use crate::{
    namespace::Clock,
    process::{
        acting_as, current, pass_gate_first,
        signal::{self, Restart, Timeouts},
        work::{self, Attending, By, Work},
    },
    sched::{self, Task},
    sync::IrqSpinLock,
    syscall::{between_steps, poll::with_sigmask},
    time::Instant,
    uaccess,
};

/// How many entries are copied at a time.
const BATCH: usize = 8;
/// How many requests a call makes before others get to run.
const AT_ONCE: u32 = 32;

/// How far the kernel is with the submission queue.
#[derive(Default)]
pub(super) struct Submissions {
    /// The index of the next entry to take.
    head: u32,
    /// What the program sees of it: the entries before it are done with.
    shown: u32,
    /// Threads that are submitting.
    busy: u32,
}

impl Submissions {
    /// The state of a queue whose entries before `head` are done with.
    pub fn arrived(head: u32) -> Submissions {
        Submissions {
            head,
            shown: head,
            busy: 0,
        }
    }

    pub fn is_busy(&self) -> bool {
        self.busy > 0
    }

    /// The index of the next entry to take.
    pub fn head(&self) -> u32 {
        self.head
    }
}

/// Some entries, copied.
struct Batch {
    entries: [Sqe; BATCH],
    /// Submission slots consumed by each request, including a mixed SQE's tail.
    slots: [u8; BATCH],
    count: usize,
    /// Where the next one is.
    end: u32,
    /// One of them was nowhere in the queue.
    is_cut: bool,
}

/// What an entry asks for.
pub(super) struct Entry {
    pub name: Name,
    fd: i32,
    needs_file: bool,
    pub cred: Option<Arc<Cred>>,
    /// An error is how it ends, whatever came of those before it.
    pub action: Result<Action>,
    /// For what the action holds besides itself.
    pub room: Option<Room>,
}

impl Entry {
    /// The bytes of `count` of them that wait for others.
    pub fn bytes(count: usize) -> u64 {
        (count * size_of::<Entry>()) as u64
    }
}

/// Entries that are linked, as far as they were read.
#[derive(Default)]
struct Chain {
    links: VecDeque<Entry>,
    has_failed: bool,
    drains: bool,
    /// One in the middle is to come after all others, and so is what follows
    /// the chain.
    drains_next: bool,
}

/// A request, with those linked to it, that waits for others to be over.
struct Deferred {
    entry: Entry,
    rest: VecDeque<Entry>,
    owner: Arc<Task>,
    drains: bool,
    _room: Room,
}

/// The requests that wait because of `IOSQE_IO_DRAIN`.
#[derive(Default)]
pub(super) struct Drain {
    /// Each in memory of its own, as there may be many, and a queue that grows
    /// holds everything twice.
    queue: VecDeque<Box<Deferred>>,
    /// The last request made had to come after all others, and those after
    /// it have to wait for it.
    has_barrier: bool,
    /// Somebody is making them.
    is_under_way: bool,
    /// The address of the thread whose requests they took from the queue
    /// last, and may not have made or handed over yet.
    in_hand: Option<usize>,
    /// The next chain is to wait as well.
    next: bool,
    /// Requests whose success nobody is told of cannot be waited for.
    pub is_impossible: bool,
}

pub(super) const ENTER_FLAGS: u32 = IORING_ENTER_GETEVENTS
    | IORING_ENTER_SQ_WAKEUP
    | IORING_ENTER_SQ_WAIT
    | IORING_ENTER_EXT_ARG
    | IORING_ENTER_REGISTERED_RING
    | IORING_ENTER_ABS_TIMER
    | IORING_ENTER_NO_IOWAIT;

pub fn io_uring_enter(
    fd: i32,
    wanted: u32,
    least: u32,
    flags: u32,
    argument: u64,
    size: u64,
) -> Result {
    if flags & !ENTER_FLAGS != 0 {
        return Err(Errno::EINVAL);
    }
    pass_gate_first();
    let _attending = Attending::new();
    let (_file, ring) = find(fd, flags & IORING_ENTER_REGISTERED_RING != 0)?;
    if !ring.is_enabled.load(Ordering::Acquire) {
        return Err(Errno::EBADFD);
    }
    let submitted = match &ring.poller {
        Some(poller) => {
            ring.make_up();
            if poller.is_gone() {
                return Err(Errno::EOWNERDEAD);
            }
            if flags & IORING_ENTER_SQ_WAKEUP != 0 {
                poller.wake();
            }
            if flags & IORING_ENTER_SQ_WAIT != 0 {
                ring.wait_for_room()?;
            }
            wanted
        }
        None if wanted > 0 => {
            ring.enter()?;
            let submitted = ring.submit(wanted)?;
            if submitted != wanted {
                return Ok(submitted.into());
            }
            submitted
        }
        None => 0,
    };
    if flags & IORING_ENTER_GETEVENTS == 0 {
        return Ok(submitted.into());
    }
    match ring.get_events(least, flags, argument, size) {
        Err(err) if submitted == 0 => Err(err),
        _ => Ok(submitted.into()),
    }
}

/// The ring that `fd` is, or that the calling thread registered as `fd`.
pub(super) fn find(fd: i32, is_registered: bool) -> Result<(Arc<vfs::OpenFile>, Arc<Ring>)> {
    let current = current();
    let file = match is_registered {
        true => {
            let registered = current.thread().rings.registered.lock();
            let slot = registered.get(fd as u32 as usize);
            slot.cloned().flatten().ok_or(Errno::EBADF)?
        }
        false => crate::process::file(fd)?,
    };
    let ring = RingFile::of(&file).ok_or(Errno::EOPNOTSUPP)?;
    Ok((file, ring))
}

impl Ring {
    /// The calling thread is about to submit: `EEXIST` if only another may.
    fn enter(self: &Arc<Self>) -> Result<()> {
        if self.has(IORING_SETUP_SINGLE_ISSUER) && !self.is_issuer() {
            return Err(Errno::EEXIST);
        }
        current().thread().rings.remember(self);
        Ok(())
    }

    fn get_events(&self, least: u32, flags: u32, argument: u64, size: u64) -> Result {
        if self.has(IORING_SETUP_DEFER_TASKRUN) && !self.is_issuer() {
            return Err(Errno::EEXIST);
        }
        let argument = match flags & IORING_ENTER_EXT_ARG {
            0 => GeteventsArg {
                sigmask: argument,
                sigmask_sz: size as u32,
                ..GeteventsArg::zeroed()
            },
            _ if size != size_of::<GeteventsArg>() as u64 => return Err(Errno::EINVAL),
            _ => uaccess::read(argument)?,
        };
        // One that goes on after a rest is as old as before. Its times say when
        // each of its waits ends.
        let is_timed = argument.ts != 0 || argument.min_wait_usec != 0;
        let began = is_timed.then(signal::began);
        let ring = NonNull::from(self).addr();
        let timeouts = signal::left().and_then(|left| left.timeouts);
        let timeouts = timeouts.filter(|known| known.ring == ring);
        let timeouts = timeouts.map_or_else(|| self.ended_timeouts(), |known| known.ended);
        signal::forget_left();
        let after = |time| began.map(|began| began + time);
        let deadline = match argument.ts {
            0 => None,
            address => {
                let time: Timespec = uaccess::read(address)?;
                // A time before the clock's start is one that has passed.
                let nanos = time.tv_sec.saturating_mul(1_000_000_000);
                let nanos = nanos.saturating_add(time.tv_nsec).max(0);
                let time = Duration::from_nanos(nanos as u64);
                match flags & IORING_ENTER_ABS_TIMER {
                    0 => after(time),
                    _ => Some(Clock::Monotonic.instant(time)),
                }
            }
        };
        let first = match argument.min_wait_usec {
            0 => None,
            micros => after(Duration::from_micros(micros.into())),
        };
        let result = with_sigmask(argument.sigmask, argument.sigmask_sz.into(), || {
            self.wait_twice(least, first, deadline, timeouts)
                .map(|()| 0)
        });
        signal::keep(|left| {
            left.began = began;
            left.timeouts = Some(Timeouts {
                ring,
                ended: timeouts,
            });
        });
        result
    }

    /// Waits for `least` results, or after `first`, however soon `deadline` is,
    /// for one.
    fn wait_twice(
        &self,
        least: u32,
        first: Option<Instant>,
        deadline: Option<Instant>,
        timeouts: u64,
    ) -> Result<()> {
        if first.is_none() || least == 0 {
            return self.wait(least, deadline, timeouts);
        }
        match self.wait(least, first, timeouts) {
            Err(Errno::ETIME) => self.wait(1, deadline, timeouts),
            result => result,
        }
    }

    /// How many entries the program may add to the submission queue.
    pub(super) fn room_to_submit(&self) -> u32 {
        let shown = self.submissions.lock().shown;
        self.layout.sq_entries - self.entries_from(shown)
    }

    /// How many entries nobody has taken.
    pub(super) fn to_submit(&self) -> u32 {
        let head = self.submissions.lock().head;
        self.entries_from(head)
    }

    fn entries_from(&self, head: u32) -> u32 {
        let tail = self.rings.word(at::SQ_TAIL).load(Ordering::Acquire);
        submitted(head, tail, self.layout.sq_entries)
    }

    fn wait_for_room(&self) -> Result<()> {
        self.is_watched.store(true, Ordering::SeqCst);
        work::through(|| {
            self.head.wait(PollEvents::OUT, None, Restart::Never, || {
                let is_gone = self.poller.as_ref().is_none_or(|poller| poller.is_gone());
                (self.room_to_submit() > 0 || is_gone).then_some(())
            })
        })?;
        Ok(())
    }

    /// Copies the next entries, up to `most`.
    fn take(&self, most: u32) -> Batch {
        let mut state = self.submissions.lock();
        let mut batch = Batch {
            entries: [Sqe::zeroed(); BATCH],
            slots: [1; BATCH],
            count: 0,
            end: state.head,
            is_cut: false,
        };
        let tail = self.rings.word(at::SQ_TAIL).load(Ordering::Acquire);
        let there = submitted(state.head, tail, self.layout.sq_entries);
        let mut left = there.min(most);
        while left != 0 && batch.count < BATCH {
            left -= 1;
            let at = match self.layout.slot(batch.end) {
                Some(slot) => self.rings.word(slot).load(Ordering::Relaxed),
                None => batch.end & (self.layout.sq_entries - 1),
            };
            batch.end = batch.end.wrapping_add(1);
            if at >= self.layout.sq_entries {
                let dropped = self.rings.word(at::SQ_DROPPED);
                dropped.fetch_add(1, Ordering::Relaxed);
                batch.is_cut = true;
                break;
            }
            let mut sqe: Sqe = self.sqes.read(self.layout.sqe(at));
            if matches!(
                Op::from_raw(sqe.opcode),
                Some(Op::NOP128 | Op::URING_CMD128)
            ) && !self.has(IORING_SETUP_SQE128)
            {
                if self.has(IORING_SETUP_SQE_MIXED) && left != 0 && at + 1 < self.layout.sq_entries
                {
                    batch.end = batch.end.wrapping_add(1);
                    batch.slots[batch.count] = 2;
                    left -= 1;
                } else {
                    // A malformed entry consumes just its own slot and fails
                    // through the usual invalid-opcode path, including links.
                    sqe.opcode = u8::MAX;
                }
            }
            batch.entries[batch.count] = sqe;
            batch.count += 1;
        }
        state.head = batch.end;
        batch
    }

    /// Leaves the last `left` entries of `batch` to be submitted another time.
    /// Reports whether they can be: not if somebody took more since.
    fn give_back(&self, batch: &Batch, left: u32) -> bool {
        let mut state = self.submissions.lock();
        let can = left == 0 || state.head == batch.end && state.busy == 1;
        if can {
            state.head = state.head.wrapping_sub(left);
        }
        can
    }

    /// The calling thread is done submitting: shows the program how far that
    /// went, unless others are at it.
    fn show_head(&self) {
        let mut state = self.submissions.lock();
        state.busy -= 1;
        if state.busy == 0 {
            self.publish_head(&mut state);
        }
    }

    fn publish_head(&self, state: &mut Submissions) {
        state.shown = state.head;
        let head = self.rings.word(at::SQ_HEAD);
        head.store(state.shown, Ordering::Release);
    }

    /// Submits the next `wanted` entries, or as many as there are when it
    /// begins, and returns how many that was. One that asks for what cannot
    /// be ends the submission, unless the ring is to go on.
    pub(super) fn submit(self: &Arc<Self>, wanted: u32) -> Result<u32> {
        self.check_backlog()?;
        // The program may add to the queue, or claim to, for as long as this
        // takes entries out of it.
        let wanted = wanted.min(self.to_submit());
        self.completions.begin_batch();
        self.submissions.lock().busy += 1;
        let files = current().thread().files();
        let mut chain = Chain::default();
        let (mut submitted, mut since) = (0, 0);
        while submitted < wanted {
            // One that is killed leaves the rest in the queue.
            if since >= AT_ONCE {
                since = 0;
                if !self.goes_on(&chain) {
                    break;
                }
            }
            let batch = self.take(wanted - submitted);
            let mut stops = batch.count < BATCH || batch.is_cut;
            for (at, sqe) in batch.entries[..batch.count].iter().enumerate() {
                submitted += u32::from(batch.slots[at]);
                let last = at + 1 == batch.count && !batch.is_cut;
                if self.submit_one(&files, &mut chain, sqe, last)
                    || self.has(IORING_SETUP_SUBMIT_ALL)
                {
                    continue;
                }
                let left = batch.slots[at + 1..batch.count]
                    .iter()
                    .copied()
                    .map(u32::from)
                    .sum::<u32>()
                    + u32::from(batch.is_cut);
                if self.give_back(&batch, left) {
                    stops = true;
                    break;
                }
            }
            since += batch.count as u32;
            if stops {
                break;
            }
        }
        // One whose end is missing ends here.
        self.dispatch(chain);
        self.show_head();
        self.announce(false);
        Ok(submitted)
    }

    /// Lets others run between two batches, with no lock of the ring held, and
    /// reports whether the submission goes on. One that lacks memory stops
    /// only where no chain is torn apart.
    fn goes_on(&self, chain: &Chain) -> bool {
        match between_steps() {
            Ok(()) => true,
            Err(Errno::EINTR) => false,
            Err(_) => !chain.links.is_empty(),
        }
    }

    /// Submits `sqe`, or adds it to `chain`. `false` if it asks for what
    /// cannot be, unless others are linked to it: they end with it.
    fn submit_one(
        self: &Arc<Self>,
        files: &FdTable,
        chain: &mut Chain,
        sqe: &Sqe,
        last: bool,
    ) -> bool {
        let links = sqe.flags & (IOSQE_IO_LINK | IOSQE_IO_HARDLINK) != 0;
        let mut drains = false;
        let mut entry = self.read(chain, sqe, &mut drains);
        // Only the poller takes entries on an SQPOLL ring. Once the last
        // one is read, no part of this batch can be given back. Publish
        // the head before the last completion lets a concurrent producer
        // refill the queue and count these entries a second time.
        if last && self.poller.is_some() {
            self.publish_head(&mut self.submissions.lock());
        }
        let is_whole = entry.action.is_ok();
        if chain.links.is_empty() && !links && !drains && is_whole && !self.is_draining() {
            match self.begin(files, &mut entry, true) {
                Ok(outcome) => _ = self.finish(&entry.name, outcome),
                Err((file, flow)) => self.keep(entry, file, (VecDeque::new(), None), flow),
            }
            return true;
        }
        chain.drains_next |= drains && !chain.links.is_empty();
        chain.drains |= drains;
        chain.has_failed |= !is_whole;
        chain.links.push_back(entry);
        if !links {
            self.dispatch(core::mem::take(chain));
        }
        is_whole || links
    }

    fn is_draining(&self) -> bool {
        self.is_draining.load(Ordering::Acquire)
    }

    /// Makes an [`Entry`] of `sqe`.
    fn read(self: &Arc<Self>, chain: &Chain, sqe: &Sqe, drains: &mut bool) -> Entry {
        let mut name = Name {
            user_data: sqe.user_data,
            op: Op::NOP,
            flags: sqe.flags,
        };
        let fd = sqe.fd;
        match self.prepare(chain, sqe, &mut name, drains) {
            Ok((needs_file, cred)) => {
                let mut action = ops::read(self, name.op, sqe);
                let bytes = action
                    .as_ref()
                    .map_or(0, |action| action.weight(name.op, sqe));
                let room = (bytes > 0).then(|| self.room(bytes)).transpose();
                let room = room.unwrap_or_else(|err| {
                    action = Err(err);
                    None
                });
                Entry {
                    action,
                    name,
                    fd,
                    needs_file,
                    cred,
                    room,
                }
            }
            Err(err) => Entry {
                action: Err(err),
                name,
                fd,
                needs_file: false,
                cred: None,
                room: None,
            },
        }
    }

    /// Checks what every entry says, and returns whether it needs a file and
    /// whom it is made as.
    fn prepare(
        &self,
        chain: &Chain,
        sqe: &Sqe,
        name: &mut Name,
        drains: &mut bool,
    ) -> Result<(bool, Option<Arc<Cred>>)> {
        let (op, rules) = self.check(sqe, drains)?;
        name.op = op;
        let cred = self.personality(sqe.personality)?;
        if op == Op::LINK_TIMEOUT {
            // It limits the request before it, which another may limit no
            // more.
            let before = chain.links.back().ok_or(Errno::EINVAL)?;
            if before.name.op == Op::LINK_TIMEOUT {
                return Err(Errno::EINVAL);
            }
        }
        Ok((rules.needs_file, cred))
    }

    fn check(&self, sqe: &Sqe, drains: &mut bool) -> Result<(Op, Rules)> {
        let rules = entry::check(sqe, self.has(IORING_SETUP_IOPOLL))?;
        if self.is_restricted.load(Ordering::Acquire) {
            let limits = self.limits.lock();
            if !limits.as_ref().is_some_and(|limits| limits.allows(sqe)) {
                return Err(Errno::EACCES);
            }
        }
        if sqe.flags & (IOSQE_CQE_SKIP_SUCCESS | IOSQE_IO_DRAIN) != 0 {
            let mut drain = self.drain.lock();
            drain.is_impossible |= sqe.flags & IOSQE_CQE_SKIP_SUCCESS != 0;
            if sqe.flags & IOSQE_IO_DRAIN != 0 {
                if drain.is_impossible {
                    return Err(Errno::EOPNOTSUPP);
                }
                *drains = true;
            }
        }
        Ok(rules)
    }

    fn personality(&self, id: u16) -> Result<Option<Arc<Cred>>> {
        match id {
            0 => Ok(self.cred.as_deref().cloned()),
            id => {
                let all = self.personalities.lock();
                let cred = all.get(&id).map(|(cred, _)| cred.clone());
                cred.map(Some).ok_or(Errno::EINVAL)
            }
        }
    }

    /// Makes the requests of a whole chain, or has them wait for those
    /// before it.
    fn dispatch(self: &Arc<Self>, chain: Chain) {
        let Chain {
            mut links,
            has_failed,
            mut drains,
            drains_next,
        } = chain;
        let Some(entry) = links.pop_front() else {
            return;
        };
        if has_failed {
            return self.fail(entry, links);
        }
        if drains || self.is_draining() {
            links.shrink_to_fit();
            let bytes = size_of::<Deferred>() as u64 + Entry::bytes(links.len());
            let Ok(room) = self.room(bytes) else {
                return self.fail_for_memory(entry, links);
            };
            {
                let mut drain = self.drain.lock();
                drains |= core::mem::replace(&mut drain.next, drains_next);
                drain.queue.push_back(Box::new(Deferred {
                    entry,
                    rest: links,
                    owner: sched::current(),
                    drains,
                    _room: room,
                }));
                self.is_draining.store(true, Ordering::Release);
            }
            return self.make_deferred();
        }
        self.issue(entry, links, true);
    }

    /// Makes a request, and those linked after it as each is over, until one
    /// has to wait. `is_prompt` says that the submission does it, and did not
    /// have the first wait for others.
    fn issue(self: &Arc<Self>, entry: Entry, rest: VecDeque<Entry>, mut is_prompt: bool) {
        let files = current().thread().files();
        let mut next = Some((entry, rest));
        let mut made = 0;
        while let Some((mut entry, mut rest)) = next {
            // A chain may be as long as the queue. Whoever is killed amid one
            // makes no more of it.
            if made == AT_ONCE {
                made = 0;
                if between_steps() == Err(Errno::EINTR) {
                    return self.fail(entry, rest);
                }
            }
            made += 1;
            let guard = match rest.front() {
                Some(after) if after.name.op == Op::LINK_TIMEOUT => rest.pop_front(),
                _ => None,
            };
            let ended = match self.begin(&files, &mut entry, is_prompt) {
                Ok(outcome) => self.finish(&entry.name, outcome),
                Err((file, flow)) => return self.keep(entry, file, (rest, guard), flow),
            };
            if let Some(guard) = guard {
                self.end_unmade(guard, ended.is_silent);
            }
            next = self.follow(ended, rest);
            is_prompt = false;
        }
    }

    /// Tries to make `entry` at once, with the `files` of the calling thread,
    /// and returns its file and what it needs if that cannot be.
    fn begin(
        self: &Arc<Self>,
        files: &FdTable,
        entry: &mut Entry,
        is_prompt: bool,
    ) -> core::result::Result<Outcome, (Option<FileRef>, Flow)> {
        let Entry {
            name,
            fd,
            needs_file,
            cred,
            action,
            ..
        } = entry;
        let action = match action {
            Ok(action) => action,
            Err(err) => return Ok(Outcome::error(*err)),
        };
        let file = match *needs_file {
            false => None,
            true => match self.file_among(files, *fd, name.has(IOSQE_FIXED_FILE)) {
                Ok(file) if file.is_path_only() => return Ok(Outcome::error(Errno::EBADF)),
                Ok(file) => Some(file),
                Err(err) => return Ok(Outcome::error(err)),
            },
        };
        if name.has(IOSQE_ASYNC) {
            if let Some(class) = action.class(file.as_ref()) {
                return Err((file, Flow::Worker(class)));
            }
        }
        let context = Context {
            ring: self,
            name,
            file: file.as_ref(),
            stage: Stage::First,
            is_prompt,
            is_echo: false,
            is_orphan: false,
            has_posted: Cell::new(false),
        };
        let flow = acting_as(cred.as_ref(), || sched::attempt(|| action.run(&context)));
        match flow {
            Flow::Done(outcome) => Ok(outcome),
            flow => Err((file, flow)),
        }
    }

    /// Ends a request that is not made after all.
    fn end_unmade(&self, entry: Entry, is_silent: bool) {
        // A timeout that had nothing to limit has not failed.
        let is_idle = entry.name.op == Op::LINK_TIMEOUT && entry.action.is_ok();
        if is_silent || is_idle && entry.name.has(IOSQE_CQE_SKIP_SUCCESS) {
            return;
        }
        let error = entry.action.err().unwrap_or(Errno::ECANCELED);
        self.post(Completion {
            user_data: entry.name.user_data,
            res: -(error as i32),
            flags: 0,
        });
    }

    /// The next request to make after one that `ended`, out of those linked
    /// to it, which all end if that broke the link.
    pub(super) fn follow(
        &self,
        ended: Ended,
        mut rest: VecDeque<Entry>,
    ) -> Option<(Entry, VecDeque<Entry>)> {
        if ended.breaks {
            for entry in rest {
                self.end_unmade(entry, ended.is_silent);
            }
            return None;
        }
        let entry = rest.pop_front()?;
        Some((entry, rest))
    }

    /// Ends a chain that cannot be made.
    pub(super) fn fail(&self, entry: Entry, rest: VecDeque<Entry>) {
        let is_silent = entry.name.has(IOSQE_CQE_SKIP_SUCCESS);
        self.end_unmade(entry, false);
        for entry in rest {
            self.end_unmade(entry, is_silent);
        }
    }

    /// Ends a chain that there is no memory for.
    fn fail_for_memory(&self, mut entry: Entry, rest: VecDeque<Entry>) {
        entry.action = Err(Errno::ENOMEM);
        self.fail(entry, rest);
    }

    /// Counts requests that are not over.
    pub(super) fn hold(&self, count: u32) {
        self.unfinished.fetch_add(count, Ordering::AcqRel);
    }

    pub(super) fn let_go(self: &Arc<Self>, count: u32) {
        let before = self.unfinished.fetch_sub(count, Ordering::AcqRel);
        if before == count && self.is_draining() {
            self.make_deferred();
        }
    }

    /// Makes those of the deferred requests that need not wait any more.
    fn make_deferred(self: &Arc<Self>) {
        {
            let mut drain = self.drain.lock();
            if drain.is_under_way {
                // Whoever is at it looks again before it stops.
                return;
            }
            drain.is_under_way = true;
        }
        while let Some(deferred) = self.next_deferred() {
            let Deferred {
                entry, rest, owner, ..
            } = *deferred;
            match Arc::ptr_eq(&owner, &sched::current()) {
                true => self.issue(entry, rest, false),
                false => self.defer_to(&owner, entry, rest),
            }
            self.unfinished.fetch_sub(1, Ordering::AcqRel);
            self.announce(false);
        }
    }

    /// Takes the next of the deferred requests, and holds the ring for it, or
    /// stops making them.
    fn next_deferred(&self) -> Option<Box<Deferred>> {
        let mut drain = self.drain.lock();
        let is_idle = self.unfinished.load(Ordering::Acquire) == 0;
        let drains = drain.queue.front().is_some_and(|next| next.drains);
        let next = match is_idle || !drains && !drain.has_barrier {
            true => drain.queue.pop_front(),
            false => None,
        };
        // Whoever asks has made the last one, or left it to its thread.
        drain.in_hand = next.as_ref().map(|next| address(&next.owner));
        match &next {
            Some(next) => {
                drain.has_barrier = next.drains;
                self.hold(1);
            }
            None => {
                drain.is_under_way = false;
                if drain.queue.is_empty() && (is_idle || !drain.has_barrier) {
                    drain.has_barrier = false;
                    self.is_draining.store(false, Ordering::Release);
                }
            }
        }
        next
    }

    /// Whether requests of `owner` wait for others, or are on their way to it
    /// after they did.
    pub(super) fn has_deferred_of(&self, owner: &Arc<Task>) -> bool {
        let drain = self.drain.lock();
        let mut waiting = drain.queue.iter();
        drain.in_hand == Some(address(owner)) || waiting.any(|one| Arc::ptr_eq(&one.owner, owner))
    }

    /// Ends the deferred requests whose thread `is_meant`.
    pub(super) fn fail_deferred(self: &Arc<Self>, is_meant: impl Fn(&Arc<Task>) -> bool) {
        let failed: VecDeque<Box<Deferred>> = {
            let mut drain = self.drain.lock();
            let (failed, stay): (VecDeque<_>, VecDeque<_>) = core::mem::take(&mut drain.queue)
                .into_iter()
                .partition(|deferred| is_meant(&deferred.owner));
            drain.queue = stay;
            failed
        };
        for deferred in failed {
            let Deferred { entry, rest, .. } = *deferred;
            self.fail(entry, rest);
        }
        self.announce(true);
    }

    /// Has `owner` make `entry` and what is linked to it.
    pub(super) fn defer_to(
        self: &Arc<Self>,
        owner: &Arc<Task>,
        entry: Entry,
        rest: VecDeque<Entry>,
    ) {
        let count = 1 + rest.len() as u32;
        self.hold(count);
        let next = Arc::new(Next {
            ring: self.clone(),
            links: IrqSpinLock::new(Some((entry, rest))),
            count,
            place: work::Place::new(),
        });
        self.leave(owner, next, Nature::default());
    }
}

/// Where `task` lies, which tells it from every other while it is there.
fn address(task: &Arc<Task>) -> usize {
    Arc::as_ptr(task) as usize
}

/// Requests whose turn came on another thread than theirs.
struct Next {
    ring: Arc<Ring>,
    links: IrqSpinLock<Option<(Entry, VecDeque<Entry>)>>,
    count: u32,
    place: work::Place,
}

impl Work for Next {
    fn run(self: Arc<Self>, by: By) {
        let links = self.links.lock().take();
        if let Some((entry, rest)) = links {
            match by {
                By::Owner => self.ring.issue(entry, rest, false),
                By::Leaver | By::Kernel => self.ring.fail(entry, rest),
            }
        }
        self.ring.announce(true);
        self.ring.let_go(self.count);
    }

    fn comes_before_rest(&self) -> bool {
        true
    }

    fn place(&self) -> Pin<&work::Place> {
        // SAFETY: each is made in an `Arc`, which it never leaves.
        unsafe { Pin::new_unchecked(&self.place) }
    }
}
