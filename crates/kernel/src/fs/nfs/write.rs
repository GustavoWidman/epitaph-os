//! Changes of a file: bytes that go to pages first and to the server later, or
//! to the server alone, and its attributes.
//!
//! A server may take bytes and say that they are not safe yet. Their pages stay
//! as they are until it says so for all of them, and go once more if it
//! restarted in between.

use alloc::{boxed::Box, collections::LinkedList, sync::Arc, vec::Vec};
use core::{
    mem,
    ops::Range,
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};

use abi::Errno;
use nfs::{
    answer::Stored,
    attr::{Attributes, Changes, NewTime, Time},
    handle::StateId,
    ops::{Operation, Stable, Verifier},
    status::Status,
};
use vfs::{Page, SetAttr, TimeSet, WriteAt, PAGE_SIZE};

use super::{
    mount::{read_end, Why, PAUSES},
    node::Node,
    open::View,
    server::{Aside, Body},
};
use crate::{
    cgroup::memory,
    fs::served::{pages_of, Fill, OpenFile, Served, Span, PAGE},
    mm::contents,
    sync::SpinLock,
    time::{self, Instant},
};

type Result<T> = core::result::Result<T, Errno>;

/// How many requests with bytes that are not safe yet a file has at most before
/// the server is asked to make them so.
const MOST_KEPT: usize = 32;

/// How many pieces of a mount its server is asked to write at a time: as many
/// as it takes requests. The others wait as pages alone, which takes less
/// memory than requests do, and what programs ask for goes before them.
const MOST_SENT: usize = 64;

/// A server that has something to write and says nothing for as long is taken
/// for one that is away.
const SILENCE: Duration = Duration::from_secs(1);

/// Counts what is under way about the contents and attributes of a file.
#[derive(Default)]
pub struct Changing {
    /// Bytes are on their way to pages.
    filling: AtomicUsize,
    /// Requests that change the file at the server.
    sent: AtomicUsize,
}

/// One of those that [`Changing`] counts, until this goes.
pub struct Change<'a>(&'a AtomicUsize);

impl Changing {
    pub fn is_any(&self) -> bool {
        self.filling.load(Ordering::Acquire) > 0 || self.is_sent()
    }

    pub fn is_sent(&self) -> bool {
        self.sent.load(Ordering::Acquire) > 0
    }

    fn count(count: &AtomicUsize) -> Change<'_> {
        count.fetch_add(1, Ordering::AcqRel);
        Change(count)
    }

    fn fill(&self) -> Change<'_> {
        Changing::count(&self.filling)
    }

    pub fn send(&self) -> Change<'_> {
        Changing::count(&self.sent)
    }
}

impl Drop for Change<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Pages that the server has and that are not safe there yet.
struct Taken {
    span: Span<Node>,
    /// What it said of itself when it took them.
    by: Verifier,
    /// See [`Piece::cuts`].
    cuts: usize,
}

type Kept = Vec<Taken>;

/// What of a file the server has yet to make safe.
pub struct Commits {
    state: SpinLock<CommitState>,
}

#[derive(Default)]
struct CommitState {
    /// Writes that the server has not answered.
    on_way: usize,
    kept: Kept,
}

impl Commits {
    pub fn new() -> Commits {
        Commits {
            state: SpinLock::new(CommitState::default()),
        }
    }

    /// A write goes out. Returns whether nothing else is on its way or has yet
    /// to be made safe.
    fn begin(&self) -> bool {
        let mut state = self.state.lock();
        state.on_way += 1;
        state.on_way == 1 && state.kept.is_empty()
    }

    pub fn is_any(&self) -> bool {
        let state = self.state.lock();
        state.on_way > 0 || !state.kept.is_empty()
    }

    /// A write is over, and leaves something that is not safe. Returns what the
    /// server is to be asked for now.
    fn end(&self, left: Option<Taken>) -> Kept {
        let mut state = self.state.lock();
        state.on_way -= 1;
        state.kept.extend(left);
        match state.on_way == 0 || state.kept.len() >= MOST_KEPT {
            true => mem::take(&mut state.kept),
            false => Vec::new(),
        }
    }
}

/// The pieces of a mount that go to its server, in their turn.
pub struct Queue {
    state: SpinLock<QueueState>,
}

#[derive(Default)]
struct QueueState {
    /// How many the server is asked to write.
    sent: usize,
    waiting: LinkedList<Piece>,
    /// Somebody sends those that wait, and sees what is added meanwhile.
    is_sending: bool,
    /// When the server last answered one, or was sent the first.
    heard: u64,
}

impl Queue {
    pub fn new() -> Queue {
        Queue {
            state: SpinLock::new(QueueState::default()),
        }
    }

    /// Has `piece` go in its turn. Waits for nothing.
    fn add(&self, piece: Piece) {
        // With its place in the list, which takes memory.
        let mut piece = LinkedList::from([piece]);
        self.state.lock().waiting.append(&mut piece);
        self.send();
    }

    /// The server is done with one.
    fn end(&self) {
        self.state.lock().sent -= 1;
        self.send();
    }

    /// The server said something about one.
    fn hears(&self) {
        self.state.lock().heard = time::now().as_nanos();
    }

    /// Whether the server says nothing about what it is to write. One that has
    /// answered every write and owes no more than the answer to a `COMMIT` does
    /// not count, however long it takes.
    pub fn is_stuck(&self) -> bool {
        let (sent, heard) = {
            let state = self.state.lock();
            (state.sent, state.heard)
        };
        sent > 0 && time::now() > Instant::from_nanos(heard) + SILENCE
    }

    /// Sends as many as may go. One that is refused at once ends in here, and
    /// must not send the next one on the same stack.
    fn send(&self) {
        let mut is_own = false;
        loop {
            let next = {
                let mut state = self.state.lock();
                if state.is_sending && !is_own {
                    return;
                }
                let next = match state.sent < MOST_SENT {
                    true => take_first(&mut state.waiting),
                    false => LinkedList::new(),
                };
                if state.sent == 0 {
                    state.heard = time::now().as_nanos();
                }
                state.sent += next.len();
                is_own = !next.is_empty();
                state.is_sending = is_own;
                next
            };
            if next.is_empty() {
                return;
            }
            next.into_iter().for_each(|piece| piece.send(0));
        }
    }

    /// None of those that wait since the time `before` or longer goes to the
    /// server, for `error`.
    pub fn give_up(&self, before: u64, error: Errno) {
        loop {
            // They are in the order in which they came. There may be very many,
            // so each is taken out by itself, for others to have the lock.
            let next = {
                let mut state = self.state.lock();
                let first = state.waiting.front();
                match first.is_some_and(|piece| piece.since <= before) {
                    true => take_first(&mut state.waiting),
                    false => return,
                }
            };
            for piece in next {
                piece.finish(Err(error));
            }
        }
    }
}

/// The first piece with its place in the list, which is not freed under a lock.
fn take_first(pieces: &mut LinkedList<Piece>) -> LinkedList<Piece> {
    let rest = match pieces.is_empty() {
        true => LinkedList::new(),
        false => pieces.split_off(1),
    };
    mem::replace(pieces, rest)
}

/// Changed pages on their way to the server.
struct Piece {
    view: Arc<View>,
    span: Span<Node>,
    pages: Vec<Arc<Page>>,
    /// The first byte in the file, and how many there are.
    start: u64,
    len: usize,
    /// How many of them the server has.
    done: usize,
    /// What it said of itself when it took the first of those that are not
    /// safe.
    verifier: Option<Verifier>,
    stable: Stable,
    pause: Duration,
    /// The [cuts](super::lock::AtServer::cuts) of the file when they went.
    cuts: usize,
    /// When it was ready to go.
    since: u64,
}

/// What comes of a piece once the server answered.
enum Next {
    Again {
        after: Option<Duration>,
    },
    Done,
    /// There was no memory to ask with. The pages are as good as before.
    Later,
    Failed(Errno),
    /// The server is away for longer than the mount has patience.
    Late,
}

impl Piece {
    /// Has the server write what it does not have yet. Waits for nothing.
    fn send(self, not_before: u64) {
        let view = self.view.clone();
        let export = view.export();
        let is_cut = self.cuts != view.node.locks.cuts();
        let Some(state) = export.server.state(view.open).ok().filter(|_| !is_cut) else {
            self.finish(Err(Errno::EIO));
            return view.node.export.writes.end();
        };
        let (offset, len) = (self.start + self.done as u64, self.len - self.done);
        let body = Body {
            pages: self.pages[self.done / PAGE_SIZE..].to_vec(),
            start: self.done % PAGE_SIZE,
            len,
        };
        let stable = self.stable;
        let then = Box::new(move |end| self.answered(end, state));
        let aside = Aside {
            body: Some(Arc::new(body)),
            not_before,
            ..Default::default()
        };
        export.start_as(
            aside,
            &view.cred,
            |compound| {
                compound.put(&view.node.handle);
                compound.write(state, offset, stable, len);
                compound.attributes(Attributes::ALL);
            },
            then,
        );
    }

    fn answered(mut self, end: super::server::End, state: StateId) {
        let view = self.view.clone();
        let node = &view.node;
        let left = (self.len - self.done) as u32;
        let answer = read_end(end, |answers| {
            answers.done(Operation::PUTFH)?;
            let stored = answers.written(left)?;
            Ok((stored, answers.attributes().ok()))
        });
        let answer = answer.map(|(stored, attributes)| {
            if let Some(attributes) = attributes {
                node.take_own(&attributes);
            }
            stored
        });
        let writes = &node.export.writes;
        if matches!(answer, Ok(_) | Err(Why::Status(_))) {
            writes.hears();
        }
        match self.next(answer, state) {
            Next::Again { after } => {
                let after = after.map_or(0, |pause| (time::now() + pause).as_nanos());
                return self.send(after);
            }
            Next::Done => self.finish(Ok(())),
            Next::Later => self.finish_with(|span| {
                span.goes_again();
                None
            }),
            Next::Failed(error) => self.finish(Err(error)),
            Next::Late => {
                let error = node.export.late();
                self.finish(Err(error));
                // Those that waited for their turn as long are late as well.
                let limit = node.export.limit().unwrap_or(0);
                let before = time::now().as_nanos().saturating_sub(limit);
                writes.give_up(before, error);
            }
        }
        writes.end();
    }

    fn next(&mut self, answer: core::result::Result<Stored, Why>, state: StateId) -> Next {
        let export = self.view.export();
        let at_once = Next::Again { after: None };
        match answer {
            Ok(stored) if stored.count == 0 => Next::Failed(Errno::EIO),
            Ok(stored) => {
                self.pause = PAUSES.0;
                let is_other = |known: Verifier| known != stored.verifier;
                if self.verifier.is_some_and(is_other) {
                    // What it took before it lost again.
                    (self.done, self.verifier) = (0, None);
                    return at_once;
                }
                if stored.stable == Stable::No {
                    self.verifier = Some(stored.verifier);
                }
                self.done += stored.count as usize;
                match self.done < self.len {
                    true => at_once,
                    false => Next::Done,
                }
            }
            Err(Why::Again) => at_once,
            Err(Why::Status(status)) if status.has_lost_state() => {
                match export.server.doubt(self.view.open, state) {
                    true => at_once,
                    false => Next::Failed(Errno::EIO),
                }
            }
            Err(Why::Status(Status::DELAY | Status::GRACE)) => {
                let after = Some(self.pause);
                self.pause = (self.pause * 2).min(PAUSES.1);
                Next::Again { after }
            }
            Err(Why::Status(status)) => Next::Failed(status.errno()),
            Err(Why::Unsent(Errno::ENOMEM)) => Next::Later,
            Err(Why::Unsent(error)) => Next::Failed(error),
            Err(Why::Late) => Next::Late,
            Err(Why::Garbled) => Next::Failed(Errno::EIO),
        }
    }

    /// The server has it all, or never will.
    fn finish(self, outcome: Result<()>) {
        let (verifier, cuts) = (self.verifier, self.cuts);
        self.finish_with(|span| match (outcome, verifier) {
            (Ok(()), Some(by)) => Some(Taken { span, by, cuts }),
            (outcome, _) => {
                span.end(outcome.map_err(as_told));
                None
            }
        });
    }

    /// `leave` returns what of it is not safe.
    fn finish_with(self, leave: impl FnOnce(Span<Node>) -> Option<Taken>) {
        let Piece { view, span, .. } = self;
        let left = leave(span);
        let kept = view.node.commits.end(left);
        if !kept.is_empty() {
            commit(&view, kept, 0, PAUSES.0);
        }
    }
}

/// What a program hears of changes that were lost for `error`. Others make no
/// sense to one who writes to a file that is open.
fn as_told(error: Errno) -> Errno {
    match error {
        Errno::ENOSPC | Errno::EDQUOT | Errno::ETIMEDOUT => error,
        _ => Errno::EIO,
    }
}

/// Has the server make safe what it has of the file, `kept` among that.
fn commit(view: &Arc<View>, kept: Kept, not_before: u64, pause: Duration) {
    let own = view.clone();
    let then = Box::new(move |end| {
        let node = &own.node;
        let answer = read_end(end, |answers| {
            answers.done(Operation::PUTFH)?;
            Ok((answers.commit()?, answers.attributes().ok()))
        });
        let error = match answer {
            Ok((verifier, attributes)) => {
                if let Some(attributes) = attributes {
                    node.take_own(&attributes);
                }
                for Taken { span, by, cuts } in kept {
                    if by == verifier {
                        span.end(Ok(()));
                    } else if cuts == node.locks.cuts() {
                        // It restarted, and has them no more.
                        span.was_forgotten();
                    } else {
                        span.end(Err(Errno::EIO));
                    }
                }
                return;
            }
            Err(Why::Again) => return commit(&own, kept, 0, pause),
            Err(Why::Status(Status::DELAY | Status::GRACE)) => {
                let after = (time::now() + pause).as_nanos();
                return commit(&own, kept, after, (pause * 2).min(PAUSES.1));
            }
            Err(Why::Status(status)) => status.errno(),
            Err(Why::Unsent(Errno::ENOMEM)) => {
                return kept.into_iter().for_each(|taken| taken.span.goes_again());
            }
            Err(Why::Unsent(error)) => error,
            Err(Why::Late) => own.export().late(),
            Err(Why::Garbled) => Errno::EIO,
        };
        let error = as_told(error);
        kept.into_iter()
            .for_each(|taken| taken.span.end(Err(error)));
    });
    let aside = Aside {
        not_before,
        ..Default::default()
    };
    view.export().start_as(
        aside,
        &view.cred,
        |compound| {
            compound.put(&view.node.handle);
            compound.commit(0, 0);
            compound.attributes(Attributes::ALL);
        },
        then,
    );
}

impl View {
    /// Sends `pages`, which start with page `first` of the file and changed, to
    /// the server. Waits for nothing.
    pub fn send_pages(self: &Arc<Self>, first: u64, mut pages: Vec<Arc<Page>>, span: Span<Node>) {
        let start = first * PAGE;
        let left = self.node.size().saturating_sub(start);
        let len = left.min((pages.len() * PAGE_SIZE) as u64) as usize;
        if len == 0 {
            // The file ends before.
            return span.end(Ok(()));
        }
        pages.truncate(len.div_ceil(PAGE_SIZE));
        let is_alone = self.node.commits.begin();
        // One request for a small file, which is not worth a second one.
        let is_small = is_alone && len < self.export().agreed.write_size as usize;
        let piece = Piece {
            view: self.clone(),
            span,
            pages,
            start,
            len,
            done: 0,
            verifier: None,
            stable: if is_small { Stable::File } else { Stable::No },
            pause: PAUSES.0,
            cuts: self.node.locks.cuts(),
            since: time::now().as_nanos(),
        };
        self.node.export.writes.add(piece);
    }

    pub fn write_somehow(
        self: &Arc<Self>,
        at: WriteAt,
        len: usize,
        fill: Fill<'_>,
    ) -> Result<(usize, u64)> {
        let node = &self.node;
        let has_part_of_page = match at {
            WriteAt::Offset(offset) => {
                !(offset.is_multiple_of(PAGE) && len.is_multiple_of(PAGE_SIZE))
            }
            WriteAt::End => true,
        };
        // A page cannot be put together from what is there and what is new. And
        // from memory it goes as a whole, with bytes that another machine may
        // have locked and changed.
        if !self.may_read() || has_part_of_page && node.locks.have_parts() {
            return self.write_past(at, len, fill);
        }
        self.tell_loss()?;
        node.export.wait_for_room()?;
        let _turn = node.data()?.turns.change()?;
        let _change = node.changing.fill();
        // Others may have written there. It is too late to look for that behind
        // changes which the server does not have yet.
        if at == WriteAt::End && node.data()?.is_clean() {
            node.update()?;
        }
        let range = self.range_at(at, len)?;
        if range.is_empty() {
            return Ok((0, range.start));
        }
        let written = self.write_kept(range.clone(), fill)?;
        Ok((written, range.start + written as u64))
    }

    /// A shared mapping is about to store to page `index`.
    pub fn ready_store(self: &Arc<Self>, index: u64) -> Result<()> {
        self.node.export.wait_for_room()?;
        self.will_store(index)
    }

    /// The bytes that a write of `len` at `at` goes to, for who has the turn to
    /// change the file: `EFBIG` past the longest that a file can be.
    fn range_at(&self, at: WriteAt, len: usize) -> Result<Range<u64>> {
        let start = match at {
            WriteAt::Offset(offset) => offset,
            WriteAt::End => self.node.size(),
        };
        let limit = i64::MAX as u64;
        if len > 0 && start >= limit {
            return Err(Errno::EFBIG);
        }
        Ok(start..limit.min(start.saturating_add(len as u64)).max(start))
    }

    /// Writes to the server, past the pages in memory. All of it is safe then.
    pub fn write_past(
        self: &Arc<Self>,
        at: WriteAt,
        len: usize,
        fill: Fill<'_>,
    ) -> Result<(usize, u64)> {
        self.tell_loss()?;
        let node = &self.node;
        let _turn = node.data()?.turns.change()?;
        if at == WriteAt::End {
            // Others may have written there.
            node.update()?;
        }
        let range = self.range_at(at, len)?;
        if range.is_empty() {
            return Ok((0, range.start));
        }
        node.write_back_range(range.clone())?;
        let (mut at, mut result) = (range.start, Ok(()));
        while at < range.end {
            let most = u64::from(node.export.agreed.write_size);
            let wanted = (range.end - at).min(most) as usize;
            let base = (at - range.start) as usize;
            let written = filled(wanted, &mut |done, dst| fill(base + done, dst))
                .and_then(|body| Ok((body.len, self.write_now(at, Arc::new(body))?)));
            match written {
                Ok((sent, written)) => {
                    at += written as u64;
                    if written < sent || sent < wanted {
                        break;
                    }
                }
                Err(error) => {
                    // Nobody knows how much of it the server took.
                    node.expire();
                    result = Err(error);
                    break;
                }
            }
        }
        // Somebody may have read them while they were on their way.
        node.drop_pages(pages_of(range.clone()));
        match result {
            Err(error) if at == range.start => Err(error),
            _ => Ok(((at - range.start) as usize, at)),
        }
    }

    /// Has the server write `body` at `offset`, waits, and returns how much of
    /// it did.
    fn write_now(self: &Arc<Self>, offset: u64, body: Arc<Body>) -> Result<usize> {
        let (node, export) = (&self.node, self.export());
        let len = body.len;
        let _change = node.changing.send();
        let _span = node.begin(offset..offset + len as u64);
        loop {
            self.check_locks()?;
            let state = export.server.state(self.open)?;
            let answer = export.try_ask_with(
                &self.cred,
                &body,
                |compound| {
                    compound.put(&node.handle);
                    compound.write(state, offset, Stable::File, len);
                    compound.attributes(Attributes::ALL);
                },
                |answers| {
                    answers.done(Operation::PUTFH)?;
                    let stored = answers.written(len as u32)?;
                    Ok((stored.count as usize, answers.attributes().ok()))
                },
            )?;
            match answer {
                Ok((0, _)) => return Err(Errno::EIO),
                Ok((count, attributes)) => {
                    match attributes {
                        Some(attributes) => node.take_own(&attributes),
                        None => node.expire(),
                    }
                    return Ok(count);
                }
                Err(status) if status.has_lost_state() => {
                    if !export.server.doubt(self.open, state) {
                        return Err(Errno::EIO);
                    }
                }
                Err(status) => return Err(status.errno()),
            }
        }
    }
}

/// Pages with up to `len` bytes that `fill` brings.
fn filled(len: usize, fill: Fill<'_>) -> Result<Body> {
    let mut body = Body {
        pages: Vec::new(),
        start: 0,
        len: 0,
    };
    while body.len < len {
        let page = Arc::new(memory::patiently(Page::uninit)?);
        let wanted = PAGE_SIZE.min(len - body.len);
        match contents::fill(&page, 0..wanted, |dst| fill(body.len, dst)) {
            Ok(copied) => {
                body.len += copied;
                body.pages.push(page);
                if copied < wanted {
                    break;
                }
            }
            Err(error) if body.len == 0 => return Err(error),
            Err(_) => break,
        }
    }
    match body.len {
        0 => Err(Errno::EFAULT),
        _ => Ok(body),
    }
}

fn new_time(time: TimeSet) -> NewTime {
    match time {
        TimeSet::Now => NewTime::Now,
        TimeSet::At(at) => NewTime::At(Time {
            seconds: at.tv_sec,
            nanoseconds: at.tv_nsec as u32,
        }),
    }
}

impl Node {
    /// Changes attributes, a size through the opening `open` if there is one.
    pub fn set(self: &Arc<Self>, attr: &SetAttr, open: Option<&View>) -> Result<()> {
        // A change of the owner or the size takes privileges from the file,
        // which the server sees to itself.
        let sheds = attr.uid.is_some() || attr.gid.is_some() || attr.size.is_some();
        let changes = Changes {
            size: attr.size,
            mode: attr.perm.filter(|_| !sheds || self.is_dir()),
            owner: attr.uid,
            group: attr.gid,
            accessed: attr.atime.map(new_time),
            modified: attr.mtime.map(new_time),
            ..Changes::default()
        };
        let Some(data) = self.contents() else {
            return self.send_changes(&changes, None);
        };
        // The writes before the change come before it for the server too.
        self.write_back()?;
        let _turn = data.turns.change()?;
        let Some(size) = attr.size else {
            return self.send_changes(&changes, None);
        };
        // Nothing else may move the end of the file or write past it.
        let _hold = self.hold();
        data.wait_for_spans(0..u64::MAX)?;
        let old = self.size();
        let _span = self.begin(size.min(old)..u64::MAX);
        self.send_changes(&changes, open).inspect_err(|_| {
            // Nobody knows whether it happened.
            self.expire();
            self.drop_pages(pages_of(size.min(old)..u64::MAX));
        })?;
        if size != old {
            self.cut(size);
        }
        Ok(())
    }

    pub fn send_changes(&self, changes: &Changes, open: Option<&View>) -> Result<()> {
        let cred = crate::process::cred();
        let _change = self.changing.send();
        loop {
            let state = match open {
                Some(view) => self.export.server.state(view.open)?,
                None => StateId::ANONYMOUS,
            };
            let answer = self.export.try_ask(
                &cred,
                None,
                |compound| {
                    compound.put(&self.handle);
                    compound.set_attributes(state, changes);
                    compound.attributes(Attributes::ALL);
                },
                |answers| {
                    answers.done(Operation::PUTFH)?;
                    answers.set_attributes()?;
                    Ok(answers.attributes().ok())
                },
            )?;
            match (answer, open) {
                (Ok((attributes, _)), _) => {
                    self.was_set(changes.size, attributes);
                    return Ok(());
                }
                (Err(status), Some(view)) if status.has_lost_state() => {
                    if !self.export.server.doubt(view.open, state) {
                        return Err(Errno::EIO);
                    }
                }
                (Err(status), _) => return Err(status.errno()),
            }
        }
    }
}
