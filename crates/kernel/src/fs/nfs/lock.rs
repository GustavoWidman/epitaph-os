//! Locks on files that the server has for all who use them, on any machine.
//!
//! Who has which bytes is known in [`crate::locks`], and here only what the
//! server calls the locks of each owner. It is asked for one after the other of
//! a file, so that both agree on what comes first. While another machine has a
//! lock in the way nothing is under way, and the server is asked again after a
//! pause, or as soon as it says that the lock may be free.
//!
//! What changed goes to the server before a lock is taken or let go, and what is
//! in memory of the file may be old when a lock is there.
//!
//! A lock that the server did not keep is not taken again: others may have had
//! it and changed the file. Whoever relies on it fails from there on, with `EIO`
//! or in a mapping with `SIGBUS`, until he has let go of all that he had locked.

use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};
use core::{
    ptr,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    time::Duration,
};

use abi::Errno;
use nfs::{
    answer::{Holder, Locked},
    attr::Attributes,
    client::{lock_name, Client},
    handle::StateId,
    locks::{locker, LockId, Locking, Word},
    opens::OpenId,
    ops::{self, Operation, Taking},
    status::{Failure, Status},
};
use vfs::{KnownLocks, Lock, LockKind, LockRequest, Span, LAST_BYTE};

use super::{node::Node, open::View, server::Leaves};
use crate::{
    fs::served::{
        turns::{wait_killably, Turns},
        Served, WRITABLE,
    },
    locks::{self, first_held},
    log,
    poll::Head,
    process::{
        signal::{self, Restart},
        Thread,
    },
    sched::{self, WaitQueue},
    sync::SpinLock,
    time,
};

type Result<T> = core::result::Result<T, Errno>;

/// The first and the longest pause before the server is asked again for a lock
/// that somebody has in the way.
const PAUSES: (Duration, Duration) = (Duration::from_millis(100), Duration::from_secs(1));

/// The locks on a file at its server.
pub struct AtServer {
    owners: SpinLock<BTreeMap<Whose, Arc<Held>>>,
    /// Held to ask for a lock, or to let go of one.
    turns: Turns,
    /// How many owners have something there that is to go. Until it has, others
    /// would find it in their way.
    owing: AtomicUsize,
    /// Tells when that is over, and what became of locks in doubt.
    news: Head,
    /// How many owners lost their locks.
    lost: AtomicUsize,
    /// How often changes were lost with a lock.
    cuts: AtomicUsize,
}

/// The number of an owner, and whether it is about locks of `flock`.
type Whose = (u64, bool);

/// All that one owner has locked of a file.
pub struct Held {
    pub id: LockId,
    node: Arc<Node>,
    open: OpenId,
    /// Asks [`first_held`] for all of it.
    all: LockRequest,
    file: u64,
    /// [`View::losses_of_locks`] of the openings that locks were taken through.
    /// They change with [`AtServer::owners`] locked, and never once these are
    /// lost. Not the openings: the last one to let go of one closes it, which
    /// takes a lock that the thread of the server has as it says what is lost.
    losses: SpinLock<Vec<Arc<AtomicUsize>>>,
    /// Counted in [`AtServer::owing`].
    is_owing: AtomicBool,
    /// Counted in [`AtServer::lost`].
    is_lost: AtomicBool,
    /// With changes that the server did not have.
    has_cut: AtomicBool,
    /// How often the server said that a lock in the way may be free.
    calls: AtomicUsize,
    called: WaitQueue,
}

/// What came of asking the server for a lock.
enum Asked {
    Done,
    /// Something is different by now.
    Again,
    /// Somebody has one in the way.
    Denied,
    /// The server grants none to anybody for now, as after its restart.
    NotYet,
}

fn whose(lock: &LockRequest) -> Whose {
    (lock.owner, lock.is_whole)
}

/// `span` as the server counts.
fn range(span: Span) -> ops::Range {
    ops::Range {
        start: span.first,
        len: match span.last {
            LAST_BYTE => ops::Range::TO_END,
            last => last - span.first + 1,
        },
    }
}

/// A lock that the server knows of. It does not say which process has it.
fn known_by_server(holder: &Holder<'_>) -> Lock<i32> {
    let ops::Range { start, len } = holder.range;
    let first = start.min(LAST_BYTE);
    let last = start.saturating_add(len).saturating_sub(1).min(LAST_BYTE);
    Lock {
        owner: 0,
        kind: match holder.is_write {
            true => LockKind::Exclusive,
            false => LockKind::Shared,
        },
        span: Span {
            first,
            last: last.max(first),
        },
    }
}

impl Held {
    /// The first lock with bytes at `from` or behind.
    fn first(&self, from: u64) -> Option<(LockKind, Span)> {
        first_held(self.file, &self.all, from)
    }

    fn has_exclusive(&self) -> bool {
        let (mut from, mut has) = (0, false);
        while let Some((kind, span)) = self.first(from).filter(|_| !has) {
            (has, from) = (kind == LockKind::Exclusive, span.last + 1);
        }
        has
    }

    fn at_server(&self) -> &AtServer {
        &self.node.locks
    }

    /// Notes whether the server has yet to let go of something. The caller has
    /// the lock of the client that says so.
    pub fn owes(&self, does: bool) {
        let owing = &self.at_server().owing;
        match (self.is_owing.swap(does, Ordering::AcqRel), does) {
            (false, true) => _ = owing.fetch_add(1, Ordering::AcqRel),
            (true, false) => _ = owing.fetch_sub(1, Ordering::AcqRel),
            _ => {}
        }
    }

    /// Hears `word` from the client, which waits for that. Nobody goes on with a
    /// request meanwhile.
    pub fn hear(&self, word: Word, client: &mut Client) {
        match word {
            Word::Find { from } => {
                let found = self.first(from).map(|(kind, span)| nfs::locks::Span {
                    range: range(span),
                    is_write: kind == LockKind::Exclusive,
                });
                client.found_lock(self.id, found);
            }
            Word::Lost if self.first(0).is_none() => client.renew_locks(self.id),
            Word::Lost => self.lose(),
            Word::Settled | Word::Gone => self.owes(client.owes_locks(self.id)),
            Word::MayBeFree => _ = self.calls.fetch_add(1, Ordering::AcqRel),
        }
    }

    /// [`Held::hear`] for locks that nobody has yet.
    pub fn hear_for_nobody(word: Word, client: &mut Client, id: LockId) {
        match word {
            Word::Find { .. } => client.found_lock(id, None),
            Word::Lost => client.renew_locks(id),
            Word::Settled | Word::Gone | Word::MayBeFree => {}
        }
    }

    fn lose(&self) {
        let has_exclusive = self.has_exclusive();
        let at_server = self.at_server();
        let owners = at_server.owners.lock();
        let is_known = owners.get(&whose(&self.all));
        if !is_known.is_some_and(|held| ptr::eq(&**held, self)) {
            // The owner is gone meanwhile.
            return;
        }
        self.is_lost.store(true, Ordering::Release);
        at_server.lost.fetch_add(1, Ordering::AcqRel);
        if has_exclusive {
            self.has_cut.store(true, Ordering::Release);
            at_server.cuts.fetch_add(1, Ordering::AcqRel);
        }
        for losses in self.losses.lock().iter() {
            losses.fetch_add(1, Ordering::AcqRel);
        }
    }

    /// The owner has nothing locked any more, so he relies on nothing that is
    /// lost. The caller has just taken him from [`AtServer::owners`].
    fn end_loss(&self) {
        if !self.is_lost.load(Ordering::Acquire) {
            return;
        }
        self.at_server().lost.fetch_sub(1, Ordering::AcqRel);
        for losses in self.losses.lock().iter() {
            losses.fetch_sub(1, Ordering::AcqRel);
        }
    }

    /// Does what follows from a word, on the thread of the server.
    pub fn follow(&self, word: Word) {
        match word {
            Word::Find { .. } => {}
            Word::MayBeFree => _ = self.called.wake_all(),
            Word::Settled | Word::Gone => self.at_server().news.notify_all(WRITABLE),
            Word::Lost => {
                self.at_server().news.notify_all(WRITABLE);
                if self.is_lost.load(Ordering::Acquire) {
                    self.tell_loss();
                }
            }
        }
    }

    fn tell_loss(&self) {
        let node = &self.node;
        let is_dropped = self.has_cut.load(Ordering::Acquire) && node.lose_changes(Errno::EIO);
        // Whoever has it mapped looks at it again, and finds out.
        node.drop_pages(0..u64::MAX);
        let server = node.export.server.place.address.ip();
        let number = node.number();
        let more = match is_dropped {
            true => ", and changes under them that it did not have are dropped",
            false => "",
        };
        log!(
            Warning,
            "nfs: {server}: locks on the file with inode number {number} are lost, \
             as the server did not keep them{more}"
        );
    }
}

impl Held {
    /// What stands for the owner in [`crate::locks`], and whether it is about
    /// locks of `flock`.
    pub fn whose(&self) -> (usize, bool) {
        (self.all.owner as usize, self.all.is_whole)
    }

    pub fn node(&self) -> &Arc<Node> {
        &self.node
    }

    /// Calls `visit` with the [`View::losses_of_locks`] of each opening that a
    /// lock was taken through.
    pub fn each_through(&self, visit: impl FnMut(&Arc<AtomicUsize>)) {
        self.losses.lock().iter().for_each(visit);
    }

    /// Has the server know the locks `id` of `node`, which it has for `open`,
    /// as those of `owner` again. Those were taken `through` some openings.
    pub fn go_on(
        node: &Arc<Node>,
        (id, name, open): (LockId, u64, OpenId),
        owner: &locks::record::Known,
        is_whole: bool,
        through: Vec<Arc<AtomicUsize>>,
    ) {
        let held = Arc::new(Held {
            id,
            node: node.clone(),
            open,
            all: LockRequest {
                owner: owner.address as u64,
                kind: None,
                span: Span::FILE,
                is_whole,
            },
            file: owner.file as u64,
            losses: SpinLock::new(through),
            is_owing: AtomicBool::new(false),
            is_lost: AtomicBool::new(false),
            has_cut: AtomicBool::new(false),
            calls: AtomicUsize::new(0),
            called: WaitQueue::new(),
        });
        let mut owners = node.locks.owners.lock();
        owners.insert(whose(&held.all), held.clone());
        drop(owners);
        node.export.server.has_locks(name, held);
    }
}

impl AtServer {
    pub fn new() -> AtServer {
        AtServer {
            owners: SpinLock::new(BTreeMap::new()),
            turns: Turns::new(),
            owing: AtomicUsize::new(0),
            news: Head::new(),
            lost: AtomicUsize::new(0),
            cuts: AtomicUsize::new(0),
        }
    }

    /// How often changes were lost with a lock. One that began before the last
    /// time must not get to the server any more.
    pub fn cuts(&self) -> usize {
        self.cuts.load(Ordering::Acquire)
    }

    /// Whether somebody here has locked a part of the file, so that another
    /// machine may change the bytes beside it.
    pub fn have_parts(&self) -> bool {
        let is_part = |held: &Arc<Held>| {
            let first = held.first(0);
            first.is_some_and(|(_, span)| span != Span::FILE)
        };
        self.owners.lock().values().any(is_part)
    }

    /// Waits until the server has let go of all that is to go.
    fn settle(&self) -> Result<()> {
        wait_killably(&self.news, || {
            (self.owing.load(Ordering::Acquire) == 0).then_some(())
        })
    }
}

impl Node {
    /// The owner that `all` names is gone, or without `known` if he has nothing
    /// locked. The server lets go of the locks once it can be told, or when it
    /// misses the client. Who asks for one with that owner meanwhile asks again
    /// with a new one.
    pub fn leave_locks(&self, all: &LockRequest, known: Option<&dyn KnownLocks>) {
        let gone = {
            let mut owners = self.locks.owners.lock();
            if let Some(known) = known {
                known.change();
            }
            let has_none = |held: &Arc<Held>| held.first(0).is_none();
            let is_gone = owners.get(&whose(all)).is_some_and(has_none);
            is_gone.then(|| owners.remove(&whose(all))).flatten()
        };
        if let Some(held) = gone {
            held.end_loss();
            self.export.server.change_locks(&held, Client::leave_locks);
        }
    }
}

impl View {
    /// `EIO` if the caller counts on a lock that is lost.
    pub fn check_locks(&self) -> Result<()> {
        let locks = &self.node.locks;
        let is_of_caller = || {
            let files = sched::with_current(|task| task.user().and_then(Thread::live_files));
            let Some(files) = files else { return false };
            let owners = locks.owners.lock();
            let held = owners.get(&(Arc::as_ptr(&files).addr() as u64, false));
            held.is_some_and(|held| held.is_lost.load(Ordering::Acquire))
        };
        let some_are = locks.lost.load(Ordering::Acquire) > 0;
        match some_are && is_of_caller() {
            true => Err(Errno::EIO),
            false => self.check_own_locks(),
        }
    }

    /// The same for locks that were taken through this opening, whoever asks.
    pub fn check_own_locks(&self) -> Result<()> {
        match self.losses_of_locks.load(Ordering::Acquire) {
            0 => Ok(()),
            _ => Err(Errno::EIO),
        }
    }

    /// Takes `lock` or lets go of it. See [`vfs::Inode::share_lock`].
    pub fn change_lock(
        &self,
        lock: &LockRequest,
        waits: Option<&mut Duration>,
        known: &dyn KnownLocks,
    ) -> Result<()> {
        match lock.kind {
            Some(kind) => self.take_lock(lock, kind, waits, known),
            None => self.let_go(lock, known),
        }
    }

    fn let_go(&self, lock: &LockRequest, known: &dyn KnownLocks) -> Result<()> {
        let (node, locks) = (&self.node, &self.node.locks);
        // Who has it next is to find what was written under it. A process that is
        // to end waits for nothing, and lets go all the same.
        let _ = node.write_back();
        let _turn = locks.turns.change();
        let (held, is_over) = {
            let mut owners = locks.owners.lock();
            known.change();
            let Some(held) = owners.get(&whose(lock)).cloned() else {
                return Ok(());
            };
            let is_over = held.is_lost.load(Ordering::Acquire) && held.first(0).is_none();
            if is_over {
                // The next lock is one of a new owner for the server.
                owners.remove(&whose(lock));
            }
            (held, is_over)
        };
        let server = &node.export.server;
        if is_over {
            held.end_loss();
            server.change_locks(&held, Client::leave_locks);
        } else {
            server.change_locks(&held, |client, id| client.unlock(id, range(lock.span)));
        }
        let _ = locks.settle();
        Ok(())
    }

    fn take_lock(
        &self,
        lock: &LockRequest,
        kind: LockKind,
        waits: Option<&mut Duration>,
        known: &dyn KnownLocks,
    ) -> Result<()> {
        let locks = &self.node.locks;
        let is_patient = waits.is_some();
        let mut own_pause = Duration::ZERO;
        let pause = waits.unwrap_or(&mut own_pause);
        // Behind changes of its own nobody sees those of others.
        self.node.write_back()?;
        loop {
            let (held, calls, is_denied) = {
                let _turn = locks.turns.change()?;
                loop {
                    locks.settle()?;
                    if !known.is_free() {
                        return Err(Errno::EAGAIN);
                    }
                    let held = self.held_for(lock, known)?;
                    let calls = held.calls.load(Ordering::Acquire);
                    match self.ask_lock(&held, lock.span, kind, is_patient, known)? {
                        Asked::Done => return Ok(()),
                        Asked::Again => {}
                        Asked::Denied => break (held, calls, true),
                        Asked::NotYet => break (held, calls, false),
                    }
                }
            };
            // Whoever does not wait for others waits for the server all the same,
            // as nobody can tell yet whether the lock is free.
            if is_patient || !is_denied {
                *pause = (*pause * 2).clamp(PAUSES.0, PAUSES.1);
                let has_call = || (held.calls.load(Ordering::Acquire) != calls).then_some(());
                let end = time::now() + *pause;
                signal::wait(&held.called, Some(end), Restart::Sys, has_call)?;
            }
            if is_patient || is_denied {
                return Err(Errno::EAGAIN);
            }
        }
    }

    /// What the server knows the owner of `lock` by, for who has the turn.
    fn held_for(&self, lock: &LockRequest, known: &dyn KnownLocks) -> Result<Arc<Held>> {
        let owners = &self.node.locks.owners;
        if let Some(held) = owners.lock().get(&whose(lock)) {
            return Ok(held.clone());
        }
        let held = self.export().server.add_locks(self.open, |id| Held {
            id,
            node: self.node.clone(),
            open: self.open,
            all: *lock,
            file: known.file(),
            losses: SpinLock::new(Vec::new()),
            is_owing: AtomicBool::new(false),
            is_lost: AtomicBool::new(false),
            has_cut: AtomicBool::new(false),
            calls: AtomicUsize::new(0),
            called: WaitQueue::new(),
        })?;
        owners.lock().insert(whose(lock), held.clone());
        Ok(held)
    }

    /// What names the open, the owner and the locks. Waits while these are in
    /// doubt.
    fn names_of(&self, held: &Held) -> Result<(StateId, u64, Option<StateId>)> {
        let server = &self.export().server;
        wait_killably(&self.node.locks.news, || {
            if held.is_lost.load(Ordering::Acquire) {
                return Some(Err(Errno::EIO));
            }
            if let Err(error) = server.state(held.open) {
                return Some(Err(error));
            }
            server.lock_state(held.id).map(Ok)
        })?
    }

    fn ask_lock(
        &self,
        held: &Arc<Held>,
        span: Span,
        kind: LockKind,
        waits: bool,
        known: &dyn KnownLocks,
    ) -> Result<Asked> {
        let (node, export) = (&self.node, self.export());
        let server = &export.server;
        let (open, name, state) = self.names_of(held)?;
        let range = range(span);
        let wanted = nfs::locks::Span {
            range,
            is_write: kind == LockKind::Exclusive,
        };
        let taking = match waits {
            true => Taking::Waits,
            false => Taking::Now,
        };
        let asked = export.next_ask();
        let answer = export.ask_once(
            &self.cred,
            Leaves::Lock(Locking { id: held.id, range }),
            None,
            |compound| {
                compound.put(&node.handle);
                compound.lock(wanted, taking, locker(open, &lock_name(name), state));
                compound.attributes(Attributes::ALL);
            },
            |answers| {
                answers.done(Operation::PUTFH)?;
                match answers.lock()? {
                    Locked::Granted(_) => Ok(Some(answers.attributes().ok())),
                    Locked::Denied(_) => Ok(None),
                }
            },
        );
        let drop_it = || {
            known.give_up();
            server.change_locks(held, |client, id| client.finish_lock(id, false));
        };
        let status = match answer.inspect_err(|_| drop_it())?.0 {
            Ok(None) => return Ok(Asked::Denied),
            Ok(Some(attributes)) => {
                let is_known = self.note_lock(held, known);
                server.change_locks(held, |client, id| client.finish_lock(id, is_known));
                node.was_locked(attributes, asked);
                // Or a thread closed the file meanwhile, or the locks are lost.
                return Ok(if is_known { Asked::Done } else { Asked::Again });
            }
            Err(Failure::Status(status)) => status,
            Err(Failure::Error(_)) => {
                drop_it();
                return Err(Errno::EIO);
            }
        };
        match status {
            Status::GRACE | Status::DELAY => Ok(Asked::NotYet),
            Status::OPENMODE => Err(Errno::EBADF),
            status if status.has_lost_state() => {
                if let Some(state) = state {
                    server.change_locks(held, |client, id| client.doubt_locks(id, state));
                }
                match server.doubt(held.open, open) {
                    true => Ok(Asked::Again),
                    false => Err(Errno::EIO),
                }
            }
            status => Err(status.errno()),
        }
    }

    /// Notes that the owner has a lock that the server granted, unless he is gone
    /// or has lost his locks: the server may have taken this one with them.
    fn note_lock(&self, held: &Arc<Held>, known: &dyn KnownLocks) -> bool {
        let owners = self.node.locks.owners.lock();
        let is_known = owners.get(&whose(&held.all));
        let is_known = is_known.is_some_and(|other| Arc::ptr_eq(other, held));
        if !is_known || held.is_lost.load(Ordering::Acquire) {
            return false;
        }
        known.change();
        let mut losses = held.losses.lock();
        let is_own = |other: &Arc<AtomicUsize>| Arc::ptr_eq(other, &self.losses_of_locks);
        if !losses.iter().any(is_own) {
            losses.push(self.losses_of_locks.clone());
        }
        true
    }

    /// The lock that another client has in the way of `wanted`.
    pub fn ask_conflict(&self, wanted: &LockRequest) -> Result<Option<Lock<i32>>> {
        let locks = &self.node.locks;
        locks.settle()?;
        let known = locks.owners.lock().get(&whose(wanted)).cloned();
        let name = match known {
            Some(held) => self.names_of(&held)?.1,
            None => self.export().server.new_name(),
        };
        self.export().ask(
            &self.cred,
            |compound| {
                compound.put(&self.node.handle);
                let is_write = wanted.kind == Some(LockKind::Exclusive);
                compound.test_lock(range(wanted.span), is_write, &lock_name(name));
            },
            |answers| {
                answers.done(Operation::PUTFH)?;
                let holder = answers.test_lock()?;
                Ok(holder.as_ref().map(known_by_server))
            },
        )
    }
}
