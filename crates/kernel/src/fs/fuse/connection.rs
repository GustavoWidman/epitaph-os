//! The way of requests to the server of a filesystem and back.
//!
//! Who makes a request sleeps until the server has answered it, or until it is
//! killed: no server can keep a process that is to end. What the server does
//! about a request that nobody waits for any more is given back when its
//! answer comes.
//!
//! What a copy to or from the server touches belongs to the [`Call`] or to who
//! copies, never to who made the request. So a request can end at any time,
//! also while the server is stuck in the middle of a copy.

use alloc::{
    boxed::Box,
    collections::BTreeMap,
    sync::{Arc, Weak},
};
use core::{
    ops::Bound,
    sync::atomic::{AtomicU64, Ordering},
};

use ::fuse::{
    answer::{self, Entry},
    init::{self, Limits, Session},
    options::Options,
    proto::{flags, Forget, Opcode, OpenIn, ReleaseIn, Wire},
    queue::{Abandoned, Ended, Ending, Failure, How, Ids, Queue, Ticket},
    request::{Request, Without},
};
use abi::{Errno, OpenFlags};
use buffer::Bytes;
use cred::{Capability, Cred, UserNs};
use spin::Once;
use vfs::{PollEvents, PollHead, Watcher};

use super::{node::Node, worker, READABLE, WRITABLE};
use crate::{
    cgroup::memory,
    mm,
    namespace::PidNs,
    poll::Head,
    process::{signal, Thread},
    random, sched,
    sync::SpinLock,
    time,
};

/// What the kernel reads ahead of a program at most.
const READAHEAD: u32 = 128 << 10;

type Result<T> = core::result::Result<T, Errno>;

/// What is done once a request that nobody waits for is over.
pub type Then = Box<dyn FnOnce(&Arc<Connection>, Reply) + Send>;

/// What became of a request.
pub type Reply = core::result::Result<Bytes, Failure>;

/// A request on its way.
pub struct Call {
    pub request: Request,
    /// What follows the arguments.
    pub body: Bytes,
    /// Who waits for the answer.
    waiter: Option<Arc<sched::Task>>,
    then: SpinLock<Option<Then>>,
    answer: SpinLock<Option<Result<Bytes>>>,
}

/// What the mount options say, with the ids that all the kernel uses.
pub struct Rules {
    pub options: Options,
    pub user: u32,
    pub group: u32,
    /// Of files whose own the server does not tell.
    pub block_size: u32,
}

pub struct Connection {
    queue: SpinLock<Queue<Arc<Call>>>,
    /// Servers watch it, for `IN` there is something to read.
    readers: Arc<Head>,
    /// Those watch it who cannot send a request yet.
    senders: Head,
    session: Once<Session>,
    /// The requests that the server does not know, a bit for each opcode.
    lacks: AtomicU64,
    /// Whose ids the server sees.
    pub owner: UserNs,
    pids: PidNs,
    pub rules: Rules,
    /// Counts the changes to attributes, so that an answer that is older than
    /// a change is told.
    changes: AtomicU64,
    key: [u32; 4],
    nodes: SpinLock<BTreeMap<u64, Weak<Node>>>,
    /// Held to change which directory another is in.
    pub tree: SpinLock<()>,
}

impl Connection {
    /// A connection to the server that reads requests as `readers` tells.
    /// Returns it with the number of the device it is read through.
    pub fn new(
        rules: Rules,
        owner: UserNs,
        pids: PidNs,
        readers: Arc<Head>,
    ) -> (Arc<Connection>, u32) {
        let mut key = [0; 16];
        random::fill(&mut key);
        let word = |at: usize| u32::from_ne_bytes([key[at], key[at + 1], key[at + 2], key[at + 3]]);
        let mut queue = Queue::new();
        let device = queue.open_device();
        let connection = Connection {
            queue: SpinLock::new(queue),
            readers,
            senders: Head::new(),
            session: Once::new(),
            lacks: AtomicU64::new(0),
            owner,
            pids,
            rules,
            changes: AtomicU64::new(1),
            key: [word(0), word(4), word(8), word(12)],
            nodes: SpinLock::new(BTreeMap::new()),
            tree: SpinLock::new(()),
        };
        (Arc::new(connection), device)
    }

    pub fn readers(&self) -> &Arc<Head> {
        &self.readers
    }

    /// Takes a step with the queue. What it adds or ends is the caller's to
    /// announce.
    pub fn with<R>(&self, step: impl FnOnce(&mut Queue<Arc<Call>>) -> R) -> R {
        step(&mut self.queue.lock())
    }

    /// [`Connection::with`] for a step that ends something, after which others
    /// may go on.
    pub fn change<R>(&self, step: impl FnOnce(&mut Queue<Arc<Call>>) -> R) -> R {
        let (result, is_readable) = {
            let mut queue = self.queue.lock();
            let was_readable = queue.is_readable();
            let result = step(&mut queue);
            (result, !was_readable && queue.is_readable())
        };
        if is_readable {
            self.readers.notify(READABLE);
        }
        if self.senders.is_watched() {
            self.senders.notify_all(WRITABLE);
        }
        result
    }

    /// Sends `INIT`, and with `waits` stays until the server has answered.
    pub fn start(self: &Arc<Self>, waits: bool) -> Result<()> {
        let request = Request::init(&init::offer(READAHEAD));
        let then = |connection: &Arc<Connection>, answer| connection.agree(answer);
        self.send(request, Bytes::default(), true, Some(Box::new(then)))?;
        if !waits {
            return Ok(());
        }
        match self.wait_until_ready() {
            Err(Errno::ECONNREFUSED) => Err(Errno::ENOTCONN),
            waited => waited,
        }
    }

    /// Takes the server's answer to `INIT`, in the thread that wrote it.
    fn agree(self: &Arc<Self>, answer: Reply) {
        let is_trusted = (sched::current().user())
            .is_some_and(|thread| thread.cred().capable(Capability::SysAdmin));
        let limits = (!is_trusted).then(|| Limits::of(mm::stats().total_bytes));
        let read_limit = self.rules.options.read_limit();
        let session = answer
            .map_err(Failure::errno)
            .and_then(|answer| Session::agree(&answer, READAHEAD, read_limit, limits));
        if let Ok(session) = &session {
            self.session.call_once(|| *session);
            if session.timeout != 0 {
                worker::wake();
            }
        }
        self.with(|queue| queue.start(session));
        self.senders.notify_all(WRITABLE);
    }

    /// Ends the connection if the server has kept a request for longer than
    /// it said it would.
    pub fn end_if_late(self: &Arc<Self>) {
        let now = time::now().as_nanos();
        if self.with(|queue| queue.is_expired(now)) {
            self.abort(false);
        }
    }

    /// What was agreed on with the server, which has to have started.
    pub fn session(&self) -> Result<&Session> {
        if self.session.get().is_none() {
            self.wait_until_ready()?;
        }
        self.session.get().ok_or(Errno::ENOTCONN)
    }

    /// [`Connection::session`], if there is one by now.
    pub fn session_now(&self) -> Option<&Session> {
        self.session.get()
    }

    /// Waits until the connection has ended.
    pub fn wait_for_end(&self) -> Result<()> {
        wait_owing(&self.senders, || {
            self.with(|queue| queue.is_dead()).then_some(())
        })
    }

    /// Whether the server said that it can do what `flag` stands for.
    pub fn has(&self, flag: u64) -> bool {
        self.session.get().is_some_and(|session| session.has(flag))
    }

    /// Whether the kernel goes by the permission bits of files.
    pub fn checks_modes(&self) -> bool {
        self.rules.options.default_permissions || self.has(flags::POSIX_ACL)
    }

    /// Whether the server takes privileges from files that change.
    pub fn sheds_privileges(&self) -> bool {
        self.has(flags::HANDLE_KILLPRIV | flags::HANDLE_KILLPRIV_V2)
    }

    fn wait_until_ready(&self) -> Result<()> {
        wait_killably(&self.senders, || self.is_ready())?
    }

    fn is_ready(&self) -> Option<Result<()>> {
        match self.with(|queue| queue.ready(false)) {
            Ok(is_ready) => is_ready.then_some(Ok(())),
            Err(err) => Some(Err(err)),
        }
    }

    /// Settles what memory the caller owes, which then may wait for the server
    /// for as long as that likes, and waits until the server takes requests.
    /// Nothing went to the server if that fails, so nothing happened.
    pub fn prepare(&self) -> Result<()> {
        if sched::may_wait() {
            memory::settle_holding()?;
        }
        self.wait_until_ready()
    }

    /// Whether `cred` may use the filesystem: only the user that mounted it,
    /// whose programs the server could stop or watch in any case, or with
    /// `allow_other` who is in the user namespace it was mounted in.
    pub fn allows(&self, cred: &Cred) -> bool {
        let Rules {
            options,
            user,
            group,
            ..
        } = &self.rules;
        if options.allow_other {
            return cred.user_ns.is_within(&self.owner);
        }
        [cred.uid, cred.euid, cred.suid] == [*user; 3]
            && [cred.gid, cred.egid, cred.sgid] == [*group; 3]
    }

    /// [`Connection::allows`] the calling thread. The kernel's own always may.
    pub fn allows_caller(&self) -> bool {
        let task = sched::current();
        task.user().is_none_or(|thread| self.allows(&thread.cred()))
    }

    /// Who the calling thread is to the server: `EOVERFLOW` for one without a
    /// name there.
    fn ids(&self) -> Result<Ids> {
        let task = sched::current();
        let Some(thread) = task.user() else {
            return Ok(Ids::default());
        };
        let cred = thread.cred();
        match self.owner.names(cred.fsuid, cred.fsgid) {
            true => Ok(self.shown_ids()),
            false => Err(Errno::EOVERFLOW),
        }
    }

    /// [`Connection::ids`], with those that stand for nobody where the calling
    /// thread has no name.
    fn shown_ids(&self) -> Ids {
        let task = sched::current();
        let Some(thread) = task.user() else {
            return Ids::default();
        };
        let cred = thread.cred();
        Ids {
            uid: self.owner.shown_uid(cred.fsuid),
            gid: self.owner.shown_gid(cred.fsgid),
            pid: self.pids.shown(thread.tid()) as u32,
        }
    }

    /// The number that stands for the owner `owner` of locks.
    pub fn lock_owner(&self, owner: u64) -> u64 {
        ::fuse::scramble(self.key, owner)
    }

    /// The number of the last change to attributes: see [`Connection::changed`].
    pub fn last_change(&self) -> u64 {
        self.changes.load(Ordering::Acquire)
    }

    pub fn changed(&self) -> u64 {
        self.changes.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// Whether the server said that it does not know requests like `opcode`.
    pub fn lacks(&self, opcode: Opcode) -> bool {
        self.lacks.load(Ordering::Relaxed) & opcode.bit() != 0
    }

    /// Makes `request` and waits for the answer. A request that the server
    /// does not know comes to what [`Opcode::without`] says, with an empty
    /// answer if the call goes on, and `ENOSYS` if there is another way.
    pub fn ask(self: &Arc<Self>, request: Request) -> Result<Bytes> {
        self.ask_with(request, Bytes::default())
    }

    /// [`Connection::ask`], with `body` behind the request.
    pub fn ask_with(self: &Arc<Self>, request: Request, body: Bytes) -> Result<Bytes> {
        let opcode = request.opcode;
        let answer = match self.lacks(opcode) {
            true => Err(Errno::ENOSYS),
            false => self.ask_now(request, body),
        };
        self.without(opcode, answer)
    }

    /// [`Connection::ask`], and has `read` make something of the answer. If
    /// that fails, what the server counts because of it is given back.
    pub fn ask_for<T>(
        self: &Arc<Self>,
        request: Request,
        read: impl FnOnce(&[u8]) -> Result<T>,
    ) -> Result<T> {
        let asked = request.clone();
        let answer = self.ask(request)?;
        read(&answer).inspect_err(|_| self.give_back(&asked, &answer))
    }

    fn without(&self, opcode: Opcode, answer: Result<Bytes>) -> Result<Bytes> {
        if answer.as_ref().err() != Some(&Errno::ENOSYS) {
            return answer;
        }
        let Some(without) = opcode.without() else {
            return Err(Errno::ENOSYS);
        };
        self.lacks.fetch_or(opcode.bit(), Ordering::Relaxed);
        match without {
            Without::Fine => Ok(Bytes::default()),
            Without::Fails(err) => Err(err),
            Without::Instead => Err(Errno::ENOSYS),
        }
    }

    fn ask_now(self: &Arc<Self>, request: Request, body: Bytes) -> Result<Bytes> {
        if !sched::may_wait() {
            return Err(Errno::EAGAIN);
        }
        let ids = self.ids()?;
        self.prepare()?;
        self.make(request, body, ids, false)
    }

    /// Makes a request about something that closes, which goes out whatever
    /// the server is behind with and whatever memory the caller owes. A process
    /// that was killed does not wait for the answer, nor does a thread of the
    /// kernel, which others wait for.
    pub fn ask_at_close(self: &Arc<Self>, request: Request) -> Result<Bytes> {
        let opcode = request.opcode;
        let answer = match self.lacks(opcode) {
            true => Err(Errno::ENOSYS),
            false => self.make(request, Bytes::default(), self.shown_ids(), true),
        };
        self.without(opcode, answer)
    }

    /// Sends a request, and waits for the answer unless the caller is to end.
    /// With `is_closing` the server gets it in any case: a `FLUSH` says that a
    /// file is written, whoever hears of it.
    fn make(
        self: &Arc<Self>,
        request: Request,
        body: Bytes,
        ids: Ids,
        is_closing: bool,
    ) -> Result<Bytes> {
        let task = sched::current();
        let is_orphan = is_closing && task.user().is_none_or(signal::gives_up);
        let call = Arc::new(Call {
            request,
            body,
            waiter: Some(task.clone()),
            then: SpinLock::new(None),
            answer: SpinLock::new(None),
        });
        let how = How {
            background: false,
            orphan: is_orphan,
        };
        let key = self.put(&call, ids, how)?;
        match is_orphan {
            true => Err(Errno::EINTR),
            false => self.wait_for(&call, key, &task, is_closing),
        }
    }

    fn put(&self, call: &Arc<Call>, ids: Ids, how: How) -> Result<u64> {
        let now = time::now().as_nanos();
        let key = self.with(|queue| queue.send(&call.request, ids, how, call.clone(), now))?;
        self.readers.notify(READABLE);
        Ok(key)
    }

    /// Waits for the answer to `call`, which `task`, the caller, made. The
    /// server hears of a signal, and goes on or not. Only the end of the
    /// caller ends the wait.
    /// If it `stays`, the server gets the request nevertheless.
    fn wait_for(
        &self,
        call: &Call,
        key: u64,
        task: &Arc<sched::Task>,
        stays: bool,
    ) -> Result<Bytes> {
        let thread = task.user();
        let gives_up = || thread.is_some_and(signal::gives_up);
        let mut is_interrupted = thread.is_none();
        loop {
            // Cleared before the look, so a wake during it is kept.
            task.take_woken();
            if let Some(answer) = call.answer.lock().take() {
                return answer;
            }
            if gives_up() {
                let left = self.change(|queue| match stays {
                    true => queue.disown(key),
                    false => queue.abandon(key),
                });
                if left != Abandoned::Ended {
                    return Err(Errno::EINTR);
                }
                // Who ended it is about to say so.
                sched::sleep_until_woken(None, || task.is_woken());
                continue;
            }
            if !is_interrupted && signal::pending() {
                is_interrupted = true;
                self.change(|queue| queue.interrupt(key));
            }
            let has_news = || gives_up() || !is_interrupted && signal::pending();
            sched::sleep_until_woken(None, || task.is_woken() || has_news());
        }
    }

    /// Sends a request that nobody waits for. `then` hears of its end. With
    /// `background` it waits its turn among others like it.
    pub fn send(
        self: &Arc<Self>,
        request: Request,
        body: Bytes,
        background: bool,
        then: Option<Then>,
    ) -> Result<()> {
        let call = Arc::new(Call {
            request,
            body,
            waiter: None,
            then: SpinLock::new(then),
            answer: SpinLock::new(None),
        });
        let how = How {
            background,
            orphan: true,
        };
        self.put(&call, Ids::default(), how).map(drop)
    }

    /// Ends every request that `ending` is about.
    fn end_each(self: &Arc<Self>, ending: Ending) {
        let mut last = 0;
        while let Some(ended) = self.change(|queue| queue.end_next(ending, &mut last)) {
            self.end(ended, Bytes::default());
        }
    }

    /// Goes on with what comes after a request that is over.
    pub fn end(self: &Arc<Self>, ended: Ended<Arc<Call>>, answer: Bytes) {
        let Ended {
            what: call,
            orphan,
            outcome,
        } = ended;
        let answer = outcome.map(|()| answer);
        let then = call.then.lock().take();
        if let Some(then) = then {
            return then(self, answer);
        }
        if orphan {
            if let Ok(answer) = answer {
                self.give_back(&call.request, &answer);
            }
            return;
        }
        *call.answer.lock() = Some(answer.map_err(Failure::errno));
        if let Some(waiter) = &call.waiter {
            waiter.clone().wake(PollEvents(0));
        }
    }

    /// Gives back what the server counts as held because it answered `request`
    /// with `answer`, which nobody has a use for.
    pub fn give_back(self: &Arc<Self>, request: &Request, answer: &[u8]) {
        let forget = |forget| self.forget(Ticket::default(), forget);
        if let Some((node, handle, is_dir)) = answer::leftovers(request, answer, forget) {
            let flags = OpenIn::read(&request.args).map_or(0, |open| open.flags);
            self.release(node, is_dir, handle, flags, None);
        }
    }

    /// Tells the server that lookups of a node are over. Allocates nothing.
    pub fn forget(&self, ticket: Ticket, forget: Forget) {
        self.with(|queue| queue.forget(ticket, forget));
        self.readers.notify(READABLE);
    }

    /// Tells the server that an open file, which it knows as `handle`, is
    /// closed. `flags` are those it was opened with. Forgets about `node` only
    /// after that.
    pub fn release(
        self: &Arc<Self>,
        id: u64,
        is_dir: bool,
        handle: u64,
        flags: u32,
        node: Option<Arc<Node>>,
    ) {
        let at_opening = OpenFlags::O_CREAT | OpenFlags::O_EXCL | OpenFlags::O_TRUNC;
        let release = ReleaseIn {
            fh: handle,
            flags: flags & !at_opening.0,
            ..ReleaseIn::default()
        };
        let request = Request::release(id, is_dir, release);
        let then = move |_: &Arc<Connection>, _| drop(node);
        // Without a server there is nobody to tell.
        let _ = self.send(request, Bytes::default(), true, Some(Box::new(then)));
    }

    /// Ends the connection and every request on its way. `told` is whether
    /// somebody asked for that, which some servers want to know.
    pub fn abort(self: &Arc<Self>, told: bool) {
        let ending = self.with(|queue| queue.abort(told));
        self.over(ending);
    }

    /// The device that the server knows as `device` closes.
    pub fn close_device(self: &Arc<Self>, device: u32) {
        let ending = self.change(|queue| queue.close_device(device));
        self.over(ending);
    }

    fn over(self: &Arc<Self>, ending: Ending) {
        if self.with(|queue| queue.is_dead()) {
            let gone = READABLE | WRITABLE | PollEvents::ERR | PollEvents::HUP;
            self.readers.notify_all(gone);
            self.senders.notify_all(gone);
        }
        self.end_each(ending);
        drop(self.with(|queue| queue.leftover_forgets()));
    }

    /// The node of `entry`, which counts as one lookup of it. The attributes
    /// are as old as change number `asked_at`; 0 if nothing can be newer.
    pub fn node(self: &Arc<Self>, entry: &Entry, asked_at: u64) -> Arc<Node> {
        let known = self.known_node(entry.node);
        let node = match known.filter(|known| known.is_same(entry)) {
            Some(known) => known,
            None => self.add_node(entry),
        };
        node.count_lookup();
        node.take_attributes(&entry.attr, entry.attr_valid, asked_at);
        node
    }

    fn add_node(self: &Arc<Self>, entry: &Entry) -> Arc<Node> {
        let fresh = Node::new(self, entry);
        // What is not used is dropped once the lock is free, which that takes.
        let (node, _other) = {
            let mut nodes = self.nodes.lock();
            match nodes.get(&entry.node).and_then(Weak::upgrade) {
                Some(known) if known.is_same(entry) => (known, Some(fresh)),
                stale => {
                    // The number has another file now.
                    if let Some(stale) = &stale {
                        stale.go_bad();
                    }
                    nodes.insert(entry.node, Arc::downgrade(&fresh));
                    (fresh, stale)
                }
            }
        };
        node
    }

    /// Adds the root, which no lookup finds.
    pub fn add_root(&self, root: &Arc<Node>) {
        let id = ::fuse::proto::ROOT;
        self.nodes.lock().insert(id, Arc::downgrade(root));
    }

    /// The node with the number `id`, if the kernel remembers it.
    pub fn known_node(&self, id: u64) -> Option<Arc<Node>> {
        self.nodes.lock().get(&id).and_then(Weak::upgrade)
    }

    /// Forgets every name in every directory.
    pub fn forget_names(&self) {
        let next = |after: u64| {
            let nodes = self.nodes.lock();
            let mut later = nodes.range((Bound::Excluded(after), Bound::Unbounded));
            later.find_map(|(&id, node)| Some((id, node.upgrade()?)))
        };
        let mut last = 0;
        while let Some((id, node)) = next(last) {
            node.forget_names();
            last = id;
        }
    }

    /// The node that had the number `id` is gone, unless there is another by
    /// now.
    pub fn remove_node(&self, id: u64) {
        let mut nodes = self.nodes.lock();
        if nodes.get(&id).is_some_and(|node| node.strong_count() == 0) {
            nodes.remove(&id);
        }
    }
}

/// Waits until `ready` returns a value, which it looks for again whenever
/// `head` announces something. Only the end of the caller ends the wait, with
/// `EINTR`; a call that must not wait fails with `EAGAIN`, and one that cannot
/// settle the memory it owes before it sleeps with `ENOMEM`.
pub fn wait_killably<T>(head: &Head, mut ready: impl FnMut() -> Option<T>) -> Result<T> {
    if let Some(value) = ready() {
        return Ok(value);
    }
    if sched::may_wait() {
        memory::settle_holding()?;
    }
    wait_owing(head, ready)
}

/// [`wait_killably`], whatever the caller owes: for what would be lost if it
/// did not wait.
pub fn wait_owing<T>(head: &Head, mut ready: impl FnMut() -> Option<T>) -> Result<T> {
    if let Some(value) = ready() {
        return Ok(value);
    }
    if !sched::may_wait() {
        return Err(Errno::EAGAIN);
    }
    let task = sched::current();
    let gives_up = || {
        task.user()
            .is_some_and(|thread: &Thread| signal::gives_up(thread))
    };
    let watcher: Arc<dyn Watcher> = task.clone();
    head.watch(watcher.clone(), WRITABLE);
    let result = loop {
        task.take_woken();
        if let Some(value) = ready() {
            break Ok(value);
        }
        if gives_up() {
            break Err(Errno::EINTR);
        }
        sched::sleep_until_woken(None, || task.is_woken() || gives_up());
    };
    head.unwatch(&watcher);
    result
}

/// A lock whose waiters sleep and can be killed, for what is held while a
/// server answers. Many hold it together to look, or one alone to change.
pub struct Turns {
    state: SpinLock<State>,
    head: Head,
}

#[derive(Default)]
struct State {
    looking: usize,
    is_changing: bool,
    /// How many wait to change something. Nobody comes to look before them.
    want_change: usize,
}

/// [`Turns`], held.
pub struct Turn<'a> {
    turns: &'a Turns,
    changes: bool,
}

impl Turns {
    pub fn new() -> Turns {
        Turns {
            state: SpinLock::new(State::default()),
            head: Head::new(),
        }
    }

    pub fn look(&self) -> Result<Turn<'_>> {
        wait_killably(&self.head, || {
            let mut state = self.state.lock();
            let is_free = !state.is_changing && state.want_change == 0;
            state.looking += usize::from(is_free);
            is_free.then_some(())
        })?;
        Ok(Turn {
            turns: self,
            changes: false,
        })
    }

    pub fn change(&self) -> Result<Turn<'_>> {
        let take = |waited: bool| {
            let mut state = self.state.lock();
            let is_free = !state.is_changing && state.looking == 0;
            if is_free {
                state.is_changing = true;
                state.want_change -= usize::from(waited);
            }
            is_free.then_some(())
        };
        if take(false).is_none() {
            // Before it keeps others from looking.
            if sched::may_wait() {
                memory::settle_holding()?;
            }
            self.state.lock().want_change += 1;
            if let Err(err) = wait_owing(&self.head, || take(true)) {
                self.state.lock().want_change -= 1;
                self.head.notify_all(WRITABLE);
                return Err(err);
            }
        }
        Ok(Turn {
            turns: self,
            changes: true,
        })
    }
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        {
            let mut state = self.turns.state.lock();
            if self.changes {
                state.is_changing = false;
            } else {
                state.looking -= 1;
            }
        }
        if self.turns.head.is_watched() {
            self.turns.head.notify_all(WRITABLE);
        }
    }
}
