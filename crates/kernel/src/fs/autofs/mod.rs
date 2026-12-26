//! autofs: directories that a daemon mounts something on once somebody goes
//! there, as the `autofs` crate says.
//!
//! Who waits at such a place holds no lock, only the path it came by, and
//! nothing but its end interrupts it. It hears of the daemon's answer and of
//! the daemon's end of the pipe: an autofs whose pipe nobody reads any more
//! goes on without a daemon, and whoever waits goes on with an error.

mod control;
mod node;
pub mod record;

use alloc::{
    borrow::Cow,
    format,
    string::String,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    pin::pin,
    sync::atomic::{AtomicU32, AtomicU64, Ordering},
};

use ::autofs::{
    names::Names,
    options::{Current, Options, Shown},
    packet::{self, Packet, Requester},
    requests::{New, Request},
    state::{self, Place, Step, There, Visit},
    MAGIC,
};
use abi::Errno;
use cred::UserNs;
use vfs::{
    Automount, Dev, FileSystem, FsStats, Inode, MountNs, NameLock, Path, PollEvents, PollHead,
    Result, WatchPlace, Watcher, Way,
};

pub use self::control::Control;
use self::node::{Entry, Node, Own};
use crate::{
    mm::PAGE_SIZE,
    namespace::PidNs,
    pipe::Outlet,
    poll::{self, Head},
    process::{
        self, current,
        rest::{self, GoesOn},
        signal, Like, Pid, Restart, Rested, Thread,
    },
    sched,
    sync::IrqSpinLock,
    time,
};

/// What a pipe says to who needs room in it.
const ROOM: PollEvents = PollEvents(PollEvents::OUT.0 | PollEvents::WRNORM.0);

/// Has those who watch the heads look again.
fn wake(heads: impl IntoIterator<Item = Arc<Head>>) {
    for head in heads {
        head.notify_all(poll::ALWAYS);
    }
}

/// The number of the root of each.
const ROOT: u64 = 1;

/// The name of the root in the requests for it.
const ITSELF: &[u8] = b"";

static NEXT_TOKEN: AtomicU32 = AtomicU32::new(1);

/// The token of a request, which no other of any autofs has at the time.
fn next_token() -> u32 {
    loop {
        let token = NEXT_TOKEN.fetch_add(1, Ordering::Relaxed);
        if token != 0 {
            return token;
        }
    }
}

fn now() -> u64 {
    time::now().as_nanos()
}

/// Who waits for the answer to a request watches a head of its own.
type State = state::State<Arc<Head>>;

pub struct Autofs {
    shared: Arc<Shared>,
    root: Arc<Node>,
    name_lock: NameLock,
}

impl Autofs {
    /// One with the options that the caller gave. `EBADF` and `EINVAL` if
    /// they name no pipe to write to or no group of processes.
    pub fn mount(dev: Dev, options: &[u8]) -> Result<Arc<Autofs>> {
        let options = Options::parse(options)?;
        let cred = process::cred();
        let uid = match options.uid {
            Some(uid) => cred.user_ns.global_uid(uid).ok_or(Errno::EINVAL)?,
            None => cred.uid,
        };
        let gid = match options.gid {
            Some(gid) => cred.user_ns.global_gid(gid).ok_or(Errno::EINVAL)?,
            None => cred.gid,
        };
        let daemon = Daemon::new(options.fd, options.pgrp)?;
        let shared = Arc::new(Shared {
            dev,
            shown: options.shown,
            pid_ns: current().process().pid_ns().clone(),
            user_ns: cred.user_ns.clone(),
            root: Own::new(0o755, uid, gid),
            next_number: AtomicU64::new(ROOT + 1),
            names: IrqSpinLock::new(Names::new(ROOT)),
            now: IrqSpinLock::new(Now {
                state: State::new(),
                pgrp: daemon.pgrp,
                daemon: Some(Arc::new(daemon)),
            }),
        });
        Autofs::of(shared)
    }

    fn of(shared: Arc<Shared>) -> Result<Arc<Autofs>> {
        record::enter(&shared)?;
        let root = Arc::new(Node::root(shared.clone()));
        Ok(Arc::new(Autofs {
            shared,
            root,
            name_lock: NameLock::new(),
        }))
    }
}

/// Who mounts what is missing, while there is somebody.
struct Daemon {
    pipe: Outlet,
    /// The number the pipe had in the daemon, which only tells people.
    fd: i32,
    /// Its processes have the directories as they are.
    pgrp: Pid,
    /// The mounts among which it makes its own.
    mounts: Weak<MountNs>,
}

impl Daemon {
    /// One that reads what is written to the caller's `fd`. Its processes
    /// are those of the group that the caller calls `pgrp`, or of its own.
    fn new(fd: i32, pgrp: Option<i32>) -> Result<Daemon> {
        let pgrp = match pgrp {
            Some(number) => process::named(number)
                .filter(|&pgid| has_members(pgid))
                .ok_or(Errno::EINVAL)?,
            None => current().process().group().pgid,
        };
        let pipe = Outlet::new(process::file(fd)?).ok_or(Errno::EINVAL)?;
        let mounts = Arc::downgrade(&current().thread().namespaces().mounts);
        Ok(Daemon {
            pipe,
            fd,
            pgrp,
            mounts,
        })
    }
}

/// Whether any process is in group `pgid`.
fn has_members(pgid: Pid) -> bool {
    let mut found = false;
    process::for_each(|process| found |= process.group().pgid == pgid);
    found
}

/// What all files of an autofs share.
struct Shared {
    dev: Dev,
    shown: Shown,
    /// Those of who mounted it, in which the daemon knows processes and
    /// users.
    pid_ns: PidNs,
    user_ns: UserNs,
    root: Own,
    next_number: AtomicU64,
    /// What the daemon has made. Only this lock and that of a place are
    /// taken while `now` is held.
    names: IrqSpinLock<Names<Entry>>,
    now: IrqSpinLock<Now>,
}

struct Now {
    state: State,
    /// Of the daemon, or of the last.
    pgrp: Pid,
    /// There is one if the state says so.
    daemon: Option<Arc<Daemon>>,
}

impl Now {
    fn is_of_daemon(&self, process: &process::Process) -> bool {
        process.group().pgid == self.pgrp
    }
}

/// Someone who comes to a place.
struct Visitor<'a> {
    /// Of the place, or of the directory where it is missing.
    at: &'a Path,
    /// Empty for the root.
    name: &'a [u8],
    /// `None` if nothing is there yet.
    node: Option<&'a Node>,
    wants: bool,
}

impl Visitor<'_> {
    /// What they find. `None` if it is not what they came for any more.
    fn look(&self, autofs: &Shared) -> Option<There> {
        let Some(node) = self.node else {
            return (!autofs.has(self.name)).then_some(There::Nothing);
        };
        node.is_there().then(|| match self.at.is_covered() {
            true => There::Covered,
            false if node.is_place() && !node.is_filled() && !node.is_symlink() => There::Bare,
            false => There::Made,
        })
    }
}

impl Automount for Shared {
    fn arrive(&self, at: &Path, wants: bool) -> Result<Way> {
        let Some((node, name)) = Node::at(at).and_then(|node| Some((node, node.name.as_ref()?)))
        else {
            return Ok(Way::On);
        };
        self.receive(&Visitor {
            at,
            name,
            node: Some(node),
            wants,
        })
    }

    /// Whoever is below a name came through it, or keeps it from going.
    fn is_on_the_way(&self, place: &Path) -> bool {
        Node::at(place).is_some_and(|node| !node.is_place())
    }

    fn makes_names(&self, dir: &Path) -> bool {
        self.shown.is_indirect() && Node::at(dir).is_some_and(Node::is_root)
    }

    fn miss(&self, dir: &Path, name: &[u8]) -> Result<()> {
        let way = self.receive(&Visitor {
            at: dir,
            name,
            node: None,
            wants: true,
        })?;
        match way {
            Way::Back => Ok(()),
            Way::In if self.has(name) => Ok(()),
            Way::In | Way::On => Err(Errno::ENOENT),
        }
    }
}

/// A request that the calling thread makes.
fn new_request(requester: Requester) -> New<Arc<Head>> {
    let (user, owner) = process::with_cred(|cred| {
        let user = cred.user_ns.answers_for(cred.uid);
        (user, (cred.uid, cred.gid))
    });
    New {
        token: next_token(),
        user,
        requester,
        owner,
        signal: Arc::new(Head::new()),
    }
}

impl Shared {
    /// Lets the calling thread go on once nothing is about to change where it
    /// comes.
    fn receive(&self, visitor: &Visitor) -> Result<Way> {
        let task = sched::current();
        // A thread of the kernel must not wait for a program.
        let Some(thread) = task.user() else {
            return Ok(Way::On);
        };
        let namespaces = thread.namespaces();
        let mounts = Arc::as_ptr(&namespaces.mounts);
        // Nothing that the daemon mounts would come here.
        let is_private = visitor.at.is_private();
        let is_apart = |daemon: &Daemon| is_private && daemon.mounts.as_ptr() != mounts;
        loop {
            let requester = self.requester(thread);
            let (step, there) = {
                let mut now = self.now.lock();
                if now.is_of_daemon(thread.process()) {
                    return Ok(Way::On);
                }
                let Some(there) = visitor.look(self) else {
                    return Ok(Way::Back);
                };
                let visit = Visit {
                    name: visitor.name,
                    there,
                    wants: visitor.wants,
                };
                let asks = now.state.asks(&visit);
                if asks && now.daemon.as_deref().is_some_and(is_apart) {
                    return Err(Errno::EPERM);
                }
                if !sched::may_wait() && now.state.makes_wait(&visit) {
                    return Err(Errno::EAGAIN);
                }
                // The daemon could not name them.
                if asks && (requester.pid == 0 || requester.tgid == 0) {
                    return Err(Errno::ENOENT);
                }
                let place = visitor.node.map(|node| &node.own().place);
                (self.step(&mut now, &visit, place, requester), there)
            };
            match step {
                Step::Pass => return Ok(Way::On),
                Step::Enter => return Ok(Way::In),
                Step::Outlast(token) => {
                    let _ = self.wait(thread, token)?;
                }
                // The daemon has made what was to come, or never will.
                Step::Wait(token) if there == There::Nothing => {
                    self.wait(thread, token)??;
                    return Ok(Way::In);
                }
                Step::Wait(token) => self.wait(thread, token)??,
                Step::Ask(token) => {
                    self.wait(thread, token)??;
                    return Ok(Way::In);
                }
            }
        }
    }

    /// The caller's next step at `place`, if there is one yet.
    fn step(
        &self,
        now: &mut Now,
        visit: &Visit,
        place: Option<&IrqSpinLock<Place>>,
        requester: Requester,
    ) -> Step {
        let step = now.state.arrive(visit, || new_request(requester));
        let is_use = match step {
            Step::Ask(_) => true,
            Step::Pass | Step::Enter => !self.shown.is_strict,
            Step::Wait(_) | Step::Outlast(_) => false,
        };
        if let Some(place) = place.filter(|_| is_use) {
            place.lock().touch(self::now());
        }
        step
    }

    /// Whether `name` is in the root.
    fn has(&self, name: &[u8]) -> bool {
        self.names.lock().find(ROOT, name).is_some()
    }

    fn next_number(&self) -> u64 {
        self.next_number.fetch_add(1, Ordering::Relaxed)
    }

    /// Whether there is a daemon and the caller is not of it.
    fn is_withheld_from_caller(&self) -> bool {
        let now = self.now.lock();
        now.state.has_daemon() && !now.is_of_daemon(current().process())
    }

    /// Whether the caller is of the daemon, while there is one.
    fn is_changed_by_caller(&self) -> bool {
        let now = self.now.lock();
        now.state.has_daemon() && now.is_of_daemon(current().process())
    }

    /// `thread` by the numbers that the daemon knows it by.
    fn requester(&self, thread: &Thread) -> Requester {
        let (uid, gid) = process::with_cred(|cred| (cred.uid, cred.gid));
        Requester {
            uid: self.user_ns.shown_uid(uid),
            gid: self.user_ns.shown_gid(gid),
            pid: self.pid_ns.shown(thread.tid()) as u32,
            tgid: self.pid_ns.shown(thread.process().pid()) as u32,
        }
    }

    fn packet(&self, token: u32, request: &Request<Arc<Head>>) -> [u8; packet::SIZE] {
        // One without names tells itself from others.
        let name = match self.shown.is_indirect() {
            true => Cow::Borrowed(&*request.name),
            false => Cow::Owned(format!("{:x}", self.dev.encode()).into_bytes()),
        };
        Packet {
            kind: request.kind,
            is_indirect: self.shown.is_indirect(),
            token,
            dev: self.dev.encode() as u32,
            ino: ROOT,
            requester: request.requester,
            name: &name,
        }
        .encode()
    }

    /// Waits for the answer to the request with `token`, for which the
    /// thread counts as a visitor until then, and writes it first if it has
    /// a place and nobody has. `EINTR` if the thread is killed.
    fn wait(&self, thread: &Thread, token: u32) -> Result<Result<()>> {
        let (daemon, signal) = {
            let now = self.now.lock();
            (now.daemon.clone(), now.state.requests.signal(token))
        };
        let signal = signal.expect("a request stays while somebody waits for it");
        let task = sched::current();
        let watcher: Arc<dyn Watcher> = task.clone();
        let (at_signal, at_pipe) = (pin!(WatchPlace::new()), pin!(WatchPlace::new()));
        let (at_signal, at_pipe) = (at_signal.as_ref(), at_pipe.as_ref());
        signal.watch(at_signal, watcher.clone(), poll::ALWAYS);
        let pipe = daemon.as_ref().map(|daemon| daemon.pipe.head());
        if let Some(pipe) = pipe {
            pipe.watch(at_pipe, watcher.clone(), poll::ALWAYS);
        }
        let mut hears_of_room = false;
        let result = loop {
            // Cleared before the look, so a wake during it is kept.
            task.take_woken();
            if let Some(daemon) = &daemon {
                self.send(daemon, token);
            }
            let (answer, needs_room) = {
                let requests = &self.now.lock().state.requests;
                (requests.answer_to(token), requests.needs_room(token))
            };
            if let Some(answer) = answer {
                break Ok(answer);
            }
            // Only for as long as that is all it lacks: each read of the
            // daemon makes room.
            if let Some(pipe) = pipe.filter(|_| needs_room != hears_of_room) {
                hears_of_room = needs_room;
                let events = if needs_room { ROOM } else { poll::ALWAYS };
                pipe.watch(at_pipe, watcher.clone(), events);
                // There may have been some before.
                continue;
            }
            let killed = || signal::is_killed(thread);
            if killed() {
                break Err(Errno::EINTR);
            }
            // The daemon rests as well. Under another kernel the thread comes
            // here again.
            if rest::is_due(thread) {
                let again = Restart::Rested(Rested::new(Like::Always));
                rest::stand(thread, GoesOn::ToUser(Some(again)));
                continue;
            }
            let ends = || killed() || rest::is_due(thread);
            sched::sleep_until_woken(None, || task.is_woken() || ends());
        };
        if let Some(pipe) = pipe {
            pipe.unwatch(at_pipe);
        }
        signal.unwatch(at_signal);
        let next = self.now.lock().state.requests.leave(token);
        wake(next);
        result
    }

    /// Writes the request with `token` to the pipe if it has a place, nobody
    /// has written it and there is room. Without a reader the daemon is gone.
    fn send(&self, daemon: &Arc<Daemon>, token: u32) {
        if !daemon.pipe.has_reader() {
            return self.lose(Some(daemon));
        }
        let packet = {
            let mut now = self.now.lock();
            let request = now.state.requests.to_write(token);
            request.map(|request| self.packet(token, request))
        };
        let Some(packet) = packet else {
            return;
        };
        match daemon.pipe.write(&packet) {
            Ok(is_written) => self.now.lock().state.requests.written(token, is_written),
            Err(Errno::EPIPE) => self.lose(Some(daemon)),
            Err(err) => {
                let _ = self.answer(token, Err(err));
            }
        }
    }

    /// Goes on without a daemon, if it still is `which` where that is given.
    fn lose(&self, which: Option<&Arc<Daemon>>) {
        let (lost, waiting) = {
            let mut now = self.now.lock();
            let is_it = |daemon: &Arc<Daemon>| which.is_none_or(|which| Arc::ptr_eq(which, daemon));
            let Some(lost) = now.daemon.take_if(|daemon| is_it(daemon)) else {
                return;
            };
            (lost, now.state.lose_daemon())
        };
        drop(lost);
        wake(waiting);
    }

    fn answer(&self, token: u32, result: Result<()>) -> Result<()> {
        let answered = {
            let mut now = self.now.lock();
            let answered = now.state.answer(token, result)?;
            let hear = |own: &Own| own.place.lock().hear(self::now(), &answered, result);
            match &*answered.name {
                ITSELF => hear(&self.root),
                name => {
                    let names = self.names.lock();
                    if let Some(entry) = names.find_at(ROOT, name) {
                        hear(entry.0.own());
                    }
                }
            }
            answered
        };
        wake([answered.signal].into_iter().chain(answered.next));
        Ok(())
    }

    /// `AUTOFS_DEV_IOCTL_SETPIPEFD`: the caller is the daemon from here on.
    fn take_over(&self, fd: i32) -> Result<()> {
        if fd == -1 {
            return Err(Errno::EINVAL);
        }
        if self.now.lock().state.has_daemon() {
            return Err(Errno::EBUSY);
        }
        if *current().process().pid_ns() != self.pid_ns {
            return Err(Errno::EINVAL);
        }
        let daemon = match Daemon::new(fd, None) {
            Err(Errno::EINVAL) => return Err(Errno::EPIPE),
            daemon => Arc::new(daemon?),
        };
        let mut now = self.now.lock();
        now.state.gain_daemon()?;
        now.pgrp = daemon.pgrp;
        now.daemon = Some(daemon);
        Ok(())
    }

    /// `AUTOFS_DEV_IOCTL_EXPIRE`: has the daemon unmount something that is
    /// idle in the autofs, of which `root` is the root, and waits for that.
    /// `EAGAIN` if nothing is.
    fn expire(&self, root: &Path, how: u32) -> Result<()> {
        let task = sched::current();
        let thread = task.user().ok_or(Errno::EAGAIN)?;
        let node = Node::at(root).filter(|node| node.is_root());
        let node = node.ok_or(Errno::EAGAIN)?;
        let again = self.now.lock().state.requests.return_to_expiry();
        let token = match again {
            Some(token) => token,
            None if self.shown.is_indirect() => self.expire_name(thread, root, node, how)?,
            None => self.expire_place(thread, root, node, how)?,
        };
        self.wait(thread, token)?
    }

    /// The request to unmount the first name that is idle, or the first
    /// mount below one if `how` says so.
    fn expire_name(&self, thread: &Thread, root: &Path, node: &Node, how: u32) -> Result<u32> {
        let mut from = 0;
        while let Some((next, name)) = node.name_from(from) {
            from = next;
            sched::reschedule_if_needed();
            let Ok(at) = root.entry(&name) else {
                continue;
            };
            let Some(node) = Node::at(&at) else {
                continue;
            };
            let request = match node.is_filled() && !at.is_covered() {
                true if State::takes_leaves(how) => self.expire_leaf(thread, &at, node, how),
                true => self.expire_idle(thread, node, how, || is_tree_busy(&at, how)),
                false => self.expire_place(thread, &at, node, how),
            };
            match request {
                Err(Errno::EAGAIN) => {}
                request => return request,
            }
        }
        Err(Errno::EAGAIN)
    }

    /// The request to unmount the first mount that is idle below `top`, a
    /// name with nothing mounted on it.
    fn expire_leaf(&self, thread: &Thread, top: &Path, node: &Node, how: u32) -> Result<u32> {
        if State::heeds_use(how) && top.is_held() {
            return Err(Errno::EAGAIN);
        }
        let timed = *node.own().place.lock();
        for at in Below::new(top) {
            let Some(node) = Node::at(&at).filter(|_| at.is_covered()) else {
                continue;
            };
            node.own().place.lock().follow(&timed);
            match self.expire_place(thread, &at, node, how) {
                Err(Errno::EAGAIN) => {}
                request => return request,
            }
        }
        Err(Errno::EAGAIN)
    }

    /// The request to unmount what is mounted at `at`, which is `node`, or
    /// to remove the symlink that is there instead. `EAGAIN` if it is not
    /// idle.
    fn expire_place(&self, thread: &Thread, at: &Path, node: &Node, how: u32) -> Result<u32> {
        let above = at.above();
        // An autofs with names looks after what is in it itself.
        let is_autofs = self.shown.is_indirect() && above.as_ref().is_some_and(has_names);
        if is_autofs || above.is_none() && !node.is_symlink() {
            return Err(Errno::EAGAIN);
        }
        drop(above);
        let is_used = || State::heeds_use(how) && at.is_used_above();
        self.expire_idle(thread, node, how, is_used)
    }

    /// The request to remove what is at `node`, or `EAGAIN` if it `is_used`
    /// or was not long ago.
    fn expire_idle(
        &self,
        thread: &Thread,
        node: &Node,
        how: u32,
        is_used: impl Fn() -> bool,
    ) -> Result<u32> {
        let name = node.name.as_deref().ok_or(Errno::EAGAIN)?;
        // The daemon could not be told of it.
        if name.len() > vfs::NAME_MAX {
            return Err(Errno::EAGAIN);
        }
        // Spares visitors the wait where the answer is known.
        let used = is_used();
        let requester = self.requester(thread);
        let step = {
            let mut now = self.now.lock();
            // Somebody else has it unmounted: there may be other names.
            let is_going = self.shown.is_indirect() && now.state.requests.has_near(name);
            if is_going || !node.is_there() {
                return Err(Errno::EAGAIN);
            }
            let mut place = node.own().place.lock();
            if used && !State::heeds_use(how) {
                place.touch(self::now());
                return Err(Errno::EAGAIN);
            }
            let new = || new_request(requester);
            now.state
                .expire(&mut place, name, self::now(), how, used, new)?
        };
        let token = match step {
            Step::Wait(token) => return Ok(token),
            Step::Ask(token) => token,
            _ => return Err(Errno::EAGAIN),
        };
        // From here on whoever comes to the name or to one below it waits, so
        // this look decides: who is in there by now is seen.
        if is_used() {
            // Without a daemon it has its answer.
            let _ = self.answer(token, Err(Errno::EAGAIN));
            let _ = self.wait(thread, token)?;
            return Err(Errno::EAGAIN);
        }
        self.now.lock().state.requests.written(token, false);
        Ok(token)
    }
}

/// All that is below a directory of an autofs, each directory before what is
/// in it. What comes or goes meanwhile may be left out.
struct Below(Vec<Path>);

impl Below {
    fn new(top: &Path) -> Below {
        let mut below = Below(Vec::new());
        below.enter(top);
        below
    }

    fn enter(&mut self, directory: &Path) {
        let Some(node) = Node::at(directory) else {
            return;
        };
        let start = self.0.len();
        let mut from = 0;
        while let Some((next, name)) = node.name_from(from) {
            from = next;
            self.0.extend(directory.entry(&name));
            sched::reschedule_if_needed();
        }
        self.0[start..].reverse();
    }
}

impl Iterator for Below {
    type Item = Path;

    fn next(&mut self) -> Option<Path> {
        let at = self.0.pop()?;
        self.enter(&at);
        Some(at)
    }
}

/// Whether `at` is in an autofs with names.
fn has_names(at: &Path) -> bool {
    autofs(at).is_some_and(|autofs| autofs.shown.is_indirect())
}

/// Whether somebody is in the directories of the name `top`, or uses what is
/// mounted on one of them if `how` says to heed that.
fn is_tree_busy(top: &Path, how: u32) -> bool {
    let is_busy = |at: &Path| match at.above() {
        Some(above) if has_names(&above) => true,
        Some(above) => {
            drop(above);
            State::heeds_use(how) && at.is_used_above()
        }
        None => at.is_held(),
    };
    is_busy(top) || Below::new(top).any(|at| is_busy(&at))
}

impl FileSystem for Autofs {
    fn root(&self) -> Arc<dyn Inode> {
        self.root.clone()
    }

    fn name_lock(&self) -> Option<&NameLock> {
        Some(&self.name_lock)
    }

    fn automount(&self) -> Option<&dyn Automount> {
        Some(&*self.shared)
    }

    fn dev(&self) -> Dev {
        self.shared.dev
    }

    fn name(&self) -> &'static str {
        "autofs"
    }

    fn stats(&self) -> Option<FsStats> {
        Some(FsStats {
            magic: MAGIC.into(),
            block_size: PAGE_SIZE as u64,
            name_max: vfs::NAME_MAX as u64,
            ..FsStats::default()
        })
    }

    fn options(&self) -> String {
        let (pipe, pgrp, timeout) = {
            let now = self.shared.now.lock();
            let daemon = now.daemon.as_ref();
            let pipe = daemon.map(|daemon| (daemon.fd, daemon.pipe.ino()));
            (pipe, now.pgrp, now.state.timeout())
        };
        let own = self.root.metadata();
        self.shared.shown.text(&Current {
            pipe,
            pgrp: process::shown(pgrp),
            uid: own.uid,
            gid: own.gid,
            timeout,
        })
    }

    /// The daemon sees the end of the pipe.
    fn unmounted(&self) {
        self.shared.lose(None);
        // They hold what they are in.
        let names = core::mem::take(&mut *self.shared.names.lock());
        drop(names);
    }
}

/// The autofs that `at` is in, if it is in one.
fn autofs(at: &Path) -> Option<&Arc<Shared>> {
    Some(&Node::at(at)?.autofs)
}
