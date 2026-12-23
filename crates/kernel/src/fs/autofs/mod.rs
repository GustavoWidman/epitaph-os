//! autofs: a directory that a daemon mounts something on once somebody goes
//! there, as the `autofs` crate says.
//!
//! Who waits at the directory holds no lock, only the path it came by, and
//! nothing but its end interrupts it. It hears of the daemon's answer and of
//! the daemon's end of the pipe: an autofs whose pipe nobody reads any more
//! goes on without a daemon, and whoever waits goes on with an error.

mod control;

use alloc::{
    format,
    string::String,
    sync::{Arc, Weak},
};
use core::sync::atomic::{AtomicU32, Ordering};

use ::autofs::{
    options::{Current, Options, Shown},
    packet::{self, Packet, Requester},
    requests::{New, Request},
    state::{self, Place, Step, Visit},
    MAGIC,
};
use abi::Errno;
use cred::UserNs;
use vfs::{
    Automount, Dev, DirEntry, FileSystem, FileType, FsStats, Inode, Metadata, MountNs, NameLock,
    NewNode, Path, PollEvents, PollHead, Result, SetAttr, Watcher, Way,
};

pub use self::control::Control;
use super::attributes::Attributes;
use crate::{
    mm::PAGE_SIZE,
    namespace::PidNs,
    pipe::Outlet,
    poll::{self, Head},
    process::{self, current, signal, Pid, Thread},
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

/// The number of the one inode of each.
const ROOT: u64 = 1;

/// The token of a request, which no other of any autofs has at the time.
fn next_token() -> u32 {
    static NEXT: AtomicU32 = AtomicU32::new(1);
    loop {
        let token = NEXT.fetch_add(1, Ordering::Relaxed);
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

pub struct Autofs(Arc<Directory>);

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
        Ok(Arc::new(Autofs(Arc::new(Directory {
            dev,
            shown: options.shown,
            pid_ns: current().process().pid_ns().clone(),
            user_ns: cred.user_ns.clone(),
            own: Attributes::new(0o755, uid, gid),
            now: IrqSpinLock::new(Now {
                state: State::new(),
                place: Place::new(now()),
                pgrp: daemon.pgrp,
                daemon: Some(Arc::new(daemon)),
            }),
        }))))
    }
}

/// Who mounts what is missing, while there is somebody.
struct Daemon {
    pipe: Outlet,
    /// The number the pipe had in the daemon, which only tells people.
    fd: i32,
    /// Its processes have the directory as it is.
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

/// The one directory of an autofs.
struct Directory {
    dev: Dev,
    shown: Shown,
    /// Those of who mounted it, in which the daemon knows processes and
    /// users.
    pid_ns: PidNs,
    user_ns: UserNs,
    own: Attributes,
    now: IrqSpinLock<Now>,
}

struct Now {
    state: State,
    place: Place,
    /// Of the daemon, or of the last.
    pgrp: Pid,
    /// There is one if the state says so.
    daemon: Option<Arc<Daemon>>,
}

/// What the name of the one directory is to its requests.
const ITSELF: &[u8] = b"";

impl Automount for Directory {
    fn arrive(&self, root: &Path, wants: bool) -> Result<Way> {
        let task = sched::current();
        // A thread of the kernel must not wait for a program.
        let Some(thread) = task.user() else {
            return Ok(Way::On);
        };
        let namespaces = thread.namespaces();
        let mounts = Arc::as_ptr(&namespaces.mounts);
        // Nothing that the daemon mounts would come here.
        let is_private = root.is_private();
        let is_apart = |daemon: &Daemon| is_private && daemon.mounts.as_ptr() != mounts;
        loop {
            let requester = self.requester(thread);
            let step = {
                let mut now = self.now.lock();
                if thread.process().group().pgid == now.pgrp {
                    return Ok(Way::On);
                }
                let visit = Visit {
                    name: ITSELF,
                    is_covered: root.is_covered(),
                    wants,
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
                self.step(&mut now, &visit, requester)
            };
            match step {
                Step::Pass => return Ok(Way::On),
                Step::Enter => return Ok(Way::In),
                Step::Wait(token) => self.wait(thread, token)??,
                Step::Outlast(token) => {
                    let _ = self.wait(thread, token)?;
                }
                Step::Ask(token) => {
                    self.wait(thread, token)??;
                    return Ok(Way::In);
                }
            }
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

impl Directory {
    /// The caller's next step in the directory.
    fn step(&self, now: &mut Now, visit: &Visit, requester: Requester) -> Step {
        let step = now.state.arrive(visit, || new_request(requester));
        match step {
            Step::Ask(_) => now.place.touch(self::now()),
            Step::Pass | Step::Enter if !self.shown.is_strict => now.place.touch(self::now()),
            _ => {}
        }
        step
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
        Packet {
            kind: request.kind,
            token,
            dev: self.dev.encode() as u32,
            ino: ROOT,
            requester: request.requester,
            name: format!("{:x}", self.dev.encode()).as_bytes(),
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
        signal.watch(watcher.clone(), poll::ALWAYS);
        let pipe = daemon.as_ref().map(|daemon| daemon.pipe.head());
        if let Some(pipe) = pipe {
            pipe.watch(watcher.clone(), poll::ALWAYS);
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
                pipe.unwatch(&watcher);
                pipe.watch(
                    watcher.clone(),
                    if needs_room { ROOM } else { poll::ALWAYS },
                );
                // There may have been some before.
                continue;
            }
            let killed = || signal::is_killed(thread);
            if killed() {
                break Err(Errno::EINTR);
            }
            sched::sleep_until_woken(None, || task.is_woken() || killed());
        };
        if let Some(pipe) = pipe {
            pipe.unwatch(&watcher);
        }
        signal.unwatch(&watcher);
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
            now.place.hear(self::now(), &answered, result);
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

    /// `AUTOFS_DEV_IOCTL_EXPIRE`: has the daemon unmount what is mounted at
    /// `root` if it is idle, and waits for that. `EAGAIN` if it is not.
    fn expire(&self, root: &Path, how: u32) -> Result<()> {
        let task = sched::current();
        let thread = task.user().ok_or(Errno::EAGAIN)?;
        if !root.is_covered() {
            return Err(Errno::EAGAIN);
        }
        let is_used = || State::heeds_use(how) && root.is_used_above();
        let used = is_used();
        let requester = self.requester(thread);
        let step = {
            let mut now = self.now.lock();
            let Now { state, place, .. } = &mut *now;
            let new = || new_request(requester);
            state.expire(place, ITSELF, self::now(), how, used, new)?
        };
        let (Step::Ask(token) | Step::Wait(token)) = step else {
            return Err(Errno::EAGAIN);
        };
        // Nobody gets in from here on, but somebody may have before.
        if matches!(step, Step::Ask(_)) {
            match is_used() {
                // Without a daemon it has its answer.
                true => drop(self.answer(token, Err(Errno::EAGAIN))),
                false => self.now.lock().state.requests.written(token, false),
            }
        }
        self.wait(thread, token)?
    }
}

impl FileSystem for Autofs {
    fn root(&self) -> Arc<dyn Inode> {
        Arc::new(Root(self.0.clone()))
    }

    fn name_lock(&self) -> Option<&NameLock> {
        None
    }

    fn automount(&self) -> Option<&dyn Automount> {
        Some(&*self.0)
    }

    fn dev(&self) -> Dev {
        self.0.dev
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
            let now = self.0.now.lock();
            let daemon = now.daemon.as_ref();
            let pipe = daemon.map(|daemon| (daemon.fd, daemon.pipe.ino()));
            (pipe, now.pgrp, now.state.timeout())
        };
        let own = self
            .0
            .own
            .metadata(ROOT, FileType::Directory, Dev::new(0, 0));
        self.0.shown.text(&Current {
            pipe,
            pgrp: process::shown(pgrp),
            uid: own.uid,
            gid: own.gid,
            timeout,
        })
    }

    /// The daemon sees the end of the pipe.
    fn unmounted(&self) {
        self.0.lose(None);
    }
}

/// The directory as it is seen where nothing is mounted: empty, and nobody
/// makes anything in it.
struct Root(Arc<Directory>);

impl Inode for Root {
    fn metadata(&self) -> Metadata {
        self.0
            .own
            .metadata(ROOT, FileType::Directory, Dev::new(0, 0))
    }

    fn setattr(&self, attr: &SetAttr) -> Result<()> {
        self.0.own.set(attr)
    }

    fn awaits_visitors(&self) -> bool {
        true
    }

    fn lookup(&self, _name: &[u8]) -> Result<Arc<dyn Inode>> {
        Err(Errno::ENOENT)
    }

    fn create(&self, _name: &[u8], _node: NewNode<'_>) -> Result<Arc<dyn Inode>> {
        Err(Errno::EACCES)
    }

    fn readdir(&self, _pos: u64, _emit: &mut dyn FnMut(DirEntry<'_>) -> bool) -> Result<()> {
        Ok(())
    }
}

/// The directory of the autofs that `at` is in, if it is in one.
fn directory(at: &Path) -> Option<Arc<Directory>> {
    let inode: &dyn core::any::Any = &**at.inode();
    Some(inode.downcast_ref::<Root>()?.0.clone())
}
