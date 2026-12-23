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
    packet::{self, Kind, Packet, Requester},
    state::{State, Step},
    MAGIC,
};
use abi::Errno;
use cred::UserNs;
use vfs::{
    Automount, Dev, DirEntry, FileSystem, FileType, FsStats, Inode, Metadata, MountNs, NameLock,
    NewNode, Path, PollEvents, PollHead, Result, SetAttr, Watcher,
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
                state: State::new(now()),
                pgrp: daemon.pgrp,
                daemon: Some(Arc::new(daemon)),
                unsent: None,
            }),
            answers: Head::new(),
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
    /// Hears of answers.
    answers: Head,
}

struct Now {
    state: State,
    /// Of the daemon, or of the last.
    pgrp: Pid,
    /// There is one if the state says so.
    daemon: Option<Arc<Daemon>>,
    /// The request, until the pipe has it.
    unsent: Option<Unsent>,
}

struct Unsent {
    token: u32,
    packet: [u8; packet::SIZE],
}

impl Automount for Directory {
    fn arrive(&self, root: &Path, wants: bool) -> Result<bool> {
        let task = sched::current();
        // A thread of the kernel must not wait for a program.
        let Some(thread) = task.user() else {
            return Ok(true);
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
                    return Ok(true);
                }
                let covered = root.is_covered();
                let daemon = now.daemon.as_deref();
                if now.state.asks(covered, wants) && daemon.is_some_and(is_apart) {
                    return Err(Errno::EPERM);
                }
                if !sched::may_wait() && now.state.makes_wait(covered, wants) {
                    return Err(Errno::EAGAIN);
                }
                self.step(&mut now, covered, wants, requester)?
            };
            match step {
                Step::Pass => return Ok(true),
                Step::Enter => return Ok(false),
                Step::Wait(token) => self.wait(thread, token)??,
                Step::Outlast(token) => {
                    let _ = self.wait(thread, token)?;
                }
                Step::Ask(token) => {
                    self.wait(thread, token)??;
                    return Ok(false);
                }
            }
        }
    }
}

impl Directory {
    /// The caller's next step in the directory, for which there may be a new
    /// request to send. `ENOENT` for one the daemon could not name.
    fn step(
        &self,
        now: &mut Now,
        covered: bool,
        wants: bool,
        requester: Requester,
    ) -> Result<Step> {
        let at = self::now();
        if now.state.asks(covered, wants) && (requester.pid == 0 || requester.tgid == 0) {
            return Err(Errno::ENOENT);
        }
        let owner = process::with_cred(|cred| (cred.uid, cred.gid));
        let step = now.state.arrive(at, covered, wants, owner, next_token);
        match step {
            Step::Ask(token) => now.unsent = Some(self.request(Kind::Missing, token, requester)),
            Step::Pass | Step::Enter if !self.shown.is_strict => now.state.touch(at),
            _ => {}
        }
        Ok(step)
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

    fn request(&self, kind: Kind, token: u32, requester: Requester) -> Unsent {
        let packet = Packet {
            kind,
            token,
            dev: self.dev.encode() as u32,
            ino: ROOT,
            requester,
            name: format!("{:x}", self.dev.encode()).as_bytes(),
        }
        .encode();
        Unsent { token, packet }
    }

    /// Waits for the answer to the request with `token`, and sends it first
    /// if nobody has. Whoever waits does, as the one who made it may be gone.
    /// `EINTR` if the thread is killed.
    fn wait(&self, thread: &Thread, token: u32) -> Result<Result<()>> {
        let daemon = self.now.lock().daemon.clone();
        let task = sched::current();
        let watcher: Arc<dyn Watcher> = task.clone();
        self.answers.watch(watcher.clone(), poll::ALWAYS);
        if let Some(daemon) = &daemon {
            let room = PollEvents::OUT | PollEvents::WRNORM;
            daemon.pipe.head().watch(watcher.clone(), room);
        }
        let result = loop {
            // Cleared before the look, so a wake during it is kept.
            task.take_woken();
            if let Some(daemon) = &daemon {
                self.send(daemon);
            }
            if let Some(answer) = self.now.lock().state.answer_to(token) {
                break Ok(answer);
            }
            let killed = || signal::is_killed(thread);
            if killed() {
                break Err(Errno::EINTR);
            }
            sched::sleep_until_woken(None, || task.is_woken() || killed());
        };
        if let Some(daemon) = &daemon {
            daemon.pipe.head().unwatch(&watcher);
        }
        self.answers.unwatch(&watcher);
        result
    }

    /// Writes the request to the pipe if there is one to send and room for
    /// it. Without a reader the daemon is gone.
    fn send(&self, daemon: &Arc<Daemon>) {
        if !daemon.pipe.has_reader() {
            return self.lose(Some(daemon));
        }
        let Some(unsent) = self.now.lock().unsent.take() else {
            return;
        };
        match daemon.pipe.write(&unsent.packet) {
            Ok(true) => {}
            Ok(false) => {
                let mut now = self.now.lock();
                if now.state.answer_to(unsent.token).is_none() {
                    now.unsent = Some(unsent);
                }
            }
            Err(Errno::EPIPE) => self.lose(Some(daemon)),
            Err(err) => {
                let _ = self.answer(unsent.token, Err(err));
            }
        }
    }

    /// Goes on without a daemon, if it still is `which` where that is given.
    fn lose(&self, which: Option<&Arc<Daemon>>) {
        let lost = {
            let mut now = self.now.lock();
            let is_it = |daemon: &Arc<Daemon>| which.is_none_or(|which| Arc::ptr_eq(which, daemon));
            let lost = now.daemon.take_if(|daemon| is_it(daemon));
            if lost.is_some() {
                now.unsent = None;
                now.state.lose_daemon();
            }
            lost
        };
        if lost.is_some() {
            self.answers.notify_all(poll::ALWAYS);
        }
    }

    fn answer(&self, token: u32, result: Result<()>) -> Result<()> {
        self.now.lock().state.answer(now(), token, result)?;
        self.answers.notify_all(poll::ALWAYS);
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
            now.state.expire(self::now(), how, used, next_token)?
        };
        let (Step::Ask(token) | Step::Wait(token)) = step else {
            return Err(Errno::EAGAIN);
        };
        if let Step::Ask(token) = step {
            // Nobody gets in from here on, but somebody may have before.
            if is_used() {
                self.now.lock().state.give_up(self::now(), token);
                self.answers.notify_all(poll::ALWAYS);
                return Err(Errno::EAGAIN);
            }
            let request = self.request(Kind::Expire, token, requester);
            let mut now = self.now.lock();
            if now.state.answer_to(token).is_none() {
                now.unsent = Some(request);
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
