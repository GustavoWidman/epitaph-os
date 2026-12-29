//! Pidfds: descriptors that name a process, or one thread of it. A pidfd
//! holds what it names rather than its id, so it goes on naming a process
//! that has ended whoever gets the id next.

pub mod record;

use alloc::{sync::Arc, vec::Vec};
use core::fmt;

use abi::{Errno, OpenFlags, PidfdInfo, Pod};
use vfs::{AnonymousInode, Dev, FileOps, Handle, OpenFile, PollEvents, PollHead};

use crate::{
    cgroup,
    namespace::{Identity, PidNs},
    poll::Head,
    process::{self, coredump::Told, current, ExitStatus, Life, Pid, Process, ThreadEnd},
    sched::Task,
    uaccess,
};

/// The type of the requests a pidfd takes.
const PIDFS_IOCTL: u32 = 0xff;
/// The first and the last `PIDFD_GET_*_NAMESPACE`, in the order of the links
/// in `/proc/<pid>/ns`.
const FIRST_NAMESPACE: u32 = PIDFS_IOCTL << 8 | 1;
const LAST_NAMESPACE: u32 = PIDFS_IOCTL << 8 | 10;
/// `PIDFD_GET_INFO` without the size of the caller's structure, which is
/// part of the request.
const GET_INFO: u32 = 3 << 30 | PIDFS_IOCTL << 8 | 11;
/// The size of the first version of that structure.
const INFO_SIZE_VER0: usize = 64;

const ENDED: PollEvents = PollEvents(PollEvents::IN.0 | PollEvents::RDNORM.0);
const PIDFS_DEV: Dev = Dev::new(0, 6);
/// `FILEID_KERNFS`: the type of a handle that is an inode number.
const INODE_NUMBER: i32 = 0xfe;

/// What a pidfd names.
#[derive(Clone)]
pub enum Target {
    /// The process, or its first thread: they end as one.
    Process(Arc<Process>),
    Thread(Arc<Process>, Arc<ThreadEnd>),
    /// What was gone when this kernel took over from another.
    Gone(Arc<Gone>),
}

/// What is left of a process that somebody waited for, or of a thread that has
/// ended.
pub struct Gone {
    serial: u64,
    /// The control group that it was in last.
    group: cgroup::Id,
    /// The PID namespace that it was in.
    pids: PidNs,
    was: Was,
    /// Nothing comes there any more.
    head: Arc<Head>,
}

enum Was {
    Process(End),
    Thread(ExitStatus),
}

impl Gone {
    /// How it ended, if it is a process.
    fn end(&self) -> Option<&End> {
        match &self.was {
            Was::Process(end) => Some(end),
            Was::Thread(_) => None,
        }
    }

    fn status(&self) -> ExitStatus {
        match &self.was {
            Was::Process(end) => end.status,
            Was::Thread(status) => *status,
        }
    }
}

/// How a process that is gone ended.
struct End {
    /// Who it was. Another may have its numbers.
    identity: Identity,
    status: ExitStatus,
    dump: Told,
}

/// A process that something names for as long as it likes, which may be gone.
#[derive(Clone)]
pub enum Known {
    Process(Arc<Process>),
    Gone(Arc<Gone>),
}

impl Known {
    /// The id that it has or had, as those in `reader` know it.
    pub fn shown(&self, reader: &PidNs) -> Pid {
        match self {
            Known::Process(process) => process.identity().shown(reader),
            Known::Gone(gone) => {
                let end = gone.end();
                end.map_or(0, |end| end.identity.shown(reader))
            }
        }
    }
}

impl PartialEq for Known {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Known::Process(one), Known::Process(other)) => Arc::ptr_eq(one, other),
            (Known::Gone(one), Known::Gone(other)) => Arc::ptr_eq(one, other),
            _ => false,
        }
    }
}

impl Target {
    /// The process; `ESRCH` once what the pidfd names has been reaped.
    pub fn process(&self) -> Result<&Arc<Process>, Errno> {
        match self {
            Target::Process(process) if !process.reaped() => Ok(process),
            Target::Thread(process, end) if !end.is_done() => Ok(process),
            _ => Err(Errno::ESRCH),
        }
    }

    /// The pid namespace it is in, or was.
    pub fn pid_ns(&self) -> &PidNs {
        match self {
            Target::Process(process) | Target::Thread(process, _) => process.pid_ns(),
            Target::Gone(gone) => &gone.pids,
        }
    }

    /// `PIDFD_GET_INFO`: writes what there is to know of the target into
    /// the `size` bytes at `arg`, which start with what the caller asks for.
    /// Once the process is collected, or the thread has ended, that is how it
    /// ended.
    fn info(&self, arg: u64, size: usize) -> vfs::Result<u64> {
        const PID: u64 = 1;
        const CREDS: u64 = 2;
        const CGROUP: u64 = 4;
        const EXIT: u64 = 8;
        const CORE: u64 = 16;
        const SUPPORTED: u64 = 32;
        const SIGNAL: u64 = 64;
        const CODE: u64 = 128;

        if arg == 0 {
            return Err(Errno::EINVAL);
        }
        let request = uaccess::read::<u64>(arg)?;
        let caller = current();
        let reader = caller.process().pid_ns();
        if !self.pid_ns().is_within(reader) {
            return Err(Errno::EREMOTE);
        }
        let mut info = PidfdInfo::zeroed();
        info.cgroupid = cgroup::files::inode_number(self.group());
        info.mask = CGROUP;
        if let (Some(id), Ok(process)) = (self.id(), self.process()) {
            let cred = self
                .task()
                .and_then(|task| task.user().map(|thread| thread.cred()))
                .unwrap_or_else(|| process.cred());
            let names = crate::process::user_ns();
            info.ruid = names.shown_uid(cred.uid);
            info.rgid = names.shown_gid(cred.gid);
            info.euid = names.shown_uid(cred.euid);
            info.egid = names.shown_gid(cred.egid);
            info.suid = names.shown_uid(cred.suid);
            info.sgid = names.shown_gid(cred.sgid);
            info.fsuid = names.shown_uid(cred.fsuid);
            info.fsgid = names.shown_gid(cred.fsgid);
            info.pid = reader.shown(id) as u32;
            info.tgid = process.identity().shown(reader) as u32;
            info.ppid = process.ppid(reader) as u32;
            if info.pid == 0 || info.tgid == 0 {
                return Err(Errno::ESRCH);
            }
            info.mask |= PID | CREDS;
        } else {
            // A zombie still has its ids. Only reaping makes its exit status available.
            let status = self.ended().ok_or(Errno::ESRCH)?;
            if request & EXIT == 0 {
                return Err(Errno::ESRCH);
            }
            info.exit_code = status;
            info.mask |= EXIT;
        }
        if request & CORE != 0 {
            use crate::process::coredump::Dumpable;
            let told = match self {
                Target::Process(process) => Some(&process.controls.dumped),
                Target::Thread(..) => None,
                Target::Gone(gone) => gone.end().map(|end| &end.dump),
            };
            let cause = told.and_then(Told::cause);
            // The dump goes on being what it was once the memory is gone.
            let dumpable = match (cause, self) {
                (Some(_), _) => told.and_then(Told::dumpable),
                (None, Target::Process(process) | Target::Thread(process, _)) => {
                    process.memory().map(|mm| mm.core.dumpable())
                }
                (None, Target::Gone(_)) => None,
            };
            if info.mask & PID != 0 || cause.is_some() {
                info.mask |= CORE;
                info.coredump_mask = match dumpable {
                    Some(Dumpable::No) => 2,
                    Some(Dumpable::ToUser) => 4,
                    Some(Dumpable::ToRoot) => 8,
                    None => 0,
                };
                if let Some((signal, code)) = cause {
                    info.mask |= SIGNAL | CODE;
                    info.coredump_mask |= 1;
                    info.coredump_signal = signal;
                    info.coredump_code = code;
                }
            }
        }
        if request & SUPPORTED != 0 {
            info.mask |= SUPPORTED;
            info.supported_mask = PID | CREDS | CGROUP | EXIT | CORE | SUPPORTED | SIGNAL | CODE;
        }
        if size < 72 {
            info.mask &= !(CORE | SIGNAL);
        }
        if size < 80 {
            info.mask &= !CODE;
        }
        if size < size_of::<PidfdInfo>() {
            info.mask &= !SUPPORTED;
        }
        let bytes = info.as_bytes();
        if size > bytes.len() {
            uaccess::copy_to_user(
                arg + bytes.len() as u64,
                &alloc::vec![0; size - bytes.len()],
            )?;
        }
        uaccess::copy_to_user(arg, &bytes[..size.min(bytes.len())])?;
        Ok(0)
    }

    /// The status word of what it names, if that has ended.
    fn ended(&self) -> Option<u32> {
        match self {
            Target::Process(process) => match process.life() {
                Life::Zombie(status) => Some(status.wait_status()),
                _ => None,
            },
            Target::Thread(_, end) => end.status(),
            Target::Gone(gone) => Some(gone.status().wait_status()),
        }
    }

    /// The id, as long as it names the target.
    pub fn id(&self) -> Option<Pid> {
        let process = self.process().ok()?;
        match self {
            Target::Process(_) => Some(process.pid()),
            Target::Thread(_, end) => Some(end.tid),
            Target::Gone(_) => None,
        }
    }

    /// The task of the thread the target is, or starts with, while it runs.
    pub fn task(&self) -> Option<Arc<Task>> {
        let process = self.process().ok()?;
        match self {
            Target::Process(_) => process.thread(process.pid()),
            // Its id may be another's by now.
            Target::Thread(_, end) => process
                .thread(end.tid)
                .filter(|task| task.user().is_some_and(|thread| thread.ends_with(end))),
            Target::Gone(_) => None,
        }
    }
}

pub struct PidFd {
    target: Target,
}

impl PidFd {
    pub fn of_process(process: Arc<Process>) -> PidFd {
        PidFd {
            target: Target::Process(process),
        }
    }

    pub fn of_known(known: Known) -> PidFd {
        PidFd {
            target: known.into(),
        }
    }

    pub fn of_thread(process: Arc<Process>, end: Arc<ThreadEnd>) -> PidFd {
        PidFd {
            target: Target::Thread(process, end),
        }
    }

    /// One of what `handle` names, as long as the caller's pid namespace has
    /// a number for that.
    pub fn by_handle(handle: &Handle) -> Option<PidFd> {
        let serial = handle.bytes.first_chunk().copied().map(u64::from_ne_bytes);
        let serial = serial.filter(|_| handle.kind == INODE_NUMBER)?;
        let target = match process::find_serial(serial)? {
            (process, None) => Target::Process(process),
            (process, Some(end)) => Target::Thread(process, end),
        };
        let reader = current().process().pid_ns().clone();
        let is_there = target.id().is_some() && target.pid_ns().is_within(&reader);
        is_there.then_some(PidFd { target })
    }

    /// What tells its target from every other of this boot.
    pub fn handle(&self) -> Handle {
        Handle {
            kind: INODE_NUMBER,
            bytes: self.serial().to_ne_bytes().to_vec(),
        }
    }

    pub fn target(&self) -> &Target {
        &self.target
    }

    /// Opens it with the status flags in `flags`.
    pub fn open(self, flags: OpenFlags) -> Result<Arc<OpenFile>, Errno> {
        OpenFile::anonymous(Arc::new(self), flags | OpenFlags::O_RDWR)
    }
}

/// Opens `pidfd` with the status flags in `flags` at the lowest free
/// descriptor, which `execve` closes.
pub fn install(pidfd: PidFd, flags: OpenFlags) -> Result<i32, Errno> {
    process::install(pidfd.open(flags)?, true)
}

impl FileOps for PidFd {
    fn release(&self, file: &OpenFile) {
        use crate::process::signal;
        if file.flags().contains(OpenFlags::O_TRUNC) {
            if let Ok(process) = self.target.process() {
                let info = signal::info(abi::Signal::SIGKILL, signal::SI_KERNEL);
                let _ = signal::send_process(process, info);
            }
        }
    }

    fn read(&self, _file: &OpenFile, _buf: &mut [u8]) -> vfs::Result<usize> {
        Err(Errno::EINVAL)
    }

    fn write(&self, _file: &OpenFile, _buf: &[u8]) -> vfs::Result<usize> {
        Err(Errno::EINVAL)
    }

    fn ioctl(&self, _file: &OpenFile, cmd: u32, arg: u64) -> vfs::Result<u64> {
        let size = (cmd >> 16 & 0x3fff) as usize;
        if cmd & !(0x3fff << 16) == GET_INFO && size >= INFO_SIZE_VER0 {
            return self.target.info(arg, size);
        }
        if !(FIRST_NAMESPACE..=LAST_NAMESPACE).contains(&cmd) {
            return Err(Errno::ENOTTY);
        }
        let process = self.target.process()?;
        if arg != 0 {
            return Err(Errno::EINVAL);
        }
        let task = self.target.task().ok_or(Errno::ESRCH)?;
        let thread = task.user().ok_or(Errno::ESRCH)?;
        let namespaces = thread.live_namespaces().ok_or(Errno::ESRCH)?;
        process.check_inspect().map_err(|_| Errno::EACCES)?;
        let index = (cmd - FIRST_NAMESPACE) as usize;
        let namespace = namespaces.link(index, process, &thread.cred());
        crate::fs::nsfs::install(namespace)
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        let gone = self.target.process().is_err();
        let ended = match &self.target {
            Target::Process(process) => matches!(process.life(), Life::Zombie(_)),
            Target::Thread(..) | Target::Gone(_) => gone,
        };
        match (ended, gone) {
            (_, true) => ENDED | PollEvents::HUP,
            (true, false) => ENDED,
            (false, false) => PollEvents(0),
        }
    }

    fn poll_head(&self) -> Option<Arc<dyn PollHead>> {
        Some(match &self.target {
            Target::Process(process) => process.clone(),
            Target::Thread(_, end) => end.head.clone(),
            Target::Gone(gone) => gone.head.clone(),
        })
    }

    fn name(&self) -> Vec<u8> {
        b"anon_inode:[pidfd]".to_vec()
    }

    fn fdinfo(&self, out: &mut dyn fmt::Write) -> fmt::Result {
        let Some(id) = self.target.id() else {
            return out.write_str("Pid:\t-1\nNSpid:\t-1\n");
        };
        let reader = current().process().pid_ns().clone();
        let numbers = self.target.pid_ns().numbers_from(&reader, id);
        write!(out, "Pid:\t{}\nNSpid:", numbers[0])?;
        for number in numbers {
            write!(out, "\t{number}")?;
        }
        writeln!(out)
    }

    fn inode(&self) -> AnonymousInode {
        AnonymousInode {
            mode: 0o700,
            dev: PIDFS_DEV,
            ino: self.serial(),
            ..AnonymousInode::ANON
        }
    }
}
