//! Pidfds: descriptors that name a process, or one thread of it. A pidfd
//! holds what it names rather than its id, so it goes on naming a process
//! that has ended whoever gets the id next.

use alloc::{format, string::String, sync::Arc, vec::Vec};
use core::fmt::Write;

use abi::{Errno, OpenFlags};
use vfs::{AnonymousInode, Dev, FileOps, OpenFile, PollEvents, PollHead};

use crate::{
    namespace::PidNs,
    process::{current, Life, Pid, Process, ThreadEnd},
    sched::Task,
};

const ENDED: PollEvents = PollEvents(PollEvents::IN.0 | PollEvents::RDNORM.0);
const PIDFS_DEV: Dev = Dev::new(0, 6);

/// What a pidfd names.
#[derive(Clone)]
pub enum Target {
    /// The process, or its first thread: they end as one.
    Process(Arc<Process>),
    Thread(Arc<Process>, Arc<ThreadEnd>),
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
        }
    }

    /// The id, as long as it names the target.
    pub fn id(&self) -> Option<Pid> {
        self.process().ok().map(|process| match self {
            Target::Process(_) => process.pid(),
            Target::Thread(_, end) => end.tid,
        })
    }

    /// The task of the thread the target is, or starts with, while it runs.
    pub fn task(&self) -> Option<Arc<Task>> {
        let process = self.process().ok()?;
        process.with_threads(|threads| {
            threads
                .iter()
                .find(|task| {
                    task.user().is_some_and(|thread| match self {
                        Target::Process(process) => thread.tid() == process.pid(),
                        Target::Thread(_, end) => thread.ends_with(end),
                    })
                })
                .cloned()
        })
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

    pub fn of_thread(process: Arc<Process>, end: Arc<ThreadEnd>) -> PidFd {
        PidFd {
            target: Target::Thread(process, end),
        }
    }

    pub fn target(&self) -> &Target {
        &self.target
    }
}

/// Opens `pidfd` with the status flags in `flags` at the lowest free
/// descriptor, which `execve` closes.
pub fn install(pidfd: PidFd, flags: OpenFlags) -> Result<i32, Errno> {
    let file = OpenFile::anonymous(Arc::new(pidfd), flags | OpenFlags::O_RDWR)?;
    current().thread().files().insert(file, true)
}

impl FileOps for PidFd {
    fn read(&self, _file: &OpenFile, _buf: &mut [u8]) -> vfs::Result<usize> {
        Err(Errno::EINVAL)
    }

    fn write(&self, _file: &OpenFile, _buf: &[u8]) -> vfs::Result<usize> {
        Err(Errno::EINVAL)
    }

    fn ioctl(&self, _file: &OpenFile, cmd: u32, arg: u64) -> vfs::Result<u64> {
        // PIDFD_GET_*_NAMESPACE follows the order of the links in /proc/pid/ns.
        if !(0xff01..=0xff0a).contains(&cmd) {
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
        let namespace = namespaces
            .link((cmd - 0xff01) as usize, process, &thread.cred())
            .ok_or(Errno::EOPNOTSUPP)?;
        crate::fs::nsfs::install(namespace)
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        let gone = self.target.process().is_err();
        let ended = match &self.target {
            Target::Process(process) => matches!(process.life(), Life::Zombie(_)),
            Target::Thread(..) => gone,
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
        })
    }

    fn name(&self) -> Vec<u8> {
        b"anon_inode:[pidfd]".to_vec()
    }

    fn fdinfo(&self) -> String {
        let Some(id) = self.target.id() else {
            return "Pid:\t-1\nNSpid:\t-1\n".into();
        };
        let reader = current().process().pid_ns().clone();
        let numbers = self.target.pid_ns().numbers_from(&reader, id);
        let mut text = format!("Pid:\t{}\nNSpid:", numbers[0]);
        for number in numbers {
            let _ = write!(text, "\t{number}");
        }
        text + "\n"
    }

    fn inode(&self) -> AnonymousInode {
        AnonymousInode {
            mode: 0o700,
            dev: PIDFS_DEV,
            ino: match &self.target {
                Target::Process(process) => process.serial(),
                Target::Thread(_, end) => end.serial,
            },
            ..AnonymousInode::ANON
        }
    }
}
