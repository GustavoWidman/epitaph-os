//! `fanotify`: the descriptor through which a program reads what happened to
//! the files, mounts and filesystems it marked. The marks themselves are
//! [`vfs::notify`]'s.

use alloc::{sync::Arc, vec::Vec};
use core::{fmt, sync::atomic::Ordering};

use abi::{Errno, FanFlags, FanInfo, FanotifyInfoHeader, FanotifyInfoPidfd, Ioctl, OpenFlags, Pod};
use cred::UserNs;
use vfs::{
    notify::{Actor, Group, GroupEvent, GROUP_LIMITS},
    FdTable, FileOps, OpenFile, PollEvents, PollHead, Reserved,
};

use crate::{
    fs::vfs,
    mm,
    namespace::Identity,
    pidfd::PidFd,
    poll::Head,
    process::{self, current, signal::Restart},
    sched, uaccess,
};

const READABLE: PollEvents = PollEvents(PollEvents::IN.0 | PollEvents::RDNORM.0);

/// What one mark is taken to cost with the inode it keeps in memory.
const MARK_COST: u64 = 1280;

/// `FAN_NOFD` and `FAN_NOPIDFD`.
const NONE: i32 = -1;
/// `FAN_EPIDFD`.
const FAILED: i32 = -2;

/// Lets each user have as many marks as fit in a hundredth of memory, within
/// the bounds Linux sets, and says who the caller is.
pub fn init() {
    let marks = mm::stats().total_bytes / 100 / MARK_COST;
    let marks = marks.clamp(8192, 1 << 20) as u32;
    GROUP_LIMITS.user_marks.store(marks, Ordering::Relaxed);
    vfs::notify::set_actor(|of_thread| {
        let task = sched::current();
        let thread = task.user()?;
        let process = thread.process();
        let (serial, identity) = match of_thread {
            true => (thread.end().serial, process.pid_ns().identity(thread.tid())),
            false => (process.serial(), process.identity().clone()),
        };
        Some(Actor {
            serial,
            id: identity.pid(),
            names: identity.names(),
        })
    });
}

/// A group, as its descriptor has it.
pub struct Fanotify {
    group: Group,
    head: Arc<Head>,
    /// Who made the group could do without the rights of an administrator, so
    /// that it learns of no process but its own.
    pub is_unprivileged: bool,
    /// The user namespace it was made in.
    pub owner: UserNs,
    /// How the files are opened that events come with.
    file_flags: OpenFlags,
}

impl Fanotify {
    /// A group that counts for `user`.
    pub fn new(
        user: u32,
        owner: UserNs,
        flags: FanFlags,
        file_flags: OpenFlags,
        is_unprivileged: bool,
    ) -> Result<Arc<Fanotify>, Errno> {
        let head = Arc::new(Head::new());
        let readers = head.clone();
        let group = Group::new(user, flags, move || readers.notify(READABLE))?;
        Ok(Arc::new(Fanotify {
            group,
            head,
            is_unprivileged,
            owner,
            file_flags,
        }))
    }

    pub fn group(&self) -> &Group {
        &self.group
    }

    fn has(&self, flag: FanFlags) -> bool {
        self.group.flags().contains(flag)
    }

    /// The bytes behind the group's own records of each event.
    fn extra(&self) -> usize {
        match self.has(FanFlags::FAN_REPORT_PIDFD) {
            true => size_of::<FanotifyInfoPidfd>(),
            false => 0,
        }
    }

    /// What an event shows instead of a descriptor that is not there because
    /// of `err`.
    fn missing(&self, err: Errno, otherwise: i32) -> i32 {
        match self.has(FanFlags::FAN_REPORT_FD_ERROR) {
            true => -(err as i32),
            false => otherwise,
        }
    }

    /// Hands `event` to `sink`, which its descriptors are there for only if
    /// all of it arrives.
    fn hand(
        &self,
        event: &GroupEvent,
        files: &FdTable,
        sink: &mut dyn FnMut(&[u8]) -> vfs::Result<usize>,
    ) -> vfs::Result<usize> {
        let opened = match event.file().filter(|_| !self.is_unprivileged) {
            Some(path) => {
                let opened = files.reserve().and_then(|fd| {
                    let cred = process::cred();
                    let file = vfs().open_unheard(&cred, path.clone(), self.file_flags)?;
                    Ok((fd, file))
                });
                match opened {
                    Err(err) if !self.has(FanFlags::FAN_REPORT_FD_ERROR) => return Err(err),
                    opened => opened,
                }
            }
            None => Err(Errno::EBADF),
        };
        let fd = match &opened {
            Ok((fd, _)) => fd.number(),
            Err(err) => self.missing(*err, NONE),
        };
        let pid = self.shown_pid(event.actor.as_ref());
        let pidfd = self
            .has(FanFlags::FAN_REPORT_PIDFD)
            .then(|| self.open_pidfd(event.actor.as_ref(), pid, files));

        let extra = self.extra();
        let mut record = alloc::vec![0; self.group.len_of(event) + extra];
        let len = self.group.write(event, fd, pid, extra, &mut record);
        if let Some(pidfd) = &pidfd {
            let info = FanotifyInfoPidfd {
                hdr: FanotifyInfoHeader {
                    info_type: FanInfo::FAN_EVENT_INFO_TYPE_PIDFD.0,
                    pad: 0,
                    len: extra as u16,
                },
                pidfd: match pidfd {
                    Ok((fd, _)) => fd.number(),
                    Err(Errno::ESRCH) => self.missing(Errno::ESRCH, NONE),
                    Err(err) => self.missing(*err, FAILED),
                },
            };
            record[len..].copy_from_slice(info.as_bytes());
        }
        if sink(&record)? < record.len() {
            return Err(Errno::EFAULT);
        }
        if let Ok((fd, file)) = opened {
            fd.fill(file, self.file_flags.contains(OpenFlags::O_CLOEXEC));
        }
        if let Some(Ok((fd, file))) = pidfd {
            fd.fill(file, true);
        }
        Ok(record.len())
    }

    /// The number that the reader knows who did it by: 0 for one it has none
    /// for, or is not to know of.
    fn shown_pid(&self, actor: Option<&Actor>) -> i32 {
        let Some(actor) = actor else {
            return 0;
        };
        let reader = current();
        let reader = reader.process();
        if self.is_unprivileged && actor.serial != reader.serial() {
            return 0;
        }
        let names = actor.names.as_ref().map(|(names, _)| names.clone());
        Identity::with_names(actor.id, names).shown(reader.pid_ns())
    }

    /// `ESRCH` for a process that has been reaped, or that the reader has no
    /// number for.
    fn open_pidfd<'a>(
        &self,
        actor: Option<&Actor>,
        pid: i32,
        files: &'a FdTable,
    ) -> Result<(Reserved<'a>, Arc<OpenFile>), Errno> {
        let actor = actor.filter(|_| pid != 0).ok_or(Errno::ESRCH)?;
        // Another process may have its id by now.
        let process = process::find(actor.id)
            .filter(|process| process.serial() == actor.serial && !process.reaped());
        let pidfd = PidFd::of_process(process.ok_or(Errno::ESRCH)?);
        Ok((files.reserve()?, pidfd.open(OpenFlags::empty())?))
    }
}

impl FileOps for Fanotify {
    fn read(&self, file: &OpenFile, buf: &mut [u8]) -> vfs::Result<usize> {
        let mut filled = 0;
        let len = buf.len();
        self.read_to(file, len, &mut |record| {
            buf[filled..filled + record.len()].copy_from_slice(record);
            filled += record.len();
            Ok(record.len())
        })
    }

    fn read_to(
        &self,
        file: &OpenFile,
        len: usize,
        sink: &mut dyn FnMut(&[u8]) -> vfs::Result<usize>,
    ) -> vfs::Result<usize> {
        let mut filled = 0;
        loop {
            let next = || self.group.next(len - filled, self.extra());
            let event = match next() {
                Some(event) => event,
                None if filled > 0 => return Ok(filled),
                None if file.nonblocking() => return Err(Errno::EAGAIN),
                None => self
                    .head
                    .wait(READABLE, None, Restart::Sys, next)?
                    .expect("an untimed wait ends with a value"),
            };
            let handed =
                event.and_then(|event| process::with_files(|files| self.hand(&event, files, sink)));
            match handed {
                Ok(handed) => filled += handed,
                Err(err) if filled == 0 || err == Errno::EFAULT => return Err(err),
                Err(_) => return Ok(filled),
            }
        }
    }

    /// An answer to a question that no event asks.
    fn write(&self, _file: &OpenFile, _buf: &[u8]) -> vfs::Result<usize> {
        Err(Errno::EINVAL)
    }

    fn ioctl(&self, _file: &OpenFile, cmd: u32, arg: u64) -> vfs::Result<u64> {
        match Ioctl(cmd) {
            Ioctl::FIONREAD => {
                uaccess::write(arg, &(self.group.pending(self.extra()) as i32))?;
                Ok(0)
            }
            _ => Err(Errno::ENOTTY),
        }
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        match self.group.pending(0) {
            0 => PollEvents(0),
            _ => READABLE,
        }
    }

    fn poll_head(&self) -> Option<Arc<dyn PollHead>> {
        Some(self.head.clone())
    }

    fn name(&self) -> Vec<u8> {
        b"anon_inode:[fanotify]".to_vec()
    }

    fn fdinfo(&self, out: &mut dyn fmt::Write) -> fmt::Result {
        let flags = self.group.flags().0;
        let personality = current().process().personality();
        let file_flags = (self.file_flags | OpenFlags::O_LARGEFILE).encode(personality);
        writeln!(out, "fanotify flags:{flags:x} event-flags:{file_flags:x}")?;
        self.group.fdinfo(out)
    }
}
