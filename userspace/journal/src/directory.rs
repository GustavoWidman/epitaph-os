//! A machine directory with one owner. All mutations are relative to its
//! held descriptor. Only canonical active names can be taken over.
use std::ffi::CString;
use std::fs::{self, File, Metadata};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::PathBuf;

use unit::journal::Id;

use crate::format::HEADER;
use crate::history::{self, State};
use crate::{Mapping, Storage, Writer};

#[derive(Clone, Copy, PartialEq, Eq, Debug, PartialOrd, Ord)]
pub enum Target {
    System,
    User(u32),
}

impl Target {
    pub fn stem(self) -> String {
        match self {
            Self::System => "system".into(),
            Self::User(uid) => format!("user-{uid}"),
        }
    }

    pub fn name(self) -> String {
        format!("{}.journal", self.stem())
    }

    pub(crate) fn parse(stem: &str) -> Option<Self> {
        if stem == "system" {
            return Some(Self::System);
        }
        let uid = stem.strip_prefix("user-")?.parse::<u32>().ok()?;
        let target = Self::User(uid);
        (uid != u32::MAX && target.stem() == stem).then_some(target)
    }
}

pub struct Directory {
    pub(crate) fd: File,
    pub(crate) machine: Id,
}

fn same(a: &Metadata, b: &Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino() && trusted(b)
}

pub(crate) fn trusted(meta: &Metadata) -> bool {
    meta.is_file() && meta.nlink() == 1 && meta.uid() == 0 && meta.mode() & 0o022 == 0
}

impl Directory {
    /// The caller supplies a machine directory reached through trusted parents.
    pub fn new(fd: File, machine: Id) -> io::Result<Self> {
        let meta = fd.metadata()?;
        if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(Self { fd, machine })
    }

    pub(crate) fn path(&self) -> PathBuf {
        format!("/proc/self/fd/{}", self.fd.as_raw_fd()).into()
    }

    pub(crate) fn state(&self, name: &str, meta: &Metadata) -> io::Result<State> {
        if !trusted(meta) {
            return Ok(State::Foreign);
        }
        let data = self.header(name, meta)?;
        Ok(history::inspect(&data, meta.len(), self.machine))
    }

    fn header(&self, name: &str, meta: &Metadata) -> io::Result<Vec<u8>> {
        let file = File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(self.path().join(name))?;
        if !same(meta, &file.metadata()?) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut data = Vec::with_capacity(HEADER);
        file.take(HEADER as u64).read_to_end(&mut data)?;
        Ok(data)
    }

    pub(crate) fn remove(&self, name: &str, meta: &Metadata) -> io::Result<()> {
        let path = self.path().join(name);
        if !same(meta, &fs::symlink_metadata(&path)?) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        fs::remove_file(path)?;
        self.fd.sync_all()
    }

    pub(crate) fn move_file(&self, name: &str, meta: &Metadata, to: &str) -> io::Result<()> {
        if !same(meta, &fs::symlink_metadata(self.path().join(name))?) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let old = CString::new(name)?;
        let new = CString::new(to)?;
        let fd = self.fd.as_raw_fd();
        // SAFETY: both names are terminated single components, and the
        // directory stays open for the entire call.
        let result = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                fd,
                old.as_ptr(),
                fd,
                new.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        self.fd.sync_all()
    }

    pub(crate) fn quarantine(
        &self,
        target: Target,
        name: &str,
        meta: &Metadata,
        now: u64,
    ) -> io::Result<()> {
        let text = fs::read_to_string("/proc/sys/kernel/random/uuid")?;
        let uuid = Id::uuid(text.trim()).ok_or(io::ErrorKind::InvalidData)?;
        let suffix = u64::from_le_bytes(uuid.bytes()[..8].try_into().unwrap());
        let to = format!("{}@{now:016x}-{suffix:016x}.journal~", target.stem());
        self.move_file(name, meta, &to)
    }

    /// Run only after the previous owner has exited. Even dormant user
    /// files must stop occupying active names. Never reopen one for writes.
    pub fn take_over(&self, now: u64) -> io::Result<()> {
        let mut active = Vec::new();
        let mut interrupted = Vec::new();
        for entry in fs::read_dir(self.path())? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str().filter(|s| s.ends_with(".journal")) else {
                continue;
            };
            if let Some((stem, _)) = name.split_once('@') {
                // A durable rename can precede the worker's data fence.
                // A cut here leaves an ONLINE tail under an archive name.
                // Authenticate the name against the header before moving it.
                if crate::vacuum::parse(name).is_none() {
                    continue;
                }
                let Some(target) = Target::parse(stem) else {
                    continue;
                };
                // Old history may be unreadable or vacuumed during this
                // scan. Active names below still require strict takeover.
                let Ok(meta) = entry.metadata() else { continue };
                if !trusted(&meta) {
                    continue;
                }
                let Ok(bytes) = self.header(name, &meta) else {
                    continue;
                };
                if history::interrupted(&bytes, self.machine)
                    .is_some_and(|head| head.archive(stem) == name)
                {
                    interrupted.push((target, name.to_owned(), meta));
                }
            } else if let Some(target) = name.strip_suffix(".journal").and_then(Target::parse) {
                active.push(target);
            }
        }
        for (target, name, meta) in interrupted {
            // The name can disappear or change again before move_file
            // rechecks the inode. Keep failures of the actual fence fatal.
            match self.quarantine(target, &name, &meta, now) {
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::InvalidData
                    ) =>
                {
                    continue
                }
                result => result?,
            }
        }
        for target in active {
            let name = target.name();
            let meta = fs::symlink_metadata(self.path().join(&name))?;
            match self.state(&name, &meta)? {
                State::Foreign => return Err(io::ErrorKind::InvalidData.into()),
                State::Empty => self.remove(&name, &meta)?,
                State::Suspect => self.quarantine(target, &name, &meta, now)?,
                State::Closed(head) => {
                    self.move_file(&name, &meta, &head.archive(&target.stem()))?
                }
            }
        }
        Ok(())
    }

    pub fn rotate(&self, target: Target, writer: Writer<Mapping>, now: u64) -> io::Result<()> {
        self.retire(target, writer, now, false).map(drop)
    }

    pub(crate) fn retire(
        &self,
        target: Target,
        writer: Writer<Mapping>,
        now: u64,
        overlap: bool,
    ) -> io::Result<Option<Closing>> {
        let meta = writer.storage.file.metadata()?;
        let name = target.name();
        if !trusted(&meta) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let head = history::head(writer.storage.bytes())?;
        if head.sequence == 0 {
            return self.remove(&name, &meta).map(|()| None);
        }
        let archive = head.archive(&target.stem());
        if let Err(error) = self.move_file(&name, &meta, &archive) {
            // A directory sync may have failed after a successful rename.
            // Leave a conflicting destination untouched.
            if fs::symlink_metadata(self.path().join(&archive)).is_ok_and(|m| same(&meta, &m)) {
                self.quarantine(target, &archive, &meta, now)?;
            }
            return Err(error);
        }
        #[cfg(all(target_os = "linux", feature = "crash-test"))]
        crate::crash_point("rotate");
        // For the two cut points, hold each worker until its join so
        // the test observes exactly zero or one completed state fence.
        #[cfg(feature = "crash-test")]
        let (release, start) = std::sync::mpsc::channel::<()>();
        #[cfg(feature = "crash-test")]
        let hold = ["overlap", "overlap-one"].iter().any(|point| {
            std::path::Path::new(&format!("/run/systemd/journal/cut-{point}")).exists()
        });
        let result = if overlap {
            // Only the old inode passes to the helper. The writer remains
            // the sole owner of directory changes, including quarantine.
            std::thread::Builder::new()
                .spawn(move || {
                    #[cfg(feature = "crash-test")]
                    if hold {
                        let _ = start.recv();
                    }
                    writer.archive()
                })
                .map(Some)
        } else {
            writer.archive().map(|()| None)
        };
        match result {
            Ok(worker) => Ok(worker.map(|worker| Closing {
                #[cfg(feature = "crash-test")]
                release,
                worker,
                target,
                archive,
                meta,
                now,
            })),
            Err(error) => {
                self.quarantine(target, &archive, &meta, now)?;
                Err(error)
            }
        }
    }
}

pub(crate) struct Closing {
    #[cfg(feature = "crash-test")]
    release: std::sync::mpsc::Sender<()>,
    worker: std::thread::JoinHandle<io::Result<()>>,
    target: Target,
    archive: String,
    meta: Metadata,
    now: u64,
}

impl Closing {
    pub(crate) fn finish(
        self,
        dir: &Directory,
        stats: &mut crate::handoff::RotationStats,
    ) -> io::Result<()> {
        #[cfg(feature = "crash-test")]
        drop(self.release);
        let start = std::time::Instant::now();
        let result = self
            .worker
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("journal archive thread failed")));
        stats.join_ns += start.elapsed().as_nanos() as u64;
        stats.archive_joins += 1;
        if result.is_err() {
            dir.quarantine(self.target, &self.archive, &self.meta, self.now)?;
        }
        result
    }
}
