//! Openings of the files of `/proc/<pid>` that are about its memory. Whether
//! the caller may see that is asked once, when it opens one, and holds for
//! the memory that the process has then: the file never shows that of a
//! program which the process runs later.

use alloc::{
    sync::{Arc, Weak},
    vec::Vec,
};

use abi::Errno;
use cred::Cred;
use vfs::{FileOps, OpenFile, Path, PollEvents, Result};

use super::{
    memory,
    pid::{self, File},
    written::in_use,
    ProcInode,
};
use crate::{
    fs::text::{Place, Text},
    process::{Mm, Pid},
};

pub(super) struct Opened {
    pub(super) inode: ProcInode,
    pub(super) pid: Pid,
    pub(super) file: File,
    pub(super) mm: Weak<Mm>,
    /// The auxiliary vector, which outlives the memory.
    pub(super) auxv: Vec<u8>,
    pub(super) text: Text,
}

impl Opened {
    /// An opening by `cred` of `file`, which is `inode`, of process `pid`.
    pub(super) fn of(inode: &ProcInode, pid: Pid, file: File, cred: &Cred) -> Result<Opened> {
        let mm = match pid::mm_for(pid, file) {
            Ok(mm) => Some(mm),
            // Tables of nothing are empty.
            Err(Errno::ESRCH) if matches!(file, File::Maps | File::NumaMaps | File::Smaps) => None,
            Err(err) => return Err(err),
        };
        let auxv = match (file, &mm) {
            (File::Auxv, Some(mm)) => mm.with(|space| space.image().auxv.clone()),
            _ => Vec::new(),
        };
        Ok(Opened {
            inode: inode.clone(),
            pid,
            file,
            mm: mm.as_ref().map_or_else(Weak::new, Arc::downgrade),
            auxv,
            text: Text::new(cred),
        })
    }

    /// The memory, until the last thread has left it. Its mappings go then,
    /// while someone may still hold it for a moment.
    pub(super) fn memory(&self) -> Option<Arc<Mm>> {
        in_use(&self.mm)
    }

    /// The piece of a table of `mm` that starts from a place, and that of the
    /// next, with names as seen from `root`.
    pub(super) fn piece(
        &self,
        mm: Option<&Arc<Mm>>,
        from: Place,
        root: &Path,
    ) -> Result<Option<(Vec<u8>, Place)>> {
        let Some(mm) = mm else {
            return Ok(None);
        };
        match self.file {
            File::NumaMaps => {
                let policy = pid::policy(self.pid)?;
                memory::numa_piece(mm, from.at, &policy, root)
            }
            file => memory::piece(mm, from.at, matches!(file, File::Smaps), root),
        }
    }
}

impl FileOps for Opened {
    fn ioctl(&self, _file: &OpenFile, cmd: u32, arg: u64) -> Result<u64> {
        /// `PROCMAP_QUERY`.
        const QUERY: u32 = 0xc068_6611;
        match (self.file, cmd) {
            (File::Maps, QUERY) => {
                let mm = self.memory().ok_or(Errno::ESRCH)?;
                match memory::query(&mm, arg) {
                    // The last thread may have left meanwhile.
                    Err(Errno::ENOENT) if !mm.has_threads() => Err(Errno::ESRCH),
                    answer => answer,
                }
            }
            _ => Err(Errno::ENOTTY),
        }
    }

    fn read(&self, _file: &OpenFile, buf: &mut [u8]) -> Result<usize> {
        self.read_at(0, buf)
    }

    fn write(&self, _file: &OpenFile, _buf: &[u8]) -> Result<usize> {
        Err(Errno::EINVAL)
    }

    fn size(&self) -> Option<u64> {
        Some(0)
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let mm = self.memory();
        match (self.file, mm) {
            (File::Auxv, _) => {
                let start = usize::try_from(offset).ok();
                let rest = start.and_then(|start| self.auxv.get(start..));
                let rest = rest.unwrap_or_default();
                let len = rest.len().min(buf.len());
                buf[..len].copy_from_slice(&rest[..len]);
                Ok(len)
            }
            (File::Environ, None) => Ok(0),
            (File::Environ, Some(mm)) => Ok(pid::read_strings(&mm, self.file, offset, buf)),
            (File::SmapsRollup, mm) => self.text.read_at(offset, buf, || {
                self.inode.live()?;
                let mm = mm.as_ref().ok_or(Errno::ESRCH)?;
                let sum = memory::smaps_rollup(mm);
                // The last thread may have left while this added up.
                match mm.has_threads() {
                    true => Ok(sum.into_bytes()),
                    false => Err(Errno::ESRCH),
                }
            }),
            (_, mm) => {
                self.inode.live()?;
                let root = pid::caller_root();
                let piece = |from| self.piece(mm.as_ref(), from, &root);
                self.text.read_pieces(offset, buf, piece)
            }
        }
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        PollEvents::IN | PollEvents::OUT | PollEvents::RDNORM | PollEvents::WRNORM
    }
}
