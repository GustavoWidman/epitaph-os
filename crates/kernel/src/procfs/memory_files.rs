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
use vfs::{FileOps, OpenFile, PollEvents, Result};

use super::{
    memory,
    pid::{self, File},
    ProcInode,
};
use crate::{
    fs::text::Text,
    process::{Mm, Pid},
};

pub(super) struct Opened {
    inode: ProcInode,
    file: File,
    mm: Weak<Mm>,
    /// The auxiliary vector, which outlives the memory.
    auxv: Vec<u8>,
    text: Text,
}

impl Opened {
    /// An opening by `cred` of `file`, which is `inode`, of process `pid`.
    pub(super) fn of(inode: &ProcInode, pid: Pid, file: File, cred: &Cred) -> Result<Opened> {
        let mm = match pid::mm_for(pid, file) {
            Ok(mm) => Some(mm),
            // Tables of nothing are empty.
            Err(Errno::ESRCH) if matches!(file, File::Maps | File::Smaps) => None,
            Err(err) => return Err(err),
        };
        let auxv = match (file, &mm) {
            (File::Auxv, Some(mm)) => mm.with(|space| space.image().auxv.clone()),
            _ => Vec::new(),
        };
        Ok(Opened {
            inode: inode.clone(),
            file,
            mm: mm.as_ref().map_or_else(Weak::new, Arc::downgrade),
            auxv,
            text: Text::new(cred),
        })
    }
}

impl FileOps for Opened {
    fn ioctl(&self, _file: &OpenFile, cmd: u32, arg: u64) -> Result<u64> {
        /// `PROCMAP_QUERY`.
        const QUERY: u32 = 0xc068_6611;
        match (self.file, cmd) {
            (File::Maps, QUERY) => memory::query(&*self.mm.upgrade().ok_or(Errno::ESRCH)?, arg),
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
        let mm = self.mm.upgrade();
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
                let mm = mm.ok_or(Errno::ESRCH)?;
                Ok(memory::smaps_rollup(&mm).into_bytes())
            }),
            (_, mm) => {
                self.inode.live()?;
                let detailed = matches!(self.file, File::Smaps);
                let root = pid::caller_root();
                self.text.read_pieces(offset, buf, |at| {
                    let piece = |mm: &Arc<Mm>| memory::piece(mm, at, detailed, &root);
                    Ok(mm.as_ref().and_then(piece))
                })
            }
        }
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        PollEvents::IN | PollEvents::OUT | PollEvents::RDNORM | PollEvents::WRNORM
    }
}
