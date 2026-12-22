//! `/dev/null`, `/dev/zero` and `/dev/full`.

use vfs::{Errno, FileOps, OpenFile, PollEvents, Whence};

use super::in_pieces;
use crate::mm::PAGE_SIZE;

pub(crate) const ALWAYS_READY: PollEvents =
    PollEvents(PollEvents::IN.0 | PollEvents::OUT.0 | PollEvents::RDNORM.0 | PollEvents::WRNORM.0);

pub struct Null;

impl FileOps for Null {
    fn seek(&self, _offset: i64, _whence: Whence) -> vfs::Result<u64> {
        Ok(0)
    }

    fn is_endless(&self) -> bool {
        true
    }

    fn ignores_offsets(&self) -> bool {
        true
    }

    fn read(&self, _file: &OpenFile, _buf: &mut [u8]) -> vfs::Result<usize> {
        Ok(0)
    }

    fn write(&self, _file: &OpenFile, buf: &[u8]) -> vfs::Result<usize> {
        Ok(buf.len())
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        ALWAYS_READY
    }
}

/// `/dev/zero`, and `/dev/full`, which has no room for what is written.
pub struct Zero {
    pub full: bool,
}

/// What `/dev/zero` hands a reader a piece at a time.
static ZEROES: [u8; PAGE_SIZE] = [0; PAGE_SIZE];

impl FileOps for Zero {
    fn seek(&self, _offset: i64, _whence: Whence) -> vfs::Result<u64> {
        Ok(0)
    }

    fn is_endless(&self) -> bool {
        true
    }

    fn ignores_offsets(&self) -> bool {
        true
    }

    fn read(&self, _file: &OpenFile, buf: &mut [u8]) -> vfs::Result<usize> {
        buf.fill(0);
        Ok(buf.len())
    }

    /// Hands out the same page of zeroes, with no buffer to fill.
    fn read_to(
        &self,
        _file: &OpenFile,
        len: usize,
        sink: &mut dyn FnMut(&[u8]) -> vfs::Result<usize>,
    ) -> vfs::Result<usize> {
        in_pieces(len, |size| sink(&ZEROES[..size]))
    }

    fn write(&self, _file: &OpenFile, buf: &[u8]) -> vfs::Result<usize> {
        if self.full {
            return Err(Errno::ENOSPC);
        }
        Ok(buf.len())
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        ALWAYS_READY
    }
}
