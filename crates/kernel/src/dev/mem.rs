//! `/dev/null`, `/dev/zero`, `/dev/random` and `/dev/urandom`.

use alloc::vec;

use vfs::{FileOps, OpenFile, PollEvents, BOUNCE_MAX};

use crate::random;

const ALWAYS_READY: PollEvents =
    PollEvents(PollEvents::IN.0 | PollEvents::OUT.0 | PollEvents::RDNORM.0 | PollEvents::WRNORM.0);

pub struct Null;

impl FileOps for Null {
    fn seeks_nowhere(&self) -> bool {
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

pub struct Zero;

/// What `/dev/zero` hands a reader a piece at a time.
static ZEROES: [u8; 4096] = [0; 4096];

/// Has `hand` pass on `len` bytes, up to `most` at a time, until it takes
/// fewer than it is offered. Returns how many it took.
fn in_pieces(
    len: usize,
    most: usize,
    mut hand: impl FnMut(usize) -> vfs::Result<usize>,
) -> vfs::Result<usize> {
    let mut done = 0;
    while done < len {
        let piece = (len - done).min(most);
        match hand(piece) {
            Ok(took) => {
                done += took;
                if took < piece {
                    break;
                }
            }
            Err(_) if done > 0 => break,
            Err(err) => return Err(err),
        }
    }
    Ok(done)
}

impl FileOps for Zero {
    fn seeks_nowhere(&self) -> bool {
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
        in_pieces(len, ZEROES.len(), |len| sink(&ZEROES[..len]))
    }

    fn write(&self, _file: &OpenFile, buf: &[u8]) -> vfs::Result<usize> {
        Ok(buf.len())
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        ALWAYS_READY
    }
}

/// Both random devices: the kernel generator never blocks.
pub struct Random;

impl FileOps for Random {
    fn seeks_nowhere(&self) -> bool {
        true
    }

    fn read(&self, _file: &OpenFile, buf: &mut [u8]) -> vfs::Result<usize> {
        random::fill(buf);
        Ok(buf.len())
    }

    fn read_to(
        &self,
        _file: &OpenFile,
        len: usize,
        sink: &mut dyn FnMut(&[u8]) -> vfs::Result<usize>,
    ) -> vfs::Result<usize> {
        let mut buf = vec![0; len.min(BOUNCE_MAX)];
        in_pieces(len, BOUNCE_MAX, |len| {
            random::fill(&mut buf[..len]);
            sink(&buf[..len])
        })
    }

    fn write(&self, _file: &OpenFile, buf: &[u8]) -> vfs::Result<usize> {
        Ok(buf.len())
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        ALWAYS_READY
    }
}
