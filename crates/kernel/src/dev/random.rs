//! `/dev/random` and `/dev/urandom`. They give the same bytes, but only the
//! first waits for a seed.

use abi::{Errno, Ioctl};
use alloc::sync::Arc;
use cred::Capability;
use vfs::{FileOps, OpenFile, PollEvents, PollHead, Whence};

use super::{in_pieces, mem::ALWAYS_READY};
use crate::{
    process,
    random::{self, NEEDED},
    uaccess,
};

pub struct Random {
    /// Whether it is `/dev/random`.
    pub waits: bool,
}

impl FileOps for Random {
    fn seek(&self, _offset: i64, _whence: Whence) -> vfs::Result<u64> {
        Ok(0)
    }

    fn is_endless(&self) -> bool {
        true
    }

    fn ignores_offsets(&self) -> bool {
        true
    }

    fn read(&self, file: &OpenFile, buf: &mut [u8]) -> vfs::Result<usize> {
        let mut rest = buf;
        self.read_to(file, rest.len(), &mut |bytes| {
            let (now, later) = core::mem::take(&mut rest).split_at_mut(bytes.len());
            now.copy_from_slice(bytes);
            rest = later;
            Ok(bytes.len())
        })
    }

    fn read_to(
        &self,
        file: &OpenFile,
        len: usize,
        sink: &mut dyn FnMut(&[u8]) -> vfs::Result<usize>,
    ) -> vfs::Result<usize> {
        if self.waits && !random::seeded() {
            if file.nonblocking() {
                return Err(Errno::EAGAIN);
            }
            random::wait_until_seeded()?;
        }
        random::give(len, sink)
    }

    /// Adds to the pool. Anyone may, so it counts for nothing.
    fn write(&self, _file: &OpenFile, buf: &[u8]) -> vfs::Result<usize> {
        let mut rest = buf;
        in_pieces(buf.len(), |size| {
            let (now, later) = rest.split_at(size);
            random::mix(now);
            rest = later;
            Ok(size)
        })
    }

    fn ioctl(&self, _file: &OpenFile, cmd: u32, arg: u64) -> vfs::Result<u64> {
        match Ioctl(cmd) {
            Ioctl::RNDGETENTCNT => uaccess::write(arg, &(random::bits() as i32))?,
            Ioctl::RNDADDTOENTCNT => {
                process::require(Capability::SysAdmin)?;
                credit(uaccess::read::<i32>(arg)?)?;
            }
            Ioctl::RNDADDENTROPY => {
                process::require(Capability::SysAdmin)?;
                let [bits, size] = uaccess::read::<[i32; 2]>(arg)?;
                if bits < 0 {
                    return Err(Errno::EINVAL);
                }
                let size = usize::try_from(size).map_err(|_| Errno::EFAULT)?;
                mix_user(arg + 8, size)?;
                credit(bits)?;
            }
            // The count never falls, so there is nothing to clear.
            Ioctl::RNDZAPENTCNT | Ioctl::RNDCLEARPOOL => process::require(Capability::SysAdmin)?,
            Ioctl::RNDRESEEDCRNG => {
                process::require(Capability::SysAdmin)?;
                if !random::seeded() {
                    return Err(Errno::ENODATA);
                }
                random::reseed();
            }
            _ => return Err(Errno::EINVAL),
        }
        Ok(0)
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        if !self.waits {
            ALWAYS_READY
        } else if random::seeded() {
            PollEvents::IN | PollEvents::RDNORM
        } else {
            PollEvents::OUT | PollEvents::WRNORM
        }
    }

    fn poll_head(&self) -> Option<Arc<dyn PollHead>> {
        self.waits
            .then(|| random::seeded_head().clone() as Arc<dyn PollHead>)
    }
}

fn credit(bits: i32) -> vfs::Result<()> {
    let bits = u32::try_from(bits).map_err(|_| Errno::EINVAL)?;
    random::credit(bits.min(NEEDED));
    Ok(())
}

/// Adds the `len` bytes at `src` in user memory to the pool; `EFAULT` if any
/// cannot be read.
fn mix_user(src: u64, len: usize) -> vfs::Result<()> {
    let mut chunk = [0; 256];
    for at in (0..len).step_by(chunk.len()) {
        let chunk = &mut chunk[..(len - at).min(256)];
        uaccess::copy_from_user(src + at as u64, chunk)?;
        random::mix(chunk);
    }
    ::random::wipe(&mut chunk);
    Ok(())
}
