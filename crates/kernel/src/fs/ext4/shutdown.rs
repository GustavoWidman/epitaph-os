//! `EXT4_IOC_SHUTDOWN`: a mounted filesystem that is given up, as after a
//! power cut. Nothing more reaches its disk, and the next mount replays the
//! journal.

use core::sync::atomic::Ordering;

use abi::Errno;
use vfs::{LastWrites, Result};

use super::{Shared, Without};
use crate::log;

impl Shared {
    pub(super) fn is_down(&self) -> bool {
        self.is_down.load(Ordering::Acquire)
    }

    /// `EIO` once the filesystem is shut down.
    pub(super) fn is_up(&self) -> Result<()> {
        match self.is_down() {
            true => Err(Errno::EIO),
            false => Ok(()),
        }
    }

    pub(super) fn give_up(&self, last: LastWrites) -> Result<()> {
        if self.is_down() {
            return Ok(());
        }
        match last {
            LastWrites::Everything => {
                let thaws = match self.freeze(Without::Waits) {
                    Ok(()) => true,
                    // Everything is on the disk already.
                    Err(Errno::EBUSY) => false,
                    Err(err) => return Err(err),
                };
                self.go_down();
                if thaws {
                    self.thaw()?;
                }
            }
            LastWrites::Changes => {
                // What this cannot write is lost with the rest.
                let _ = self.commit(Without::Waits);
                self.go_down();
            }
            LastWrites::Nothing => self.go_down(),
        }
        // Their pages would hold back who writes to other filesystems.
        let _ = self.write_back_all(Without::Fails);
        Ok(())
    }

    /// Ends the changes, and waits for a commit or a checkpoint on its way to
    /// the disk.
    fn go_down(&self) {
        self.is_down.store(true, Ordering::Release);
        self.discard.store(false, Ordering::Relaxed);
        {
            let _one = self.turn_to_commit();
            self.fs.write().abort();
        }
        log!(
            Alert,
            "Epitaph ext4: {} is shut down until its next mount",
            self.device.name
        );
    }
}
