//! `EXT4_IOC_SHUTDOWN` for Cairn: a mounted volume that is given up, as after
//! a power cut. Nothing more reaches its disk, and the next mount reads the
//! log.

use core::sync::atomic::Ordering;

use abi::Errno;
use vfs::{LastWrites, Result};

use super::Shared;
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
            LastWrites::Everything => self.sync()?,
            // What this cannot write is lost with the rest.
            LastWrites::Changes => drop(self.commit(None)),
            LastWrites::Nothing => {}
        }
        self.is_down.store(true, Ordering::Release);
        {
            // A checkpoint goes to the disk without the lock of the volume.
            let _one = self.committing.lock();
            let _volume = self.volume.write_anyway();
            self.writes.end();
        }
        log!(
            Alert,
            "Epitaph cairn: {} is shut down until its next mount",
            self.device.name
        );
        // Their pages would hold back who writes to other filesystems.
        let _ = self.write_back_all();
        Ok(())
    }
}
