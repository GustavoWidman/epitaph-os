//! A volume at rest: in use, and on the disk as if it were unmounted.

use checksum::crc32c;

use crate::{BlockDevice, Error, Filesystem, Result, ShortName};

/// What tells the disk of a volume at rest from that of another one, and from
/// its own after anybody changed what is where.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rest {
    /// The CRC-32C of the boot sector.
    pub boot: u32,
    /// The same of the first table, as far as it has clusters.
    pub table: u32,
}

/// Why [`Filesystem::resume`] does not take a disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoResume {
    /// It cannot be read, or a mount would refuse it too.
    Unusable(Error),
    /// It is not at rest, or was used since.
    Changed,
}

impl From<Error> for NoResume {
    fn from(err: Error) -> Self {
        Self::Unusable(err)
    }
}

impl<D: BlockDevice> Filesystem<D> {
    /// Brings the volume to rest: whoever mounts the disk next finds all that
    /// was written, and one that was unmounted. The next change ends that,
    /// and marks it as in use first.
    pub fn rest(&mut self) -> Result<Rest> {
        self.sync()?;
        if self.writable {
            // Also if this fails, as some of the marks may have changed.
            self.is_at_rest = true;
            self.mark_clean(true)?;
        }
        let mut boot = [0; 512];
        self.device.read(0, &mut boot)?;
        Ok(self.known_by(&boot))
    }

    /// What the disk of a volume at rest is known by, or an error if this one is
    /// not at rest.
    pub fn check_rest(&self) -> Result<Rest> {
        let mut boot = [0; 512];
        self.device.read(0, &mut boot)?;
        let in_use = boot[self.mark_at() as usize] & 1 != 0;
        match self.writable && (!self.is_at_rest || in_use != self.unclean) {
            true => Err(Error::Invalid),
            false => Ok(self.known_by(&boot)),
        }
    }

    /// The length of the table that is in memory.
    pub fn table_bytes(&self) -> usize {
        self.table.len()
    }

    fn known_by(&self, boot: &[u8]) -> Rest {
        Rest {
            boot: crc32c(!0, boot),
            table: crc32c(!0, &self.table),
        }
    }

    /// Goes on with a volume that [`Filesystem::rest`] left at `rest`, in place
    /// of whoever had it mounted.
    ///
    /// Writes nothing. The disk stays at rest until the first change.
    pub fn resume(
        device: D,
        writable: bool,
        short: ShortName,
        rest: Rest,
    ) -> core::result::Result<Self, NoResume> {
        let (mut fs, boot) = Self::read_from(device, short)?;
        if fs.known_by(&boot) != rest {
            return Err(NoResume::Changed);
        }
        fs.writable = writable;
        fs.is_at_rest = writable;
        Ok(fs)
    }
}
