//! The sector I/O contract for Cairn devices.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
use alloc::boxed::Box;

const SECTORS: u32 = 8;

pub trait Device {
    fn blocks(&self) -> u32;
    fn read_sectors(&mut self, sector: u64, data: &mut [u8]) -> Result<()>;
    fn write_sectors(&mut self, sector: u64, data: &[u8]) -> Result<()>;
    fn flush(&mut self) -> Result<()>;

    /// Starts to tell the device that the blocks of `runs`, each a first
    /// block and a count, have nothing worth keeping. They may read as
    /// anything from then on. A device that has no use for that ignores it.
    fn discard(&mut self, _runs: &[(u32, u32)]) -> Result<()> {
        Ok(())
    }
    /// Waits until no discard is under way. Until then nobody writes to the
    /// blocks.
    fn finish_discards(&mut self) {}

    /// Waits until `is_over`, which another thread sees to and calls
    /// [`wake`](Self::wake) then. That one may use another handle of the same
    /// device.
    fn wait_until(&mut self, is_over: &dyn Fn() -> bool) {
        while !is_over() {
            core::hint::spin_loop();
        }
    }
    /// Has those look again who are in [`wait_until`](Self::wait_until).
    fn wake(&mut self) {}

    fn read(&mut self, block: u32, data: &mut [u8]) -> Result<()> {
        self.read_sectors(u64::from(block) * u64::from(SECTORS), data)
    }
    /// Reads several places, each from the block that comes with it. A device
    /// that serves requests in parallel can have all of them at once.
    fn read_each(&mut self, places: &mut [(u32, &mut [u8])]) -> Result<()> {
        places
            .iter_mut()
            .try_for_each(|(block, data)| self.read(*block, data))
    }
    fn write(&mut self, block: u32, data: &[u8]) -> Result<()> {
        self.write_sectors(u64::from(block) * u64::from(SECTORS), data)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Io,
    Full,
    Corrupt,
    /// The volume has another version of the format.
    Version,
    /// The volume uses features that are not known, each a bit of this.
    Features(u32),
    Missing,
    Exists,
    Invalid,
    /// A size past what the format has room for.
    TooLarge,
    /// The tree would take more memory than it may.
    Memory,
    NotEmpty,
    /// Leaves of the tree that are not in memory are needed first. Nothing
    /// has changed.
    Absent(Box<Absent>),
}

/// A key of the tree: an object, a kind of item and where the item is.
pub type Place = (u64, u8, u64);

/// Which leaves are needed: those that have the keys from `low` to `high`, of
/// which the first is not in memory.
#[derive(Debug, PartialEq, Eq)]
pub struct Absent {
    pub low: Place,
    pub high: Place,
}

pub type Result<T> = core::result::Result<T, Error>;
