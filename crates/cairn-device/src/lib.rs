//! The sector I/O contract for Cairn devices.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
use alloc::{boxed::Box, sync::Arc, vec::Vec};

const SECTORS: u32 = 8;
const BLOCK: usize = 4096;

/// A block of data in memory. It stays as it is, and a clone is the same
/// memory, so that the volume can hold what the device is still writing.
pub trait Block: Clone {
    /// All of its 4096 bytes.
    fn bytes(&self) -> &[u8];
    /// A block with up to 4096 bytes of `data`, and zeros after them.
    fn copy(data: &[u8]) -> Result<Self>;
}

/// A [`Block`] for devices without memory of their own.
#[derive(Clone)]
pub struct HeapBlock(Arc<[u8]>);

impl Block for HeapBlock {
    fn bytes(&self) -> &[u8] {
        &self.0
    }

    fn copy(data: &[u8]) -> Result<Self> {
        if data.len() == BLOCK {
            return Ok(Self(data.into()));
        }
        let mut block = data.to_vec();
        block.resize(BLOCK, 0);
        Ok(Self(block.into()))
    }
}

pub trait Device {
    /// What it writes without a copy.
    type Block: Block;

    fn blocks(&self) -> u32;
    fn read_sectors(&mut self, sector: u64, data: &mut [u8]) -> Result<()>;
    fn write_sectors(&mut self, sector: u64, data: &[u8]) -> Result<()>;
    fn flush(&mut self) -> Result<()>;

    /// Whether there is memory for `bytes` more, in many pieces, for a
    /// checkpoint that can be taken later as well.
    fn has_memory(&mut self, _bytes: usize) -> bool {
        true
    }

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
    /// Makes a block with `data`, and zeros after it.
    fn block(&mut self, data: &[u8]) -> Result<Self::Block> {
        Self::Block::copy(data)
    }
    /// [`write_blocks`](Self::write_blocks) of data that somebody stored for
    /// `payer`, whatever that number means to the caller of the volume. 0 is
    /// nobody.
    fn write_data(&mut self, block: u32, blocks: Vec<Self::Block>, _payer: u64) -> Result<()> {
        self.write_blocks(block, blocks)
    }
    /// Hears that `bytes` of what goes out with the next record or checkpoint,
    /// together with what others changed, are data that was stored for `payer`.
    fn shares(&mut self, _payer: u64, _bytes: usize) {}
    /// Writes `blocks`, which are 1 MiB at most, one after the other from
    /// `block` on.
    fn write_blocks(&mut self, block: u32, blocks: Vec<Self::Block>) -> Result<()> {
        match &blocks[..] {
            [one] => self.write(block, one.bytes()),
            _ => {
                let mut data = Vec::with_capacity(blocks.len() * BLOCK);
                blocks.iter().for_each(|one| data.extend(one.bytes()));
                self.write(block, &data)
            }
        }
    }
    /// Writes blocks, each to the place that comes with it, in any order. They
    /// are in the order of their places, and 1 MiB at most. A device that
    /// serves requests in parallel can have all of them at once.
    fn write_each(&mut self, places: Vec<(u32, Self::Block)>) -> Result<()> {
        let mut places = places.into_iter().peekable();
        while let Some((first, block)) = places.next() {
            let mut run = alloc::vec![block];
            while let Some((_, block)) =
                places.next_if(|(at, _)| *at as usize == first as usize + run.len())
            {
                run.push(block);
            }
            self.write_blocks(first, run)?;
        }
        Ok(())
    }
    /// Writes `parts`, which are whole sectors together and 1 MiB at most, as
    /// if they were in one piece.
    fn write_parts(&mut self, sector: u64, parts: &[&[u8]]) -> Result<()> {
        self.write_sectors(sector, &parts.concat())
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
    /// The volume has this many blocks, which are more than the device has.
    Short(u32),
    Missing,
    Exists,
    Invalid,
    /// A size past what the format has room for.
    TooLarge,
    /// The tree would take more memory than it may, or there is none for a
    /// checkpoint. Nothing has changed.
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
