//! The sector I/O contract for Cairn devices.
#![no_std]
#![forbid(unsafe_code)]

const SECTORS: u32 = 8;

pub trait Device {
    fn blocks(&self) -> u32;
    fn read_sectors(&mut self, sector: u64, data: &mut [u8]) -> Result<()>;
    fn write_sectors(&mut self, sector: u64, data: &[u8]) -> Result<()>;
    fn flush(&mut self) -> Result<()>;

    fn read(&mut self, block: u32, data: &mut [u8]) -> Result<()> {
        self.read_sectors(u64::from(block) * u64::from(SECTORS), data)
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
    Missing,
    Exists,
    Invalid,
    /// A size past what the format has room for.
    TooLarge,
    NotEmpty,
}
pub type Result<T> = core::result::Result<T, Error>;
