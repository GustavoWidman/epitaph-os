//! The text of a file that the kernel writes when it is read, as one
//! opening of the file sees it.

use alloc::vec::Vec;

use abi::Errno;

use crate::sync::Mutex;

/// What an opening was last given to read. A read that goes on where the
/// last one ended gets the rest of the same text, so whoever reads a file
/// in pieces reads what it said at one moment, and the kernel writes it
/// once. Any other read has it written anew.
#[derive(Default)]
pub struct Text(Mutex<Last>);

#[derive(Default)]
struct Last {
    text: Vec<u8>,
    /// Where the last read ended.
    end: u64,
}

impl Text {
    /// A write through this opening ends its current reading.
    pub fn invalidate(&self) {
        *self.0.lock() = Last::default();
    }

    /// Reads at `offset` into `buf`, from what `write` returns if the text
    /// has to be written.
    pub fn read_at(
        &self,
        offset: u64,
        buf: &mut [u8],
        write: impl FnOnce() -> Result<Vec<u8>, Errno>,
    ) -> Result<usize, Errno> {
        let mut last = self.0.lock();
        if offset == 0 || offset != last.end {
            last.text = write()?;
        }
        let rest = usize::try_from(offset)
            .ok()
            .and_then(|offset| last.text.get(offset..))
            .unwrap_or_default();
        let len = rest.len().min(buf.len());
        buf[..len].copy_from_slice(&rest[..len]);
        last.end = offset + len as u64;
        Ok(len)
    }
}
