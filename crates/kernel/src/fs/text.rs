//! The text of a file that the kernel writes when it is read, as one
//! opening of the file sees it.

use alloc::vec::Vec;

use abi::Errno;
use cred::{Capability, Cred};

use crate::{
    process::{Counted, TEXT_BYTES},
    sync::Mutex,
};

/// The most bytes that wait to be read in the files a user opened: as many as
/// Linux lets the pipes of a user hold. The table of a process with as many
/// mappings as it may have fits in there, and so do hundreds of tables of
/// ordinary processes, for a monitor that keeps them open.
const LIMIT: u64 = 64 << 20;

/// What an opening was last given to read. A read that goes on where the
/// last one ended gets the rest of the same text, so whoever reads a file
/// in pieces reads what it said at one moment, and the kernel writes it
/// once. Any other read has it written anew, and so has every one of a user
/// who left more than [`LIMIT`] unread, unless they have
/// `CAP_SYS_RESOURCE`.
pub struct Text {
    last: Mutex<Last>,
    /// The real user who opened the file, and what they may leave unread.
    uid: u32,
    limit: u64,
}

#[derive(Default)]
struct Last {
    /// Nothing once a read has reached the end.
    text: Vec<u8>,
    /// Where the last read ended.
    end: u64,
    /// That was the end of the text.
    is_over: bool,
    /// Its bytes among those of the user, while some are left to read.
    held: Option<Counted>,
}

impl Text {
    /// For a file that somebody with `cred` opens.
    pub fn new(cred: &Cred) -> Text {
        Text {
            last: Mutex::default(),
            uid: cred.uid,
            limit: match cred.capable(Capability::SysResource) {
                true => u64::MAX,
                false => LIMIT,
            },
        }
    }

    /// A write through this opening ends its current reading.
    pub fn invalidate(&self) {
        *self.last.lock() = Last::default();
    }

    /// Reads at `offset` into `buf`, from what `write` returns if the text
    /// has to be written.
    pub fn read_at(
        &self,
        offset: u64,
        buf: &mut [u8],
        write: impl FnOnce() -> Result<Vec<u8>, Errno>,
    ) -> Result<usize, Errno> {
        let mut last = self.last.lock();
        let goes_on = offset != 0 && offset == last.end;
        if goes_on && last.is_over {
            return Ok(0);
        }
        if !goes_on || last.held.is_none() {
            *last = Last {
                text: write()?,
                ..Last::default()
            };
        }
        let rest = usize::try_from(offset)
            .ok()
            .and_then(|offset| last.text.get(offset..))
            .unwrap_or_default();
        let len = rest.len().min(buf.len());
        buf[..len].copy_from_slice(&rest[..len]);
        last.is_over = len == rest.len();
        last.end = offset + len as u64;
        if last.is_over {
            last.text = Vec::new();
            last.held = None;
        } else if last.held.is_none() {
            last.held = TEXT_BYTES.add(self.uid, last.text.capacity() as u64, self.limit);
            if last.held.is_none() {
                last.text = Vec::new();
            }
        }
        Ok(len)
    }
}
