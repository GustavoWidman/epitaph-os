//! Counting memory that is taken in many small pieces.

use core::cell::Cell;

use abi::Errno;

use crate::context::Host;

/// How much is taken in small pieces before the host is asked for more, which is
/// half of what it is asked for.
const ASKED: usize = 32 << 10;

/// Asks the host for memory ahead of who takes it in small pieces, some at a
/// time: what it says there is for a little does not go to others meanwhile.
pub(crate) struct Meter<'a> {
    /// Nobody, for what has to come to its end.
    host: Option<&'a dyn Host>,
    taken: Cell<usize>,
}

impl<'a> Meter<'a> {
    pub fn new(host: &'a dyn Host) -> Meter<'a> {
        Meter {
            host: Some(host),
            taken: Cell::new(0),
        }
    }

    /// One that always says yes.
    pub fn without_end() -> Meter<'a> {
        Meter {
            host: None,
            taken: Cell::new(0),
        }
    }

    /// Counts `bytes` that the caller is about to take. An error if there is
    /// too little for them and some more.
    pub fn take(&self, bytes: usize) -> Result<(), Errno> {
        let taken = self.taken.get() + bytes;
        self.taken.set(taken);
        let Some(host) = self.host.filter(|_| taken >= ASKED) else {
            return Ok(());
        };
        self.taken.set(0);
        host.room(bytes.max(ASKED) + ASKED)
    }
}
