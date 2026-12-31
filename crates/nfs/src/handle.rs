//! What a server calls a file (`nfs_fh4`), and what it calls the state that a
//! client has with it (`stateid4`).

use core::{
    cmp::Ordering,
    fmt,
    hash::{Hash, Hasher},
};

use crate::{
    xdr::{Reader, View, Writer},
    Result,
};

/// The longest one, in bytes.
pub const MOST: usize = 128;

/// The handle of a file. Its bytes mean something to the server alone.
#[derive(Clone, Copy)]
pub struct Handle {
    len: u8,
    /// Zeros behind the first `len`.
    bytes: [u8; MOST],
}

impl Handle {
    /// No server has one without bytes.
    pub const NONE: Handle = Handle {
        len: 0,
        bytes: [0; MOST],
    };

    /// `None` if it is longer than one can be.
    pub fn new(bytes: &[u8]) -> Option<Handle> {
        let mut handle = Handle::NONE;
        handle.bytes.get_mut(..bytes.len())?.copy_from_slice(bytes);
        handle.len = bytes.len() as u8;
        Some(handle)
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len.into()]
    }

    pub fn read(reader: &mut Reader<'_>) -> Result<Handle> {
        let mut handle = Handle::NONE;
        handle.fill(Handle::view(reader)?);
        Ok(handle)
    }

    /// The bytes of one in a message, for [`fill`](Self::fill).
    pub(crate) fn view<'a>(reader: &mut Reader<'a>) -> Result<View<'a>> {
        reader.opaque(MOST)
    }

    /// Makes this the one with these `bytes`.
    pub(crate) fn fill(&mut self, bytes: View<'_>) {
        *self = Handle::NONE;
        bytes.copy_to(&mut self.bytes[..bytes.len()]);
        self.len = bytes.len() as u8;
    }

    pub fn write(&self, writer: &mut Writer) {
        writer.opaque(self.as_slice());
    }
}

impl PartialEq for Handle {
    fn eq(&self, other: &Handle) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl Eq for Handle {}

impl PartialOrd for Handle {
    fn partial_cmp(&self, other: &Handle) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Handle {
    fn cmp(&self, other: &Handle) -> Ordering {
        self.as_slice().cmp(other.as_slice())
    }
}

impl Hash for Handle {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_slice().hash(state);
    }
}

impl fmt::Debug for Handle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Handle(")?;
        for byte in self.as_slice() {
            write!(f, "{byte:02x}")?;
        }
        f.write_str(")")
    }
}

/// Names an open, a lock or a delegation at the server, as of a change of it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct StateId {
    /// Goes up with each change. A 0 stands for the latest one.
    pub sequence: u32,
    pub other: [u8; 12],
}

impl StateId {
    /// For a read or a write without any state.
    pub const ANONYMOUS: StateId = StateId {
        sequence: 0,
        other: [0; 12],
    };
    /// The one that the operation before in the same request left.
    pub const CURRENT: StateId = StateId {
        sequence: 1,
        other: [0; 12],
    };

    /// The same state, whatever its latest change is.
    pub fn latest(self) -> StateId {
        StateId {
            sequence: 0,
            ..self
        }
    }

    /// As the next change leaves it.
    pub fn next(self) -> StateId {
        StateId {
            sequence: self.sequence.wrapping_add(1).max(1),
            ..self
        }
    }

    /// Whether this is a later one than `other` of the same state. The numbers
    /// begin again at 1 after the last.
    pub fn is_after(&self, other: &StateId) -> bool {
        self.other == other.other && (self.sequence.wrapping_sub(other.sequence) as i32) > 0
    }

    pub fn read(reader: &mut Reader<'_>) -> Result<StateId> {
        Ok(StateId {
            sequence: reader.u32()?,
            other: reader.fixed()?,
        })
    }

    pub fn write(&self, writer: &mut Writer) {
        writer.u32(self.sequence);
        writer.fixed(&self.other);
    }
}
