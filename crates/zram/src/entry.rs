//! What a disk has for each of its pages, in eight bytes.

use crate::{Broken, LONGEST};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Entry {
    /// Nothing, which reads as zeros.
    Empty,
    /// The same four bytes over and over.
    Filled(u32),
    /// An object of `len` bytes, at `place` among those of its size.
    Packed { len: usize, place: u32 },
    /// A frame of its own, at this place among these.
    Whole(u32),
}

const KIND: u32 = 62;
const FILLED: u64 = 1;
const PACKED: u64 = 2;
const WHOLE: u64 = 3;
/// The lower half is the place or the value, and this what comes after it.
const LEN: u32 = 32;

impl Entry {
    /// The bytes that it takes.
    pub const SIZE: usize = 8;

    pub fn bytes(self) -> [u8; Self::SIZE] {
        let bits = match self {
            Self::Empty => 0,
            Self::Filled(value) => FILLED << KIND | u64::from(value),
            Self::Packed { len, place } => PACKED << KIND | (len as u64) << LEN | u64::from(place),
            Self::Whole(place) => WHOLE << KIND | u64::from(place),
        };
        bits.to_le_bytes()
    }

    /// The one that `bytes` are, unless [`Entry::bytes`] never makes them.
    pub fn of(bytes: [u8; Self::SIZE]) -> Result<Self, Broken> {
        let bits = u64::from_le_bytes(bytes);
        let (value, len) = (bits as u32, (bits << 2 >> 2 >> LEN) as usize);
        match (bits >> KIND, len) {
            (0, 0) if value == 0 => Ok(Self::Empty),
            (FILLED, 0) => Ok(Self::Filled(value)),
            (PACKED, 1..=LONGEST) => Ok(Self::Packed { len, place: value }),
            (WHOLE, 0) => Ok(Self::Whole(value)),
            _ => Err(Broken),
        }
    }
}
