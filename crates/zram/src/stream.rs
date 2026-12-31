//! Making a page shorter, and long again.

use alloc::vec::Vec;

use lz4_flex::block::{
    compress_into_with_table, decompress_into, get_maximum_output_size, CompressTable,
};

use crate::{Broken, Got, NoMemory, LONGEST, PAGE};

/// What programs call the way in which it does that.
pub const NAME: &str = "lz4";

/// The memory that it takes to do that for one page at a time. A page goes
/// through buffers of its own, as programs may write to one that they have
/// mapped while it is read.
pub struct Stream {
    table: CompressTable,
    page: Vec<u8>,
    packed: Vec<u8>,
}

/// What the page in a [`Stream`] comes to.
#[derive(Debug, PartialEq, Eq)]
pub enum Packed<'a> {
    /// These four bytes over and over.
    Filled(u32),
    /// These bytes.
    Short(&'a [u8]),
    /// Nothing that is worth it, so this is the page.
    Long(&'a [u8; PAGE]),
}

fn zeros(len: usize) -> Result<Vec<u8>, NoMemory> {
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(len).map_err(|_| NoMemory)?;
    bytes.resize(len, 0);
    Ok(bytes)
}

fn whole(bytes: &mut [u8]) -> &mut [u8; PAGE] {
    bytes.first_chunk_mut().expect("a buffer has a page")
}

/// The four bytes that `page` has over and over, if it does.
fn filled(page: &[u8; PAGE]) -> Option<u32> {
    let (parts, _) = page.as_chunks::<16>();
    let first = parts[0];
    let (words, _) = first.as_chunks::<4>();
    let is_same = words.iter().all(|word| *word == words[0]);
    (is_same && parts.iter().all(|part| *part == first)).then(|| u32::from_le_bytes(words[0]))
}

impl Stream {
    pub fn new() -> Result<Self, NoMemory> {
        Ok(Self {
            page: zeros(PAGE)?,
            packed: zeros(get_maximum_output_size(PAGE))?,
            table: CompressTable::small(),
        })
    }

    /// The page, for [`Stream::pack`] or from [`Stream::open`].
    pub fn page(&mut self) -> &mut [u8; PAGE] {
        whole(&mut self.page)
    }

    /// Where [`Shard::get`](crate::Shard::get) puts what [`Stream::open`] reads.
    pub fn packed(&mut self) -> &mut [u8; PAGE] {
        whole(&mut self.packed)
    }

    /// Makes the page shorter.
    pub fn pack(&mut self) -> Packed<'_> {
        let page = whole(&mut self.page);
        if let Some(value) = filled(page) {
            return Packed::Filled(value);
        }
        match compress_into_with_table(page, &mut self.packed, &mut self.table) {
            Ok(len @ 1..=LONGEST) => Packed::Short(&self.packed[..len]),
            _ => Packed::Long(page),
        }
    }

    /// Has the page be what the store `got`.
    pub fn open(&mut self, got: Got) -> Result<&[u8; PAGE], Broken> {
        let page = whole(&mut self.page);
        match got {
            Got::Filled(value) => {
                let (words, _) = page.as_chunks_mut::<4>();
                words.fill(value.to_le_bytes());
            }
            Got::Packed(len) => {
                let packed = self.packed.get(..len).ok_or(Broken)?;
                match decompress_into(packed, page) {
                    Ok(PAGE) => {}
                    _ => return Err(Broken),
                }
            }
            Got::Whole => *page = *whole(&mut self.packed),
        }
        Ok(page)
    }
}
