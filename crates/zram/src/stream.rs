//! Making a page shorter, and long again.

use alloc::vec::Vec;

use lz4_flex::block::{
    compress_into_with_table, decompress_into, get_maximum_output_size, CompressTable,
};

use crate::{Broken, Got, NoMemory, Zstd, LONGEST, PAGE};

/// The ways to make a page shorter. A disk has one for all its pages.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Algorithm {
    #[default]
    Lz4,
    Zstd,
}

impl Algorithm {
    pub const ALL: [Self; 2] = [Self::Lz4, Self::Zstd];

    /// What programs call it.
    pub fn name(self) -> &'static str {
        match self {
            Self::Lz4 => "lz4",
            Self::Zstd => "zstd",
        }
    }

    pub fn from_name(name: &[u8]) -> Option<Self> {
        let mut all = Self::ALL.into_iter();
        all.find(|algorithm| algorithm.name().as_bytes() == name)
    }
}

/// The memory that it takes to do that for one page at a time. A page goes
/// through buffers of its own, as programs may write to one that they have
/// mapped while it is read.
pub struct Stream {
    table: CompressTable,
    /// There once a disk has asked for it.
    zstd: Option<Zstd>,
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
            zstd: None,
        })
    }

    pub fn has_zstd(&self) -> bool {
        self.zstd.is_some()
    }

    /// Has it know [`Algorithm::Zstd`] from here on. Returns what it had for that.
    pub fn add_zstd(&mut self, zstd: Zstd) -> Option<Zstd> {
        self.zstd.replace(zstd)
    }

    /// The page, for [`Stream::pack`] or from [`Stream::open`].
    pub fn page(&mut self) -> &mut [u8; PAGE] {
        whole(&mut self.page)
    }

    /// Where [`Shard::get`](crate::Shard::get) puts what [`Stream::open`] reads.
    pub fn packed(&mut self) -> &mut [u8; PAGE] {
        whole(&mut self.packed)
    }

    /// Makes the page shorter. It stays as long with an algorithm that the stream
    /// does not know.
    pub fn pack(&mut self, algorithm: Algorithm) -> Packed<'_> {
        let page = whole(&mut self.page);
        if let Some(value) = filled(page) {
            return Packed::Filled(value);
        }
        let packed = &mut self.packed;
        let len = match algorithm {
            Algorithm::Lz4 => compress_into_with_table(page, packed, &mut self.table).ok(),
            Algorithm::Zstd => {
                let out = &mut packed[..LONGEST + zstd::MARGIN];
                self.zstd.as_mut().and_then(|zstd| zstd.pack(page, out))
            }
        };
        match len {
            Some(len @ 1..=LONGEST) => Packed::Short(&self.packed[..len]),
            _ => Packed::Long(page),
        }
    }

    /// Has the page be what the store `got`, which `algorithm` made.
    pub fn open(&mut self, got: Got, algorithm: Algorithm) -> Result<&[u8; PAGE], Broken> {
        let page = whole(&mut self.page);
        match got {
            Got::Filled(value) => {
                let (words, _) = page.as_chunks_mut::<4>();
                words.fill(value.to_le_bytes());
            }
            Got::Packed(len) => {
                let packed = self.packed.get(..len).ok_or(Broken)?;
                let is_whole = match (algorithm, &mut self.zstd) {
                    (Algorithm::Lz4, _) => matches!(decompress_into(packed, page), Ok(PAGE)),
                    (Algorithm::Zstd, Some(zstd)) => zstd.open(packed, page).is_ok(),
                    (Algorithm::Zstd, None) => false,
                };
                if !is_whole {
                    return Err(Broken);
                }
            }
            Got::Whole => *page = *whole(&mut self.packed),
        }
        Ok(page)
    }
}
