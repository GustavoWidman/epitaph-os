//! The page that leads to everything else. The memory map says where it is.
//!
//! The next kernel reads it before it can allocate memory, through the direct
//! map. The record and the bitmap are in pieces, as free memory is, and pages
//! of the same kind list the pieces. **The bytes of these pages are the same
//! for all kernels.**

use crate::{section::Sum, Error, Why, PAGE_SIZE};

const MAGIC: [u8; 8] = *b"EPIHAND\0";
/// The version of this page and of the lists. No kernel has read another one.
pub const VERSION: u32 = 1;
const PAGE_SHIFT: u16 = PAGE_SIZE.trailing_zeros() as u16;
/// The bytes before the page's own checksum.
const LEN: usize = 64;

const PAGE: u64 = PAGE_SIZE as u64;
const ENTRY: usize = 16;
/// The pieces that one page lists. The address of the next page follows.
pub const LISTED: usize = PAGE_SIZE / ENTRY - 1;

pub type Page = [u8; PAGE_SIZE];

/// Where some bytes are and what they are.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Place {
    pub sum: Sum,
    /// The physical address of the first page that lists the pieces, or 0 if
    /// there are none.
    pub list: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Handover {
    /// The CPU's architecture, by its number in ELF files.
    pub machine: u16,
    pub record: Place,
    /// A bit for each frame from the first on, which is set if the frame is
    /// not free. The memory map says where the next kernel itself is.
    pub bitmap: Place,
}

impl Handover {
    pub fn write(&self, page: &mut Page) {
        page.fill(0);
        page[..8].copy_from_slice(&MAGIC);
        page[8..12].copy_from_slice(&VERSION.to_le_bytes());
        page[12..14].copy_from_slice(&self.machine.to_le_bytes());
        page[14..16].copy_from_slice(&PAGE_SHIFT.to_le_bytes());
        for (at, place) in [(16, self.record), (40, self.bitmap)] {
            page[at..at + 8].copy_from_slice(&place.sum.len.to_le_bytes());
            page[at + 8..at + 16].copy_from_slice(&place.list.to_le_bytes());
            page[at + 16..at + 20].copy_from_slice(&place.sum.checksum.to_le_bytes());
        }
        let sum = Sum::of(&page[..LEN]).checksum;
        page[LEN..LEN + 4].copy_from_slice(&sum.to_le_bytes());
    }

    /// Reads the page for a kernel that runs on `machine`.
    pub fn read(page: &Page, machine: u16) -> Result<Self, Error> {
        Self::parse(page, machine).map_err(|why| why.of("handover page"))
    }

    fn parse(page: &Page, machine: u16) -> Result<Self, Why> {
        if page[..8] != MAGIC {
            return Err(Why::Value("not there"));
        }
        match u32_at(page, 8) {
            VERSION => {}
            version => return Err(Why::Version(version)),
        }
        if u32_at(page, LEN) != Sum::of(&page[..LEN]).checksum {
            return Err(Why::Checksum);
        }
        let [there, shift] = [12, 14].map(|at| u16::from_le_bytes([page[at], page[at + 1]]));
        if there != machine {
            return Err(Why::Value("for another CPU"));
        }
        if shift != PAGE_SHIFT {
            return Err(Why::Value("other sizes of pages"));
        }
        let [record, bitmap] = [16, 40].map(|at| Place {
            sum: Sum {
                len: u64_at(page, at),
                checksum: u32_at(page, at + 16),
            },
            list: u64_at(page, at + 8),
        });
        Ok(Self {
            machine,
            record,
            bitmap,
        })
    }
}

/// Whole pages next to each other, by their physical address.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Piece {
    pub start: u64,
    pub len: u64,
}

/// Lists `pieces`, of which there are at most [`LISTED`], in `page`. The list
/// goes on in the page at `next`, which is 0 for the last one.
pub fn write_list(pieces: &[Piece], next: u64, page: &mut Page) {
    assert!(pieces.len() <= LISTED, "too many pieces for a page");
    page.fill(0);
    let (entries, last) = page.split_at_mut(LISTED * ENTRY);
    let (entries, _) = entries.as_chunks_mut::<ENTRY>();
    for (entry, piece) in entries.iter_mut().zip(pieces) {
        entry[..8].copy_from_slice(&piece.start.to_le_bytes());
        entry[8..].copy_from_slice(&piece.len.to_le_bytes());
    }
    last[..8].copy_from_slice(&next.to_le_bytes());
}

/// Where the pages are that list `pieces` pieces of `place`, whose pieces have
/// all been read.
pub fn lists<'a>(
    place: &Place,
    pieces: usize,
    page_at: impl Fn(u64) -> Option<&'a Page>,
) -> impl Iterator<Item = u64> {
    let next = move |&list: &u64| page_at(list).map(|page| u64_at(page, LISTED * ENTRY));
    core::iter::successors(Some(place.list), next).take(pieces.div_ceil(LISTED))
}

/// The pieces of a [`Place`], whose lists `page` finds by their addresses.
/// They hold its length and less than a page more. After an error there is
/// nothing more.
#[derive(Clone)]
pub struct Pieces<'a, F> {
    page_at: F,
    page: Option<&'a Page>,
    next: u64,
    entry: usize,
    /// The bytes that the pieces so far do not hold.
    left: u64,
}

impl<'a, F: Fn(u64) -> Option<&'a Page>> Pieces<'a, F> {
    pub fn of(place: &Place, page_at: F) -> Self {
        Self {
            page_at,
            page: None,
            next: place.list,
            entry: LISTED,
            left: place.sum.len,
        }
    }

    fn piece(&mut self) -> Result<Piece, Why> {
        if self.entry == LISTED {
            let is_page = self.next != 0 && self.next.is_multiple_of(PAGE);
            let page = is_page.then(|| (self.page_at)(self.next)).flatten();
            let page = page.ok_or(Why::Value("no such list"))?;
            self.next = u64_at(page, LISTED * ENTRY);
            self.page = Some(page);
            self.entry = 0;
        }
        let page = self.page.ok_or(Why::CutOff)?;
        let at = self.entry * ENTRY;
        self.entry += 1;
        let piece = Piece {
            start: u64_at(page, at),
            len: u64_at(page, at + 8),
        };
        let is_whole = piece.start.is_multiple_of(PAGE) && piece.len.is_multiple_of(PAGE);
        // A piece without a byte would let lists that lead to each other go
        // on for ever.
        if !is_whole || piece.start == 0 || piece.len == 0 {
            return Err(Why::Value("a piece that is no pages"));
        }
        if piece.start.checked_add(piece.len).is_none() {
            return Err(Why::Value("a piece past the end of memory"));
        }
        if piece.len >= self.left.saturating_add(PAGE) {
            return Err(Why::Rest);
        }
        self.left = self.left.saturating_sub(piece.len);
        Ok(piece)
    }
}

impl<'a, F: Fn(u64) -> Option<&'a Page>> Iterator for Pieces<'a, F> {
    type Item = Result<Piece, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.left == 0 {
            return None;
        }
        let piece = self.piece();
        if piece.is_err() {
            self.left = 0;
        }
        Some(piece.map_err(|why| why.of("list of pieces")))
    }
}

fn u32_at(page: &Page, at: usize) -> u32 {
    let mut bytes = [0; 4];
    bytes.copy_from_slice(&page[at..at + 4]);
    u32::from_le_bytes(bytes)
}

fn u64_at(page: &Page, at: usize) -> u64 {
    let mut bytes = [0; 8];
    bytes.copy_from_slice(&page[at..at + 8]);
    u64::from_le_bytes(bytes)
}
