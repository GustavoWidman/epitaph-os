//! From a block to its page.

use alloc::boxed::Box;

use crate::{
    bits::Backward,
    boxed,
    codes::{
        Range, LENGTHS, LITERALS, MOST, OFFSETS, USUAL_LENGTHS, USUAL_LITERALS, USUAL_OFFSETS,
    },
    fse::{self, Cell, State, MOST_STATES},
    huffman::{Bytes, MOST_BITS},
    literals::{self, Room, SLACK},
    matches::Last,
    Broken, NoMemory, PAGE,
};

type Cells = [Cell; MOST_STATES];

/// The tables of the codes of one kind.
struct Kind {
    ranges: &'static [Range],
    most_log: u32,
    usual: &'static Cells,
    usual_log: u32,
}

const fn usual(shares: &[i16], log: u32, ranges: &[Range]) -> Cells {
    let mut cells = [fse::only(Range { base: 0, bits: 0 }); MOST_STATES];
    fse::cells(shares, log, ranges, &mut cells);
    cells
}

static USUAL: [Cells; 3] = [
    usual(&USUAL_LITERALS.0, USUAL_LITERALS.1, &LITERALS),
    usual(&USUAL_OFFSETS.0, USUAL_OFFSETS.1, &OFFSETS),
    usual(&USUAL_LENGTHS.0, USUAL_LENGTHS.1, &LENGTHS),
];

/// In the order in which a block has their tables.
static KINDS: [Kind; 3] = [
    Kind {
        ranges: &LITERALS,
        most_log: 9,
        usual: &USUAL[0],
        usual_log: USUAL_LITERALS.1,
    },
    Kind {
        ranges: &OFFSETS,
        most_log: 8,
        usual: &USUAL[1],
        usual_log: USUAL_OFFSETS.1,
    },
    Kind {
        ranges: &LENGTHS,
        most_log: 9,
        usual: &USUAL[2],
        usual_log: USUAL_LENGTHS.1,
    },
];

/// What it takes to read a block, for one at a time.
pub struct Opener {
    literals: Box<Room>,
    bytes: Box<Bytes>,
    cells: [Box<Cells>; 3],
}

impl Opener {
    pub fn new() -> Result<Self, NoMemory> {
        let cells = || boxed(Cell::default());
        Ok(Self {
            literals: boxed(0)?,
            bytes: boxed::<_, { 1 << MOST_BITS }>(0)?,
            cells: [cells()?, cells()?, cells()?],
        })
    }

    /// Has `page` be what `block` is of. It may have any of that if the block is
    /// broken.
    pub fn open(&mut self, block: &[u8], page: &mut [u8; PAGE]) -> Result<(), Broken> {
        let Self {
            literals,
            bytes,
            cells,
        } = self;
        let (count, input) = literals::read(block, &mut cells[0], bytes, literals)?;
        let (sequences, input) = read_count(input)?;
        let mut out = Out {
            page,
            at: 0,
            literals,
            next: 0,
            count,
        };
        if sequences == 0 {
            return if input.is_empty() {
                out.finish()
            } else {
                Err(Broken)
            };
        }
        let (tables, input) = read_tables(input, cells)?;
        copy_all(sequences, &tables, Backward::new(input)?, &mut out)?;
        out.finish()
    }
}

/// Reads how many sequences there are.
fn read_count(input: &[u8]) -> Result<(usize, &[u8]), Broken> {
    let byte = |at: usize| input.get(at).map(|byte| usize::from(*byte)).ok_or(Broken);
    let (count, len) = match byte(0)? {
        few @ 0..128 => (few, 1),
        255 => (byte(1)? + (byte(2)? << 8) + 0x7f00, 3),
        high => (((high - 128) << 8) + byte(1)?, 2),
    };
    Ok((count, &input[len..]))
}

/// The table of a kind, with the logarithm of how many states it has.
type Table<'a> = (&'a Cells, u32);

fn read_tables<'a>(
    input: &'a [u8],
    cells: &'a mut [Box<Cells>; 3],
) -> Result<([Table<'a>; 3], &'a [u8]), Broken> {
    let (modes, mut input) = input.split_first().ok_or(Broken)?;
    if modes & 3 != 0 {
        return Err(Broken);
    }
    let mut tables = [(&USUAL[0], 0); 3];
    for (at, (kind, cells)) in KINDS.iter().zip(cells).enumerate() {
        tables[at] = match modes >> (6 - 2 * at) & 3 {
            0 => (kind.usual, kind.usual_log),
            1 => {
                let (code, rest) = input.split_first().ok_or(Broken)?;
                input = rest;
                let range = kind.ranges.get(usize::from(*code)).ok_or(Broken)?;
                cells[0] = fse::only(*range);
                (cells, 0)
            }
            2 => {
                let mut shares = [0; MOST];
                let symbols = kind.ranges.len();
                let (log, len) = fse::read_shares(input, symbols, kind.most_log, &mut shares)?;
                input = &input[len..];
                fse::cells(&shares[..symbols], log, kind.ranges, cells);
                (cells, log)
            }
            // The table of the block before, which there is not.
            _ => return Err(Broken),
        };
    }
    Ok((tables, input))
}

/// Does what the sequences say.
fn copy_all(
    count: usize,
    tables: &[Table<'_>; 3],
    mut input: Backward,
    out: &mut Out,
) -> Result<(), Broken> {
    let [literals, offsets, lengths] = tables;
    let mut literal = State::first(&mut input, literals.1);
    let mut offset = State::first(&mut input, offsets.1);
    let mut length = State::first(&mut input, lengths.1);
    let mut last = Last::NEW;
    for left in (0..count).rev() {
        input.fill();
        let cells = [
            literal.cell(literals.0),
            offset.cell(offsets.0),
            length.cell(lengths.0),
        ];
        let mut number =
            |cell: Cell| usize::from(cell.base) + input.take(cell.more.into()) as usize;
        let value = number(cells[1]);
        let len = number(cells[2]);
        let before = number(cells[0]);
        out.copy_literals(before)?;
        out.copy_match(last.find(value, before == 0), len)?;
        if left > 0 {
            input.fill();
            literal.go_on(cells[0], &mut input);
            length.go_on(cells[2], &mut input);
            offset.go_on(cells[1], &mut input);
        }
    }
    (input.left() == 0).then_some(()).ok_or(Broken)
}

/// A page on its way.
struct Out<'a> {
    page: &'a mut [u8; PAGE],
    at: usize,
    literals: &'a Room,
    /// The first literal that is not there yet, and how many there are.
    next: usize,
    count: usize,
}

impl Out<'_> {
    #[inline(always)]
    fn copy_literals(&mut self, len: usize) -> Result<(), Broken> {
        let end = self.next + len;
        if end > self.count || len > PAGE - self.at {
            return Err(Broken);
        }
        let from = &self.literals[self.next..];
        match (
            len,
            self.page[self.at..].first_chunk_mut::<SLACK>(),
            from.first_chunk(),
        ) {
            (..=SLACK, Some(to), Some(from)) => *to = *from,
            _ => self.page[self.at..self.at + len].copy_from_slice(&from[..len]),
        }
        self.at += len;
        self.next = end;
        Ok(())
    }

    /// Copies `len` bytes that begin `back` before. They may go past where they
    /// began, and repeat then.
    #[inline(always)]
    fn copy_match(&mut self, back: usize, len: usize) -> Result<(), Broken> {
        let from = self.at.checked_sub(back).ok_or(Broken)?;
        if back == 0 || len > PAGE - self.at {
            return Err(Broken);
        }
        let end = self.at + len;
        if back >= SLACK && end + SLACK <= PAGE {
            // It may write behind the end, where nothing is yet.
            for step in (0..len).step_by(SLACK) {
                let from = from + step;
                self.page.copy_within(from..from + SLACK, self.at + step);
            }
        } else if back >= len {
            self.page.copy_within(from..from + len, self.at);
        } else {
            for at in self.at..end {
                self.page[at] = self.page[at - back];
            }
        }
        self.at = end;
        Ok(())
    }

    /// Adds the literals that no match follows.
    fn finish(mut self) -> Result<(), Broken> {
        self.copy_literals(self.count - self.next)?;
        (self.at == PAGE).then_some(()).ok_or(Broken)
    }
}
