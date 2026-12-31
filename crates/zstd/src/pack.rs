//! From a page to a block.

use alloc::boxed::Box;

use crate::{
    bits::{Full, Writer},
    boxed,
    codes::{Range, LEAST, LENGTHS, LITERALS, MOST, USUAL_LENGTHS, USUAL_LITERALS, USUAL_OFFSETS},
    fse::{self, Table, MOST_STATES},
    huffman::Codes,
    literals::{self, Room},
    matches::{self, Places, Sequence},
    NoMemory, PAGE,
};

/// The codes of one kind that a block may have.
struct Kind {
    most_log: u32,
    usual: Table,
    shares: &'static [i16],
    usual_log: u32,
}

const fn kind(shares: &'static [i16], usual_log: u32, most_log: u32) -> Kind {
    let mut usual = Table::NEW;
    usual.set(shares, usual_log);
    Kind {
        most_log,
        usual,
        shares,
        usual_log,
    }
}

/// In the order in which a block has their tables.
static KINDS: [Kind; 3] = [
    kind(&USUAL_LITERALS.0, USUAL_LITERALS.1, 8),
    kind(&USUAL_OFFSETS.0, USUAL_OFFSETS.1, 8),
    kind(&USUAL_LENGTHS.0, USUAL_LENGTHS.1, 8),
];

/// The code of each number, for those below what is asked most.
const fn codes<const N: usize>(ranges: &[Range], from: u32) -> [u8; N] {
    let mut codes = [0; N];
    let (mut number, mut code) = (0, 0);
    while number < N {
        if code + 1 < ranges.len() && number as u32 + from >= ranges[code + 1].base {
            code += 1;
        }
        codes[number] = code as u8;
        number += 1;
    }
    codes
}

static OF_LITERALS: [u8; PAGE + 1] = codes(&LITERALS, 0);
static OF_LENGTHS: [u8; PAGE + 1] = codes(&LENGTHS, LEAST);

/// The logarithm of a number of states, in 256ths.
static LOGS: [u16; MOST_STATES + 1] = {
    let mut logs = [0; MOST_STATES + 1];
    let mut number = 1;
    while number < logs.len() {
        let whole = number.ilog2();
        let mut part = (number as u64) << (31 - whole);
        let mut log = whole as u16;
        let mut bit = 0;
        while bit < 8 {
            part = (part * part) >> 31;
            log <<= 1;
            if part >> 32 > 0 {
                part >>= 1;
                log += 1;
            }
            bit += 1;
        }
        logs[number] = log;
        number += 1;
    }
    logs
};

/// The codes of a sequence.
type Three = [u8; 3];

/// What it takes to make a page a block, for one at a time.
pub struct Packer {
    places: Box<Places>,
    sequences: Box<[Sequence; matches::MOST]>,
    literals: Box<Room>,
    codes: Box<[Codes; 1]>,
    /// Of each kind of code in a sequence.
    tables: Box<[Table; 3]>,
}

impl Packer {
    pub fn new() -> Result<Self, NoMemory> {
        Ok(Self {
            places: boxed(0)?,
            sequences: boxed(Sequence::default())?,
            literals: boxed(0)?,
            codes: boxed(Codes::NEW)?,
            tables: boxed(Table::NEW)?,
        })
    }

    /// Makes `page` a block at the start of `out`, and returns how long that is.
    /// There is always room if that is 8 bytes less than `out`, and otherwise it may
    /// be none.
    pub fn pack(&mut self, page: &[u8; PAGE], out: &mut [u8]) -> Option<usize> {
        self.write(page, out).ok()
    }

    fn write(&mut self, page: &[u8; PAGE], out: &mut [u8]) -> Result<usize, Full> {
        let (count, kept) = matches::find(
            page,
            &mut self.places,
            &mut self.sequences,
            &mut self.literals,
        );
        let literals = &self.literals[..kept];
        let len = literals::write(literals, &mut self.codes[0], &mut self.tables[0], out)?;
        let rest = out.get_mut(len..).ok_or(Full)?;
        Ok(len + write_sequences(&self.sequences[..count], &mut self.tables, rest)?)
    }
}

fn codes_of(sequence: &Sequence) -> Three {
    [
        OF_LITERALS[usize::from(sequence.literals)],
        sequence.offset.ilog2() as u8,
        OF_LENGTHS[usize::from(sequence.len) - LEAST as usize],
    ]
}

fn write_sequences(
    sequences: &[Sequence],
    tables: &mut [Table; 3],
    out: &mut [u8],
) -> Result<usize, Full> {
    let count = sequences.len();
    let (first, out) = out.split_first_mut().ok_or(Full)?;
    let mut head = 2;
    let mut out = out;
    if count < 128 {
        *first = count as u8;
        if count == 0 {
            return Ok(1);
        }
    } else {
        *first = 128 + (count >> 8) as u8;
        *out.first_mut().ok_or(Full)? = count as u8;
        out = &mut out[1..];
        head = 3;
    }
    let (modes, rest) = out.split_first_mut().ok_or(Full)?;
    let mut counts = [[0; MOST]; 3];
    for sequence in sequences {
        for (counts, code) in counts.iter_mut().zip(codes_of(sequence)) {
            counts[usize::from(code)] += 1;
        }
    }
    let mut len = 0;
    *modes = 0;
    let mut ways = [Way::Usual; 3];
    for (at, (kind, table)) in KINDS.iter().zip(&mut *tables).enumerate() {
        let rest = rest.get_mut(len..).ok_or(Full)?;
        let (way, own) = choose(kind, &counts[at], count as u32, table, rest)?;
        ways[at] = way;
        len += own;
        *modes |= (way as u8) << (6 - 2 * at);
    }
    let rest = rest.get_mut(len..).ok_or(Full)?;
    let table = |at: usize| match ways[at] {
        Way::Usual => &KINDS[at].usual,
        _ => &tables[at],
    };
    let len = len + write_stream(sequences, [table(0), table(1), table(2)], rest)?;
    Ok(head + len)
}

/// Where the table for the codes of a kind is.
#[derive(Clone, Copy)]
enum Way {
    Usual = 0,
    /// There is one code.
    One = 1,
    Own = 2,
}

/// Fewer codes than these have no table of their own.
const FEW: u32 = 16;

/// Takes the way that needs the fewest bits, and writes its table to `out`.
fn choose(
    kind: &Kind,
    counts: &[u16; MOST],
    total: u32,
    table: &mut Table,
    out: &mut [u8],
) -> Result<(Way, usize), Full> {
    let end = counts.iter().rposition(|count| *count > 0).ok_or(Full)? + 1;
    let counts = &counts[..end];
    let usual = price(counts, kind.shares, kind.usual_log);
    if u32::from(counts[end - 1]) == total {
        if usual <= 8 * 256 {
            return Ok((Way::Usual, 0));
        }
        *out.first_mut().ok_or(Full)? = end as u8 - 1;
        *table = Table::NEW;
        return Ok((Way::One, 1));
    }
    if total < FEW {
        return Ok((Way::Usual, 0));
    }
    let kinds = counts.iter().filter(|count| **count > 0).count() as u32;
    let log = fse::log_for(total, kinds, kind.most_log);
    let mut shares = [0; MOST];
    let shares = &mut shares[..end];
    fse::share_out(counts, total, log, shares);
    let own = price(counts, shares, log);
    if own >= usual {
        return Ok((Way::Usual, 0));
    }
    let len = fse::write_shares(shares, log, out)?;
    if own + len as u32 * 8 * 256 >= usual {
        return Ok((Way::Usual, 0));
    }
    table.set(shares, log);
    Ok((Way::Own, len))
}

/// The bits that codes take which come so often, in 256ths.
fn price(counts: &[u16], shares: &[i16], log: u32) -> u32 {
    let one = |share: &i16| log * 256 - u32::from(LOGS[usize::from(share.unsigned_abs())]);
    let all = counts.iter().zip(shares);
    all.map(|(count, share)| u32::from(*count) * one(share))
        .sum()
}

/// Writes the sequences from the last to the first, as they are read from the
/// end.
fn write_stream(
    sequences: &[Sequence],
    tables: [&Table; 3],
    out: &mut [u8],
) -> Result<usize, Full> {
    let [literals, offsets, lengths] = tables;
    let mut out = Writer::new(out);
    let (last, rest) = sequences.split_last().ok_or(Full)?;
    let codes = codes_of(last);
    let mut states = [
        literals.last(codes[0]),
        offsets.last(codes[1]),
        lengths.last(codes[2]),
    ];
    write_numbers(last, codes, &mut out);
    out.flush()?;
    for sequence in rest.iter().rev() {
        let codes = codes_of(sequence);
        states[1] = offsets.before(states[1], codes[1], &mut out);
        states[2] = lengths.before(states[2], codes[2], &mut out);
        states[0] = literals.before(states[0], codes[0], &mut out);
        out.flush()?;
        write_numbers(sequence, codes, &mut out);
        out.flush()?;
    }
    lengths.finish(states[2], &mut out);
    offsets.finish(states[1], &mut out);
    literals.finish(states[0], &mut out);
    out.finish_backward()
}

/// Writes which numbers of their ranges they are.
fn write_numbers(sequence: &Sequence, codes: Three, out: &mut Writer) {
    let numbers = [sequence.literals, sequence.len, sequence.offset].map(u32::from);
    let ranges = [
        LITERALS[usize::from(codes[0])],
        LENGTHS[usize::from(codes[2])],
        Range {
            base: 1 << codes[1],
            bits: codes[1],
        },
    ];
    for (number, range) in numbers.into_iter().zip(ranges) {
        out.put(number - range.base, range.bits.into());
    }
}
