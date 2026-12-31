//! Finite state entropy: a code in which a symbol takes a part of a bit, by how
//! often it comes.
//!
//! Each symbol has as many of the states of a table as its share is. Whoever
//! writes goes through the symbols from the last to the first, and whoever reads
//! from the first to the last.

use crate::{
    bits::{Backward, Forward},
    codes::{Range, MOST},
    Broken,
};

/// The logarithm of the most states that a table has.
pub const MOST_LOG: u32 = 9;
pub const MOST_STATES: usize = 1 << MOST_LOG;
/// The logarithm of the fewest.
pub const LEAST_LOG: u32 = 5;

/// How many states each symbol has. One that comes less than once is -1, and has
/// one of the last states.
pub type Shares = [i16; MOST];

/// Reads how many states each of the first `symbols` symbols has, and returns the
/// logarithm of all, which is `most_log` at the most, and the bytes it took.
pub fn read_shares(
    bytes: &[u8],
    symbols: usize,
    most_log: u32,
    shares: &mut Shares,
) -> Result<(u32, usize), Broken> {
    let mut input = Forward::new(bytes);
    let log = input.peek(4) + LEAST_LOG;
    input.skip(4);
    if log > most_log {
        return Err(Broken);
    }
    *shares = [0; MOST];
    let mut left = 1 << log;
    let mut symbol = 0;
    while left > 0 {
        let share = read_share(&mut input, left);
        left -= share.abs();
        *shares[..symbols].get_mut(symbol).ok_or(Broken)? = share as i16;
        symbol += 1;
        if share == 0 {
            symbol += read_zeroes(&mut input, symbols)?;
        }
    }
    Ok((log, input.finish()?))
}

/// How many more symbols have no states after one that has none. There are `most`
/// at the most.
fn read_zeroes(input: &mut Forward, most: usize) -> Result<usize, Broken> {
    let mut zeroes = 0;
    while zeroes <= most {
        let more = input.peek(2) as usize;
        input.skip(2);
        zeroes += more;
        if more < 3 {
            return Ok(zeroes);
        }
    }
    Err(Broken)
}

/// A share of `left` states or fewer. It takes a bit less if it is one of the
/// low ones for which there are bits to spare.
fn read_share(input: &mut Forward, left: i32) -> i32 {
    let (len, half, spare) = width(left);
    let bits = input.peek(len) as i32;
    let low = bits & (half - 1);
    let (value, len) = match low < spare {
        true => (low, len - 1),
        false if bits >= half => (bits - spare, len),
        false => (bits, len),
    };
    input.skip(len);
    value - 1
}

/// For a number from -1 to `left`: the bits that it takes, half of the numbers
/// that these have, and how many numbers take a bit less.
fn width(left: i32) -> (u32, i32, i32) {
    let half = 1i32 << (left + 1).ilog2();
    (half.ilog2() + 1, half, 2 * half - 2 - left)
}

/// Which symbol each of `1 << log` states is of.
const fn spread(shares: &[i16], log: u32, states: &mut [u8; MOST_STATES]) {
    let size = 1 << log;
    let mut last = size;
    let mut symbol = 0;
    while symbol < shares.len() {
        if shares[symbol] == -1 {
            last -= 1;
            states[last] = symbol as u8;
        }
        symbol += 1;
    }
    let step = size / 2 + size / 8 + 3;
    let mut at = 0;
    symbol = 0;
    while symbol < shares.len() {
        let mut left = shares[symbol];
        while left > 0 {
            states[at] = symbol as u8;
            at = (at + step) & (size - 1);
            while at >= last {
                at = (at + step) & (size - 1);
            }
            left -= 1;
        }
        symbol += 1;
    }
}

/// What a state says to whoever reads.
#[derive(Clone, Copy, Default)]
pub struct Cell {
    /// The next state, to which `bits` bits of the stream are added.
    next: u16,
    bits: u8,
    /// The symbol, as the numbers that it stands for.
    pub more: u8,
    pub base: u16,
}

/// More than there is in any page.
const TOO_MUCH: u16 = u16::MAX;

/// The table by which `1 << log` states are read, each symbol of which stands
/// for a range.
pub const fn cells(shares: &[i16], log: u32, ranges: &[Range], cells: &mut [Cell; MOST_STATES]) {
    let mut states = [0; MOST_STATES];
    spread(shares, log, &mut states);
    let mut counts = [0; MOST];
    let mut symbol = 0;
    while symbol < shares.len() {
        counts[symbol] = shares[symbol].unsigned_abs();
        symbol += 1;
    }
    let mut state = 0;
    while state < 1 << log {
        let symbol = states[state] as usize;
        let count = counts[symbol];
        counts[symbol] += 1;
        let bits = log - count.ilog2();
        cells[state] = cell(
            ((count as u32) << bits) as u16 - (1 << log),
            bits,
            ranges[symbol],
        );
        state += 1;
    }
}

/// One of `next` and `bits` that stands for a `range`.
const fn cell(next: u16, bits: u32, range: Range) -> Cell {
    let is_much = range.bits > 12;
    Cell {
        next,
        bits: bits as u8,
        more: if is_much { 0 } else { range.bits },
        base: if is_much { TOO_MUCH } else { range.base as u16 },
    }
}

/// The only state of a table with one symbol, which takes no bits.
pub const fn only(range: Range) -> Cell {
    cell(0, 0, range)
}

/// Where a reader is in a table.
#[derive(Clone, Copy)]
pub struct State(u16);

impl State {
    #[inline(always)]
    pub fn first(input: &mut Backward, log: u32) -> Self {
        Self(input.take(log) as u16)
    }

    #[inline(always)]
    pub fn cell(self, cells: &[Cell; MOST_STATES]) -> Cell {
        cells[self.0 as usize % MOST_STATES]
    }

    #[inline(always)]
    pub fn go_on(&mut self, cell: Cell, input: &mut Backward) {
        self.0 = cell.next + input.take(cell.bits.into()) as u16;
    }
}
