//! Finite state entropy: a code in which a symbol takes a part of a bit, by how
//! often it comes.
//!
//! Each symbol has as many of the states of a table as its share is. Whoever
//! writes goes through the symbols from the last to the first, and whoever reads
//! from the first to the last.

use crate::{
    bits::{Backward, Forward, Full, Writer},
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

/// Writes what [`read_shares`] reads, of `shares` that come to `1 << log`.
pub fn write_shares(shares: &[i16], log: u32, out: &mut [u8]) -> Result<usize, Full> {
    let mut out = Writer::new(out);
    out.put(log - LEAST_LOG, 4);
    let mut left = 1i32 << log;
    let mut symbols = shares.iter();
    while left > 0 {
        let share = i32::from(*symbols.next().ok_or(Full)?);
        let (len, half, spare) = width(left);
        let value = share + 1;
        match value {
            _ if value < spare => out.put(value as u32, len - 1),
            _ if value >= half => out.put((value + spare) as u32, len),
            _ => out.put(value as u32, len),
        }
        left -= share.abs();
        if share == 0 {
            let mut zeroes = symbols.clone().take_while(|share| **share == 0).count();
            if zeroes > 0 {
                symbols.nth(zeroes - 1);
            }
            while zeroes >= 3 {
                out.put(3, 2);
                out.flush()?;
                zeroes -= 3;
            }
            out.put(zeroes as u32, 2);
        }
        out.flush()?;
    }
    out.finish()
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

/// What a symbol does to a state of whoever writes.
#[derive(Clone, Copy, Default)]
struct Turn {
    /// The bits that go out, in the upper half, less the first state that gives
    /// one more.
    bits: u32,
    /// Where its states begin in the table, less the least that is left of one.
    first: i16,
}

/// The table by which states are written.
#[derive(Clone, Copy)]
pub struct Table {
    log: u32,
    turns: [Turn; MOST],
    states: [u16; MOST_STATES],
}

impl Table {
    pub const NEW: Self = Self {
        log: 0,
        turns: [Turn { bits: 0, first: 0 }; MOST],
        states: [0; MOST_STATES],
    };

    /// Has it be that of `1 << log` states. Every symbol that is written has one.
    pub const fn set(&mut self, shares: &[i16], log: u32) {
        let size = 1u32 << log;
        let mut spread_out = [0; MOST_STATES];
        spread(shares, log, &mut spread_out);
        let mut places = [0u16; MOST];
        let mut place = 0u16;
        let mut symbol = 0;
        while symbol < shares.len() {
            let count = shares[symbol].unsigned_abs();
            places[symbol] = place;
            self.turns[symbol] = match count {
                0 => Turn { bits: 0, first: 0 },
                _ => {
                    let most = if count == 1 {
                        log
                    } else {
                        log - (count - 1).ilog2()
                    };
                    Turn {
                        bits: (most << 16).wrapping_sub((count as u32) << most),
                        first: place as i16 - count as i16,
                    }
                }
            };
            place += count;
            symbol += 1;
        }
        let mut state = 0;
        while state < size {
            let symbol = spread_out[state as usize] as usize;
            self.states[places[symbol] as usize] = (size + state) as u16;
            places[symbol] += 1;
            state += 1;
        }
        self.log = log;
    }

    /// The state that is read last, with `symbol`.
    #[inline(always)]
    pub fn last(&self, symbol: u8) -> u16 {
        let turn = self.turns[symbol as usize];
        let bits = (turn.bits.wrapping_add(1 << 15)) >> 16;
        let value = (bits << 16).wrapping_sub(turn.bits);
        self.at(turn, value >> bits)
    }

    #[inline(always)]
    fn at(&self, turn: Turn, left: u32) -> u16 {
        self.states[(left as i32 + i32::from(turn.first)) as usize % MOST_STATES]
    }

    /// The state before `state`, with `symbol`.
    #[inline(always)]
    pub fn before(&self, state: u16, symbol: u8, out: &mut Writer) -> u16 {
        let turn = self.turns[symbol as usize];
        let state = u32::from(state);
        let bits = state.wrapping_add(turn.bits) >> 16;
        out.put(state & ((1 << bits) - 1), bits);
        self.at(turn, state >> bits)
    }

    /// Writes the state that is read first.
    #[inline(always)]
    pub fn finish(&self, state: u16, out: &mut Writer) {
        out.put(u32::from(state) & ((1 << self.log) - 1), self.log);
    }
}

/// The logarithm of so many states as `total` symbols of so many kinds are worth.
pub fn log_for(total: u32, kinds: u32, most_log: u32) -> u32 {
    let by_total = (total.max(2) - 1).ilog2().saturating_sub(2);
    let by_kinds = kinds.ilog2() + 2;
    by_total.max(by_kinds).clamp(LEAST_LOG, most_log)
}

/// Shares out `1 << log` states by how often each symbol comes, of which there
/// are two at the least and fewer than states. They come `total` times.
pub fn share_out(counts: &[u16], total: u32, log: u32, shares: &mut [i16]) {
    let size = 1u32 << log;
    let mut left = size as i32;
    for (share, count) in shares.iter_mut().zip(counts) {
        let exact = u32::from(*count) * size;
        *share = match exact / total {
            _ if *count == 0 => 0,
            0 => -1,
            whole => (whole + u32::from(exact % total * 2 > total)) as i16,
        };
        left -= i32::from(share.abs());
    }
    // One more or less costs least where there are many.
    while left != 0 {
        let most = shares.iter_mut().max_by_key(|share| **share);
        let Some(most) = most else { return };
        let step = if left > 0 {
            left
        } else {
            (left).max(-i32::from(*most / 4).max(1))
        };
        *most += step as i16;
        left -= step;
    }
}
