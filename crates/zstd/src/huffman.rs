//! Codes for literals, of which the common ones are short.
//!
//! What a block says of them is a weight for each byte: 0 for one that never
//! comes, and one more for each bit that its code is shorter than the longest.

use crate::{
    bits::Backward,
    codes::{Range, MOST},
    fse::{self, Cell, State, MOST_STATES},
    Broken,
};

/// The most bits of a code.
pub const MOST_BITS: u32 = 11;

/// The bytes by the next bits, each with the length of its code in the lower
/// half. One of fewer bits is there several times.
pub type Bytes = [u16; 1 << MOST_BITS];

/// The logarithm of the most states of the table for weights.
const WEIGHTS_LOG: u32 = 6;
const WEIGHTS: [Range; MOST_BITS as usize + 1] = {
    let mut all = [Range { base: 0, bits: 0 }; MOST_BITS as usize + 1];
    let mut weight = 0;
    while weight < all.len() {
        all[weight].base = weight as u32;
        weight += 1;
    }
    all
};
/// Up to here the first byte says how long the weights are, and from here on how
/// many there are, of four bits each.
const PLAIN: u8 = 128;

/// Reads the codes at the start of `input` into `bytes`. Returns the bits of the
/// longest, and what follows.
pub fn read<'a>(
    input: &'a [u8],
    cells: &mut [Cell; MOST_STATES],
    bytes: &mut Bytes,
) -> Result<(u32, &'a [u8]), Broken> {
    let mut weights = [0; 256];
    let (&first, input) = input.split_first().ok_or(Broken)?;
    let len = match first {
        ..PLAIN => first.into(),
        _ => usize::from(first - PLAIN + 1).div_ceil(2),
    };
    let (own, input) = input.split_at_checked(len).ok_or(Broken)?;
    let count = match first {
        ..PLAIN => read_weights(own, cells, &mut weights)?,
        _ => {
            for (two, byte) in weights.chunks_mut(2).zip(own) {
                two.copy_from_slice(&[byte >> 4, byte & 15]);
            }
            usize::from(first - PLAIN + 1)
        }
    };
    let bits = add_last(&mut weights, count)?;
    fill(&weights[..=count], bits, bytes);
    Ok((bits, input))
}

/// Reads weights that two states take turns to say, and returns how many.
fn read_weights(
    input: &[u8],
    cells: &mut [Cell; MOST_STATES],
    weights: &mut [u8; 256],
) -> Result<usize, Broken> {
    let mut shares = [0; MOST];
    let (log, len) = fse::read_shares(input, WEIGHTS.len(), WEIGHTS_LOG, &mut shares)?;
    fse::cells(&shares[..WEIGHTS.len()], log, &WEIGHTS, cells);
    let mut input = Backward::new(&input[len..])?;
    let mut states = [(); 2].map(|()| State::first(&mut input, log));
    if input.left() < 0 {
        return Err(Broken);
    }
    // The last one takes no byte, as the others say what it is.
    for at in 0..255 {
        input.fill();
        let cell = states[at % 2].cell(cells);
        weights[at] = cell.base as u8;
        states[at % 2].go_on(cell, &mut input);
        if input.left() < 0 {
            // The other state has one more, which nothing follows.
            let last = weights[..255].get_mut(at + 1).ok_or(Broken)?;
            *last = states[(at + 1) % 2].cell(cells).base as u8;
            return Ok(at + 2);
        }
    }
    Err(Broken)
}

/// Adds the weight of the last byte to `count` others: what is missing for a
/// whole code. Returns the bits of the longest one.
fn add_last(weights: &mut [u8; 256], count: usize) -> Result<u32, Broken> {
    let size = |weight: &u8| 1u32 << weight >> 1;
    let given = weights.get(..count).ok_or(Broken)?;
    if given.iter().any(|weight| u32::from(*weight) > MOST_BITS) {
        return Err(Broken);
    }
    let sum: u32 = given.iter().map(size).sum();
    let bits = sum.checked_ilog2().ok_or(Broken)? + 1;
    let left = (1 << bits) - sum;
    if bits > MOST_BITS || !left.is_power_of_two() {
        return Err(Broken);
    }
    *weights.get_mut(count).ok_or(Broken)? = left.ilog2() as u8 + 1;
    // Two codes have all bits, or there would be shorter ones.
    let longest = weights[..=count].iter().filter(|weight| **weight == 1);
    (longest.count() >= 2).then_some(bits).ok_or(Broken)
}

/// Where the codes of each weight begin among all numbers of the most bits.
fn starts(weights: &[u8]) -> [u16; MOST_BITS as usize + 2] {
    let mut starts = [0; MOST_BITS as usize + 2];
    for weight in weights.iter().filter(|weight| **weight > 0) {
        starts[usize::from(*weight) + 1] += 1 << (weight - 1);
    }
    for weight in 1..starts.len() {
        starts[weight] += starts[weight - 1];
    }
    starts
}

fn fill(weights: &[u8], bits: u32, bytes: &mut Bytes) {
    let mut starts = starts(weights);
    for (byte, weight) in weights
        .iter()
        .enumerate()
        .filter(|(_, weight)| **weight > 0)
    {
        let start = &mut starts[usize::from(*weight)];
        let len = 1 << (weight - 1);
        let entry = (byte as u16) << 8 | (bits as u16 + 1 - u16::from(*weight));
        bytes[usize::from(*start)..][..len].fill(entry);
        *start += len as u16;
    }
}

/// How many codes there are at the least between two looks at the stream.
const STEP: usize = 5;

/// Reads as many bytes as `out` has room for, from a stream that has no more.
pub fn read_stream(input: &[u8], bits: u32, bytes: &Bytes, out: &mut [u8]) -> Result<(), Broken> {
    read_rest(Backward::new(input)?, bits, bytes, out)
}

/// Reads four streams at once, whose parts of `out` are as long as each other but
/// for the last, which is not longer.
pub fn read_streams(
    input: [&[u8]; 4],
    bits: u32,
    bytes: &Bytes,
    out: [&mut [u8]; 4],
) -> Result<(), Broken> {
    let [a, b, c, d] = input;
    let mut a = Backward::new(a)?;
    let mut b = Backward::new(b)?;
    let mut c = Backward::new(c)?;
    let mut d = Backward::new(d)?;
    let both = out[3].len() / STEP * STEP;
    let [(a_out, a_rest), (b_out, b_rest), (c_out, c_rest), (d_out, d_rest)] =
        out.map(|out| out.split_at_mut(both));
    let parts = a_out.as_chunks_mut::<STEP>().0.iter_mut();
    let parts = parts.zip(b_out.as_chunks_mut::<STEP>().0);
    let parts = parts.zip(c_out.as_chunks_mut::<STEP>().0);
    for (((a_out, b_out), c_out), d_out) in parts.zip(d_out.as_chunks_mut::<STEP>().0) {
        a.fill();
        b.fill();
        c.fill();
        d.fill();
        for at in 0..STEP {
            a_out[at] = read_byte(&mut a, bits, bytes);
            b_out[at] = read_byte(&mut b, bits, bytes);
            c_out[at] = read_byte(&mut c, bits, bytes);
            d_out[at] = read_byte(&mut d, bits, bytes);
        }
    }
    read_rest(a, bits, bytes, a_rest)?;
    read_rest(b, bits, bytes, b_rest)?;
    read_rest(c, bits, bytes, c_rest)?;
    read_rest(d, bits, bytes, d_rest)
}

fn read_rest(mut input: Backward, bits: u32, bytes: &Bytes, out: &mut [u8]) -> Result<(), Broken> {
    for part in out.chunks_mut(STEP) {
        input.fill();
        part.iter_mut()
            .for_each(|out| *out = read_byte(&mut input, bits, bytes));
    }
    (input.left() == 0).then_some(()).ok_or(Broken)
}

#[inline(always)]
fn read_byte(input: &mut Backward, bits: u32, bytes: &Bytes) -> u8 {
    let entry = bytes[input.peek(bits) as usize % bytes.len()];
    input.skip(u32::from(entry & 0xff));
    (entry >> 8) as u8
}
