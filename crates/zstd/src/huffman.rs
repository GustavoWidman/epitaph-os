//! Codes for literals, of which the common ones are short.
//!
//! What a block says of them is a weight for each byte: 0 for one that never
//! comes, and one more for each bit that its code is shorter than the longest.

use crate::{
    bits::{Backward, Full, Writer},
    codes::{Range, MOST},
    fse::{self, Cell, State, Table, MOST_STATES},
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

#[derive(Clone, Copy)]
struct Code {
    bits: u16,
    len: u8,
}

/// The codes of a page, and what it takes to find them.
#[derive(Clone, Copy)]
pub struct Codes {
    codes: [Code; 256],
    weights: [u8; 256],
    /// The bytes that come, the rare ones first: how often in the upper half.
    order: [u32; 256],
}

impl Codes {
    pub const NEW: Self = Self {
        codes: [Code { bits: 0, len: 0 }; 256],
        weights: [0; 256],
        order: [0; 256],
    };

    /// Finds the best codes for bytes that come so often, `total` times in all
    /// and two different ones at the least. Returns how many bits the longest
    /// has, and how many all come to.
    pub fn set(&mut self, counts: &[u16; 256], total: u32) -> (u32, u32) {
        let order = sort(counts, &mut self.order);
        let kinds = order.len();
        let most = (total - 1).ilog2().saturating_sub(1);
        let most = most.clamp((kinds as u32 - 1).ilog2() + 1, MOST_BITS);
        let mut lens = [0; 256];
        let lens = &mut lens[..kinds];
        let bits = set_lens(order, most, lens);
        self.weights = [0; 256];
        let mut all = 0;
        for (entry, len) in order.iter().zip(&*lens) {
            self.weights[*entry as usize % 256] = (bits + 1 - u32::from(*len)) as u8;
            all += (entry >> 16) * u32::from(*len);
        }
        self.set_codes(bits);
        (bits, all)
    }

    fn set_codes(&mut self, bits: u32) {
        let mut starts = starts(&self.weights);
        for (code, weight) in self.codes.iter_mut().zip(&self.weights) {
            if *weight == 0 {
                continue;
            }
            let start = &mut starts[usize::from(*weight)];
            *code = Code {
                bits: *start >> (weight - 1),
                len: bits as u8 + 1 - weight,
            };
            *start += 1 << (weight - 1);
        }
    }

    /// Writes what [`read`] reads. Fails as well if there is no form for it, as
    /// for many bytes that all come as often.
    pub fn write(&self, table: &mut Table, out: &mut [u8]) -> Result<usize, Full> {
        let count = self.weights.iter().rposition(|weight| *weight > 0);
        // The last one follows from the others.
        let weights = &self.weights[..count.ok_or(Full)?];
        let plain = weights.len().div_ceil(2);
        let (first, rest) = out.split_first_mut().ok_or(Full)?;
        let len = write_weights(weights, table, rest).unwrap_or(usize::MAX);
        if len < plain.min(PLAIN.into()) {
            *first = len as u8;
            return Ok(len + 1);
        }
        if weights.len() > usize::from(PLAIN) {
            return Err(Full);
        }
        *first = PLAIN - 1 + weights.len() as u8;
        let rest = rest.get_mut(..plain).ok_or(Full)?;
        for (byte, two) in rest.iter_mut().zip(weights.chunks(2)) {
            *byte = two[0] << 4 | two.get(1).unwrap_or(&0);
        }
        Ok(plain + 1)
    }

    /// Writes a stream of `bytes`, which all have a code.
    pub fn write_stream(&self, bytes: &[u8], out: &mut [u8]) -> Result<usize, Full> {
        let mut out = Writer::new(out);
        for part in bytes.rchunks(STEP) {
            for byte in part.iter().rev() {
                let Code { bits, len } = self.codes[usize::from(*byte)];
                out.put(bits.into(), len.into());
            }
            out.flush()?;
        }
        out.finish_backward()
    }
}

/// Groups of bytes that come about as often: one for each number below 64, and
/// then one for each logarithm.
const GROUPS: usize = 64 + 7;

fn group(count: u16) -> usize {
    match count {
        0..64 => count.into(),
        _ => 58 + count.ilog2() as usize,
    }
}

/// Puts the bytes that come into `order`, the rare ones first.
fn sort<'a>(counts: &[u16; 256], order: &'a mut [u32; 256]) -> &'a [u32] {
    let mut places = [0u16; GROUPS + 1];
    for count in counts.iter().filter(|count| **count > 0) {
        places[group(*count) + 1] += 1;
    }
    for group in 1..places.len() {
        places[group] += places[group - 1];
    }
    for (byte, count) in counts.iter().enumerate().filter(|(_, count)| **count > 0) {
        let place = &mut places[group(*count)];
        order[usize::from(*place)] = u32::from(*count) << 16 | byte as u32;
        *place += 1;
    }
    let order = &mut order[..usize::from(places[GROUPS])];
    // Only within a group are there any that change places, and there are few in
    // each that has several numbers.
    for end in 1..order.len() {
        let entry = order[end];
        let mut at = end;
        while at > 0 && order[at - 1] > entry {
            order[at] = order[at - 1];
            at -= 1;
        }
        order[at] = entry;
    }
    order
}

/// Writes `weights` with two states that take turns.
fn write_weights(weights: &[u8], table: &mut Table, out: &mut [u8]) -> Result<usize, Full> {
    let mut counts = [0; WEIGHTS.len()];
    for weight in weights {
        counts[usize::from(*weight)] += 1;
    }
    let kinds = counts.iter().filter(|count| **count > 0).count();
    // A state for each of two weights, and one that follows.
    if kinds < 2 || weights.len() < 3 {
        return Err(Full);
    }
    let total = weights.len() as u32;
    let log = fse::log_for(total, kinds as u32, WEIGHTS_LOG);
    let mut shares = [0; WEIGHTS.len()];
    fse::share_out(&counts, total, log, &mut shares);
    let len = fse::write_shares(&shares, log, out)?;
    table.set(&shares, log);
    let mut out = Writer::new(&mut out[len..]);
    let (rest, last) = weights.split_at(weights.len() - 2);
    let mut states = [0; 2];
    for (at, weight) in last.iter().enumerate() {
        states[(rest.len() + at) % 2] = table.last(*weight);
    }
    for (at, weight) in rest.iter().enumerate().rev() {
        states[at % 2] = table.before(states[at % 2], *weight, &mut out);
        out.flush()?;
    }
    table.finish(states[1], &mut out);
    table.finish(states[0], &mut out);
    Ok(len + out.finish_backward()?)
}

/// Finds how long each code is, of bytes in `order`, and no longer than `most`.
/// Returns the longest.
fn set_lens(order: &[u32], most: u32, lens: &mut [u8]) -> u32 {
    let count = order.len();
    // Each place has a sum first, then the place of what it is a part of, and at
    // last how many it is a part of. This needs no other memory.
    let mut tree = [0u16; 256];
    let tree = &mut tree[..count];
    let mut leaves = order.iter().map(|entry| (entry >> 16) as u16).peekable();
    let mut root = 0;
    for next in 0..count - 1 {
        let mut sum = 0;
        for _ in 0..2 {
            let is_leaf = match leaves.peek() {
                Some(leaf) => root == next || *leaf <= tree[root],
                None => false,
            };
            if is_leaf {
                sum += leaves.next().unwrap_or(0);
            } else {
                sum += tree[root];
                tree[root] = next as u16;
                root += 1;
            }
        }
        tree[next] = sum;
    }
    // How many are `depth` deep, of all and of those that have two below.
    let mut open = 1;
    let mut depth = 0;
    let mut at = count - 1;
    let mut leaf = count;
    tree[count - 2] = 0;
    for next in (0..count - 2).rev() {
        tree[next] = tree[usize::from(tree[next])] + 1;
    }
    while open > 0 {
        let mut inner = 0;
        while at > 0 && tree[at - 1] == depth {
            inner += 1;
            at -= 1;
        }
        for _ in inner..open {
            leaf -= 1;
            lens[leaf] = depth.min(most as u16) as u8;
        }
        open = 2 * inner;
        depth += 1;
    }
    shorten(most, lens);
    lens.iter().copied().max().unwrap_or(0).into()
}

/// Has the lengths be those of a whole code again after some became `most`. The
/// longest come first.
fn shorten(most: u32, lens: &mut [u8]) {
    let part = |len: u8| 1i32 << (most - u32::from(len));
    let mut over = lens.iter().map(|len| part(*len)).sum::<i32>() - (1 << most);
    while over > 0 {
        // The one that is rarest of those that can be longer.
        let Some(at) = lens.iter().position(|len| u32::from(*len) < most) else {
            return;
        };
        lens[at] += 1;
        over -= part(lens[at]);
    }
    for len in lens.iter_mut().rev() {
        while over < 0 && *len > 1 && part(*len) <= -over {
            over += part(*len);
            *len -= 1;
        }
    }
}
