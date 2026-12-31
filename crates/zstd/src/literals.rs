//! The literals of a block: the bytes that no match has.

use crate::{
    fse::{Cell, MOST_STATES},
    huffman::{self, Bytes},
    Broken, PAGE,
};

/// What a copy may write behind the last literal, as it is of a fixed length.
pub const SLACK: usize = 16;

/// Room for the literals of a page.
pub type Room = [u8; PAGE + SLACK];

const RAW: u8 = 0;
const ONE: u8 = 1;
const CODED: u8 = 2;

/// Reads the literals at the start of `input` into `room`. Returns how many there
/// are, and what follows.
pub fn read<'a>(
    input: &'a [u8],
    cells: &mut [Cell; MOST_STATES],
    bytes: &mut Bytes,
    room: &mut Room,
) -> Result<(usize, &'a [u8]), Broken> {
    let mut head = [0; 5];
    for (own, byte) in head.iter_mut().zip(input) {
        *own = *byte;
    }
    let form = head[0] >> 2 & 3;
    let head = head
        .iter()
        .rev()
        .fold(0, |all, byte| all << 8 | u64::from(*byte));
    let kind = head as u8 & 3;
    if kind < CODED {
        let (len, bits) = match form {
            1 => (2, 12),
            3 => (3, 20),
            // The second bit is one of the number.
            _ => (1, 5),
        };
        let count = (head >> (8 * len - bits)) as usize & ((1 << bits) - 1);
        let (_, input) = input.split_at_checked(len).ok_or(Broken)?;
        let out = room[..PAGE].get_mut(..count).ok_or(Broken)?;
        let (own, input) = input
            .split_at_checked(if kind == ONE { 1 } else { count })
            .ok_or(Broken)?;
        match kind {
            RAW => out.copy_from_slice(own),
            _ => out.fill(own[0]),
        }
        return Ok((count, input));
    }
    // Codes of the block before are none that there are.
    if kind != CODED {
        return Err(Broken);
    }
    let (len, bits) = [(3, 10), (3, 10), (4, 14), (5, 18)][usize::from(form)];
    let number = |at: u32| (head >> at) as usize & ((1 << bits) - 1);
    let (count, size) = (number(4), number(4 + bits));
    let (_, input) = input.split_at_checked(len).ok_or(Broken)?;
    let (own, input) = input.split_at_checked(size).ok_or(Broken)?;
    let out = room[..PAGE].get_mut(..count).ok_or(Broken)?;
    let (longest, own) = huffman::read(own, cells, bytes)?;
    match form {
        0 => huffman::read_stream(own, longest, bytes, out)?,
        _ => read_four(own, longest, bytes, out)?,
    }
    Ok((count, input))
}

fn read_four(input: &[u8], longest: u32, bytes: &Bytes, out: &mut [u8]) -> Result<(), Broken> {
    let (lens, mut input) = input.split_first_chunk::<6>().ok_or(Broken)?;
    let mut parts = [&[][..]; 4];
    for (part, len) in parts.iter_mut().zip(lens.as_chunks::<2>().0) {
        let len = u16::from_le_bytes(*len).into();
        (*part, input) = input.split_at_checked(len).ok_or(Broken)?;
    }
    parts[3] = input;
    let each = out.len().div_ceil(4);
    if out.len() < 6 {
        return Err(Broken);
    }
    let (a, rest) = out.split_at_mut(each);
    let (b, rest) = rest.split_at_mut(each);
    let (c, d) = rest.split_at_mut(each);
    huffman::read_streams(parts, longest, bytes, [a, b, c, d])
}
