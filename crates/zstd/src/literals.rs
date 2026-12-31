//! The literals of a block: the bytes that no match has.

use crate::{
    bits::Full,
    fse::{Cell, Table, MOST_STATES},
    huffman::{self, Bytes, Codes},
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

/// Fewer than these are written as they are.
const FEW: usize = 24;
/// From here on, codes come in four streams, which are read at once.
const MANY: usize = 256;

/// Writes `literals` in the shortest way.
pub fn write(
    literals: &[u8],
    counts: &mut Counts,
    codes: &mut Codes,
    table: &mut Table,
    out: &mut [u8],
) -> Result<usize, Full> {
    if literals.len() < FEW {
        return write_plain(RAW, literals.len(), literals, out);
    }
    let counts = count(literals, counts);
    if usize::from(counts[usize::from(literals[0])]) == literals.len() {
        return write_plain(ONE, literals.len(), &literals[..1], out);
    }
    let (_, bits) = codes.set(counts, literals.len() as u32);
    if out.len() < literals.len().min(bits as usize / 8) {
        return Err(Full);
    }
    // What the codes themselves and the other heads take, at the least.
    if bits as usize / 8 + 8 < literals.len() {
        match write_coded(literals, codes, table, out) {
            Ok(len) if len < literals.len() => return Ok(len),
            _ => {}
        }
    }
    write_plain(RAW, literals.len(), literals, out)
}

/// Room to count how often each byte comes, in four parts.
pub type Counts = [[u16; 256]; 4];

/// How often each byte comes.
fn count<'a>(bytes: &[u8], counts: &'a mut Counts) -> &'a [u16; 256] {
    // Bytes that follow each other are often the same, and to add to a number that
    // was just written takes long.
    *counts = [[0; 256]; 4];
    let (fours, rest) = bytes.as_chunks::<4>();
    for four in fours {
        for (counts, byte) in counts.iter_mut().zip(four) {
            counts[usize::from(*byte)] += 1;
        }
    }
    let [all, others @ ..] = counts;
    rest.iter().for_each(|byte| all[usize::from(*byte)] += 1);
    for counts in others {
        all.iter_mut()
            .zip(counts)
            .for_each(|(all, own)| *all += *own);
    }
    all
}

fn write_plain(kind: u8, count: usize, bytes: &[u8], out: &mut [u8]) -> Result<usize, Full> {
    let head = |form: u8, at: u32| u32::from(kind | form << 2) | (count as u32) << at;
    let (head, len) = match count {
        0..32 => (head(0, 3), 1),
        32..4096 => (head(1, 4), 2),
        _ => (head(3, 4), 3),
    };
    let (own, out) = out.split_at_mut_checked(len).ok_or(Full)?;
    own.copy_from_slice(&head.to_le_bytes()[..len]);
    let out = out.get_mut(..bytes.len()).ok_or(Full)?;
    out.copy_from_slice(bytes);
    Ok(len + bytes.len())
}

fn write_coded(
    literals: &[u8],
    codes: &Codes,
    table: &mut Table,
    out: &mut [u8],
) -> Result<usize, Full> {
    let count = literals.len();
    let (form, head, bits) = match count {
        0..MANY => (0, 3, 10),
        MANY..1024 => (1, 3, 10),
        _ => (2, 4, 14),
    };
    let (head, out) = out.split_at_mut_checked(head).ok_or(Full)?;
    let mut len = codes.write(table, out)?;
    if form == 0 {
        len += codes.write_stream(literals, &mut out[len..])?;
    } else {
        let lens = len;
        len += 6;
        for (at, part) in literals.chunks(count.div_ceil(4)).enumerate() {
            let own = codes.write_stream(part, out.get_mut(len..).ok_or(Full)?)?;
            len += own;
            if at < 3 {
                out[lens + 2 * at..][..2].copy_from_slice(&(own as u16).to_le_bytes());
            }
        }
    }
    if len >> bits > 0 {
        return Err(Full);
    }
    let all = u64::from(CODED | form << 2) | (count as u64) << 4 | (len as u64) << (4 + bits);
    head.copy_from_slice(&all.to_le_bytes()[..head.len()]);
    Ok(head.len() + len)
}
