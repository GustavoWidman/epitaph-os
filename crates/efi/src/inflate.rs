//! Undoes the compression of RFC 1951, deflate, for the few KiB that Linux
//! leaves in a variable. It reads bit by bit, which is slow and short.

use alloc::vec::Vec;

/// The bits of a code, and how many symbols there may be.
const LONGEST: usize = 15;
const LITERALS: usize = 288;
const DISTANCES: usize = 32;

/// The order in which a block tells the lengths of the codes for lengths.
const ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

/// The text of the raw stream `data`, or `None` if that is damaged or has more
/// than `most` bytes.
pub fn inflate(data: &[u8], most: usize) -> Option<Vec<u8>> {
    let mut input = Bits { data, at: 0 };
    let mut out = Vec::new();
    loop {
        let is_last = input.take(1)? == 1;
        match input.take(2)? {
            0 => stored(&mut input, &mut out, most)?,
            1 => {
                let mut lengths = [8; LITERALS];
                lengths[144..256].fill(9);
                lengths[256..280].fill(7);
                let literals = Codes::new(&lengths)?;
                let distances = Codes::new(&[5; DISTANCES])?;
                block(&mut input, &literals, &distances, &mut out, most)?;
            }
            2 => {
                let (literals, distances) = tables(&mut input)?;
                block(&mut input, &literals, &distances, &mut out, most)?;
            }
            _ => return None,
        }
        if is_last {
            return Some(out);
        }
    }
}

struct Bits<'a> {
    data: &'a [u8],
    /// The next bit.
    at: usize,
}

impl Bits<'_> {
    /// The next `count` bits, the first one lowest.
    fn take(&mut self, count: usize) -> Option<usize> {
        let mut value = 0;
        for place in 0..count {
            let byte = *self.data.get(self.at / 8)?;
            value |= usize::from(byte >> (self.at % 8) & 1) << place;
            self.at += 1;
        }
        Some(value)
    }
}

/// A code of Huffman's: how many symbols have a code of each length, and the
/// symbols in the order of their codes.
struct Codes {
    counts: [u16; LONGEST + 1],
    symbols: [u16; LITERALS],
}

impl Codes {
    /// The code whose symbols have codes of `lengths`, or none with 0. `None`
    /// if there are more of a length than that has room for.
    fn new(lengths: &[u8]) -> Option<Self> {
        let mut counts = [0; LONGEST + 1];
        for &length in lengths {
            counts[usize::from(length)] += 1;
        }
        counts[0] = 0;
        let mut starts = [0; LONGEST + 2];
        let mut left = 1i32;
        for (length, &count) in counts.iter().enumerate().skip(1) {
            left = left * 2 - i32::from(count);
            if left < 0 {
                return None;
            }
            starts[length + 1] = starts[length] + usize::from(count);
        }
        let mut symbols = [0; LITERALS];
        for (symbol, &length) in lengths.iter().enumerate().filter(|(_, &length)| length > 0) {
            let place = &mut starts[usize::from(length)];
            symbols[*place] = symbol as u16;
            *place += 1;
        }
        Some(Self { counts, symbols })
    }

    /// The symbol whose code comes next.
    fn read(&self, input: &mut Bits<'_>) -> Option<usize> {
        let (mut code, mut first, mut index) = (0, 0, 0);
        for &count in &self.counts[1..] {
            let count = usize::from(count);
            code |= input.take(1)?;
            if code < first + count {
                return Some(self.symbols[index + code - first].into());
            }
            index += count;
            first = (first + count) * 2;
            code *= 2;
        }
        None
    }
}

/// A block without compression, from the next whole byte on.
fn stored(input: &mut Bits<'_>, out: &mut Vec<u8>, most: usize) -> Option<()> {
    input.at = input.at.next_multiple_of(8);
    let (len, check) = (input.take(16)?, input.take(16)?);
    if len != !check & 0xffff {
        return None;
    }
    let start = input.at / 8;
    let bytes = input.data.get(start..start + len)?;
    input.at += len * 8;
    append(out, bytes, most)
}

fn append(out: &mut Vec<u8>, bytes: &[u8], most: usize) -> Option<()> {
    if out.len() + bytes.len() > most {
        return None;
    }
    out.try_reserve(bytes.len()).ok()?;
    out.extend_from_slice(bytes);
    Some(())
}

/// The two codes that a block brings along.
fn tables(input: &mut Bits<'_>) -> Option<(Codes, Codes)> {
    let literals = input.take(5)? + 257;
    let distances = input.take(5)? + 1;
    let given = input.take(4)? + 4;
    let mut lengths = [0; ORDER.len()];
    for &place in &ORDER[..given] {
        lengths[place] = input.take(3)? as u8;
    }
    let of_lengths = Codes::new(&lengths)?;
    let mut lengths = [0; LITERALS + DISTANCES];
    let lengths = &mut lengths[..literals + distances];
    let mut at = 0;
    while at < lengths.len() {
        let (length, times) = match of_lengths.read(input)? {
            length @ 0..=15 => (length as u8, 1),
            16 => (*lengths.get(at.checked_sub(1)?)?, input.take(2)? + 3),
            17 => (0, input.take(3)? + 3),
            _ => (0, input.take(7)? + 11),
        };
        lengths.get_mut(at..at + times)?.fill(length);
        at += times;
    }
    let (literals, distances) = lengths.split_at_checked(literals)?;
    // One without a code for the end of the block never ends.
    if literals.len() > LITERALS || literals[256] == 0 {
        return None;
    }
    Some((Codes::new(literals)?, Codes::new(distances)?))
}

fn block(
    input: &mut Bits<'_>,
    literals: &Codes,
    distances: &Codes,
    out: &mut Vec<u8>,
    most: usize,
) -> Option<()> {
    /// The symbol that ends a block. The lengths come after it.
    const END: usize = 256;
    loop {
        let symbol = literals.read(input)?;
        let length = match symbol {
            0..END => {
                append(out, &[symbol as u8], most)?;
                continue;
            }
            END => return Some(()),
            _ => length(symbol - END - 1, input)?,
        };
        let distance = distance(distances.read(input)?, input)?;
        let start = out.len().checked_sub(distance)?;
        // It may go on into what it writes.
        for at in start..start + length {
            append(out, &[out[at]], most)?;
        }
    }
}

/// How much symbol `number` of the lengths repeats: each four take one bit
/// more than those before, but for the first eight and the last.
fn length(number: usize, input: &mut Bits<'_>) -> Option<usize> {
    match number {
        0..8 => Some(number + 3),
        8..28 => {
            let bits = number / 4 - 1;
            Some(((4 + number % 4) << bits) + 3 + input.take(bits)?)
        }
        28 => Some(258),
        _ => None,
    }
}

/// How far back `symbol` begins: each two take one bit more than those before,
/// but for the first four.
fn distance(symbol: usize, input: &mut Bits<'_>) -> Option<usize> {
    match symbol {
        0..4 => Some(symbol + 1),
        4..30 => {
            let bits = symbol / 2 - 1;
            Some(((2 + symbol % 2) << bits) + 1 + input.take(bits)?)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::String;
    use core::fmt::Write;

    use super::*;

    /// What zlib makes of 600 times `a` and 5 times `bc`, with the codes that
    /// every stream may use.
    const FIXED: &[u8] = &[75, 76, 28, 5, 163, 128, 250, 32, 41, 25, 6, 1];
    /// What it makes of [`log`], with codes of its own.
    const DYNAMIC: &[u8] = &[
        109, 208, 193, 10, 194, 48, 12, 128, 225, 187, 79, 81, 240, 30, 146, 166, 105, 90, 16, 159,
        97, 119, 241, 48, 100, 234, 96, 108, 32, 123, 127, 86, 37, 27, 8, 201, 249, 35, 77, 255,
        174, 159, 199, 199, 153, 66, 215, 127, 86, 58, 93, 242, 245, 22, 218, 32, 224, 111, 238,
        97, 26, 231, 33, 96, 88, 158, 97, 125, 15, 97, 90, 94, 135, 161, 102, 180, 82, 53, 67, 158,
        137, 128, 36, 133, 139, 153, 228, 25, 6, 140, 172, 162, 102, 170, 103, 18, 32, 83, 214,
        188, 191, 149, 61, 36, 13, 85, 169, 98, 40, 138, 135, 50, 96, 82, 161, 100, 136, 221, 77,
        10, 40, 146, 152, 247, 179, 221, 155, 10, 96, 102, 150, 104, 40, 187, 159, 171, 128, 74,
        81, 201, 80, 241, 42, 81, 171, 253, 13, 185, 215, 38, 244, 122, 83, 235, 93, 148, 240, 232,
        29, 255, 118, 109,
    ];

    fn log() -> String {
        let mut text = String::from("Panic#1 Part1\n");
        for number in 0..12 {
            let micros = number * 7919;
            let square = number * number;
            let _ = writeln!(text, "<6>[{number:5}.{micros:06}] line {square} of the log");
        }
        text
    }

    #[test]
    fn both_kinds_of_codes_are_read() {
        let mut runs = [b'a'; 610];
        runs[600..].copy_from_slice(b"bcbcbcbcbc");
        assert_eq!(inflate(FIXED, 1 << 10).unwrap(), runs);
        assert_eq!(inflate(DYNAMIC, 1 << 10).unwrap(), log().as_bytes());
    }

    #[test]
    fn a_stream_is_no_longer_than_it_may_be() {
        assert!(inflate(FIXED, 610).is_some());
        assert_eq!(inflate(FIXED, 609), None);
        assert_eq!(inflate(&[1, 2, 0, 0xfd, 0xff, 1, 2], 1), None);
    }

    /// Whatever it reads, it ends, and gives no more than it may.
    #[test]
    fn damage_is_found_or_harmless() {
        for stream in [FIXED, DYNAMIC] {
            for len in 0..stream.len() {
                assert_eq!(inflate(&stream[..len], 1 << 10), None);
            }
            for bit in 0..stream.len() * 8 {
                let mut damaged = stream.to_vec();
                damaged[bit / 8] ^= 1 << (bit % 8);
                let text = inflate(&damaged, 1 << 10);
                assert!(text.is_none_or(|text| text.len() <= 1 << 10));
            }
        }
        // A distance to before the start, a kind of block that there is not,
        // and a length of a stored block that does not match its check.
        assert_eq!(inflate(&[0x4b, 0x04, 0x12, 0], 1 << 10), None);
        assert_eq!(inflate(&[7], 1 << 10), None);
        assert_eq!(inflate(&[1, 2, 0, 0, 0, 1, 2], 1 << 10), None);
    }
}
