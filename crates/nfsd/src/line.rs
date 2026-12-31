//! The lines that go between the kernel and `rpc.mountd`: words with a space
//! between them. A byte that would end a word is written as `\` and its three
//! octal digits, and bytes that are no text as `\x` and two digits each.

use alloc::vec::Vec;
use core::fmt::{self, Write};

use crate::{table::copied, Outcome, Status};

/// The longest line that is taken.
pub const MOST: usize = 32 << 10;
/// The longest word.
const MOST_WORD: usize = 4095;

/// Reads the words of a line one after the other.
#[derive(Clone, Copy, Debug)]
pub struct Words<'a> {
    left: &'a [u8],
}

impl<'a> Words<'a> {
    /// `None` if the line has no end.
    pub fn new(line: &'a [u8]) -> Option<Words<'a>> {
        let line = line.strip_suffix(b"\n")?;
        // One line at a time.
        let is_one = !line.iter().any(|&byte| byte == b'\n' || byte == 0);
        (is_one && line.len() < MOST).then_some(Words { left: line })
    }

    /// The next one as it is written. `None` at the end.
    fn raw(&mut self) -> Option<&'a [u8]> {
        let start = self.left.iter().position(|&byte| byte != b' ')?;
        let (_, line) = self.left.split_at_checked(start)?;
        let end = line.iter().position(|&byte| byte == b' ');
        let (word, left) = line.split_at_checked(end.unwrap_or(line.len()))?;
        self.left = left;
        Some(word)
    }

    /// The next one. `None` at the end, and for one without any bytes.
    pub fn word(&mut self) -> Outcome<Option<Vec<u8>>> {
        let Some(raw) = self.raw() else {
            return Ok(None);
        };
        let word = match raw.strip_prefix(b"\\x") {
            Some(digits) => read_hex(digits)?,
            None => read_text(raw)?,
        };
        match word.len() {
            0 => Ok(None),
            len if len > MOST_WORD => Err(Status::INVAL),
            _ => Ok(Some(word)),
        }
    }

    /// The next one, which has to be there.
    pub fn needed(&mut self) -> Outcome<Vec<u8>> {
        self.word()?.ok_or(Status::INVAL)
    }

    /// The next one as a number. `None` at the end.
    pub fn number(&mut self) -> Outcome<Option<i64>> {
        match self.raw() {
            None => Ok(None),
            Some(raw) => read_number(raw).map(Some).ok_or(Status::INVAL),
        }
    }

    /// The next one as a number that is not negative, which has to be there.
    pub fn count(&mut self) -> Outcome<u32> {
        let number = self.number()?.ok_or(Status::INVAL)?;
        u32::try_from(number).map_err(|_| Status::INVAL)
    }

    /// The next one as the number of a user or a group. They are written as if
    /// they had a sign, and -1 is nobody.
    pub fn owner(&mut self) -> Outcome<Option<u32>> {
        let number = self.number()?.ok_or(Status::INVAL)?;
        match i32::try_from(number) {
            Ok(-1) => Ok(None),
            Ok(signed) => Ok(Some(signed.cast_unsigned())),
            Err(_) => match u32::try_from(number) {
                Ok(u32::MAX) => Ok(None),
                Ok(number) => Ok(Some(number)),
                Err(_) => Err(Status::INVAL),
            },
        }
    }
}

fn digit(byte: u8, radix: u32) -> Option<u8> {
    let digit = char::from(byte).to_digit(radix)?;
    u8::try_from(digit).ok()
}

fn read_hex(digits: &[u8]) -> Outcome<Vec<u8>> {
    let (pairs, rest) = digits.as_chunks::<2>();
    if !rest.is_empty() {
        return Err(Status::INVAL);
    }
    let mut out = Vec::new();
    out.try_reserve_exact(pairs.len())
        .map_err(|_| Status::DELAY)?;
    for &[high, low] in pairs {
        let byte = digit(high, 16).zip(digit(low, 16));
        let (high, low) = byte.ok_or(Status::INVAL)?;
        out.push(high << 4 | low);
    }
    Ok(out)
}

fn read_text(raw: &[u8]) -> Outcome<Vec<u8>> {
    let mut out = copied(raw)?;
    out.clear();
    let mut left = raw;
    while let Some((&byte, rest)) = left.split_first() {
        let escaped = match byte {
            b'\\' => rest.split_first_chunk::<3>().and_then(octal),
            _ => None,
        };
        let (byte, rest) = escaped.unwrap_or((byte, rest));
        out.push(byte);
        left = rest;
    }
    Ok(out)
}

/// The byte that three digits stand for, and what follows them.
fn octal<'a>((digits, rest): (&[u8; 3], &'a [u8])) -> Option<(u8, &'a [u8])> {
    let [high, middle, low] = digits.map(|byte| digit(byte, 8));
    let high = high.filter(|&high| high <= 3)?;
    Some((high << 6 | middle? << 3 | low?, rest))
}

/// A number as `strtol` reads it: `0x` and `0` in front say how it is written.
fn read_number(raw: &[u8]) -> Option<i64> {
    let text = core::str::from_utf8(raw).ok()?;
    let (is_negative, digits) = match text.strip_prefix('-') {
        Some(digits) => (true, digits),
        None => (false, text.strip_prefix('+').unwrap_or(text)),
    };
    let hex = digits.strip_prefix("0x").or(digits.strip_prefix("0X"));
    let (digits, radix) = match (hex, digits.strip_prefix('0')) {
        (Some(hex), _) => (hex, 16),
        (None, Some(octal)) if !octal.is_empty() => (octal, 8),
        _ => (digits, 10),
    };
    // A second sign would be taken otherwise.
    if !digits.starts_with(|digit: char| digit.is_ascii_hexdigit()) {
        return None;
    }
    let value = i64::from_str_radix(digits, radix).ok()?;
    match is_negative {
        true => value.checked_neg(),
        false => Some(value),
    }
}

/// Writes words with a space behind each.
#[derive(Debug, Default)]
pub struct Line {
    bytes: Vec<u8>,
    has_failed: bool,
}

impl Line {
    pub fn new() -> Line {
        Line::default()
    }

    fn push(&mut self, bytes: &[u8]) {
        match self.bytes.try_reserve(bytes.len()) {
            Ok(()) => self.bytes.extend_from_slice(bytes),
            Err(_) => self.has_failed = true,
        }
    }

    pub fn word(&mut self, word: &[u8]) {
        for &byte in word {
            match byte {
                b'\\' | b' ' | b'\n' | b'\t' => self.format(format_args!("\\{byte:03o}")),
                _ => self.push(&[byte]),
            }
        }
        self.push(b" ");
    }

    pub fn hex(&mut self, bytes: &[u8]) {
        self.push(b"\\x");
        bytes
            .iter()
            .for_each(|byte| self.format(format_args!("{byte:02x}")));
        self.push(b" ");
    }

    /// A word that has nothing in it that would have to be written otherwise.
    pub fn plain(&mut self, word: impl fmt::Display) {
        self.format(format_args!("{word} "));
    }

    fn format(&mut self, arguments: fmt::Arguments<'_>) {
        // Only a `Display` that fails by itself is an error here.
        self.has_failed |= self.write_fmt(arguments).is_err();
    }

    /// The line with its end.
    pub fn finish(mut self) -> Outcome<Vec<u8>> {
        if self.bytes.last() == Some(&b' ') {
            self.bytes.pop();
        }
        self.push(b"\n");
        match self.has_failed {
            true => Err(Status::DELAY),
            false => Ok(self.bytes),
        }
    }
}

impl Write for Line {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.push(text.as_bytes());
        Ok(())
    }
}
