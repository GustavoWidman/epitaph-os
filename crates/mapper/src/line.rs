//! The words of a target's parameters.

use abi::Errno;

/// The words of a line, one at a time.
pub struct Words<'a>(core::str::SplitAsciiWhitespace<'a>);

impl<'a> Words<'a> {
    pub fn new(line: &'a str) -> Words<'a> {
        Words(line.split_ascii_whitespace())
    }

    /// The next word, or `EINVAL` if there is none.
    pub fn word(&mut self) -> Result<&'a str, Errno> {
        self.0.next().ok_or(Errno::EINVAL)
    }

    /// The next word as a decimal number.
    pub fn number(&mut self) -> Result<u64, Errno> {
        number(self.word()?)
    }

    /// `EINVAL` if a word is left.
    pub fn end(mut self) -> Result<(), Errno> {
        match self.0.next() {
            None => Ok(()),
            Some(_) => Err(Errno::EINVAL),
        }
    }
}

/// Digits alone, which `parse` would let a sign come before.
pub(crate) fn number(word: &str) -> Result<u64, Errno> {
    if !word.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(Errno::EINVAL);
    }
    word.parse().map_err(|_| Errno::EINVAL)
}

/// `linear`: `<device> <first sector>`.
#[derive(Debug, PartialEq, Eq)]
pub struct Linear<'a> {
    pub device: &'a str,
    pub start: u64,
}

impl<'a> Linear<'a> {
    pub fn parse(line: &'a str) -> Result<Linear<'a>, Errno> {
        let mut words = Words::new(line);
        let linear = Linear {
            device: words.word()?,
            start: words.number()?,
        };
        words.end()?;
        Ok(linear)
    }
}
