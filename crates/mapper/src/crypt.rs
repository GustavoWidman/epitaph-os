//! `crypt`: `<cipher> <key> <first number> <device> <first sector>
//! [<count> <option>...]`.

use alloc::vec;
use core::fmt::{self, Write};

use abi::Errno;
use random::Secret;

use crate::{
    line::{number, Words},
    SECTOR,
};

/// The bytes of the longest key, two of AES-256.
pub const KEY_MAX: usize = 64;
/// The cipher there is: AES in the XTS mode, with the number of a sector as
/// 64 bits.
const CIPHER: &str = "aes-xts-plain64";
/// The largest unit, a page.
const UNIT_MAX: u64 = 4096;

/// Where the key of a mapping comes from.
pub enum Key<'a> {
    /// Written out in the line.
    Bytes(Secret),
    /// A key of `len` bytes in the caller's keyrings: `:<len>:<kind>:<name>`.
    Ring {
        len: usize,
        kind: &'a str,
        name: &'a str,
    },
}

impl<'a> Key<'a> {
    /// `EINVAL` for one that AES-XTS does not take.
    pub fn parse(word: &'a str) -> Result<Key<'a>, Errno> {
        let Some(ring) = word.strip_prefix(':') else {
            return Ok(Key::Bytes(bytes(word)?));
        };
        let mut parts = ring.splitn(3, ':');
        let mut part = || {
            let part = parts.next().filter(|part| !part.is_empty());
            part.ok_or(Errno::EINVAL)
        };
        let len = number(part()?)?;
        Ok(Key::Ring {
            len: length(usize::try_from(len).map_err(|_| Errno::EINVAL)?)?,
            kind: part()?,
            name: part()?,
        })
    }
}

/// `len`, if AES-XTS has keys of so many bytes.
fn length(len: usize) -> Result<usize, Errno> {
    match len {
        32 | KEY_MAX => Ok(len),
        _ => Err(Errno::EINVAL),
    }
}

/// The bytes that `word` writes in hexadecimal.
fn bytes(word: &str) -> Result<Secret, Errno> {
    let (pairs, rest) = word.as_bytes().as_chunks::<2>();
    // The digits before a wrong one are wiped too.
    let mut key = Secret::new(vec![0; length(pairs.len())?]);
    let digit = |byte: u8| (byte as char).to_digit(16).ok_or(Errno::EINVAL);
    for (byte, &[high, low]) in key.iter_mut().zip(pairs) {
        *byte = (digit(high)? << 4 | digit(low)?) as u8;
    }
    match rest {
        [] => Ok(key),
        _ => Err(Errno::EINVAL),
    }
}

/// What a line may ask for after the device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Options {
    pub allow_discards: bool,
    /// Hints about which CPU encrypts, which change nothing but are told
    /// back.
    pub same_cpu_crypt: bool,
    pub high_priority: bool,
    pub submit_from_crypt_cpus: bool,
    /// Decrypts where the read completes, and encrypts where the write is
    /// sent.
    pub no_read_workqueue: bool,
    pub no_write_workqueue: bool,
    /// The bytes that are encrypted as one: 512 to 4096.
    pub unit: u32,
    /// Counts in units and not in sectors.
    pub count_units: bool,
}

impl Default for Options {
    fn default() -> Options {
        Options {
            allow_discards: false,
            same_cpu_crypt: false,
            high_priority: false,
            submit_from_crypt_cpus: false,
            no_read_workqueue: false,
            no_write_workqueue: false,
            unit: SECTOR as u32,
            count_units: false,
        }
    }
}

impl Options {
    fn parse(words: &mut Words<'_>) -> Result<Options, Errno> {
        let mut options = Options::default();
        let Ok(count) = words.word() else {
            return Ok(options);
        };
        for _ in 0..number(count)? {
            let word = words.word()?;
            match word {
                "allow_discards" => options.allow_discards = true,
                "same_cpu_crypt" => options.same_cpu_crypt = true,
                "high_priority" => options.high_priority = true,
                "submit_from_crypt_cpus" => options.submit_from_crypt_cpus = true,
                "no_read_workqueue" => options.no_read_workqueue = true,
                "no_write_workqueue" => options.no_write_workqueue = true,
                "iv_large_sectors" => options.count_units = true,
                _ => {
                    let unit = word.strip_prefix("sector_size:").ok_or(Errno::EINVAL)?;
                    let unit = number(unit)?;
                    if !unit.is_power_of_two() || !(SECTOR..=UNIT_MAX).contains(&unit) {
                        return Err(Errno::EINVAL);
                    }
                    options.unit = unit as u32;
                }
            }
        }
        Ok(options)
    }
}

/// As a line has them, with a space before them if there are any.
impl fmt::Display for Options {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let large = u64::from(self.unit) != SECTOR;
        let flags = [
            (self.allow_discards, "allow_discards"),
            (self.same_cpu_crypt, "same_cpu_crypt"),
            (self.high_priority, "high_priority"),
            (self.submit_from_crypt_cpus, "submit_from_crypt_cpus"),
            (self.no_read_workqueue, "no_read_workqueue"),
            (self.no_write_workqueue, "no_write_workqueue"),
        ];
        let set = || flags.iter().filter(|(set, _)| *set);
        let count = set().count() + usize::from(large) + usize::from(self.count_units);
        if count == 0 {
            return Ok(());
        }
        write!(f, " {count}")?;
        for (_, name) in set() {
            write!(f, " {name}")?;
        }
        if large {
            write!(f, " sector_size:{}", self.unit)?;
        }
        if self.count_units {
            f.write_str(" iv_large_sectors")?;
        }
        Ok(())
    }
}

/// The parameters of a `crypt` target.
pub struct Crypt<'a> {
    pub key: Key<'a>,
    /// What the number of the target's first sector is.
    pub first: u64,
    pub device: &'a str,
    pub start: u64,
    pub options: Options,
}

impl<'a> Crypt<'a> {
    /// `ENOENT` for another cipher, `EINVAL` for what is wrong otherwise.
    /// The target covers `sectors` sectors.
    pub fn parse(line: &'a str, sectors: u64) -> Result<Crypt<'a>, Errno> {
        let mut words = Words::new(line);
        if words.word()? != CIPHER {
            return Err(Errno::ENOENT);
        }
        let crypt = Crypt {
            key: Key::parse(words.word()?)?,
            first: words.number()?,
            device: words.word()?,
            start: words.number()?,
            options: Options::parse(&mut words)?,
        };
        words.end()?;
        let unit = u64::from(crypt.options.unit) / SECTOR;
        if !sectors.is_multiple_of(unit)
            || crypt.options.count_units && !crypt.first.is_multiple_of(unit)
        {
            return Err(Errno::EINVAL);
        }
        Ok(crypt)
    }

    /// Writes the line that makes the same target, with the numbers of its
    /// device. `key` is what the line had for the key.
    pub fn write(
        out: &mut impl Write,
        key: &Key<'_>,
        first: u64,
        device: impl fmt::Display,
        start: u64,
        options: &Options,
    ) -> fmt::Result {
        write!(out, "{CIPHER} ")?;
        match key {
            Key::Bytes(bytes) if bytes.is_empty() => out.write_char('-')?,
            Key::Bytes(bytes) => bytes
                .iter()
                .try_for_each(|byte| write!(out, "{byte:02x}"))?,
            Key::Ring { len, kind, name } => write!(out, ":{len}:{kind}:{name}")?,
        }
        write!(out, " {first} {device} {start}{options}")
    }
}
