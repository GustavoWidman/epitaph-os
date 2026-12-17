//! PSF files keep the rows of a glyph together, most significant pixel first.
//! Borrow the bitmaps and index the single-scalar aliases of the Unicode table.
//! A cell holds one scalar, so sequences after a sequence marker are skipped.

use alloc::vec::Vec;

/// Regular 8 by 16 console font in PSF2 format.
pub const SMALL: &[u8] = include_bytes!("../fonts/console16.psf");
/// Regular 16 by 32 console font in PSF2 format.
pub const LARGE: &[u8] = include_bytes!("../fonts/console32.psf");

pub struct Font<'a> {
    width: usize,
    height: usize,
    size: usize,
    data: &'a [u8],
    aliases: Option<Vec<(char, usize)>>,
}

impl<'a> Font<'a> {
    /// Read a PSF1 or PSF2 font. Without a table, scalar values index glyphs directly.
    pub fn parse(file: &'a [u8]) -> Option<Self> {
        let psf1 = file.starts_with(&[0x36, 4]);
        let (start, table, count, size, height, width) = if psf1 {
            let mode = *file.get(2)?;
            let height = *file.get(3)? as usize;
            if mode > 5 {
                return None;
            }
            (
                4,
                mode & 6 != 0,
                if mode & 1 == 0 { 256 } else { 512 },
                height,
                height,
                8,
            )
        } else {
            let mut words = file.as_chunks::<4>().0.iter();
            let mut word = || Some(u32::from_le_bytes(*words.next()?) as usize);
            if word()? != 0x864ab572 || word()? != 0 {
                return None;
            }
            let start = word()?;
            if start < 32 {
                return None;
            }
            (start, word()? & 1 != 0, word()?, word()?, word()?, word()?)
        };
        if count == 0 || size == 0 || width.div_ceil(8).checked_mul(height)? != size {
            return None;
        }
        let (data, rest) = file
            .get(start..)?
            .split_at_checked(size.checked_mul(count)?)?;
        let aliases = if table {
            let mut entries = Vec::new();
            if psf1 {
                let mut words = rest.as_chunks::<2>().0.iter();
                for index in 0..count {
                    let mut sequence = false;
                    loop {
                        let value = u16::from_le_bytes(*words.next()?);
                        match value {
                            0xffff => break,
                            0xfffe => sequence = true,
                            _ if !sequence => entries.push((char::from_u32(value.into())?, index)),
                            _ => (),
                        }
                    }
                }
            } else {
                let mut rest = rest;
                for index in 0..count {
                    let end = rest.iter().position(|&b| b == 0xff)?;
                    let names = rest[..end].split(|&b| b == 0xfe).next()?;
                    for ch in core::str::from_utf8(names).ok()?.chars() {
                        entries.push((ch, index));
                    }
                    rest = &rest[end + 1..];
                }
            }
            entries.sort_unstable();
            Some(entries)
        } else {
            None
        };
        Some(Self {
            width,
            height,
            size,
            data,
            aliases,
        })
    }

    /// Packed rows for the console font ioctls.
    pub fn bitmaps(&self) -> &[u8] {
        self.data
    }

    /// Unicode aliases in the font, ordered by scalar.
    pub fn aliases(&self) -> &[(char, usize)] {
        self.aliases.as_deref().unwrap_or_default()
    }

    /// A console font with a separately supplied Unicode map.
    pub fn bitmap(width: usize, height: usize, data: &'a [u8], map: &[[u16; 2]]) -> Option<Self> {
        let size = width.div_ceil(8).checked_mul(height)?;
        if size == 0 || !data.len().is_multiple_of(size) {
            return None;
        }
        let mut aliases: Vec<_> = map
            .iter()
            .filter_map(|&[ch, index]| Some((char::from_u32(ch.into())?, index as usize)))
            .collect();
        aliases.sort_unstable();
        Some(Self {
            width,
            height,
            size,
            data,
            aliases: Some(aliases),
        })
    }

    pub fn width(&self) -> usize {
        self.width
    }
    pub fn height(&self) -> usize {
        self.height
    }

    /// Row-major bitmap, with each row padded to a whole byte on the right.
    pub fn glyph(&self, ch: char) -> Option<&'a [u8]> {
        let index = if let Some(names) = &self.aliases {
            names[names.binary_search_by_key(&ch, |entry| entry.0).ok()?].1
        } else {
            ch as usize
        };
        self.data
            .get(index.checked_mul(self.size)?..)?
            .get(..self.size)
    }
}
