use alloc::{format, string::String, vec::Vec};

use crate::{put, word, Error, Result};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ShortName {
    Lower,
    Win95,
    WinNt,
    #[default]
    Mixed,
}

/// The high half of the OEM character set used for short names.
#[derive(Debug, Clone, Copy, Default)]
pub enum CodePage {
    #[default]
    Cp437,
    Cp850,
}

impl CodePage {
    fn decode(self, byte: u8) -> char {
        if byte.is_ascii() {
            return byte as char;
        }
        let table = match self {
            Self::Cp437 => &[
                'Ç', 'ü', 'é', 'â', 'ä', 'à', 'å', 'ç', 'ê', 'ë', 'è', 'ï', 'î', 'ì', 'Ä', 'Å',
                'É', 'æ', 'Æ', 'ô', 'ö', 'ò', 'û', 'ù', 'ÿ', 'Ö', 'Ü', '¢', '£', '¥', '₧', 'ƒ',
                'á', 'í', 'ó', 'ú', 'ñ', 'Ñ', 'ª', 'º', '¿', '⌐', '¬', '½', '¼', '¡', '«', '»',
                '░', '▒', '▓', '│', '┤', '╡', '╢', '╖', '╕', '╣', '║', '╗', '╝', '╜', '╛', '┐',
                '└', '┴', '┬', '├', '─', '┼', '╞', '╟', '╚', '╔', '╩', '╦', '╠', '═', '╬', '╧',
                '╨', '╤', '╥', '╙', '╘', '╒', '╓', '╫', '╪', '┘', '┌', '█', '▄', '▌', '▐', '▀',
                'α', 'ß', 'Γ', 'π', 'Σ', 'σ', 'µ', 'τ', 'Φ', 'Θ', 'Ω', 'δ', '∞', 'φ', 'ε', '∩',
                '≡', '±', '≥', '≤', '⌠', '⌡', '÷', '≈', '°', '∙', '·', '√', 'ⁿ', '²', '■',
                '\u{a0}',
            ],
            Self::Cp850 => &[
                'Ç', 'ü', 'é', 'â', 'ä', 'à', 'å', 'ç', 'ê', 'ë', 'è', 'ï', 'î', 'ì', 'Ä', 'Å',
                'É', 'æ', 'Æ', 'ô', 'ö', 'ò', 'û', 'ù', 'ÿ', 'Ö', 'Ü', 'ø', '£', 'Ø', '×', 'ƒ',
                'á', 'í', 'ó', 'ú', 'ñ', 'Ñ', 'ª', 'º', '¿', '®', '¬', '½', '¼', '¡', '«', '»',
                '░', '▒', '▓', '│', '┤', 'Á', 'Â', 'À', '©', '╣', '║', '╗', '╝', '¢', '¥', '┐',
                '└', '┴', '┬', '├', '─', '┼', 'ã', 'Ã', '╚', '╔', '╩', '╦', '╠', '═', '╬', '¤',
                'ð', 'Ð', 'Ê', 'Ë', 'È', 'ı', 'Í', 'Î', 'Ï', '┘', '┌', '█', '▄', '¦', 'Ì', '▀',
                'Ó', 'ß', 'Ô', 'Ò', 'õ', 'Õ', 'µ', 'þ', 'Þ', 'Ú', 'Û', 'Ù', 'ý', 'Ý', '¯', '´',
                '\u{ad}', '±', '‗', '¾', '¶', '§', '÷', '¸', '°', '¨', '·', '¹', '³', '²', '■',
                '\u{a0}',
            ],
        };
        table[(byte - 128) as usize]
    }
}

const POS: [usize; 13] = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];

fn checksum(short: &[u8]) -> u8 {
    short[..11]
        .iter()
        .fold(0u8, |sum, &b| sum.rotate_right(1).wrapping_add(b))
}

pub fn matches(name: &str, query: &str) -> bool {
    let query = query.trim_end_matches('.');
    name.eq_ignore_ascii_case(query) || name.to_lowercase() == query.to_lowercase()
}

pub fn short_name(s: &[u8], policy: ShortName, page: CodePage) -> String {
    let flags = match policy {
        ShortName::Lower => 24,
        ShortName::Win95 => 0,
        _ => s[12],
    };
    let part = |bytes: &[u8], bit| {
        let mut text: String = bytes
            .iter()
            .enumerate()
            .map(|(i, &b)| {
                page.decode(if bit == 8 && i == 0 && b == 5 {
                    0xe5
                } else {
                    b
                })
            })
            .collect();
        text.truncate(text.trim_end_matches(' ').len());
        if flags & bit != 0 {
            text = text.to_lowercase();
        }
        text
    };
    let mut name = part(&s[..8], 8u8);
    let ext = part(&s[8..11], 16u8);
    if !ext.is_empty() {
        name.push('.');
        name.push_str(&ext);
    }
    name
}

/// Walk backwards from a short entry. A torn or unrelated group of slots
/// never owns the short entry, which remains visible under its alias.
pub fn long_name(bytes: &[u8], at: usize) -> Option<(usize, String)> {
    let sum = checksum(&bytes[at..]);
    let mut units = Vec::new();
    for seq in 1..=20 {
        let start = at.checked_sub(seq * 32)?;
        let s = &bytes[start..start + 32];
        if s[11] != 15 || s[13] != sum || s[0] & !64 != seq as u8 {
            return None;
        }
        units.extend(POS.map(|p| word(s, p)));
        if s[0] & 64 != 0 {
            if let Some(end) = units.iter().position(|&c| c == 0) {
                units.truncate(end);
            }
            if units.is_empty() || units.len() > 255 {
                return None;
            }
            let text = String::from_utf16(&units).ok()?;
            if text.contains('/') {
                return None;
            }
            return Some((start, text));
        }
    }
    None
}

fn legal(c: char) -> bool {
    c.is_ascii_alphanumeric() || "$%'-_@~`!(){}^#&".contains(c)
}

pub fn validate(name: &str) -> Result<&str> {
    let name = name.trim_end_matches('.');
    if name.is_empty()
        || name.ends_with(' ')
        || name.chars().any(|c| c < ' ' || "\"*/:<>?\\|".contains(c))
    {
        return Err(Error::Invalid);
    }
    if name.encode_utf16().count() > 255 {
        return Err(Error::NameTooLong);
    }
    Ok(name)
}

pub fn encode(
    name: &str,
    mut slot: [u8; 32],
    policy: ShortName,
    used: impl Fn(&[u8]) -> bool,
) -> Result<Vec<u8>> {
    let name = validate(name)?;
    let (base, ext) = name.rsplit_once('.').unwrap_or((name, ""));
    let clean = |s: &str| {
        s.chars()
            .filter(|&c| c != '.' && c != ' ')
            .map(|c| {
                if legal(c) {
                    c.to_ascii_uppercase() as u8
                } else {
                    b'_'
                }
            })
            .collect::<Vec<_>>()
    };
    let mut stem = clean(base);
    let extension = clean(ext);
    let direct = !stem.is_empty()
        && base.len() <= 8
        && ext.len() <= 3
        && base.chars().chain(ext.chars()).all(legal);
    if stem.is_empty() {
        stem = extension.clone();
    }
    slot[..11].fill(b' ');
    slot[12] = 0;
    let n = extension.len().min(3);
    slot[8..8 + n].copy_from_slice(&extension[..n]);
    if direct {
        slot[..stem.len()].copy_from_slice(&stem);
    }
    if !direct || used(&slot[..11]) {
        for tail in 1..=999999 {
            let text = format!("~{tail}");
            let len = (8 - text.len()).min(stem.len());
            slot[..8].fill(b' ');
            slot[..len].copy_from_slice(&stem[..len]);
            slot[len..len + text.len()].copy_from_slice(text.as_bytes());
            if !used(&slot[..11]) {
                break;
            }
            if tail == 999999 {
                return Err(Error::NoSpace);
            }
        }
    } else {
        for (part, bit) in [(base, 8), (ext, 16)] {
            if part.bytes().any(|c| c.is_ascii_lowercase())
                && !part.bytes().any(|c| c.is_ascii_uppercase())
            {
                slot[12] |= bit;
            }
        }
        if short_name(&slot, policy, CodePage::Cp437) == name {
            return Ok(slot.to_vec());
        }
    }
    let mut units: Vec<_> = name.encode_utf16().collect();
    if !units.len().is_multiple_of(13) {
        units.push(0);
        units.resize(units.len().div_ceil(13) * 13, 0xffff);
    }
    let mut out = Vec::new();
    for (index, chunk) in units.as_chunks::<13>().0.iter().enumerate().rev() {
        let mut s = [0; 32];
        s[0] = (index + 1) as u8 | if out.is_empty() { 64 } else { 0 };
        s[11] = 15;
        s[13] = checksum(&slot);
        for (&c, p) in chunk.iter().zip(POS) {
            put(&mut s, p, c);
        }
        out.extend(s);
    }
    out.extend(slot);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oem_and_flags() {
        let mut slot = [0; 32];
        slot[..11].copy_from_slice(b"\x90\x9b      TXT");
        slot[12] = 24;
        assert_eq!(
            short_name(&slot, ShortName::Mixed, CodePage::Cp850),
            "éø.txt"
        );
        assert_eq!(
            short_name(&slot, ShortName::Win95, CodePage::Cp437),
            "É¢.TXT"
        );
    }

    #[test]
    fn torn_name_does_not_claim_the_next_slot() {
        let mut slots = encode(
            "More than thirteen units.efi",
            [0; 32],
            ShortName::Mixed,
            |_| false,
        )
        .unwrap();
        let short = slots.len() - 32;
        assert_eq!(
            long_name(&slots, short).unwrap().1,
            "More than thirteen units.efi"
        );
        slots[13] ^= 1;
        assert_eq!(long_name(&slots, short), None);
    }
}
