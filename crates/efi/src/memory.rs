//! What the firmware may do with each page of its own while a service runs.

/// Attributes of a range, of a memory map or of the memory attributes table.
const READ_PROTECT: u64 = 1 << 13;
const NO_EXECUTE: u64 = 1 << 14;
const READ_ONLY: u64 = 1 << 17;
/// The bits that say what the firmware does with the range.
const RIGHTS: u64 = READ_PROTECT | NO_EXECUTE | READ_ONLY;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rights {
    pub write: bool,
    pub execute: bool,
}

/// The rights for a range that has `attributes`. Those of code without any
/// that says more include both, as an image has its data in the same range.
pub fn rights(is_code: bool, attributes: u64) -> Rights {
    match attributes & RIGHTS {
        0 => Rights {
            write: true,
            execute: is_code,
        },
        said => Rights {
            write: said & READ_ONLY == 0,
            execute: is_code && said & NO_EXECUTE == 0,
        },
    }
}

/// `EFI_MEMORY_ATTRIBUTES_TABLE`: the rights of the parts of the ranges of
/// code and data, which the memory map does not tell apart.
#[derive(Clone, Copy)]
pub struct Attributes<'a> {
    entries: &'a [u8],
    stride: usize,
}

const HEADER: usize = 16;
/// The type, the start, the address the firmware is told, the pages and the
/// attributes.
const ENTRY: usize = 40;

/// A part of a range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Part {
    pub start: u64,
    pub pages: u64,
    pub attributes: u64,
}

impl<'a> Attributes<'a> {
    /// The length of the table that starts with `header`.
    pub fn length(header: &[u8; HEADER]) -> Option<usize> {
        let word = |at: usize| u32::from_le_bytes(core::array::from_fn(|i| header[at + i]));
        let (version, count, stride) = (word(0), word(4) as usize, word(8) as usize);
        let is_known = matches!(version, 1 | 2) && stride >= ENTRY;
        is_known
            .then(|| count.checked_mul(stride)?.checked_add(HEADER))
            .flatten()
    }

    /// Reads a whole table; `None` for one that is none.
    pub fn parse(table: &'a [u8]) -> Option<Self> {
        let header = table.first_chunk()?;
        let entries = table.get(HEADER..Self::length(header)?)?;
        let stride = u32::from_le_bytes(core::array::from_fn(|i| header[8 + i])) as usize;
        Some(Self { entries, stride })
    }

    pub fn parts(self) -> impl Iterator<Item = Part> + 'a {
        self.entries.chunks_exact(self.stride).map(|entry| {
            let word = |at: usize| u64::from_le_bytes(core::array::from_fn(|i| entry[at + i]));
            Part {
                start: word(8),
                pages: word(24),
                attributes: word(32),
            }
        })
    }

    /// The attributes of the page at `address`, if the table has it.
    pub fn of(self, address: u64) -> Option<u64> {
        self.parts()
            .find(|part| {
                address
                    .checked_sub(part.start)
                    .is_some_and(|offset| offset / 4096 < part.pages)
            })
            .map(|part| part.attributes)
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::*;

    const RUNTIME: u64 = 1 << 63;

    fn table(version: u32, stride: u32, parts: &[Part]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for word in [version, parts.len() as u32, stride, 0] {
            bytes.extend(word.to_le_bytes());
        }
        for part in parts {
            let start = bytes.len();
            for word in [5, part.start, 0, part.pages, part.attributes] {
                bytes.extend(word.to_le_bytes());
            }
            bytes.resize(start + stride as usize, 0xff);
        }
        bytes
    }

    #[test]
    fn only_code_is_run() {
        let plain = Rights {
            write: true,
            execute: true,
        };
        assert_eq!(rights(true, RUNTIME), plain);
        assert!(!rights(false, RUNTIME).execute);
        assert!(!rights(true, NO_EXECUTE).execute);
        assert!(rights(true, NO_EXECUTE).write);
        assert!(!rights(true, READ_ONLY).write);
        assert!(rights(true, READ_ONLY).execute);
        assert!(!rights(false, READ_ONLY).execute);
    }

    #[test]
    fn a_page_has_the_attributes_of_its_part() {
        let parts = [
            Part {
                start: 0x1000,
                pages: 2,
                attributes: RUNTIME | READ_ONLY,
            },
            Part {
                start: 0x3000,
                pages: 1,
                attributes: RUNTIME | NO_EXECUTE,
            },
        ];
        let bytes = table(1, 48, &parts);
        let found = Attributes::parse(&bytes).unwrap();
        assert!(found.parts().eq(parts));
        assert_eq!(found.of(0xfff), None);
        assert_eq!(found.of(0x2fff), Some(RUNTIME | READ_ONLY));
        assert_eq!(found.of(0x3000), Some(RUNTIME | NO_EXECUTE));
        assert_eq!(found.of(0x4000), None);
    }

    #[test]
    fn what_is_no_table_is_refused() {
        let part = Part {
            start: 0,
            pages: 1,
            attributes: 0,
        };
        assert!(Attributes::parse(&[]).is_none());
        assert!(Attributes::parse(&table(3, 40, &[part])).is_none());
        let short = table(1, 40, &[part]);
        assert!(Attributes::parse(&short).is_some());
        assert!(Attributes::parse(&short[..short.len() - 1]).is_none());
        let mut narrow = short;
        narrow[8] = 16;
        assert!(Attributes::parse(&narrow).is_none());
    }
}
