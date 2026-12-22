//! The names of variables as files, and what Linux does to keep a program
//! from a variable without which a machine may not start.

use alloc::{string::String, vec::Vec};

use crate::{guid::digit, Guid};

/// Set by programs in the first four bytes of a variable's file.
pub const NON_VOLATILE: u32 = 1 << 0;
pub const BOOT_ACCESS: u32 = 1 << 1;
pub const RUNTIME_ACCESS: u32 = 1 << 2;
/// Every attribute there is. No program may set another.
pub const ATTRIBUTES: u32 = (1 << 7) - 1;

/// How long a name may be, with the zero that ends it. Some firmware refuses
/// to look for the next name with more room than this many bytes, and some
/// with less.
pub const NAME_BYTES: usize = 512;

/// The room for variables that Linux leaves free on a PC: there is firmware
/// that never starts again when it runs out.
pub const RESERVE: u64 = 5 << 10;

/// Whether `reserve` bytes stay free of the `left` when `size` more are taken.
/// It is for the firmware to refuse what does not fit at all.
pub fn leaves(reserve: u64, left: u64, size: u64) -> bool {
    left.wrapping_sub(size) >= reserve
}

/// A variable: its name, which ends with a zero, and whose it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Variable {
    pub name: Vec<u16>,
    pub vendor: Guid,
}

impl Variable {
    /// The variable that a new file `name` stands for, with each byte as one
    /// character. `None` for a name that is not that of a variable, then `-`
    /// and a GUID.
    pub fn of_file(name: &[u8]) -> Option<Self> {
        let (name, guid) = split(name)?;
        let vendor = Guid::parse(guid)?;
        let name = name.iter().map(|&byte| u16::from(byte)).chain([0]);
        Some(Self {
            name: name.collect(),
            vendor,
        })
    }

    /// The name without the zero.
    pub fn text(&self) -> &[u16] {
        let end = self.name.iter().position(|&unit| unit == 0);
        &self.name[..end.unwrap_or(self.name.len())]
    }

    /// The name of its file. No file can have a slash in its name.
    pub fn file_name(&self) -> Vec<u8> {
        let mut file = utf8(self.text());
        for byte in &mut file {
            if *byte == b'/' {
                *byte = b'!';
            }
        }
        let end = alloc::format!("-{}", self.vendor);
        file.extend(end.into_bytes());
        file
    }

    /// Whether a program may change or delete the variable with nothing done
    /// before. The file of any other starts out immutable, since there is
    /// firmware that never starts again without a variable of its own.
    pub fn is_removable(&self) -> bool {
        let name = utf8(self.text());
        match self.vendor {
            Guid::LINUX_CRASH => true,
            Guid::GLOBAL_VARIABLE => {
                REMOVABLE.contains(&name.as_slice())
                    || name.starts_with(BOOT)
                    || name.starts_with(DRIVER)
            }
            _ => false,
        }
    }

    /// Whether `data` may be written to it. That is checked for the entries
    /// of the boot menu, on which some firmware fails for good if they make
    /// no sense. Linux lists checks for others too, but compares the zero at
    /// the end of a name with them, so none of them ever matches.
    pub fn takes(&self, data: &[u8]) -> bool {
        if self.vendor != Guid::GLOBAL_VARIABLE {
            return true;
        }
        let name = utf8(self.text());
        let number = name.strip_prefix(BOOT).or(name.strip_prefix(DRIVER));
        match number.and_then(|rest| rest.split_first_chunk::<4>()) {
            Some((number, rest)) if number.iter().all(|&byte| digit(byte).is_some()) => {
                rest.is_empty() && is_load_option(data)
            }
            _ => true,
        }
    }
}

const BOOT: &[u8] = b"Boot";
const DRIVER: &[u8] = b"Driver";
/// Besides the names that start with one of the two above.
const REMOVABLE: [&[u8]; 10] = [
    b"ConIn",
    b"ConInDev",
    b"ConOut",
    b"ConOutDev",
    b"ErrOut",
    b"ErrOutDev",
    b"Lang",
    b"OsIndications",
    b"PlatformLang",
    b"Timeout",
];

/// The name and the GUID in the name of a file, which has both.
fn split(file: &[u8]) -> Option<(&[u8], &[u8])> {
    let (rest, guid) = file.split_at_checked(file.len().checked_sub(Guid::TEXT)?)?;
    let name = rest.strip_suffix(b"-")?;
    (!name.is_empty()).then_some((name, guid))
}

/// What every spelling of a file's name has in common: the digits of the GUID
/// may be of either case.
pub fn key(file: &[u8]) -> Vec<u8> {
    let mut key = file.to_vec();
    let guid = key.len().saturating_sub(Guid::TEXT);
    key[guid..].make_ascii_lowercase();
    key
}

/// Each unit as UTF-8 on its own, as names are not text of UTF-16 but of
/// UCS-2, which knows of no pairs.
fn utf8(units: &[u16]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(units.len());
    for &unit in units {
        let [low, middle] = [0, 6].map(|shift| 0x80 | (unit >> shift) as u8 & 0x3f);
        match unit {
            0..0x80 => bytes.push(unit as u8),
            0x80..0x800 => bytes.extend([0xc0 | (unit >> 6) as u8, low]),
            _ => bytes.extend([0xe0 | (unit >> 12) as u8, middle, low]),
        }
    }
    bytes
}

/// The units of `bytes` up to the first zero, for messages.
pub fn text(units: &[u16]) -> String {
    let end = units.iter().position(|&unit| unit == 0);
    String::from_utf16_lossy(&units[..end.unwrap_or(units.len())])
}

/// Whether `data` is an `EFI_LOAD_OPTION`: attributes, the length of the
/// paths, a description that ends with a zero, and the paths.
fn is_load_option(data: &[u8]) -> bool {
    const DESCRIPTION: usize = 6;
    if data.len() < 8 {
        return false;
    }
    let paths = usize::from(u16::from_le_bytes([data[4], data[5]]));
    let (units, _) = data[DESCRIPTION..].as_chunks::<2>();
    let Some(end) = units.iter().position(|unit| *unit == [0, 0]) else {
        return false;
    };
    let start = DESCRIPTION + (end + 1) * 2;
    data.get(start..start + paths).is_some_and(is_device_path)
}

/// Whether nodes of a device path follow each other in `path` up to the one
/// that ends all.
fn is_device_path(mut path: &[u8]) -> bool {
    const HEADER: usize = 4;
    while let &[kind, sub_kind, low, high, ..] = path {
        let len = usize::from(u16::from_le_bytes([low, high]));
        if len < HEADER || len > path.len() {
            return false;
        }
        if matches!(kind, 0x7f | 0xff) && sub_kind == 0xff {
            return true;
        }
        path = &path[len..];
    }
    false
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    const GLOBAL: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";

    fn global(name: &str) -> Variable {
        Variable::of_file(alloc::format!("{name}-{GLOBAL}").as_bytes()).unwrap()
    }

    /// A boot entry called `A` with `path`.
    fn option(path: &[u8]) -> Vec<u8> {
        let mut data = vec![1, 0, 0, 0];
        data.extend((path.len() as u16).to_le_bytes());
        data.extend([b'A', 0, 0, 0]);
        data.extend(path);
        data
    }

    const END: [u8; 4] = [0x7f, 0xff, 4, 0];

    #[test]
    fn a_file_is_named_after_its_variable() {
        let variable = global("Boot0001");
        assert_eq!(text(&variable.name), "Boot0001");
        assert_eq!(variable.name.last(), Some(&0));
        assert_eq!(variable.vendor, Guid::GLOBAL_VARIABLE);
        assert_eq!(
            variable.file_name(),
            b"Boot0001-8be4df61-93ca-11d2-aa0d-00e098032b8c"
        );
    }

    #[test]
    fn names_that_no_file_can_have_are_changed() {
        let variable = Variable {
            name: vec![
                b'a'.into(),
                b'/'.into(),
                0xe9,
                0x20ac,
                0xd83d,
                0,
                b'x'.into(),
            ],
            vendor: Guid::default(),
        };
        let file = variable.file_name();
        let name = file.strip_suffix(b"-00000000-0000-0000-0000-000000000000");
        let expected = b"a!\xc3\xa9\xe2\x82\xac\xed\xa0\xbd";
        assert_eq!(name, Some(&expected[..]));
    }

    #[test]
    fn other_names_make_no_file() {
        let bare = alloc::format!("-{GLOBAL}");
        let joined = alloc::format!("Boot0001_{GLOBAL}");
        let long = alloc::format!("Boot0001-{GLOBAL}0");
        for bad in ["", "Boot0001", GLOBAL, &bare, &joined, &long] {
            assert_eq!(Variable::of_file(bad.as_bytes()), None, "{bad}");
        }
    }

    #[test]
    fn the_case_of_a_guid_makes_no_other_file() {
        let upper = alloc::format!("Lang-{}", GLOBAL.to_ascii_uppercase());
        let lower = alloc::format!("Lang-{GLOBAL}");
        assert_eq!(key(upper.as_bytes()), lower.as_bytes());
        let other = alloc::format!("LANG-{GLOBAL}");
        assert_ne!(key(other.as_bytes()), lower.as_bytes());
        assert_eq!(key(b"Ab"), b"ab");
    }

    #[test]
    fn only_known_variables_are_removable() {
        for name in ["BootNext", "BootOrder", "Boot0001", "Driver", "Timeout"] {
            assert!(global(name).is_removable(), "{name}");
        }
        for name in ["PK", "SecureBoot", "TimeoutX", "OsIndicationsSupported"] {
            assert!(!global(name).is_removable(), "{name}");
        }
        let mut variable = global("BootNext");
        variable.vendor = Guid::default();
        assert!(!variable.is_removable());
        variable.vendor = Guid::LINUX_CRASH;
        assert!(variable.is_removable());
    }

    #[test]
    fn the_reserve_stays_free() {
        assert!(leaves(RESERVE, 10_000, 4_880));
        assert!(!leaves(RESERVE, 10_000, 4_881));
        assert!(!leaves(RESERVE, 10_000, 10_000));
        assert!(leaves(RESERVE, 10_000, 10_001));
        assert!(leaves(0, 1, 1));
    }

    #[test]
    fn a_boot_entry_has_to_make_sense() {
        let entry = global("Boot00aF");
        assert!(entry.takes(&option(&END)));
        assert!(entry.takes(&option(&[&[2, 1, 6, 0, 9, 9][..], &END].concat())));
        // No end, a node that is too short or too long, and no description.
        assert!(!entry.takes(&option(&[2, 1, 4, 0])));
        assert!(!entry.takes(&option(&[2, 1, 3, 0, 0x7f, 0xff, 4, 0])));
        assert!(!entry.takes(&option(&[0x7f, 0xff, 5, 0])));
        assert!(!entry.takes(&[1, 0, 0, 0, 0, 0, b'A', 0]));
        assert!(!entry.takes(&[]));
        let mut long = option(&END);
        long[4] = 5;
        assert!(!entry.takes(&long));
    }

    #[test]
    fn other_variables_take_anything() {
        for name in ["BootNext", "BootOrder", "Boot001", "Timeout", "PK"] {
            assert!(global(name).takes(&[1, 2, 3]), "{name}");
        }
        assert!(!global("Boot00010").takes(&option(&END)));
        assert!(!global("Driver0001").takes(&[1]));
    }
}
