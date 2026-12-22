//! What the firmware says of the machine in its SMBIOS table: who made it,
//! its model and its firmware, as `/sys/class/dmi/id` shows them.
//!
//! An entry point says where the table is. The table is a row of
//! structures, each with a formatted part, whose bytes have fixed meanings,
//! and the strings that these name by number, from 1.

#![no_std]

use core::fmt::{self, Write};

/// The most bytes of an entry point.
pub const ENTRY_MAX: usize = 32;

/// The most bytes of a table that are looked at. A `_SM_` table cannot have
/// more than 64 KiB, but the length of a `_SM3_` one may be any number.
pub const TABLE_MAX: usize = 1 << 20;

/// How many of the `len` bytes from `address` on may be read: none beyond the
/// end of the one of `regions`, each from its first address to the one after
/// its last, that has the first of them. The length and the address are what
/// the firmware says, which may be wrong.
pub fn readable(address: u64, len: usize, regions: impl IntoIterator<Item = (u64, u64)>) -> usize {
    let mut regions = regions.into_iter();
    let region = regions.find(|&(start, end)| (start..end).contains(&address));
    let room = region.map_or(0, |(_, end)| end - address);
    len.min(TABLE_MAX)
        .min(usize::try_from(room).unwrap_or(usize::MAX))
}

/// The structure after which there is no other.
const END: u8 = 127;
/// The type, length and handle of a structure.
const HEADER: usize = 4;

/// Where the firmware has its table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The bytes of the entry point itself.
    pub size: usize,
    pub address: u64,
    /// The most bytes there are in the table.
    pub len: usize,
    /// Major and minor.
    version: (u8, u8),
    /// The number of structures. Without one the table has an end marker.
    count: Option<u16>,
}

impl Entry {
    /// Reads an entry point of either kind, for a table anywhere in memory
    /// (`_SM3_`) or below 4 GiB (`_SM_`). `None` for one that is damaged.
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let sums_up = |bytes: &[u8]| bytes.iter().fold(0u8, |sum, &b| sum.wrapping_add(b)) == 0;
        if bytes.starts_with(b"_SM3_") {
            let size = usize::from(*bytes.get(6)?);
            let entry = bytes.get(..size)?;
            if !(24..=ENTRY_MAX).contains(&size) || !sums_up(entry) {
                return None;
            }
            return Some(Self {
                size,
                address: u64::from_le_bytes(entry[16..24].try_into().ok()?),
                len: u32::from_le_bytes(entry[12..16].try_into().ok()?) as usize,
                version: (entry[7], entry[8]),
                count: None,
            });
        }
        if !bytes.starts_with(b"_SM_") {
            return None;
        }
        // Version 2.1 of the specification gave the length as 30.
        let size = usize::from(*bytes.get(5)?);
        let entry = bytes.get(..size)?;
        let table = bytes.get(16..31)?;
        if !(30..=ENTRY_MAX).contains(&size)
            || !sums_up(entry)
            || !table.starts_with(b"_DMI_")
            || !sums_up(table)
        {
            return None;
        }
        Some(Self {
            size,
            address: u64::from(u32::from_le_bytes(table[8..12].try_into().ok()?)),
            len: usize::from(u16::from_le_bytes([table[6], table[7]])),
            // Some firmware has these for 2.3 and 2.6.
            version: match (entry[6], entry[7]) {
                (2, 0x1f | 0x21) => (2, 3),
                (2, 0x33) => (2, 6),
                version => version,
            },
            count: Some(u16::from_le_bytes([table[12], table[13]])),
        })
    }

    /// The table in `bytes`, which start where the entry point says, without
    /// what comes after its last structure.
    pub fn table<'a>(&self, bytes: &'a [u8]) -> Table<'a> {
        let mut structures = Structures {
            rest: &bytes[..self.len.min(bytes.len())],
            left: self.count,
        };
        let whole = structures.rest;
        structures.by_ref().for_each(drop);
        Table {
            bytes: &whole[..whole.len() - structures.rest.len()],
            entry: *self,
        }
    }
}

/// The structures of a table, those that are whole.
struct Structures<'a> {
    rest: &'a [u8],
    left: Option<u16>,
}

impl<'a> Iterator for Structures<'a> {
    type Item = Structure<'a>;

    fn next(&mut self) -> Option<Structure<'a>> {
        if self.left == Some(0) {
            return None;
        }
        let bytes = self.rest;
        let formatted = usize::from(*bytes.get(1)?);
        if formatted < HEADER {
            return None;
        }
        // Two zeros end the strings, also where there are none.
        let strings = bytes.get(formatted..)?;
        let end = strings.windows(2).position(|pair| pair == [0, 0])?;
        self.rest = &strings[end + 2..];
        self.left = match self.left {
            // A table with a count may go on after an end marker.
            Some(left) => Some(left - 1),
            None if bytes[0] == END => Some(0),
            None => None,
        };
        Some(Structure {
            formatted: &bytes[..formatted],
            strings: &strings[..end],
        })
    }
}

struct Structure<'a> {
    formatted: &'a [u8],
    /// With a zero between two.
    strings: &'a [u8],
}

impl<'a> Structure<'a> {
    /// The string whose number is at `at`; empty if there is none or only
    /// spaces.
    fn string(&self, at: usize) -> Option<&'a [u8]> {
        let number = usize::from(*self.formatted.get(at)?);
        let string = match number.checked_sub(1) {
            Some(index) => self.strings.split(|&byte| byte == 0).nth(index),
            None => None,
        };
        let blank = |string: &&[u8]| string.iter().all(|&byte| byte == b' ');
        Some(string.filter(|string| !blank(string)).unwrap_or(b""))
    }

    fn value(&self, field: Field, version: (u8, u8)) -> Option<Value<'a>> {
        let (_, at, kind) = field.place();
        match kind {
            Kind::String => self.string(at).map(Value::Text),
            Kind::Release => match *self.formatted.get(at..at + 2)? {
                [0xff, 0xff] => None,
                [major, minor] => Some(Value::Release(major, minor)),
                _ => None,
            },
            Kind::Chassis => Some(Value::Number(self.formatted.get(at)? & 0x7f)),
            Kind::Uuid => {
                let mut uuid: [u8; 16] = self.formatted.get(at..at + 16)?.try_into().ok()?;
                if uuid == [0; 16] || uuid == [0xff; 16] {
                    return None;
                }
                // The first three parts are little-endian numbers since 2.6.
                if version >= (2, 6) {
                    uuid[..4].reverse();
                    uuid[4..6].reverse();
                    uuid[6..8].reverse();
                }
                Some(Value::Uuid(uuid))
            }
        }
    }
}

/// What the table says of one thing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Value<'a> {
    Text(&'a [u8]),
    /// Major and minor.
    Release(u8, u8),
    Number(u8),
    Uuid([u8; 16]),
}

impl Value<'_> {
    /// Calls `emit` with the value as text, in pieces.
    pub fn write(&self, mut emit: impl FnMut(&[u8])) {
        struct Out<F>(F);
        impl<F: FnMut(&[u8])> Write for Out<F> {
            fn write_str(&mut self, text: &str) -> fmt::Result {
                (self.0)(text.as_bytes());
                Ok(())
            }
        }
        let mut out = Out(&mut emit);
        // Nothing here fails.
        let _ = match self {
            Value::Text(text) => {
                emit(text);
                Ok(())
            }
            Value::Release(major, minor) => write!(out, "{major}.{minor}"),
            Value::Number(number) => write!(out, "{number}"),
            Value::Uuid(bytes) => bytes.iter().enumerate().try_for_each(|(at, byte)| {
                let dash = if matches!(at, 4 | 6 | 8 | 10) {
                    "-"
                } else {
                    ""
                };
                write!(out, "{dash}{byte:02x}")
            }),
        };
    }
}

/// How a field is written in its structure.
enum Kind {
    String,
    /// Two bytes, 0xff each if the firmware does not say.
    Release,
    /// A byte whose highest bit is about a lock.
    Chassis,
    Uuid,
}

/// Things that the table tells of the machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field {
    BiosVendor,
    BiosVersion,
    BiosDate,
    BiosRelease,
    EcFirmwareRelease,
    SysVendor,
    ProductName,
    ProductVersion,
    ProductSerial,
    ProductUuid,
    ProductSku,
    ProductFamily,
    BoardVendor,
    BoardName,
    BoardVersion,
    BoardSerial,
    BoardAssetTag,
    ChassisVendor,
    ChassisType,
    ChassisVersion,
    ChassisSerial,
    ChassisAssetTag,
}

impl Field {
    /// Each with the name of its file and whether it is for root alone, as
    /// it tells one machine from others of its kind.
    pub const ALL: [(Self, &'static str, bool); 22] = [
        (Self::BiosVendor, "bios_vendor", false),
        (Self::BiosVersion, "bios_version", false),
        (Self::BiosDate, "bios_date", false),
        (Self::BiosRelease, "bios_release", false),
        (Self::EcFirmwareRelease, "ec_firmware_release", false),
        (Self::SysVendor, "sys_vendor", false),
        (Self::ProductName, "product_name", false),
        (Self::ProductVersion, "product_version", false),
        (Self::ProductSerial, "product_serial", true),
        (Self::ProductUuid, "product_uuid", true),
        (Self::ProductSku, "product_sku", false),
        (Self::ProductFamily, "product_family", false),
        (Self::BoardVendor, "board_vendor", false),
        (Self::BoardName, "board_name", false),
        (Self::BoardVersion, "board_version", false),
        (Self::BoardSerial, "board_serial", true),
        (Self::BoardAssetTag, "board_asset_tag", false),
        (Self::ChassisVendor, "chassis_vendor", false),
        (Self::ChassisType, "chassis_type", false),
        (Self::ChassisVersion, "chassis_version", false),
        (Self::ChassisSerial, "chassis_serial", true),
        (Self::ChassisAssetTag, "chassis_asset_tag", false),
    ];

    /// The type of the structure that has it and where in there.
    fn place(self) -> (u8, usize, Kind) {
        match self {
            Self::BiosVendor => (0, 4, Kind::String),
            Self::BiosVersion => (0, 5, Kind::String),
            Self::BiosDate => (0, 8, Kind::String),
            Self::BiosRelease => (0, 20, Kind::Release),
            Self::EcFirmwareRelease => (0, 22, Kind::Release),
            Self::SysVendor => (1, 4, Kind::String),
            Self::ProductName => (1, 5, Kind::String),
            Self::ProductVersion => (1, 6, Kind::String),
            Self::ProductSerial => (1, 7, Kind::String),
            Self::ProductUuid => (1, 8, Kind::Uuid),
            Self::ProductSku => (1, 25, Kind::String),
            Self::ProductFamily => (1, 26, Kind::String),
            Self::BoardVendor => (2, 4, Kind::String),
            Self::BoardName => (2, 5, Kind::String),
            Self::BoardVersion => (2, 6, Kind::String),
            Self::BoardSerial => (2, 7, Kind::String),
            Self::BoardAssetTag => (2, 8, Kind::String),
            Self::ChassisVendor => (3, 4, Kind::String),
            Self::ChassisType => (3, 5, Kind::Chassis),
            Self::ChassisVersion => (3, 6, Kind::String),
            Self::ChassisSerial => (3, 7, Kind::String),
            Self::ChassisAssetTag => (3, 8, Kind::String),
        }
    }
}

/// A table without anything after its last structure.
#[derive(Clone, Copy, Debug)]
pub struct Table<'a> {
    pub bytes: &'a [u8],
    entry: Entry,
}

impl<'a> Table<'a> {
    /// What the first structure that has `field` says of it.
    pub fn value(&self, field: Field) -> Option<Value<'a>> {
        let (kind, ..) = field.place();
        let mut structures = Structures {
            rest: self.bytes,
            left: self.entry.count,
        };
        structures.find_map(|structure| {
            let here = structure.formatted[0] == kind;
            here.then(|| structure.value(field, self.entry.version))?
        })
    }

    /// Calls `emit` with the parts of the name that udev's hardware database
    /// knows the machine by.
    pub fn modalias(&self, mut emit: impl FnMut(char)) {
        // New ones go to the end, as patterns match the start.
        const PARTS: [(&str, Field); 15] = [
            ("bvn", Field::BiosVendor),
            ("bvr", Field::BiosVersion),
            ("bd", Field::BiosDate),
            ("br", Field::BiosRelease),
            ("efr", Field::EcFirmwareRelease),
            ("svn", Field::SysVendor),
            ("pn", Field::ProductName),
            ("pvr", Field::ProductVersion),
            ("rvn", Field::BoardVendor),
            ("rn", Field::BoardName),
            ("rvr", Field::BoardVersion),
            ("cvn", Field::ChassisVendor),
            ("ct", Field::ChassisType),
            ("cvr", Field::ChassisVersion),
            ("sku", Field::ProductSku),
        ];
        "dmi:".chars().for_each(&mut emit);
        for (prefix, field) in PARTS {
            let Some(value) = self.value(field) else {
                continue;
            };
            prefix.chars().for_each(&mut emit);
            value.write(|text| {
                let shown = text.iter().filter(|&&b| b.is_ascii_graphic() && b != b':');
                shown.for_each(|&byte| emit(char::from(byte)));
            });
            emit(':');
        }
    }
}

#[cfg(test)]
mod tests;
