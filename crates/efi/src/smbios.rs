//! What the firmware says of the machine's processor, for one fault of the
//! services that only the maker of the machine tells of.

/// Where the structures of an entry point are, and how many bytes they have
/// at most. `None` for bytes that are neither kind of entry point.
pub fn structures(entry_point: &[u8]) -> Option<(u64, usize)> {
    if entry_point.starts_with(b"_SM3_") {
        let length = u32::from_le_bytes(*entry_point.get(12..)?.first_chunk()?);
        let address = u64::from_le_bytes(*entry_point.get(16..)?.first_chunk()?);
        return Some((address, length as usize));
    }
    if entry_point.starts_with(b"_SM_") {
        let length = u16::from_le_bytes(*entry_point.get(22..)?.first_chunk()?);
        let address = u32::from_le_bytes(*entry_point.get(24..)?.first_chunk()?);
        return Some((address.into(), length.into()));
    }
    None
}

/// The least bytes that hold either kind of entry point.
pub const ENTRY_POINT: usize = 31;

/// Whether the firmware of the machine with these `structures` sets no clock
/// until it was told of virtual addresses: the first processor is an Ampere
/// eMAG, Altra or Altra Max, whose `SetTime` stops with an exception
/// otherwise. An Altra has the number of its system on a chip in place of the
/// processor's, and all have a version that says what they are.
pub fn needs_address_map(structures: &[u8]) -> bool {
    const PROCESSOR: u8 = 4;
    const NUMBER: usize = 8;
    const VERSION: usize = 16;
    const VERSIONS: [&[u8]; 2] = [b"Ampere(TM) Altra(TM) Processor", b"eMAG"];
    let Some(processor) = Structures(structures).find(|one| one.kind == PROCESSOR) else {
        return false;
    };
    let number = processor.fields.get(NUMBER..).and_then(<[u8]>::first_chunk);
    let is_altra = number.is_some_and(|number| {
        matches!(
            u32::from_le_bytes(*number) & 0xffff_000f,
            0x0a16_0001 | 0x0a16_0002
        )
    });
    let version = processor.fields.get(VERSION);
    let version = version.and_then(|&index| processor.string(index));
    is_altra
        || version.is_some_and(|version| VERSIONS.iter().any(|known| version.starts_with(known)))
}

struct Structure<'a> {
    kind: u8,
    fields: &'a [u8],
    /// The strings, each with the zero that ends it.
    strings: &'a [u8],
}

impl<'a> Structure<'a> {
    /// The string that a field names, which count from one.
    fn string(&self, index: u8) -> Option<&'a [u8]> {
        let index = usize::from(index).checked_sub(1)?;
        self.strings
            .split(|&byte| byte == 0)
            .nth(index)
            .filter(|string| !string.is_empty())
    }
}

struct Structures<'a>(&'a [u8]);

impl<'a> Iterator for Structures<'a> {
    type Item = Structure<'a>;

    fn next(&mut self) -> Option<Structure<'a>> {
        const HEADER: usize = 4;
        let &[kind, length, ..] = self.0 else {
            return None;
        };
        let length = usize::from(length);
        if length < HEADER {
            return None;
        }
        let (fields, rest) = self.0.split_at_checked(length)?;
        // Two zeros end the strings, also where there are none.
        let end = rest.windows(2).position(|pair| pair == [0, 0])?;
        self.0 = &rest[end + 2..];
        Some(Structure {
            kind,
            fields,
            strings: &rest[..=end],
        })
    }
}

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};

    use super::*;

    fn structure(kind: u8, fields: &[u8], strings: &[&str]) -> Vec<u8> {
        let mut bytes = vec![kind, 4 + fields.len() as u8, 0, 0];
        bytes.extend(fields);
        for string in strings {
            bytes.extend(string.as_bytes());
            bytes.push(0);
        }
        if strings.is_empty() {
            bytes.push(0);
        }
        bytes.push(0);
        bytes
    }

    /// The structures of a machine whose first processor is this one.
    fn machine(number: u32, version: &str) -> Vec<u8> {
        let mut fields = [0; 20];
        fields[4..8].copy_from_slice(&number.to_le_bytes());
        // Its socket, its maker and its version.
        (fields[0], fields[3], fields[12]) = (1, 2, 3);
        let mut bytes = structure(0, &[1, 2], &["Vendor", "Version"]);
        bytes.extend(structure(9, &[0], &[]));
        bytes.extend(structure(4, &fields, &["CPU 0", "Maker", version]));
        bytes.extend(structure(127, &[], &[]));
        bytes
    }

    #[test]
    fn the_machines_that_need_it_are_found() {
        for (number, version) in [
            (0x0a16_0001, "x"),
            (0x0a16_f002, "x"),
            (0, "eMAG"),
            (0, "Ampere(TM) Altra(TM) Processor Q80-30"),
        ] {
            assert!(needs_address_map(&machine(number, version)), "{version}");
        }
        assert!(!needs_address_map(&machine(0x413f_d0c1, "virt-9.2")));
        assert!(!needs_address_map(&machine(0x0a16_0003, "Ampere")));
    }

    #[test]
    fn broken_structures_end_the_search() {
        assert!(!needs_address_map(&[]));
        let whole = machine(0, "eMAG");
        for end in 0..whole.len() {
            // Whatever is cut off, this ends.
            needs_address_map(&whole[..end]);
        }
        assert!(!needs_address_map(&[4, 0, 0, 0, 0, 0]));
        assert!(!needs_address_map(&structure(4, &[0; 2], &[])));
    }

    #[test]
    fn both_entry_points_are_read() {
        let mut new = vec![0; ENTRY_POINT];
        new[..5].copy_from_slice(b"_SM3_");
        new[12..16].copy_from_slice(&300u32.to_le_bytes());
        new[16..24].copy_from_slice(&0x1_2345_6000u64.to_le_bytes());
        assert_eq!(structures(&new), Some((0x1_2345_6000, 300)));
        let mut old = vec![0; ENTRY_POINT];
        old[..4].copy_from_slice(b"_SM_");
        old[22..24].copy_from_slice(&200u16.to_le_bytes());
        old[24..28].copy_from_slice(&0xf_0000u32.to_le_bytes());
        assert_eq!(structures(&old), Some((0xf_0000, 200)));
        assert_eq!(structures(&[0; ENTRY_POINT]), None);
    }
}
