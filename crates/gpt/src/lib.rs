//! Reads GUID partition tables.
//!
//! A GPT disk starts with a protective MBR in sector 0, whose one partition
//! of type `0xee` covers the disk so MBR-only tools leave it alone. Sector 1
//! holds the primary header, which points at an array of partition entries;
//! the last sector holds a backup header with its own copy of the array. Both
//! carry CRC32s, so a damaged primary falls back to the backup, as Linux
//! does. Partitions are numbered by their entry's place in the array, from 1,
//! with unused entries keeping their numbers.

#![no_std]

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;

const SIGNATURE: &[u8; 8] = b"EFI PART";
const MIN_HEADER_LEN: usize = 92;
const MIN_ENTRY_LEN: usize = 128;
/// The most entries a table may hold. The usual table has 128; a bound
/// keeps a hostile header from making the reader allocate without limit.
const MAX_ENTRIES: u32 = 1024;
const MBR_SIGNATURE: [u8; 2] = [0x55, 0xaa];
const MBR_PROTECTIVE: u8 = 0xee;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error<E> {
    /// Reading a sector failed.
    Io(E),
    /// Neither header is usable: what was wrong with the primary.
    Corrupt(&'static str),
}

/// One partition. `first_lba..=last_lba` lies inside the disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Partition {
    /// The partition's number, from 1: its entry's index plus one.
    pub number: u32,
    pub first_lba: u64,
    pub last_lba: u64,
    pub type_guid: [u8; 16],
    pub unique_guid: [u8; 16],
    /// The name as UTF-16LE code units, without the trailing zeros.
    pub name: Vec<u16>,
}

impl Partition {
    pub fn sectors(&self) -> u64 {
        self.last_lba - self.first_lba + 1
    }
}

/// The partitions of a disk of `sectors` sectors of `sector_size` bytes,
/// which `read` reads one sector at a time into a buffer of that size.
///
/// A disk without a protective MBR and a GPT signature has no partitions:
/// `Ok(None)`. A disk that has them but no usable header is `Corrupt`.
pub fn read_partitions<E>(
    sector_size: usize,
    sectors: u64,
    mut read: impl FnMut(u64, &mut [u8]) -> Result<(), E>,
) -> Result<Option<Vec<Partition>>, Error<E>> {
    if sector_size < 512 || !sector_size.is_power_of_two() || sectors < 3 {
        return Ok(None);
    }
    let mut sector = vec![0; sector_size];
    read(0, &mut sector).map_err(Error::Io)?;
    if !is_protective_mbr(&sector) {
        return Ok(None);
    }
    read(1, &mut sector).map_err(Error::Io)?;
    if sector[..8] != *SIGNATURE {
        return Ok(None);
    }
    let last = sectors - 1;
    let primary = Header::parse(&sector, 1, sectors);
    if let Ok(header) = &primary {
        if let Ok(partitions) = header.partitions(sector_size, sectors, &mut read)? {
            return Ok(Some(partitions));
        }
    }
    let backup_lba = match &primary {
        Ok(header) if header.alternate_lba < sectors => header.alternate_lba,
        _ => last,
    };
    read(backup_lba, &mut sector).map_err(Error::Io)?;
    let backup = Header::parse(&sector, backup_lba, sectors);
    if let Ok(header) = backup {
        if let Ok(partitions) = header.partitions(sector_size, sectors, &mut read)? {
            return Ok(Some(partitions));
        }
    }
    Err(Error::Corrupt(match primary {
        Ok(_) => "partition entries checksum",
        Err(what) => what,
    }))
}

fn is_protective_mbr(sector: &[u8]) -> bool {
    sector[510..512] == MBR_SIGNATURE
        && (0..4).any(|slot| sector[446 + slot * 16 + 4] == MBR_PROTECTIVE)
}

struct Header {
    alternate_lba: u64,
    first_usable: u64,
    last_usable: u64,
    entries_lba: u64,
    entries: u32,
    entry_len: usize,
    entries_crc: u32,
}

impl Header {
    /// The header in `sector`, which was read from `lba` of a disk of
    /// `sectors` sectors.
    fn parse(sector: &[u8], lba: u64, sectors: u64) -> Result<Header, &'static str> {
        if sector[..8] != *SIGNATURE {
            return Err("header signature");
        }
        let len = u32_at(sector, 12) as usize;
        if !(MIN_HEADER_LEN..=sector.len()).contains(&len) {
            return Err("header size");
        }
        let mut copy = sector[..len].to_vec();
        copy[16..20].fill(0);
        if crc32(&copy) != u32_at(sector, 16) {
            return Err("header checksum");
        }
        if u64_at(sector, 24) != lba {
            return Err("header location");
        }
        let header = Header {
            alternate_lba: u64_at(sector, 32),
            first_usable: u64_at(sector, 40),
            last_usable: u64_at(sector, 48),
            entries_lba: u64_at(sector, 72),
            entries: u32_at(sector, 80),
            entry_len: u32_at(sector, 84) as usize,
            entries_crc: u32_at(sector, 88),
        };
        if header.first_usable > header.last_usable || header.last_usable >= sectors {
            return Err("usable range");
        }
        if header.entries > MAX_ENTRIES
            || header.entry_len < MIN_ENTRY_LEN
            || !header.entry_len.is_multiple_of(8)
            || header.entry_len > sector.len()
        {
            return Err("entry array size");
        }
        let array_sectors =
            (u64::from(header.entries) * header.entry_len as u64).div_ceil(sector.len() as u64);
        let array_end = header.entries_lba.checked_add(array_sectors);
        if header.entries_lba < 2 || array_end.is_none_or(|end| end > sectors) {
            return Err("entry array location");
        }
        Ok(header)
    }

    /// Reads and checks the entry array: `Ok(Err(_))` when its checksum
    /// does not match.
    fn partitions<E>(
        &self,
        sector_size: usize,
        sectors: u64,
        read: &mut impl FnMut(u64, &mut [u8]) -> Result<(), E>,
    ) -> Result<Result<Vec<Partition>, ()>, Error<E>> {
        let bytes = self.entries as usize * self.entry_len;
        let mut array = vec![0; bytes.div_ceil(sector_size) * sector_size];
        for (index, chunk) in array.chunks_mut(sector_size).enumerate() {
            read(self.entries_lba + index as u64, chunk).map_err(Error::Io)?;
        }
        array.truncate(bytes);
        if crc32(&array) != self.entries_crc {
            return Ok(Err(()));
        }
        let partitions = array
            .chunks(self.entry_len)
            .enumerate()
            .filter_map(|(index, entry)| {
                let partition = Partition {
                    number: index as u32 + 1,
                    type_guid: entry[0..16].try_into().unwrap(),
                    unique_guid: entry[16..32].try_into().unwrap(),
                    first_lba: u64_at(entry, 32),
                    last_lba: u64_at(entry, 40),
                    name: entry[56..128]
                        .chunks(2)
                        .map(|unit| u16::from_le_bytes([unit[0], unit[1]]))
                        .take_while(|&unit| unit != 0)
                        .collect(),
                };
                let used = partition.type_guid != [0; 16];
                let inside = partition.first_lba <= partition.last_lba
                    && partition.first_lba >= self.first_usable
                    && partition.last_lba <= self.last_usable.min(sectors - 1);
                (used && inside).then_some(partition)
            })
            .collect();
        Ok(Ok(partitions))
    }
}

fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

fn u64_at(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

/// The CRC32 of IEEE 802.3, which GPT uses for its header and entry array.
pub fn crc32(bytes: &[u8]) -> u32 {
    const TABLE: [u32; 256] = {
        let mut table = [0; 256];
        let mut index = 0;
        while index < 256 {
            let mut crc = index as u32;
            let mut bit = 0;
            while bit < 8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ 0xedb8_8320
                } else {
                    crc >> 1
                };
                bit += 1;
            }
            table[index] = crc;
            index += 1;
        }
        table
    };
    !bytes.iter().fold(!0u32, |crc, &byte| {
        TABLE[((crc ^ u32::from(byte)) & 0xff) as usize] ^ (crc >> 8)
    })
}
