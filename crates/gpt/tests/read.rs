use gpt::{crc32, read_partitions, Error, Partition};

const SECTOR: usize = 512;
const SECTORS: u64 = 2048;
const LINUX: [u8; 16] = [
    0xaf, 0x3d, 0xc6, 0x0f, 0x83, 0x84, 0x72, 0x47, 0x8e, 0x79, 0x3d, 0x69, 0xd8, 0x47, 0x7d, 0xe4,
];

/// A disk with a protective MBR and primary and backup tables of 128
/// entries, holding `partitions` as (entry index, first, last).
fn disk(partitions: &[(usize, u64, u64)]) -> Vec<u8> {
    let mut disk = vec![0u8; SECTORS as usize * SECTOR];
    disk[446 + 4] = 0xee;
    disk[510] = 0x55;
    disk[511] = 0xaa;
    let mut entries = vec![0u8; 128 * 128];
    for &(index, first, last) in partitions {
        let entry = &mut entries[index * 128..][..128];
        entry[0..16].copy_from_slice(&LINUX);
        entry[16] = index as u8 + 1;
        entry[32..40].copy_from_slice(&first.to_le_bytes());
        entry[40..48].copy_from_slice(&last.to_le_bytes());
        for (unit, c) in entry[56..].chunks_mut(2).zip("root".encode_utf16()) {
            unit.copy_from_slice(&c.to_le_bytes());
        }
    }
    let entries_crc = crc32(&entries);
    let last = SECTORS - 1;
    for (lba, alternate, entries_lba) in [(1, last, 2), (last, 1, last - 32)] {
        let at = entries_lba as usize * SECTOR;
        disk[at..at + entries.len()].copy_from_slice(&entries);
        let mut header = [0u8; 92];
        header[0..8].copy_from_slice(b"EFI PART");
        header[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        header[12..16].copy_from_slice(&92u32.to_le_bytes());
        header[24..32].copy_from_slice(&lba.to_le_bytes());
        header[32..40].copy_from_slice(&alternate.to_le_bytes());
        header[40..48].copy_from_slice(&34u64.to_le_bytes());
        header[48..56].copy_from_slice(&(last - 33).to_le_bytes());
        header[72..80].copy_from_slice(&entries_lba.to_le_bytes());
        header[80..84].copy_from_slice(&128u32.to_le_bytes());
        header[84..88].copy_from_slice(&128u32.to_le_bytes());
        header[88..92].copy_from_slice(&entries_crc.to_le_bytes());
        let crc = crc32(&header);
        header[16..20].copy_from_slice(&crc.to_le_bytes());
        disk[lba as usize * SECTOR..][..92].copy_from_slice(&header);
    }
    disk
}

fn read(disk: &[u8]) -> Result<Option<Vec<Partition>>, Error<()>> {
    read_partitions(SECTOR, SECTORS, |lba, buf: &mut [u8]| {
        let at = lba as usize * SECTOR;
        buf.copy_from_slice(disk.get(at..at + SECTOR).ok_or(())?);
        Ok(())
    })
}

fn spans(partitions: &[Partition]) -> Vec<(u32, u64, u64)> {
    partitions
        .iter()
        .map(|p| (p.number, p.first_lba, p.last_lba))
        .collect()
}

#[test]
fn crc32_known_answer() {
    assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
}

#[test]
fn partitions_keep_their_entry_numbers() {
    let parts = read(&disk(&[(0, 2048 - 1024, 2048 - 40), (2, 40, 1000)]))
        .unwrap()
        .unwrap();
    assert_eq!(spans(&parts), [(1, 1024, 2008), (3, 40, 1000)]);
    assert_eq!(String::from_utf16(&parts[0].name).unwrap(), "root");
    assert_eq!(parts[0].type_guid, LINUX);
    assert_eq!(parts[1].sectors(), 961);
}

#[test]
fn damaged_primary_falls_back_to_backup() {
    let mut image = disk(&[(0, 100, 200)]);
    image[SECTOR + 30] ^= 1;
    assert_eq!(spans(&read(&image).unwrap().unwrap()), [(1, 100, 200)]);
    let mut image = disk(&[(0, 100, 200)]);
    image[2 * SECTOR + 40] ^= 1;
    assert_eq!(spans(&read(&image).unwrap().unwrap()), [(1, 100, 200)]);
}

#[test]
fn both_tables_damaged_is_corrupt() {
    let mut image = disk(&[(0, 100, 200)]);
    image[SECTOR + 30] ^= 1;
    let last = (SECTORS - 1) as usize * SECTOR;
    image[last + 30] ^= 1;
    assert_eq!(read(&image), Err(Error::Corrupt("header checksum")));
}

#[test]
fn entries_outside_the_usable_range_are_ignored() {
    let parts = read(&disk(&[
        (0, 10, 200),
        (1, 300, 100),
        (2, 300, 5000),
        (3, 50, 60),
    ]))
    .unwrap()
    .unwrap();
    assert_eq!(spans(&parts), [(4, 50, 60)]);
}

#[test]
fn no_protective_mbr_means_no_table() {
    let mut image = disk(&[(0, 100, 200)]);
    image[446 + 4] = 0x83;
    assert_eq!(read(&image), Ok(None));
    assert_eq!(read(&vec![0; SECTORS as usize * SECTOR]), Ok(None));
}

#[test]
fn hostile_headers_do_not_panic() {
    let clean = disk(&[(0, 100, 200)]);
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    for _ in 0..2_000 {
        let mut image = clean.clone();
        for _ in 0..4 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let at = SECTOR + (seed as usize % (SECTOR * 2));
            image[at] = (seed >> 32) as u8;
        }
        let _ = read(&image);
    }
}

#[test]
fn read_errors_propagate() {
    let result = read_partitions(SECTOR, SECTORS, |lba, buf: &mut [u8]| {
        if lba == 1 {
            Err(7)
        } else {
            let mut mbr = [0u8; 512];
            mbr[446 + 4] = 0xee;
            mbr[510] = 0x55;
            mbr[511] = 0xaa;
            buf.copy_from_slice(&mbr);
            Ok(())
        }
    });
    assert_eq!(result, Err(Error::Io(7)));
}
