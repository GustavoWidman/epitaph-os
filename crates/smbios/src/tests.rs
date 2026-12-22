extern crate std;

use std::{string::String, vec, vec::Vec};

use super::*;

fn seal(bytes: &mut [u8], at: usize) {
    bytes[at] = 0;
    let sum = bytes.iter().fold(0u8, |sum, &byte| sum.wrapping_add(byte));
    bytes[at] = sum.wrapping_neg();
}

fn entry3(len: u32) -> Vec<u8> {
    let mut bytes = b"_SM3_\0\x18\x03\x00\x00\x01\x00".to_vec();
    bytes.extend(len.to_le_bytes());
    bytes.extend(0x1_2345_6000u64.to_le_bytes());
    seal(&mut bytes, 5);
    bytes
}

fn entry2(size: u8, version: (u8, u8), len: u16, count: u16) -> Vec<u8> {
    let mut table = b"_DMI_\0".to_vec();
    table.extend(len.to_le_bytes());
    table.extend(0xe_0000u32.to_le_bytes());
    table.extend(count.to_le_bytes());
    table.push(0x28);
    seal(&mut table, 5);
    let mut bytes = b"_SM_\0".to_vec();
    bytes.extend([size, version.0, version.1]);
    bytes.resize(16, 0);
    bytes.extend(table);
    seal(&mut bytes[..usize::from(size)], 4);
    bytes
}

fn structure(kind: u8, body: &[u8], strings: &[&str]) -> Vec<u8> {
    let mut bytes = vec![kind, body.len() as u8 + 4, 0, 0];
    bytes.extend(body);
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

const UUID: [u8; 16] = [
    0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];

/// The BIOS, system, board and chassis structures and the end marker.
fn machine() -> Vec<u8> {
    let mut bios = [0u8; 20];
    (bios[0], bios[1], bios[4]) = (1, 2, 3);
    bios[16..20].copy_from_slice(&[4, 15, 0xff, 0xff]);
    let mut system = vec![1, 2, 0, 3];
    system.extend(UUID);
    system.extend([6, 0, 4]);
    [
        structure(0, &bios, &["EDK: II", "1.0 beta", "09/12/2024"]),
        structure(1, &system, &["QEMU", "Virtual Machine", "123", "Family"]),
        structure(2, &[1, 9, 2], &["Maker", "   "]),
        structure(3, &[1, 0x81, 0, 0, 0], &["Case"]),
        structure(END, &[], &[]),
    ]
    .concat()
}

fn text(table: &Table, field: Field) -> Option<String> {
    let mut out = Vec::new();
    table.value(field)?.write(|text| out.extend(text));
    Some(String::from_utf8(out).unwrap())
}

#[test]
fn reads_both_entry_points() {
    let entry = Entry::parse(&entry3(500)).unwrap();
    assert_eq!(
        (entry.size, entry.address, entry.len),
        (24, 0x1_2345_6000, 500)
    );
    assert_eq!((entry.version, entry.count), ((3, 0), None));

    let entry = Entry::parse(&entry2(31, (2, 8), 300, 9)).unwrap();
    assert_eq!((entry.size, entry.address, entry.len), (31, 0xe_0000, 300));
    assert_eq!((entry.version, entry.count), ((2, 8), Some(9)));
    let size = |size| Entry::parse(&entry2(size, (2, 1), 300, 9)).map(|entry| entry.size);
    assert_eq!(size(30), Some(30));
    assert_eq!(size(29), None);
    let version = |minor| Entry::parse(&entry2(31, (2, minor), 1, 1)).unwrap().version;
    assert_eq!(
        [version(0x1f), version(0x21), version(0x33)],
        [(2, 3), (2, 3), (2, 6)]
    );
}

#[test]
fn refuses_damaged_entry_points() {
    for good in [entry3(500), entry2(31, (2, 8), 300, 9)] {
        for at in 0..good.len() {
            let mut bad = good.clone();
            bad[at] ^= 0x10;
            assert_eq!(Entry::parse(&bad), None, "byte {at}");
            assert_eq!(Entry::parse(&good[..at]), None, "{at} bytes");
        }
    }
}

#[test]
fn tells_what_the_machine_is() {
    let bytes = machine();
    let entry = Entry::parse(&entry3(4096)).unwrap();
    let table = entry.table(&bytes);
    let expected = [
        (Field::BiosVendor, Some("EDK: II")),
        (Field::BiosVersion, Some("1.0 beta")),
        (Field::BiosDate, Some("09/12/2024")),
        (Field::BiosRelease, Some("4.15")),
        (Field::EcFirmwareRelease, None),
        (Field::SysVendor, Some("QEMU")),
        (Field::ProductName, Some("Virtual Machine")),
        (Field::ProductVersion, Some("")),
        (Field::ProductSerial, Some("123")),
        (
            Field::ProductUuid,
            Some("00112233-4455-6677-8899-aabbccddeeff"),
        ),
        (Field::ProductSku, Some("")),
        (Field::ProductFamily, Some("Family")),
        (Field::BoardVendor, Some("Maker")),
        // No such string, one of spaces, and a structure that ends before.
        (Field::BoardName, Some("")),
        (Field::BoardVersion, Some("")),
        (Field::BoardSerial, None),
        (Field::ChassisVendor, Some("Case")),
        (Field::ChassisType, Some("1")),
    ];
    for (field, value) in expected {
        assert_eq!(text(&table, field).as_deref(), value, "{field:?}");
    }
    let mut name = String::new();
    table.modalias(|c| name.push(c));
    assert_eq!(
        name,
        "dmi:bvnEDKII:bvr1.0beta:bd09/12/2024:br4.15:svnQEMU:pnVirtualMachine:pvr:\
         rvnMaker:rn:rvr:cvnCase:ct1:cvr:sku:"
    );
}

#[test]
fn a_uuid_is_in_order_before_version_2_6() {
    let bytes = machine();
    let uuid = |minor| {
        let entry = Entry::parse(&entry2(31, (2, minor), 4096, 5)).unwrap();
        text(&entry.table(&bytes), Field::ProductUuid).unwrap()
    };
    assert_eq!(uuid(5), "33221100-5544-7766-8899-aabbccddeeff");
    assert_eq!(uuid(6), "00112233-4455-6677-8899-aabbccddeeff");
    for unset in [[0; 16], [0xff; 16]] {
        let body = [&[0; 4][..], &unset].concat();
        let bytes = structure(1, &body, &[]);
        let entry = Entry::parse(&entry3(4096)).unwrap();
        assert_eq!(entry.table(&bytes).value(Field::ProductUuid), None);
    }
}

#[test]
fn a_table_ends_with_its_last_structure() {
    let machine = machine();
    let later = structure(2, &[0, 0, 0, 1], &["late"]);
    let bytes = [&machine[..], &later, &[0xee; 40]].concat();

    let table = Entry::parse(&entry3(4096)).unwrap().table(&bytes);
    assert_eq!(table.bytes, machine);
    assert_eq!(table.value(Field::BoardSerial), None);

    // A count goes past the marker.
    let entry = Entry::parse(&entry2(31, (2, 8), 4096, 6)).unwrap();
    let table = entry.table(&bytes);
    assert_eq!(table.bytes.len(), machine.len() + later.len());
    assert_eq!(text(&table, Field::BoardSerial).as_deref(), Some("late"));

    let entry = Entry::parse(&entry2(31, (2, 8), 4096, 1)).unwrap();
    assert_eq!(entry.table(&bytes).value(Field::SysVendor), None);
}

#[test]
fn a_table_that_is_cut_off_keeps_what_is_whole() {
    let bytes = machine();
    let whole = Entry::parse(&entry3(4096)).unwrap().table(&bytes);
    for len in 0..bytes.len() {
        let entry = Entry::parse(&entry3(len as u32)).unwrap();
        for table in [entry.table(&bytes), whole.entry.table(&bytes[..len])] {
            assert!(table.bytes.len() <= len);
            for (field, ..) in Field::ALL {
                let value = table.value(field);
                assert!(value.is_none() || value == whole.value(field));
            }
        }
    }
}

#[test]
fn a_structure_shorter_than_its_header_ends_the_table() {
    let machine = machine();
    let first = structure(1, &[1], &["Maker"]);
    for entry in [entry3(4096), entry2(31, (2, 8), 4096, 9)] {
        let entry = Entry::parse(&entry).unwrap();
        for len in 0..4 {
            let bytes = [&first[..], &[2, len, 0, 0, 0, 0], &machine].concat();
            let table = entry.table(&bytes);
            assert_eq!(table.bytes, first, "length {len}");
            assert_eq!(table.value(Field::SysVendor), Some(Value::Text(b"Maker")));
            assert_eq!(table.value(Field::BiosVendor), None);
        }
        assert!(entry.table(&[0; 64]).bytes.is_empty());
        assert!(entry.table(&[]).bytes.is_empty());
    }
}

#[test]
fn reads_nothing_outside_the_region_of_the_table() {
    let regions = [(0x1000, 0x3000), (0x3000, 0x4000), (0x10_0000, 0x1000_0000)];
    let readable = |address, len| super::readable(address, len, regions);
    assert_eq!(readable(0x1800, 0x100), 0x100);
    assert_eq!(readable(0x2fff, 0x100), 1);
    assert_eq!(readable(0x3000, usize::MAX), 0x1000);
    // Before, between and after them.
    for address in [0, 0xfff, 0x4000, 0x1000_0000, u64::MAX] {
        assert_eq!(readable(address, 0x100), 0, "{address:#x}");
    }
    assert_eq!(readable(0x10_0000, u32::MAX as usize), TABLE_MAX);
    assert_eq!(super::readable(1, 9, [(0, u64::MAX)]), 9);
    assert_eq!(super::readable(0, 9, []), 0);
}
