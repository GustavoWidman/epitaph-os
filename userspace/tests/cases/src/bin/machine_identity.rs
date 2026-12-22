//! `/sys/class/dmi/id`: what the firmware says of the machine agrees with
//! its SMBIOS table, and what tells one machine from another is for root.

use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
};

use cases::{namespaces::must, turns::is_epitaph};

const ID: &str = "/sys/class/dmi/id";
const TABLES: &str = "/sys/firmware/dmi/tables";

/// The files that hold a string, with the type of the structure it is in,
/// where that has its number, and who may read it.
const STRINGS: [(&str, u8, usize, u32); 18] = [
    ("bios_vendor", 0, 4, 0o444),
    ("bios_version", 0, 5, 0o444),
    ("bios_date", 0, 8, 0o444),
    ("sys_vendor", 1, 4, 0o444),
    ("product_name", 1, 5, 0o444),
    ("product_version", 1, 6, 0o444),
    ("product_serial", 1, 7, 0o400),
    ("product_sku", 1, 25, 0o444),
    ("product_family", 1, 26, 0o444),
    ("board_vendor", 2, 4, 0o444),
    ("board_name", 2, 5, 0o444),
    ("board_version", 2, 6, 0o444),
    ("board_serial", 2, 7, 0o400),
    ("board_asset_tag", 2, 8, 0o444),
    ("chassis_vendor", 3, 4, 0o444),
    ("chassis_version", 3, 6, 0o444),
    ("chassis_serial", 3, 7, 0o400),
    ("chassis_asset_tag", 3, 8, 0o444),
];

fn main() {
    cases::namespaces::with_sys(|| {
        if !Path::new(ID).exists() {
            assert!(!Path::new("/sys/class/dmi").exists());
            assert!(!Path::new("/sys/firmware/dmi").exists());
            // A Linux that started without UEFI on aarch64 has no table.
            assert!(!is_epitaph(), "the firmware's table is not in /sys");
            println!("the firmware has no SMBIOS table");
            return;
        }
        let link = must(fs::canonicalize(ID), ID);
        assert_eq!(link, Path::new("/sys/devices/virtual/dmi/id"));
        let subsystem = must(fs::canonicalize(format!("{ID}/subsystem")), "subsystem");
        assert_eq!(subsystem, Path::new("/sys/class/dmi"));

        let entry = bytes("smbios_entry_point");
        assert!(entry.starts_with(b"_SM3_") || entry.starts_with(b"_SM_"));
        let sum = entry.iter().fold(0u8, |sum, &byte| sum.wrapping_add(byte));
        assert_eq!(sum, 0, "the checksum of {entry:x?}");
        let table = bytes("DMI");

        for (name, kind, at, perm) in STRINGS {
            let path = format!("{ID}/{name}");
            let there = structure(&table, kind).and_then(|found| string(found, at));
            assert_eq!(Path::new(&path).exists(), there.is_some(), "{path}");
            if let Some(string) = there {
                assert_eq!(field(name), string, "{path}");
                mode(&path, perm);
            }
        }
        assert_ne!(field("sys_vendor"), "");
        let uuid = format!("{ID}/product_uuid");
        if Path::new(&uuid).exists() {
            assert_eq!(field("product_uuid").len(), 36);
            mode(&uuid, 0o400);
        }

        let modalias = field("modalias");
        let vendor: String = field("sys_vendor").split_whitespace().collect();
        assert!(modalias.starts_with("dmi:bvn"), "{modalias}");
        assert!(modalias.contains(&format!(":svn{vendor}:pn")), "{modalias}");
        assert!(modalias.ends_with(':'), "{modalias}");
        assert_eq!(field("uevent"), format!("MODALIAS={modalias}"));
    });
}

/// The one line of a file about the machine.
fn field(name: &str) -> String {
    let path = format!("{ID}/{name}");
    let text = must(fs::read_to_string(&path), &path);
    let line = text.strip_suffix('\n').expect("a newline at the end");
    assert!(!line.contains('\n'), "{path}: {text:?}");
    line.into()
}

/// A file with the firmware's own bytes, which is as long as it says.
fn bytes(name: &str) -> Vec<u8> {
    let path = format!("{TABLES}/{name}");
    mode(&path, 0o400);
    let bytes = must(fs::read(&path), &path);
    assert_eq!(must(fs::metadata(&path), &path).size(), bytes.len() as u64);
    bytes
}

fn mode(path: &str, expected: u32) {
    let mode = must(fs::metadata(path), path).permissions().mode() & 0o777;
    assert_eq!(mode, expected, "{path} has mode {mode:o}");
}

/// The first structure of type `kind`, with its strings.
fn structure(mut table: &[u8], kind: u8) -> Option<&[u8]> {
    while table.len() > 4 {
        let formatted = usize::from(table[1]);
        let strings = table[formatted..].windows(2);
        let end = formatted + strings.into_iter().position(|pair| pair == [0, 0])? + 2;
        if table[0] == kind {
            return Some(&table[..end]);
        }
        table = &table[end..];
    }
    None
}

/// The string whose number is at `at`, empty for number 0. `None` if the
/// structure ends before.
fn string(structure: &[u8], at: usize) -> Option<String> {
    let (formatted, strings) = structure.split_at(usize::from(structure[1]));
    let number = usize::from(*formatted.get(at)?);
    let string = match number.checked_sub(1) {
        Some(index) => strings.split(|&byte| byte == 0).nth(index)?,
        None => b"",
    };
    Some(String::from_utf8(string.into()).unwrap())
}
