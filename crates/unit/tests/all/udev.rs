//! What the records of udev's database say of devices.

use std::path::{Path, PathBuf};

use unit::manager::Device;
use unit::name::Name;
use unit::udev::Records;

const DISK: &str = "S:disk/by-label/data\nE:ID_MODEL=Disk\nG:systemd\nQ:systemd\nV:1\n";

fn read(records: &mut Records, key: &str, data: Option<&str>) {
    let path = || Some(PathBuf::from(format!("/sys/devices/{key}")));
    let uevent = |path: &Path| {
        assert_eq!(path, Path::new(&format!("/sys/devices/{key}")));
        Some(format!("MAJOR=8\nDEVNAME={key}\n"))
    };
    records.read(key.into(), data, path, uevent);
}

fn device(records: &Records, name: &str) -> Option<Device> {
    records.devices().get(&Name::new(name)).cloned()
}

#[test]
fn a_record_names_the_directory_the_node_and_the_links() {
    let mut records = Records::default();
    read(&mut records, "sda", Some(DISK));
    let names: Vec<_> = records
        .devices()
        .into_keys()
        .map(|name| name.as_str().to_string())
        .collect();
    assert_eq!(
        names,
        [
            "dev-disk-by\\x2dlabel-data.device",
            "dev-sda.device",
            "sys-devices-sda.device"
        ]
    );
    read(&mut records, "sda", None);
    assert!(records.devices().is_empty());
}

#[test]
fn a_link_is_there_until_no_record_has_it() {
    let mut records = Records::default();
    let link = "dev-disk-by\\x2dlabel-data.device";
    read(&mut records, "sda", Some(DISK));
    read(
        &mut records,
        "sdb",
        Some(&format!("{DISK}E:SYSTEMD_READY=0\n")),
    );
    assert!(device(&records, link).unwrap().ready);
    read(&mut records, "sda", None);
    assert!(!device(&records, link).unwrap().ready);
    read(&mut records, "sdb", None);
    assert!(device(&records, link).is_none());
}
