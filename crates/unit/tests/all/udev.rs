//! What the records of udev's database say of devices.

use std::path::{Path, PathBuf};

use unit::manager::{Device, Disk};
use unit::name::Name;
use unit::udev::{target, Records};

const DISK: &str = "S:disk/by-label/data\nE:ID_MODEL=Disk\nG:systemd\nQ:systemd\nV:1\n";

fn read(records: &mut Records, key: &str, data: Option<&str>) -> bool {
    let path = || Some(PathBuf::from(format!("/sys/devices/{key}")));
    let file = |path: &Path| {
        assert_eq!(path, Path::new(&format!("/sys/devices/{key}/uevent")));
        Some(format!("MAJOR=8\nDEVNAME={key}\n"))
    };
    records.read(key.into(), data, path, file)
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
fn a_record_tells_which_disk_it_is_of() {
    let disk = |directory: &str, uevent: &str| {
        let mut records = Records::default();
        let file = |path: &Path| match path.to_str().unwrap() {
            "/sys/devices/sda/diskseq" => Some("7\n".into()),
            path if path.ends_with("/uevent") => Some(uevent.into()),
            _ => None,
        };
        let path = || Some(PathBuf::from(directory));
        records.read("b8:1".into(), Some(DISK), path, file);
        let devices = records.devices();
        let disk = devices.values().next().unwrap().disk;
        assert!(devices.values().all(|device| device.disk == disk));
        disk
    };
    let is = |minor| {
        Some(Disk {
            number: (8, minor),
            sequence: 7,
        })
    };
    let whole = "MAJOR=8\nMINOR=0\nDEVNAME=sda\nDEVTYPE=disk\n";
    assert_eq!(disk("/sys/devices/sda", whole), is(0));
    let part = "MAJOR=8\nMINOR=1\nDEVNAME=sda1\nDEVTYPE=partition\n";
    assert_eq!(disk("/sys/devices/sda/sda1", part), is(1));
    let line = "MAJOR=4\nMINOR=64\nDEVNAME=ttyS0\n";
    assert_eq!(disk("/sys/devices/ttyS0", line), None);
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

#[test]
fn a_record_that_says_the_same_changes_nothing() {
    let mut records = Records::default();
    assert!(read(&mut records, "sda", Some(DISK)));
    assert!(!read(&mut records, "sda", Some(DISK)));
    // Of these systemd knows nothing.
    let other = DISK.replace("ID_MODEL=Disk", "ID_MODEL=Other");
    assert!(!read(&mut records, "sda", Some(&other)));
    // A record without the tag is not for systemd.
    let foreign = DISK.replace("systemd", "seat");
    assert!(!read(&mut records, "sdb", Some(&foreign)));
    assert!(!read(&mut records, "sdb", None));
}

#[test]
fn whatever_the_manager_knows_of_a_device_is_a_change() {
    let with = |line: &str| format!("{DISK}{line}\n");
    for other in [
        with("E:SYSTEMD_READY=0"),
        with("E:SYSTEMD_WANTS=a.service"),
        with("E:SYSTEMD_ALIAS=/dev/other"),
        with("S:disk/by-uuid/1"),
        DISK.replace("by-label/data", "by-label/more"),
        DISK.replace("Q:systemd\n", ""),
    ] {
        let mut records = Records::default();
        read(&mut records, "sda", Some(DISK));
        let before = records.devices();
        assert!(read(&mut records, "sda", Some(&other)), "{other}");
        assert_ne!(records.devices(), before, "{other}");
        assert!(read(&mut records, "sda", Some(DISK)), "back from {other}");
        assert_eq!(records.devices(), before, "back from {other}");
    }
    let mut records = Records::default();
    read(&mut records, "sda", Some(DISK));
    assert!(read(&mut records, "sda", None));
}

#[test]
fn a_move_in_sys_is_a_change() {
    let mut records = Records::default();
    let mut at = |path: &str| {
        let path = PathBuf::from(path);
        records.read("n2".into(), Some(DISK), || Some(path), |_| None)
    };
    assert!(at("/sys/devices/net/eth0"));
    assert!(!at("/sys/devices/net/eth0"));
    assert!(at("/sys/devices/net/lan"));
}

#[test]
fn records_that_are_gone_are_a_change() {
    let mut records = Records::default();
    read(&mut records, "sda", Some(DISK));
    read(&mut records, "sdb", Some(DISK));
    assert!(!records.retain(&["sda", "sdb", "sdc"].map(String::from).into()));
    assert!(records.retain(&["sdb".to_string()].into()));
    assert!(device(&records, "dev-sda.device").is_none());
    assert!(device(&records, "dev-sdb.device").is_some());
}

#[test]
fn a_link_leads_to_its_device() {
    let leads = |link, text| target(link, text).map(|path| path.to_str().unwrap().to_string());
    assert_eq!(
        leads("/sys/dev/char/4:64", "../../devices/pnp0/00:04/tty/ttyS0").unwrap(),
        "/sys/devices/pnp0/00:04/tty/ttyS0"
    );
    assert_eq!(
        leads(
            "/sys/bus/pci/devices/0000:00:01.0",
            "../../../devices/pci0000:00/0000:00:01.0"
        )
        .unwrap(),
        "/sys/devices/pci0000:00/0000:00:01.0"
    );
    for (link, text) in [
        ("/sys/class/net/eth0", "/sys/devices/net/eth0"),
        ("/sys/class/net/eth0", "../../module/e1000"),
        ("/sys/class/net/eth0", "../../devices"),
        ("/sys/class/net/eth0", "../../../../devices/net/eth0"),
    ] {
        assert_eq!(leads(link, text), None, "{text}");
    }
}
