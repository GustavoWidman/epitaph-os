//! A volume of Cairn for the samples, and what the checks say of others.

use alloc::{
    string::{String, ToString},
    vec,
    vec::Vec,
};

use super::sample;
use crate::{parts::*, Bytes, Record, Why};

/// The number of its filesystem, which is on a disk of its own.
const VOLUME: u32 = 90;

/// Gives `record` a volume with two files that have no name.
pub fn add(record: &mut Record) {
    let first = record.disk_filesystems[0].clone();
    record.disk_filesystems.push(DiskFilesystem {
        number: VOLUME,
        disk: Bytes(b"vdq".to_vec()),
        disk_device: 0xfe0_0100,
        partition: 0,
        device: 0xfe0_0100,
        is_protected: false,
        sequence: 0,
        is_frozen: false,
        source: Bytes(b"/dev/vdq".to_vec()),
        options: Bytes(Vec::new()),
        unnamed: Vec::new(),
        ..first
    });
    let file = |inode, is_linkable| UnnamedNode { inode, is_linkable };
    record.cairn_volumes = vec![CairnVolume {
        filesystem: VOLUME,
        generation: 0x1_0000_0007,
        index: 3 << 16,
        unnamed: vec![file(2, false), file(0x1_0000_0002, true)],
    }];
}

fn after(change: impl FnOnce(&mut CairnVolume, &mut DiskFilesystem)) -> String {
    let mut record = sample::x86();
    let filesystem = record.disk_filesystems.last_mut().unwrap();
    change(&mut record.cairn_volumes[0], filesystem);
    match sample::check(&record) {
        Ok(()) => "fits".to_string(),
        Err(error) => error.to_string(),
    }
}

#[test]
fn a_volume_is_a_filesystem_on_a_disk() {
    assert_eq!(after(|_, _| ()), "fits");
    let none = after(|volume, _| volume.filesystem = 91);
    assert_eq!(none, "cairn volume: no such filesystem");
    let zero = after(|volume, _| volume.filesystem = 0);
    assert_eq!(zero, "cairn volume: numbers out of order");
    let mut record = sample::x86();
    record.cairn_volumes.push(record.cairn_volumes[0].clone());
    let two = sample::check(&record).unwrap_err();
    assert_eq!(two.to_string(), "cairn volume: numbers out of order");
}

#[test]
fn a_volume_has_nothing_of_another_kind() {
    let changes: [fn(&mut DiskFilesystem); 4] = [
        |filesystem| filesystem.sequence = 1,
        |filesystem| filesystem.is_frozen = true,
        |filesystem| {
            filesystem.unnamed = vec![UnnamedFile {
                inode: 12,
                generation: 0,
                is_linkable: false,
            }];
        },
        |filesystem| {
            filesystem.fat = Some(FatVolume {
                table: 512,
                last_inode: 1,
                files: Vec::new(),
            });
        },
    ];
    for change in changes {
        let other = after(|_, filesystem| change(filesystem));
        assert_eq!(other, "cairn volume: a filesystem of another kind");
    }
}

#[test]
fn a_file_of_a_volume_is_there_once() {
    let wanted = "cairn volume: files out of order";
    let twice = after(|volume, _| volume.unnamed[1].inode = 2);
    assert_eq!(twice, wanted);
    let back = after(|volume, _| volume.unnamed.swap(0, 1));
    assert_eq!(back, wanted);
    let root = after(|volume, _| volume.unnamed[0].inode = 1);
    assert_eq!(root, "cairn volume: a root without a name");
}

#[test]
fn a_section_has_room_for_so_many_files() {
    let mut record = sample::x86();
    let file = |inode| UnnamedNode {
        inode,
        is_linkable: false,
    };
    let mut with = |count: usize| {
        record.cairn_volumes[0].unnamed = (2..).take(count).map(file).collect();
        record.write(super::Whole::default()).map(|_| ())
    };
    assert_eq!(with(CairnVolume::MOST), Ok(()));
    let more = with(CairnVolume::MOST + 1).unwrap_err();
    assert!(matches!(more.why, Why::Value(_)), "{more}");
}

#[test]
fn each_filesystem_is_of_one_kind() {
    let mut record = sample::x86();
    let volumes = &record.cairn_volumes;
    let kinds = record.disk_filesystems.iter();
    let kinds: Vec<_> = kinds.map(|at| at.kind(volumes)).collect();
    assert_eq!(kinds, [DiskKind::Ext4, DiskKind::Cairn(&volumes[0])]);
    let fat = FatVolume {
        table: 512,
        last_inode: 1,
        files: Vec::new(),
    };
    record.disk_filesystems[0].fat = Some(fat.clone());
    let kind = record.disk_filesystems[0].kind(&record.cairn_volumes);
    assert_eq!(kind, DiskKind::Fat(&fat));
}
