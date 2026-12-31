use super::sample;
use crate::{
    inodes::on_disk,
    parts::{DiskInodes, NamedFile, Watch},
    section::MOST_BYTES,
    Record, Why,
};

fn after(change: impl FnOnce(&mut Record)) -> String {
    let mut record = sample::x86();
    change(&mut record);
    let checked = sample::check(&record);
    checked.map_or_else(|error| error.to_string(), |()| "fits".into())
}

#[test]
fn a_file_on_a_disk_counts_once_whoever_has_it() {
    let files = |record: &Record| record.files_on_disks().unwrap();
    let mut record = sample::x86();
    // A root, one that is watched too, one of an overlay, a removed one, and
    // where an overlay makes files.
    let own = [2, 12, 30, 77, 80, 81, 82].map(|inode| (1, inode));
    assert_eq!(files(&record), own);
    let file = record.named_files.iter().find(|file| file.mounted == 1);
    let file = NamedFile {
        number: 100,
        inode: Some(3),
        ..file.unwrap().clone()
    };
    record.named_files.push(file);
    record.watches[0].watches.push(Watch {
        descriptor: 9,
        mask: 1,
        filesystem: 1,
        inode: 1 << 32,
    });
    let all = [2, 3, 12, 30, 77, 80, 81, 82, 1 << 32].map(|inode| (1, inode));
    assert_eq!(files(&record), all);
    record.disk_filesystems.clear();
    assert_eq!(files(&record), []);
}

#[test]
fn what_a_disk_has_of_many_files_is_found() {
    let mut record = sample::x86();
    record.disk_inodes.clear();
    let slot = |inode: u64| [inode.to_le_bytes(); 32].concat();
    let numbers = |step: usize| (1..=9000).step_by(step);
    for (filesystem, step) in [(1, 3), (2, 2)] {
        let inodes = numbers(step).map(|inode| Ok((inode, slot(inode))));
        record.add_disk_inodes(filesystem, inodes).unwrap();
    }
    let sections = &record.disk_inodes;
    // Each fits in a section.
    let bytes = |own: &DiskInodes| own.inodes.len() * 256;
    assert!(sections.iter().all(|own| bytes(own) < MOST_BYTES / 2));
    assert!(sections.len() > 4);
    for (filesystem, step) in [(1, 3), (2, 2)] {
        for inode in 0..=9001 {
            let is_there = numbers(step).any(|own| own == inode);
            let wanted = is_there.then(|| slot(inode));
            let found = on_disk(sections, filesystem, inode);
            assert_eq!(found, wanted.as_deref(), "{filesystem} {inode}");
        }
    }
    assert_eq!(on_disk(sections, 3, 1), None);
    assert_eq!(on_disk(&[], 1, 1), None);
    let fails = [Err(Why::NoMemory)].into_iter();
    assert_eq!(record.add_disk_inodes(4, fails), Err(Why::NoMemory));
}

#[test]
fn inodes_of_a_disk_are_in_order_and_whole() {
    let wanted = "disk inodes: inodes out of order";
    let twice = |record: &mut Record| {
        let again = record.disk_inodes[0].clone();
        record.disk_inodes.push(again);
    };
    assert_eq!(after(twice), wanted);
    let turned = |record: &mut Record| record.disk_inodes[0].inodes.reverse();
    assert_eq!(after(turned), wanted);
    let wanted = "disk inodes: no such filesystem";
    let in_memory = |record: &mut Record| record.disk_inodes[0].filesystem = 2;
    assert_eq!(after(in_memory), wanted);
    let wanted = "disk inodes: no inodes of ext4";
    let short = |record: &mut Record| record.disk_inodes[0].inodes[1].bytes.0.truncate(127);
    assert_eq!(after(short), wanted);
    let none = |record: &mut Record| record.disk_inodes[0].inodes.clear();
    assert_eq!(after(none), wanted);
}
