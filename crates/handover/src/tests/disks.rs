//! Disks made of files and of others: what a record says of them, and the order
//! in which the next kernel makes them.

use alloc::{string::ToString, vec, vec::Vec};

use super::sample;
use crate::{
    parts::*,
    section::Section,
    stack::{lower_first, NoOrder, Step, MOST_ON_EACH_OTHER},
    Bytes, Record, Why,
};

/// Partitions of a disk that a driver finds, and another such disk.
const HARDWARE: [u64; 2] = [0xfe11, 0xfe12];
const OTHER: u64 = 0xfe20;
/// Loop disks: one with partitions, one without a file and one on a mapped disk.
const LOOP: u64 = 0x700;
const EMPTY_LOOP: u64 = 0x701;
const LOOP_ON_MAPPED: u64 = 0x709;
const PARTITION: u64 = 0x1_0300;
/// Mapped disks: one of all targets without a key, and two of those with one.
const VOLUME: u64 = 0xfd00;
const SECRET: u64 = 0xfd01;
const SWAP: u64 = 0xfd05;
/// Disks in memory: one without a size and one with pages.
const NEW_MEMORY: u64 = 0xfc00;
const MEMORY: u64 = 0xfc01;

fn linear(device: u64, start: u64) -> TargetKind {
    TargetKind::Linear(TargetPart { device, start })
}

fn crypt(device: u64, key: CryptKey) -> CryptTarget {
    CryptTarget {
        part: TargetPart {
            device,
            start: 4096,
        },
        key,
        first: 8,
        unit: 512,
        options: CryptOptions::NO_READ_WORKQUEUE,
    }
}

pub fn add(record: &mut Record) {
    let mut files = record.files.iter();
    let on_disk = |file: &&File| {
        let To::Node(node) = &file.to else {
            return false;
        };
        node.place == Place { mount: 4, file: 7 }
    };
    let model = files.find(on_disk).unwrap().clone();
    let number = record.files.last().unwrap().number + 1;
    record.files.push(File {
        number,
        notice: None,
        ..model
    });
    let lower = |name: &[u8], disk, partition, first| LowerDisk {
        part: DiskPart {
            name: Bytes(name.to_vec()),
            disk,
            is_disk_protected: partition == 0,
            partition,
            device: disk + u64::from(partition),
            is_protected: partition == 1,
            len: 1 << 30,
        },
        first,
    };
    record.lower_disks = vec![
        lower(b"vdb", OTHER - 0x10, 1, 0x1357_9bdf),
        lower(b"vdb", OTHER - 0x10, 2, 0x1357_9bdf),
        lower(b"vdc", OTHER, 0, 0x0246_8ace),
    ];
    let mapped = |device, name: &[u8], uuid: &[u8]| MappedDisk {
        device,
        name: Bytes(name.to_vec()),
        uuid: Bytes(uuid.to_vec()),
        events: 3,
        is_suspended: false,
        goes_when_closed: true,
        sequence: 21,
        read_ahead: 256,
        is_protected: false,
        table: None,
        next: None,
    };
    let table = |is_read_only, targets| {
        Some(MappedTable {
            is_read_only,
            targets,
        })
    };
    record.mapped_disks = vec![
        MappedDisk {
            table: table(true, 4),
            ..mapped(VOLUME, b"vg-root", b"LVM-1")
        },
        MappedDisk {
            is_suspended: true,
            goes_when_closed: false,
            table: table(false, 1),
            next: table(false, 1),
            ..mapped(SECRET, b"secret", b"CRYPT-LUKS2-1")
        },
        MappedDisk {
            table: table(false, 1),
            ..mapped(SWAP, b"swap", b"")
        },
    ];
    let target = |disk, is_next, sectors, kind| MappedTarget {
        disk,
        is_next,
        sectors,
        kind,
    };
    let flakey = TargetKind::Flakey(FlakeyTarget {
        part: TargetPart {
            device: LOOP,
            start: 16,
        },
        up: 5,
        down: 6,
        faults: Faults::READS_FAIL.with(Faults::WRITES_VANISH),
        since: 0x1234_5678,
    });
    let ring = RingKey {
        key: Payload((1..=32).collect()),
        kind: Bytes(b"logon".into()),
        name: Bytes(b"cryptsetup:1".into()),
    };
    let whole = TargetKind::Crypt(crypt(OTHER, CryptKey::Wiped(64)));
    let of_partition = TargetKind::Crypt(crypt(PARTITION + 1, CryptKey::Ring(ring)));
    let of_table = CryptTarget {
        part: TargetPart {
            device: HARDWARE[1],
            start: 0,
        },
        first: 0,
        unit: 4096,
        options: CryptOptions::ALLOW_DISCARDS.with(CryptOptions::COUNT_UNITS),
        ..crypt(0, CryptKey::Bytes(Payload((101..=164).collect())))
    };
    record.mapped_targets = vec![
        target(VOLUME, false, 4096, linear(HARDWARE[0], 2048)),
        target(VOLUME, false, 1024, flakey),
        target(VOLUME, false, 7, TargetKind::Zero),
        target(VOLUME, false, 9, TargetKind::Error),
        target(SECRET, false, 1 << 20, whole),
        target(SECRET, true, 512, of_partition),
        target(SWAP, false, 1 << 15, TargetKind::Crypt(of_table)),
    ];
    let mut name = [0; 64];
    name[..9].copy_from_slice(b"image.raw");
    let partition = |number, device, start, sectors| LoopPartition {
        number,
        device,
        start,
        sectors,
        label: Bytes(b"root".into()),
        uuid: Bytes(b"0fc63daf".into()),
        is_protected: number == 3,
    };
    let file = LoopFile {
        on: LoopOn::File(number),
        offset: 4096,
        size_limit: 1 << 30,
        sectors: 1 << 14,
        block: 512,
        flags: 12,
        name,
        partitions: vec![
            partition(1, PARTITION, 34, 2048),
            partition(3, PARTITION + 1, 4096, 8192),
        ],
    };
    let on_mapped = LoopFile {
        on: LoopOn::Device(LoopDevice {
            device: VOLUME,
            place: Place { mount: 2, file: 4 },
            flags: 0o100_002,
        }),
        sectors: 5136,
        partitions: Vec::new(),
        ..file.clone()
    };
    let disk = |device, sequence, file| LoopDisk {
        device,
        sequence,
        read_ahead: 64,
        is_protected: device == EMPTY_LOOP,
        file,
    };
    record.loop_disks = vec![
        disk(LOOP, 19, Some(file)),
        disk(EMPTY_LOOP, 4, None),
        disk(LOOP_ON_MAPPED, 22, Some(on_mapped)),
    ];
    add_in_memory(record);
}

/// Adds the disks in memory. The one with pages has two parts, of which the
/// second has nothing.
fn add_in_memory(record: &mut Record) {
    let part = |pages, objects| StorePart {
        pages,
        filled: pages / 4,
        whole_ever: pages / 2,
        bytes: pages * 1000,
        objects,
    };
    let store = MemoryStore {
        pages: 3000,
        algorithm: Bytes(b"lz4".into()),
        most_frames: 9,
        failed_reads: 1,
        failed_writes: 2,
        erased: 3,
        parts: vec![part(8, vec![0, 5, 1]), part(0, vec![0, 0, 0])],
    };
    let disk = |device, sequence, limit, store| MemoryDisk {
        device,
        sequence,
        read_ahead: 256,
        is_protected: false,
        limit,
        store,
    };
    let chosen = MemoryStore {
        pages: 0,
        algorithm: Bytes(b"zstd".into()),
        most_frames: 0,
        failed_reads: 0,
        failed_writes: 0,
        erased: 0,
        parts: Vec::new(),
    };
    record.memory_disks = vec![
        disk(NEW_MEMORY, 23, 0, Some(chosen)),
        disk(MEMORY, 24, 1 << 20, Some(store)),
    ];
    let list = |list, frames: &[u32], uses: &[u32]| MemoryFrames {
        disk: MEMORY,
        part: 0,
        list,
        frames: frames.to_vec(),
        uses: uses.to_vec(),
    };
    record.memory_frames = vec![
        list(FrameList::Table, &[0x1f4, 0x1f0], &[0, 2]),
        list(FrameList::Objects(1), &[0x1f1], &[]),
        list(FrameList::Objects(2), &[0x1f3], &[]),
        list(FrameList::Whole, &[0x1f2], &[1027]),
    ];
}

/// What the checks say of a record after `change`.
fn after(change: impl FnOnce(&mut Record)) -> alloc::string::String {
    let mut record = sample::x86();
    change(&mut record);
    match sample::check(&record) {
        Ok(()) => "fits".to_string(),
        Err(error) => error.to_string(),
    }
}

type Wrong = (&'static str, fn(&mut Record));

fn all_are_wrong(cases: &[Wrong]) {
    for (at, (wanted, change)) in cases.iter().enumerate() {
        assert_eq!(after(change), *wanted, "{at}");
    }
}

/// Has the loop disk that is on a file have the one at `place`.
fn move_to(record: &mut Record, place: Place) {
    let LoopOn::File(number) = file_of(record).on else {
        unreachable!()
    };
    let mut files = record.files.iter_mut();
    match &mut files.find(|file| file.number == number).unwrap().to {
        To::Node(node) => node.place = place,
        _ => unreachable!(),
    }
}

/// Has the loop disk that is on a file have one of the overlay.
fn on_overlay(record: &mut Record) {
    let mount = Mount {
        number: 41,
        id: 40,
        mounted: 9,
        root: 14,
        ..record.mounts[8].clone()
    };
    record.mounts.push(mount);
    record.next_numbers.as_mut().unwrap().mount = 41;
    move_to(
        record,
        Place {
            mount: 41,
            file: 15,
        },
    );
}

#[test]
fn frames_in_memory_are_of_a_list() {
    const NOT_KEPT: &str =
        "frames of a disk in memory: a frame that was not kept, or is there twice";
    assert_eq!(after(|_| ()), "fits");
    all_are_wrong(&[
        ("disk in memory: numbers out of order", |record| {
            record.memory_disks.swap(0, 1)
        }),
        ("disk in memory: a number that is two devices'", |record| {
            record.memory_disks[0].device = VOLUME;
            record.memory_disks[1].device = 0xfd09;
            let frames = &mut record.memory_frames;
            frames.iter_mut().for_each(|own| own.disk = 0xfd09);
        }),
        ("disk in memory: no such length", |record| {
            store_of(record).pages = 0
        }),
        ("disk in memory: no such length", |record| {
            store_of(record).pages = 1 << 52
        }),
        ("disk in memory: parts without a length", |record| {
            store_of(record).algorithm = Bytes(b"zstd".into());
            store_of(record).pages = 0
        }),
        ("disk in memory: one without a part", |record| {
            store_of(record).parts.clear()
        }),
        ("frames of a disk in memory: no such disk", |record| {
            record.memory_disks[1].store = None
        }),
        ("frames of a disk in memory: no such part", |record| {
            store_of(record).parts.truncate(1);
            record.memory_frames[3].part = 1
        }),
        ("frames of a disk in memory: lists out of order", |record| {
            record.memory_frames.swap(1, 2)
        }),
        ("frames of a disk in memory: not a use for each", |record| {
            record.memory_frames[0].uses.truncate(1)
        }),
        ("frames of a disk in memory: not a use for each", |record| {
            record.memory_frames[1].uses.push(1)
        }),
        (NOT_KEPT, |record| record.memory_frames[2].frames[0] = 0x1f1),
        (NOT_KEPT, |record| record.memory_frames[2].frames[0] = 0x200),
    ]);
}

/// A kernel that reads version 1 knows lz4 alone, and goes on with such disks.
#[test]
fn only_another_algorithm_needs_version_2() {
    let mut disk = sample::x86().memory_disks.remove(1);
    assert_eq!(disk.version(), 1);
    disk.store.as_mut().unwrap().algorithm = Bytes(b"zstd".into());
    assert_eq!(disk.version(), 2);
    disk.store = None;
    assert_eq!(disk.version(), 1);
}

#[test]
fn others_are_made_of_a_disk_in_memory() {
    // It has 24000 sectors.
    let mapped = |start| {
        after(move |record| {
            let target = &mut record.mapped_targets[6];
            (target.sectors, target.kind) = (8192, linear(MEMORY, start));
        })
    };
    assert_eq!(mapped(24000 - 8192), "fits");
    assert_eq!(
        mapped(24001 - 8192),
        "target of a mapped disk: sectors past the end of the disk below"
    );
}

fn store_of(record: &mut Record) -> &mut MemoryStore {
    record.memory_disks[1].store.as_mut().unwrap()
}

fn file_of(record: &mut Record) -> &mut LoopFile {
    record.loop_disks[0].file.as_mut().unwrap()
}

fn crypt_at(record: &mut Record, at: usize) -> &mut CryptTarget {
    match &mut record.mapped_targets[at].kind {
        TargetKind::Crypt(crypt) => crypt,
        _ => unreachable!(),
    }
}

#[test]
fn a_loop_disk_has_what_it_is_on() {
    all_are_wrong(&[
        ("loop disk: numbers out of order", |record| {
            record.loop_disks.swap(0, 1)
        }),
        ("loop disk: no such file", |record| {
            file_of(record).on = LoopOn::File(99)
        }),
        ("loop disk: on what is no file of a filesystem", |record| {
            file_of(record).on = LoopOn::File(4)
        }),
        ("loop disk: a file that the kernel makes itself", |record| {
            move_to(record, Place { mount: 2, file: 4 })
        }),
        // A server has it.
        (
            "loop disk: on a file that is neither on a disk nor in memory",
            |record| {
                move_to(
                    record,
                    Place {
                        mount: 40,
                        file: 61,
                    },
                )
            },
        ),
        ("loop disk: a file of no layer", |record| {
            on_overlay(record);
            record.overlay_files[0].files[1].lower.clear();
        }),
        // Its data is in a layer on a disk.
        ("fits", on_overlay),
        ("loop disk: a disk on itself", |record| {
            let place = Place { mount: 2, file: 4 };
            file_of(record).on = LoopOn::Device(LoopDevice {
                device: LOOP,
                place,
                flags: 0,
            });
        }),
        ("loop disk: no such mount", |record| {
            let file = record.loop_disks[2].file.as_mut().unwrap();
            let LoopOn::Device(on) = &mut file.on else {
                unreachable!()
            };
            on.place.mount = 99;
        }),
        // One in memory does as well.
        ("fits", |record| {
            move_to(record, Place { mount: 1, file: 3 })
        }),
    ]);
}

#[test]
fn a_loop_disk_has_a_shape_that_the_ioctls_give() {
    all_are_wrong(&[
        ("loop disk: no such flags", |record| {
            file_of(record).flags = 2
        }),
        ("loop disk: no such block", |record| {
            file_of(record).block = 256
        }),
        ("loop disk: no such block", |record| {
            file_of(record).block = 1 << 17
        }),
        ("loop disk: no such block", |record| {
            file_of(record).block = 1536
        }),
        ("loop disk: no such length", |record| {
            file_of(record).offset = 1 << 63
        }),
        ("loop disk: no such length", |record| {
            file_of(record).size_limit = u64::MAX
        }),
        ("loop disk: no such length", |record| {
            file_of(record).sectors = 1 << 54
        }),
        ("loop disk: a name without an end", |record| {
            file_of(record).name = [b'a'; 64]
        }),
        ("loop disk: partitions out of order", |record| {
            file_of(record).partitions.swap(0, 1)
        }),
        ("loop disk: partitions out of order", |record| {
            file_of(record).partitions[0].number = 0
        }),
        ("loop disk: partitions out of order", |record| {
            file_of(record).partitions[1].number = 256
        }),
        (
            "loop disk: a partition past the end of all disks",
            |record| file_of(record).partitions[1].start = u64::MAX,
        ),
        (
            "loop disk: a partition past the end of all disks",
            |record| file_of(record).partitions[0].sectors = 0,
        ),
        // `LOOP_SET_CAPACITY` leaves the partitions as they are.
        ("fits", |record| {
            file_of(record).partitions[0].sectors = 1 << 20
        }),
        ("loop disk: a number that is two devices'", |record| {
            file_of(record).partitions[0].device = PARTITION + 1
        }),
        ("loop disk: a number that is two devices'", |record| {
            file_of(record).partitions[0].device = SWAP
        }),
    ]);
}

#[test]
fn a_mapped_disk_has_names_and_tables() {
    all_are_wrong(&[
        ("mapped disk: numbers out of order", |record| {
            record.mapped_disks.swap(0, 1)
        }),
        ("mapped disk: no such name", |record| {
            record.mapped_disks[0].name.0.clear()
        }),
        ("mapped disk: no such name", |record| {
            record.mapped_disks[0].name.0 = vec![b'a'; 128]
        }),
        ("mapped disk: no such name", |record| {
            record.mapped_disks[0].name.0[1] = 0
        }),
        ("mapped disk: no such UUID", |record| {
            record.mapped_disks[0].uuid.0 = vec![b'a'; 129]
        }),
        ("mapped disk: two of one name", |record| {
            record.mapped_disks[2].name = record.mapped_disks[0].name.clone()
        }),
        ("mapped disk: two of one UUID", |record| {
            record.mapped_disks[2].uuid = record.mapped_disks[0].uuid.clone()
        }),
        ("fits", |record| record.mapped_disks[1].uuid.0.clear()),
        ("fits", |record| {
            let disk = MappedDisk {
                device: SWAP + 1,
                name: Bytes(b"empty".to_vec()),
                sequence: 0,
                table: None,
                ..record.mapped_disks[2].clone()
            };
            record.mapped_disks.push(disk)
        }),
        ("mapped disk: a table on what is no device", |record| {
            record.mapped_disks[1].sequence = 0
        }),
        ("mapped disk: a table without its targets", |record| {
            record.mapped_disks[0].table = None
        }),
        ("mapped disk: a table without its targets", |record| {
            record.mapped_targets.remove(1);
        }),
        ("mapped disk: a table without its targets", |record| {
            record.mapped_targets[5].is_next = false
        }),
        ("mapped disk: a table without its targets", |record| {
            record.mapped_disks[0].next = Some(MappedTable {
                is_read_only: true,
                targets: 0,
            })
        }),
        ("mapped disk: a table of so many sectors", |record| {
            record.mapped_targets[2].sectors = 0
        }),
        ("mapped disk: a table of so many sectors", |record| {
            record.mapped_targets[2].sectors = i64::MAX as u64 / 512
        }),
        ("mapped disk: a table of so many sectors", |record| {
            record.mapped_targets[2].sectors = u64::MAX
        }),
        // It has no table yet, and then a first one that waits for a resume.
        ("fits", |record| {
            record.mapped_disks[1].next = None;
            record.mapped_targets.remove(5);
            record.mapped_disks[1].table = None;
            record.mapped_targets.remove(4);
        }),
        ("fits", |record| {
            record.mapped_disks[1].table = None;
            record.mapped_targets.remove(4);
        }),
        ("mapped disk: a table in use without its key", |record| {
            record.mapped_disks[1].is_suspended = false
        }),
        ("mapped disk: a table in use without its key", |record| {
            crypt_at(record, 5).key = CryptKey::Wiped(32)
        }),
        ("target of a mapped disk: targets out of order", |record| {
            let mut other = record.mapped_targets[0].clone();
            other.disk = VOLUME - 1;
            record.mapped_targets.push(other);
        }),
        ("target of a mapped disk: no such disk", |record| {
            let mut other = record.mapped_targets[0].clone();
            other.disk = SWAP + 1;
            record.mapped_targets.push(other);
        }),
    ]);
}

#[test]
fn a_disk_below_others_is_known_by_its_start() {
    all_are_wrong(&[
        ("disk below others: numbers out of order", |record| {
            record.lower_disks.swap(0, 1)
        }),
        ("disk below others: one that is made of others", |record| {
            let lower = record.lower_disks.pop().unwrap();
            record.lower_disks.insert(0, lower);
            record.lower_disks[0].part.device = LOOP;
        }),
        (
            "disk below others: a partition that is its disk",
            |record| record.lower_disks[0].part.partition = 0,
        ),
        ("disk below others: a partition that is none", |record| {
            record.lower_disks[2].part.is_protected = true
        }),
        // The two halves of something above, if nothing else tells them apart.
        (
            "disk below others: two that start with the same",
            |record| {
                let mut other = record.lower_disks[2].clone();
                (other.part.disk, other.part.device) = (OTHER + 0x10, OTHER + 0x10);
                record.lower_disks.push(other);
            },
        ),
        ("target of a mapped disk: no such disk", |record| {
            record.lower_disks.pop();
        }),
        ("loop disk: no such disk", |record| {
            let file = record.loop_disks[2].file.as_mut().unwrap();
            let LoopOn::Device(on) = &mut file.on else {
                unreachable!()
            };
            on.device = OTHER + 1;
        }),
    ]);
}

#[test]
fn a_target_is_one_that_a_table_may_have() {
    fn flakey(record: &mut Record) -> &mut FlakeyTarget {
        match &mut record.mapped_targets[1].kind {
            TargetKind::Flakey(flakey) => flakey,
            _ => unreachable!(),
        }
    }
    const LONG: &str = "target of a mapped disk: sectors past the end of the disk below";
    const KEY: &str = "target of a mapped disk: a key of no such length";
    const UNIT: &str = "target of a mapped disk: no such unit";
    const TIME: &str = "target of a mapped disk: no time at which it works or fails";
    all_are_wrong(&[
        // The loop disk is shorter than its file, and its partition than that.
        (LONG, |record| record.mapped_targets[1].sectors = 1 << 14),
        (LONG, |record| record.mapped_targets[5].sectors = 8192),
        ("fits", |record| record.mapped_targets[5].sectors = 4096),
        (LONG, |record| {
            record.mapped_targets[0].kind = linear(HARDWARE[0], u64::MAX)
        }),
        (LONG, |record| {
            record.mapped_targets[0].kind = linear(EMPTY_LOOP, 0)
        }),
        (LONG, |record| record.mapped_targets[6].sectors = 1 << 22),
        (KEY, |record| crypt_at(record, 4).key = CryptKey::Wiped(48)),
        (KEY, |record| {
            crypt_at(record, 6).key = CryptKey::Bytes(Payload(vec![1; 63]))
        }),
        ("target of a mapped disk: a key without a name", |record| {
            let CryptKey::Ring(ring) = &mut crypt_at(record, 5).key else {
                unreachable!()
            };
            ring.name.0.clear();
        }),
        (UNIT, |record| crypt_at(record, 4).unit = 8192),
        (UNIT, |record| crypt_at(record, 4).unit = 0),
        (UNIT, |record| record.mapped_targets[6].sectors = 1001),
        (
            "target of a mapped disk: a first number within a unit",
            |record| crypt_at(record, 6).first = 9,
        ),
        ("fits", |record| {
            let own = crypt_at(record, 6);
            own.first = 9;
            own.options = CryptOptions::default();
        }),
        (
            "target of a mapped disk: writes that end in two ways",
            |record| flakey(record).faults = Faults(7),
        ),
        (TIME, |record| {
            (flakey(record).up, flakey(record).down) = (0, 0)
        }),
        (TIME, |record| flakey(record).up = u32::MAX),
    ]);
}

/// Names of what `order` has, as the device numbers of the disks and those of
/// the filesystems with a bit in front.
fn devices(record: &Record, order: &[Step]) -> Vec<u64> {
    let device = |step: &Step| match *step {
        Step::Loop(at) => record.loop_disks[at].device,
        Step::Mapped(at) => record.mapped_disks[at].device,
        Step::Filesystem(at) => OF_FILES | record.disk_filesystems[at].device,
    };
    order.iter().map(device).collect()
}

const OF_FILES: u64 = 1 << 63;

#[test]
fn each_comes_after_what_it_is_on() {
    let mut record = sample::x86();
    // A filesystem on a disk that is on a disk that is on the first one.
    let mut upper = record.disk_filesystems[0].clone();
    (upper.disk_device, upper.device, upper.partition) = (LOOP_ON_MAPPED, LOOP_ON_MAPPED, 0);
    record.disk_filesystems.insert(0, upper);
    let order = lower_first(&record).unwrap();
    let mut all = order.clone();
    all.sort_unstable();
    all.dedup();
    assert_eq!(all.len(), 3 + 3 + 3);
    let order = devices(&record, &order);
    let place = |device| order.iter().position(|own| *own == device).unwrap();
    for (lower, upper) in [
        (OF_FILES | 0xfe01, LOOP),
        (LOOP, VOLUME),
        (VOLUME, LOOP_ON_MAPPED),
        (LOOP_ON_MAPPED, OF_FILES | LOOP_ON_MAPPED),
        // By a partition, and by a table that is yet to be there.
        (LOOP, SECRET),
    ] {
        assert!(place(lower) < place(upper), "{upper:x} before {lower:x}");
    }
}

/// Those that no disk is between go on in the order that is there without any.
#[test]
fn filesystems_of_hardware_go_on_from_the_last_one() {
    let mut record = sample::x86();
    record.loop_disks.clear();
    record.mapped_disks.clear();
    record.mapped_targets.clear();
    let first = record.disk_filesystems[0].clone();
    record.disk_filesystems = [1, 2, 3].map(|_| first.clone()).to_vec();
    let order = lower_first(&record).unwrap();
    assert_eq!(order, [2, 1, 0].map(Step::Filesystem));
}

/// `count` mapped disks on each other, of which the first has the highest
/// number, and none else.
fn tower(count: u64) -> Record {
    let mut record = sample::x86();
    record.loop_disks.clear();
    let model = record.mapped_disks[2].clone();
    let device = |at: u64| VOLUME + at;
    record.mapped_disks = (0..count)
        .map(|at| MappedDisk {
            device: device(at),
            name: Bytes(at.to_string().into_bytes()),
            ..model.clone()
        })
        .collect();
    record.mapped_targets = (0..count)
        .map(|at| MappedTarget {
            disk: device(at),
            is_next: false,
            sectors: 8,
            kind: match at + 1 == count {
                true => linear(HARDWARE[0], 0),
                false => linear(device(at + 1), 0),
            },
        })
        .collect();
    record
}

#[test]
fn disks_are_no_higher_than_a_kernel_makes_them() {
    let most = u64::from(MOST_ON_EACH_OTHER);
    let record = tower(most);
    let order = lower_first(&record).unwrap();
    let is_disk = |step: &Step| matches!(step, Step::Mapped(_));
    let disks: Vec<_> = order.into_iter().filter(is_disk).collect();
    assert_eq!(disks, [5, 4, 3, 2, 1, 0].map(Step::Mapped));
    assert_eq!(sample::check(&record), Ok(()));

    let record = tower(most + 1);
    let none = lower_first(&record).unwrap_err();
    // The one on top.
    assert_eq!(none.device, VOLUME);
    assert_eq!(
        sample::check(&record).unwrap_err().to_string(),
        "disks on each other: too many disks below it"
    );
}

/// A filesystem between two disks counts for nothing, and hides nothing.
#[test]
fn disks_count_through_filesystems() {
    let mut record = tower(u64::from(MOST_ON_EACH_OTHER));
    let mut disk = sample::x86().loop_disks[0].clone();
    let file = disk.file.as_mut().unwrap();
    file.partitions.clear();
    record.loop_disks = vec![disk];
    assert!(lower_first(&record).is_ok());
    let filesystem = &mut record.disk_filesystems[0];
    (filesystem.disk_device, filesystem.device) = (VOLUME, VOLUME);
    let none = lower_first(&record).unwrap_err();
    let wanted = NoOrder {
        device: LOOP,
        why: Why::Value("too many disks below it"),
    };
    assert_eq!(none, wanted);
}

#[test]
fn no_disk_is_on_itself() {
    const CIRCLE: &str = "it is on itself, or on one that is";
    let circle = |change: fn(&mut Record)| {
        let mut record = sample::x86();
        change(&mut record);
        lower_first(&record).unwrap_err()
    };
    // The file that a loop disk has is on a filesystem on that disk.
    let by_file = circle(|record| {
        let filesystem = &mut record.disk_filesystems[0];
        (filesystem.disk_device, filesystem.device) = (LOOP, PARTITION);
    });
    assert_eq!(by_file.why, Why::Value(CIRCLE));
    // The next table counts, as a resume would put it in place.
    let by_table = circle(|record| {
        record.mapped_targets[5].kind = linear(SECRET, 0);
    });
    assert_eq!(by_table.device, SECRET);
    assert_eq!(by_table.why, Why::Value(CIRCLE));
    let by_two = circle(|record| {
        record.mapped_targets[6].kind = linear(LOOP_ON_MAPPED, 0);
        record.mapped_targets[0].kind = linear(SWAP, 0);
    });
    assert_eq!(by_two.why, Why::Value(CIRCLE));
}

/// The next kernel would wait for a program that is yet to run.
#[test]
fn nothing_that_is_read_waits_for_a_resume() {
    let mut record = sample::x86();
    let filesystem = &mut record.disk_filesystems[0];
    record.loop_disks.clear();
    record.mapped_targets[1].kind = TargetKind::Zero;
    record.mapped_targets[5].kind = TargetKind::Zero;
    (filesystem.disk_device, filesystem.device) = (SECRET, SECRET);
    let on_it = lower_first(&record).unwrap_err();
    let wanted = |device, why| NoOrder {
        device,
        why: Why::Value(why),
    };
    let filesystem = "a filesystem on it, and it is suspended";
    assert_eq!(on_it, wanted(SECRET, filesystem));

    // A disk between the two does not help.
    record.mapped_targets[6].kind = linear(SECRET, 0);
    record.disk_filesystems[0].device = SWAP;
    let above_it = lower_first(&record).unwrap_err();
    assert_eq!(above_it, wanted(SWAP, filesystem));

    record.disk_filesystems[0].device = VOLUME;
    assert!(lower_first(&record).is_ok());
    let area = record.swap_areas[1].disk.as_mut().unwrap();
    area.device = SWAP;
    let area = lower_first(&record).unwrap_err();
    let swap = "a swap area on it, and it is suspended";
    assert_eq!(area, wanted(SWAP, swap));
    record.mapped_disks[1].is_suspended = false;
    assert!(lower_first(&record).is_ok());
}
