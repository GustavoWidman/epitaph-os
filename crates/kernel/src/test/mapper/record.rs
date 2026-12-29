//! Disks of the device mapper on their way to the next kernel.

use alloc::{format, sync::Arc, vec, vec::Vec};
use core::time::Duration;

use handover::{
    parts::{
        CryptKey, CryptOptions, CryptTarget, DiskPart, Faults, FlakeyTarget, LowerDisk, MappedDisk,
        MappedTable, MappedTarget, Payload, TargetKind, TargetPart,
    },
    Bytes, Record,
};
use vfs::Dev;

use super::{below, key, pattern, read, sealed, Below, CACHED, KEY, SECTOR};
use crate::{
    block::{
        self,
        mapper::{Mapped, MAJOR},
        BlockDevice,
    },
    device,
    fs::resume::{self, OnDisks},
    namespace::UtsNs,
    process::leave::machine_only,
    test::{check, TestResult},
    time,
};

/// The minor numbers of the disks, of which the first is on the second.
const SECRET: u32 = 5;
const VOLUME: u32 = 7;

/// Takes all disks away that a test left.
struct Cleared;

impl Drop for Cleared {
    fn drop(&mut self) {
        Mapped::test_remove_all();
    }
}

fn number(minor: u32) -> u64 {
    Dev::new(MAJOR, minor).encode()
}

fn mapped(minor: u32) -> Result<(Arc<BlockDevice>, Arc<Mapped>), &'static str> {
    let device = block::device(Dev::new(MAJOR, minor)).ok_or("no such disk")?;
    let disk = device.disk.mapped().ok_or("no mapped disk")?.clone();
    Ok((device, disk))
}

fn lower(below: &Below) -> LowerDisk {
    let device = super::below_dev(below).encode();
    LowerDisk {
        part: DiskPart {
            name: Bytes(b"ram".into()),
            disk: device,
            is_disk_protected: false,
            partition: 0,
            device,
            is_protected: false,
            len: below.ram.bytes.lock().len() as u64,
        },
        first: 0,
    }
}

fn disk(minor: u32, name: &[u8]) -> MappedDisk {
    MappedDisk {
        device: number(minor),
        name: Bytes(name.into()),
        uuid: Bytes(Vec::new()),
        events: 0,
        is_suspended: false,
        goes_when_closed: false,
        sequence: u64::from(minor) + 1000,
        read_ahead: 256,
        is_protected: false,
        table: None,
        next: None,
    }
}

fn table(targets: u32) -> Option<MappedTable> {
    Some(MappedTable {
        is_read_only: false,
        targets,
    })
}

fn target(minor: u32, sectors: u64, kind: TargetKind) -> MappedTarget {
    MappedTarget {
        disk: number(minor),
        is_next: false,
        sectors,
        kind,
    }
}

fn crypt(on: TargetPart, key: CryptKey) -> TargetKind {
    TargetKind::Crypt(CryptTarget {
        part: on,
        key,
        first: 100,
        unit: 512,
        options: CryptOptions::ALLOW_DISCARDS.with(CryptOptions::NO_READ_WORKQUEUE),
    })
}

/// Goes on with the disks of `record`. The bytes that those below start with
/// are looked at only when a driver finds one.
fn arrive(record: &Record) -> (OnDisks, Cleared) {
    (resume::all(record), Cleared)
}

/// A disk is made after those that it is on, whatever their numbers are, and is
/// what it was: its table, its names, its numbers and what programs set. One
/// that goes with its last close stays for as long as others may want it.
pub(super) fn disks_are_made_again() -> TestResult {
    const SECTORS: usize = 64;
    let below = below(256, CACHED);
    let data = pattern(4, SECTORS * SECTOR);
    let at = (24 + 8) * SECTOR;
    let stored = sealed(&data, 100, 1, SECTOR);
    below.ram.bytes.lock()[at..at + stored.len()].copy_from_slice(&stored);

    let on = |device, start| TargetPart { device, start };
    let ram = super::below_dev(&below).encode();
    let since = time::now().as_nanos();
    let flakey = FlakeyTarget {
        part: on(ram, 0),
        up: 0,
        down: 1,
        faults: Faults::READS_FAIL.with(Faults::WRITES_VANISH),
        since,
    };
    let secret = crypt(
        on(number(VOLUME), 8),
        CryptKey::Bytes(Payload(key().into())),
    );
    let mut record = machine_only(&UtsNs::initial());
    record.lower_disks = vec![lower(&below)];
    record.mapped_disks = vec![
        MappedDisk {
            events: 9,
            goes_when_closed: true,
            uuid: Bytes(b"CRYPT-1".into()),
            table: table(1),
            ..disk(SECRET, b"secret")
        },
        MappedDisk {
            read_ahead: 2048,
            is_protected: true,
            table: table(4),
            ..disk(VOLUME, b"vg-data")
        },
    ];
    record.mapped_targets = vec![
        target(SECRET, SECTORS as u64, secret),
        target(VOLUME, 128, TargetKind::Linear(on(ram, 24))),
        target(VOLUME, 8, TargetKind::Zero),
        target(VOLUME, 8, TargetKind::Error),
        target(VOLUME, 16, TargetKind::Flakey(flakey)),
    ];
    let (held, _cleared) = arrive(&record);

    let (device, secret) = mapped(SECRET)?;
    check(
        read(&device, 0, data.len())? == data,
        "the disk has something else than before",
    )?;
    let lines = secret.test_line();
    let options = "2 allow_discards no_read_workqueue";
    check(
        lines.contains(&format!(
            "aes-xts-plain64 {KEY} 100 253:{VOLUME} 8 {options}"
        )),
        "a disk that encrypts has another table",
    )?;
    check(
        secret.names() == ("secret".into(), "CRYPT-1".into()),
        "a disk has other names",
    )?;
    check(secret.test_events() == 9, "events were forgotten")?;
    check(
        device.disk.diskseq() == 1000 + u64::from(SECRET),
        "a disk is taken for another one",
    )?;

    let (device, volume) = mapped(VOLUME)?;
    let lines = volume.test_line();
    let (linear, flakey) = (
        format!("{} 24", below.name),
        format!("{} 0 0 1 2 error_reads drop_writes", below.name),
    );
    check(
        lines.contains(&linear) && lines.contains(&flakey) && device.sectors() == 160,
        "a disk of four targets has another table",
    )?;
    check(
        device.is_protected() && device.disk.read_ahead() == 256,
        "what programs set of a disk was forgotten",
    )?;
    check(read(&device, 144, SECTOR).is_err(), "a flakey disk works")?;

    drop(held);
    let is_gone = || block::device(Dev::new(MAJOR, SECRET)).is_none();
    check(
        device::poll(Duration::from_secs(5), is_gone),
        "a disk outlived its last close",
    )?;
    mapped(VOLUME).map(drop)
}
