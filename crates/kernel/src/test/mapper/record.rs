//! Disks of the device mapper on their way to the next kernel.

use alloc::{format, sync::Arc, vec, vec::Vec};
use core::{array, sync::atomic::Ordering, time::Duration};

use abi::Errno;
use handover::{
    parts::{
        CryptKey, CryptOptions, CryptTarget, DiskPart, Faults, FlakeyTarget, LowerDisk, MappedDisk,
        MappedTable, MappedTarget, Payload, RingKey, TargetKind, TargetPart,
    },
    Bytes, Record,
};
use vfs::Dev;

use super::{below, key, pattern, read, sealed, upper, write, Below, CACHED, KEY, SECTOR};
use crate::{
    block::{
        self, known,
        known::{recognize, Candidate, KnownDisk},
        lower::{Looked, Start},
        mapper::{record, Mapped, MAJOR},
        BlockDevice, Op,
    },
    device,
    fs::{
        rest,
        resume::{self, OnDisks},
    },
    kexec::memory::scarce,
    kprintln,
    namespace::UtsNs,
    process::leave::machine_only,
    sched,
    test::{check, sched::Join, TestResult},
    time,
};

/// The minor numbers of the disks, of which the first is on the second.
const SECRET: u32 = 5;
const VOLUME: u32 = 7;
/// Those of one with a key from a keyring, of one whose key was wiped, and of
/// one without any table.
const RING: u32 = 8;
const WIPED: u32 = 9;
const EMPTY: u32 = 300;

/// Takes all disks away that a test left.
struct Cleared;

impl Drop for Cleared {
    fn drop(&mut self) {
        Mapped::test_remove_all();
        // The worker that takes a disk away closes those below it at the end.
        device::poll(Duration::from_secs(5), || !Mapped::test_any());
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

/// A record with a number or a name that this kernel has no mapped disk for is
/// told before the programs end.
pub(super) fn records_have_numbers_of_disks() -> TestResult {
    let is_fine = |minor, name: &[u8], uuid: &[u8]| {
        let uuid = Bytes(uuid.into());
        record::check(&MappedDisk {
            uuid,
            ..disk(minor, name)
        })
        .is_ok()
    };
    check(
        is_fine((1 << 20) - 1, "é".as_bytes(), b"") && !is_fine(1 << 20, b"a", b""),
        "a wrong most of the numbers",
    )?;
    check(
        !is_fine(0, b"\xff", b"") && !is_fine(0, b"a", b"\xff"),
        "a name that is no text",
    )?;
    let of_another = MappedDisk {
        device: Dev::new(MAJOR - 1, 0).encode(),
        ..disk(0, b"a")
    };
    check(
        record::check(&of_another).is_err(),
        "a disk of another kind",
    )
}

/// Goes on with the disks of `record`. The bytes that those below start with
/// are looked at only when a driver finds one.
fn arrive(record: &mut Record) -> (OnDisks, Cleared) {
    let order = resume::order(record);
    let on_disks = resume::all(record, order, &Default::default());
    (on_disks, Cleared)
}

/// A disk is made after those that it is on, whatever their numbers are, and is
/// what it was: its table, its names, its numbers and what programs set. One
/// that goes with its last close stays for as long as others may want it. What
/// the kernel after that gets is the same again.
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
    let ring = CryptKey::Ring(RingKey {
        key: Payload(key()[..32].into()),
        kind: Bytes(b"logon".into()),
        name: Bytes(b"cryptsetup:1".into()),
    });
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
        MappedDisk {
            is_suspended: true,
            table: table(1),
            next: table(1),
            ..disk(RING, b"ring")
        },
        MappedDisk {
            is_suspended: true,
            table: table(1),
            ..disk(WIPED, b"wiped \"one\"")
        },
        MappedDisk {
            sequence: 0,
            read_ahead: 0,
            ..disk(EMPTY, b"empty")
        },
    ];
    record.mapped_targets = vec![
        target(SECRET, SECTORS as u64, secret),
        target(VOLUME, 128, TargetKind::Linear(on(ram, 24))),
        target(VOLUME, 8, TargetKind::Zero),
        target(VOLUME, 8, TargetKind::Error),
        target(VOLUME, 16, TargetKind::Flakey(flakey)),
        target(RING, 64, crypt(on(ram, 0), ring)),
        MappedTarget {
            is_next: true,
            ..target(RING, 8, TargetKind::Linear(on(ram, 200)))
        },
        target(WIPED, 64, crypt(on(ram, 64), CryptKey::Wiped(32))),
    ];
    let (held, _cleared) = arrive(&mut record);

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

    let mut left = machine_only(&UtsNs::initial());
    record::leave(&mut left).map_err(|_| "the disks were not recorded")?;
    check(
        left.mapped_disks == record.mapped_disks,
        "the disks are not as they were",
    )?;
    check(
        left.mapped_targets == record.mapped_targets,
        "the tables are not as they were",
    )?;
    let mut granted = 0;
    let result = loop {
        scarce::after(granted);
        let result = record::leave(&mut machine_only(&UtsNs::initial()));
        scarce::after(usize::MAX);
        match result {
            Err(Errno::ENOMEM) => granted += 1,
            result => break result,
        }
    };
    check(
        result.is_ok() && granted > record.mapped_disks.len(),
        "a disk is recorded without memory for it",
    )?;
    let (_, wiped) = mapped(WIPED)?;
    check(
        wiped.test_resume() == Err(Errno::EAGAIN),
        "a disk goes on without its key",
    )?;
    let (device, ring) = mapped(RING)?;
    ring.test_resume().map_err(|_| "a disk is not resumed")?;
    check(device.sectors() == 8, "the next table was forgotten")?;

    drop(held);
    let is_gone = || block::device(Dev::new(MAJOR, SECRET)).is_none();
    check(
        device::poll(Duration::from_secs(5), is_gone),
        "a disk outlived its last close",
    )?;
    mapped(VOLUME).map(drop)
}

fn is_told(why: &str) -> TestResult {
    let lines = record::in_the_way().map_err(|_| "no memory for a line")?;
    match &lines[..] {
        [line] if line.contains(why) => Ok(()),
        lines => {
            kprintln!("{lines:?}, and not {why}");
            Err("another line says why disks do not go on")
        }
    }
}

/// What the next kernel cannot make again is told by the name of the disk.
pub(super) fn some_disks_cannot_go_on() -> TestResult {
    let (disk, log) = (below(256, CACHED), below(256, CACHED));
    let on = format!("{} 0", disk.name);
    {
        let line = format!("{} {}", disk.name, log.name);
        let logged = upper(&[(0, 8, "log-writes", &line)])?;
        let name = &logged.device.name;
        is_told(&format!("{name} is made of a log-writes target"))?;
    }
    let one = upper(&[(0, 64, "linear", &on)])?;
    check(
        record::in_the_way().is_ok_and(|lines| lines.is_empty()),
        "a disk on another one cannot go on",
    )?;
    let name = one.disk.names().0;
    let called = format!("{} ({name})", one.device.name);

    one.disk.test_suspend();
    let is_suspended = record::suspended_in(&one.device.disk);
    check(
        is_suspended.as_ref() == Some(&called),
        "a suspended disk is not told",
    )?;
    let pages = super::paged(&pattern(1, SECTOR))?;
    let done = super::batch(&one.device, Op::Read, 0, &pages, SECTOR, SECTOR)?.submit();
    is_told(&format!("{called} has requests that wait for a resume"))?;
    check(
        record::settle(|_| {}) == Err(Errno::EBUSY),
        "a disk whose requests wait came to rest",
    )?;
    one.disk.test_resume().map_err(|_| "no resume")?;
    done.wait().map_err(|_| "a read failed")?;
    check(
        record::settle(|_| {}).is_ok(),
        "a disk without requests has some",
    )?;

    block::withdraw(&disk.entry);
    is_told(&format!("{called} is on "))
}

/// A disk with a request on its way after some seconds keeps the next kernel
/// from starting, and all goes on.
pub(super) fn disks_come_to_rest() -> TestResult {
    let disk = below(256, CACHED);
    disk.ram
        .bytes
        .lock()
        .copy_from_slice(&pattern(6, 256 * SECTOR));
    let one = upper(&[(0, 64, "linear", &format!("{} 0", disk.name))])?;
    let pages = super::paged(&pattern(1, SECTOR))?;
    let look = Looked::ahead().map_err(|_| "the disks cannot be read")?;
    disk.ram.holds.store(true, Ordering::Relaxed);
    let done = super::batch(&one.device, Op::Read, 0, &pages, SECTOR, SECTOR)?.submit();
    check(
        rest::begin_after(look).err() == Some(Errno::EBUSY),
        "a disk with a request on its way is at rest",
    )?;
    disk.ram.holds.store(false, Ordering::Relaxed);
    disk.ram.release();
    done.wait().map_err(|_| "a read failed")?;
    let mut rest = rest::begin().map_err(|_| "a disk does not come to rest")?;
    let lowers = rest.take_lowers();
    let [lower] = &lowers[..] else {
        return Err("there are more disks below others than one");
    };
    let is_it = known::find(b"ram", lower.part.device).is_ok_and(|device| {
        let start = Start::ask(device, lower.part.len).wait();
        start == Ok(lower.first)
    });
    check(is_it, "the next kernel would not find the disk")
}

/// A slow disk does not keep the others waiting: both kernels ask all of them at
/// the same time for what they start with.
pub(super) fn slow_disks_are_read_at_once() -> TestResult {
    let disks: [Below; 3] = array::from_fn(|at| {
        let disk = below(256, CACHED);
        disk.ram.bytes.lock().fill(at as u8 + 1);
        disk
    });
    let mut uppers = Vec::new();
    for disk in &disks {
        uppers.push(upper(&[(0, 64, "linear", &format!("{} 0", disk.name))])?);
    }
    // None answers before each has something to do.
    let while_slow = |look: &mut dyn FnMut() -> bool| {
        let all = disks.each_ref().map(|disk| disk.ram.clone());
        all.iter()
            .for_each(|ram| ram.holds.store(true, Ordering::Relaxed));
        let join = Join::new();
        join.spawn(move || {
            let deadline = time::now() + Duration::from_secs(2);
            let is_asked = || all.iter().all(|ram| !ram.held.lock().is_empty());
            while !is_asked() && time::now() < deadline {
                sched::sleep(Duration::from_millis(1));
            }
            let was_asked = is_asked();
            for ram in &all {
                ram.holds.store(false, Ordering::Relaxed);
                ram.release();
            }
            check(was_asked, "one disk is asked after another")
        })?;
        let found = look();
        join.wait(1)?;
        check(found, "a disk is not found")
    };
    let mut looked = None;
    while_slow(&mut || {
        looked = Looked::ahead().ok();
        looked.is_some()
    })?;
    let mut lowers = looked
        .and_then(|looked| looked.recorded().ok())
        .ok_or("the disks cannot be in a record")?;
    // The next kernel finds them in another order.
    let names = ["sdq", "sdr", "sds"];
    for (at, lower) in lowers.iter_mut().enumerate() {
        lower.part.name = Bytes(names[at].into());
        lower.part.disk = Dev::new(65, 16 * at as u32).encode();
        lower.part.device = lower.part.disk;
    }
    let mut candidates = Vec::new();
    for (disk, name) in disks.iter().rev().zip(names) {
        let device = block::device(super::below_dev(disk)).ok_or("no disk")?;
        candidates.push(Candidate::new(&device.disk, name.into()));
    }
    let known = KnownDisk::all_of(&[], &[], &[], &lowers);
    let mut known = known.map_err(|_| "no such disks")?;
    let mut given = Vec::new();
    while_slow(&mut || {
        given = recognize(&mut known, &mut candidates).unwrap_or_default();
        !given.is_empty()
    })?;
    let given = given.iter().map(|disk| Some(disk.as_ref()?.name()));
    check(
        given.eq(names.iter().rev().map(|name| Some(*name))),
        "a disk is taken for another one",
    )
}

/// A disk that starts with the same as one that others are made of keeps the
/// next kernel from starting. What was read ahead is read again only if somebody
/// may have changed it.
pub(super) fn disks_are_told_by_their_starts() -> TestResult {
    let (own, other) = (below(256, CACHED), below(512, CACHED));
    let start = pattern(7, 2 * 4096);
    own.ram.bytes.lock()[..start.len()].copy_from_slice(&start);
    let upper = upper(&[(0, 64, "linear", &format!("{} 0", own.name))])?;
    let reads = || [&own, &other].map(|disk| disk.ram.reads.swap(0, Ordering::Relaxed));

    let look = Looked::ahead().map_err(|_| "disks that differ are taken for each other")?;
    check(reads() == [1, 1], "each disk is not read once")?;
    let again = |look: &Looked| look.again(None, |_, _| {});
    write(&upper.device, 8, &start[..SECTOR], SECTOR)?;
    let look = again(&look).map_err(|_| "a disk is taken for another one")?;
    check(reads() == [0, 0], "what nobody changed was read again")?;
    write(&upper.device, 7, &start[..SECTOR], SECTOR)?;
    let look = again(&look).map_err(|_| "a disk is taken for another one")?;
    check(
        reads() == [1, 0],
        "what somebody changed was not read again",
    )?;

    let whole = block::device(super::below_dev(&other)).ok_or("no disk")?;
    let same = own.ram.bytes.lock()[..4096].to_vec();
    write(&whole, 0, &same, 4096)?;
    check(
        again(&look).err() == Some(Errno::EBUSY),
        "two disks that start with the same are told apart",
    )?;
    check(
        Looked::ahead().err() == Some(Errno::EBUSY),
        "two disks that start with the same are told apart at once",
    )?;
    // One that is shorter is none that the next kernel takes.
    let line = format!("{} 0", other.name);
    let _longer = super::upper(&[(0, 64, "linear", &line)])?;
    drop(upper);
    Looked::ahead().map_err(|_| "a shorter disk is taken for a longer one")?;
    Ok(())
}
