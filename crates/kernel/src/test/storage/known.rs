//! Which of the disks that a kernel finds are those of the last one.

use alloc::{string::String, sync::Arc, vec, vec::Vec};

use handover::{
    parts::{DiskFilesystem, DiskPart, DiskSettings, LowerDisk, Place, SwapArea},
    Bytes,
};
use vfs::{Dev, FileSystem, PAGE_SIZE};

use super::{
    pattern, ram_device,
    rest::{begin, mounted, write},
    writable_image,
};
use crate::{
    block::{
        known::{name_each, recognize, Candidate, KnownDisk},
        settings::take_from,
        BlockDevice, Kind, SECTOR_SIZE,
    },
    test::{check, TestResult},
};

/// Where the partition of [`partitioned`] starts.
const START: u32 = 64;
const PARTITION: u32 = 2;

/// A filesystem at rest, as the record and the disk have it. Those with files
/// of another length are no copies of each other.
fn left(len: usize) -> Result<(DiskFilesystem, Vec<u8>), &'static str> {
    let (fs, ram) = mounted(writable_image())?;
    write(&fs.root(), b"file", &pattern(1, len))?;
    let mut parts = begin()?.take_parts().filesystems;
    fs.unmounted();
    let part = parts.pop().ok_or("no filesystem is in the record")?;
    let image = ram.bytes.lock().clone();
    Ok((part, image))
}

/// `part` on the disk `name` with the number `disk`.
fn on(part: &DiskFilesystem, name: &str, disk: Dev) -> DiskFilesystem {
    let mut part = part.clone();
    part.disk.0 = name.into();
    part.disk_device = disk.encode();
    part.device = part.disk_device;
    part
}

/// The same on partition [`PARTITION`] of it, which has the number `device`.
fn on_partition(part: &DiskFilesystem, name: &str, disk: Dev, device: Dev) -> DiskFilesystem {
    let mut part = on(part, name, disk);
    part.partition = PARTITION;
    part.device = device.encode();
    part
}

/// A disk with a DOS table, in which partition [`PARTITION`] has `sectors` from
/// `start` on. What is on it, `image`, is at [`START`].
fn partitioned(image: &[u8], start: u32, sectors: u32) -> Vec<u8> {
    let mut disk = vec![0; START as usize * SECTOR_SIZE as usize];
    disk.extend_from_slice(image);
    disk.extend_from_slice(&[0; 1 << 16]);
    let entry = &mut disk[446 + 16 * (PARTITION as usize - 1)..][..16];
    entry[4] = 0x83;
    entry[8..12].copy_from_slice(&start.to_le_bytes());
    entry[12..].copy_from_slice(&sectors.to_le_bytes());
    disk[510..512].copy_from_slice(&[0x55, 0xaa]);
    disk
}

/// The disks, which a kernel would give these names.
fn found(disks: &[(&str, &[u8])]) -> Vec<Option<Candidate>> {
    let candidate = |(name, image): &(&str, &[u8])| {
        let (device, _): (Arc<BlockDevice>, _) = ram_device(image.to_vec(), 128);
        Candidate::new(&device.disk, String::from(*name))
    };
    disks.iter().map(candidate).collect()
}

/// The names that `disks` get which the last kernel had, and how many of those
/// in `record` are none of them.
fn named(
    record: &[DiskFilesystem],
    disks: &[(&str, &[u8])],
) -> Result<(Vec<Option<String>>, usize), String> {
    let mut known = KnownDisk::all_of(record, &[], &[], &[])?;
    let given = recognize(&mut known, &mut found(disks))?;
    let names = given.iter().map(|disk| Some(disk.as_ref()?.name().into()));
    Ok((names.collect(), known.len()))
}

const SDQ: Dev = Dev::new(65, 0);
const NVME: Dev = Dev::new(259, 700);

/// A disk is found under whatever name, by all that is on it, and its room
/// may have grown.
pub(super) fn by_what_is_on_it() -> TestResult {
    let (part, image) = left(PAGE_SIZE)?;
    let (other, other_image) = left(3 * PAGE_SIZE)?;
    let sectors = (image.len() as u64 / SECTOR_SIZE) as u32;
    let table = partitioned(&image, START, sectors);
    let empty = vec![0; image.len()];

    let whole = on(&part, "sdq", SDQ);
    let mut longer = image.clone();
    longer.resize(image.len() + (1 << 20), 0);
    for disk in [&image, &longer] {
        let names = named(
            core::slice::from_ref(&whole),
            &[("vda", &other_image), ("sdq", &empty), ("sda", disk)],
        );
        check(
            names == Ok((vec![None, None, Some("sdq".into())], 0)),
            "a disk under another name is not found",
        )?;
    }
    let shorter = &image[..image.len() - PAGE_SIZE];
    let names = named(core::slice::from_ref(&whole), &[("sdq", shorter)]);
    check(names == Ok((vec![None], 1)), "a shorter disk is taken")?;

    let on_nvme = on_partition(&part, "nvme9n1", NVME, Dev::new(259, 701));
    let has = |disk: &[u8]| named(core::slice::from_ref(&on_nvme), &[("nvme0n1", disk)]);
    let is_it = Ok((vec![Some("nvme9n1".into())], 0));
    let is_not = Ok((vec![None], 1));
    check(has(&table) == is_it, "a partition is not found")?;
    let longer = partitioned(&image, START, sectors + 8);
    check(has(&longer) == is_it, "a longer partition is not found")?;
    let changes = [
        (partitioned(&image, START, sectors - 8), "is shorter"),
        (partitioned(&image, START + 8, sectors - 8), "has moved"),
        (partitioned(&image, START, 0), "is gone"),
        (image.clone(), "is a disk"),
    ];
    for (disk, why) in changes {
        check(has(&disk) == is_not, why)?;
    }

    // All that was on a disk has to be there.
    let mut two = partitioned(&image, START, sectors);
    let second = (two.len() as u64 / SECTOR_SIZE) as u32;
    two.extend_from_slice(&other_image);
    let entry = 446 + 16 * PARTITION as usize;
    two[entry + 4] = 0x83;
    two[entry + 8..entry + 12].copy_from_slice(&second.to_le_bytes());
    two[entry + 12..entry + 16].copy_from_slice(&sectors.to_le_bytes());
    let mut both = [
        on_partition(&part, "sdq", SDQ, Dev::new(65, 2)),
        on_partition(&other, "sdq", SDQ, Dev::new(65, 3)),
    ];
    both[1].partition = PARTITION + 1;
    let names = named(&both, &[("sda", &table), ("sdb", &two)]);
    check(
        names == Ok((vec![None, Some("sdq".into())], 0)),
        "a disk with one of two filesystems is taken",
    )
}

/// A disk with a swap area alone is known by the header of that, and one with a
/// filesystem as well by both.
pub(super) fn by_its_swap_area() -> TestResult {
    let area = |device: Dev, partition, header: &[u8]| SwapArea {
        number: 0,
        place: Place { mount: 1, file: 1 },
        priority: -2,
        slots: 8,
        header: !checksum::crc32c(!0, header),
        pieces: 1,
        lost: Vec::new(),
        disk: Some(DiskPart {
            name: Bytes(b"sdq".into()),
            disk: SDQ.encode(),
            is_disk_protected: false,
            partition,
            device: device.encode(),
            is_protected: false,
            len: 8 * PAGE_SIZE as u64,
        }),
    };
    let image = |uuid| {
        let mut image = swap::Header::write(8, &[], [uuid; 16], b"");
        image.resize(8 * PAGE_SIZE, 0);
        image
    };
    let [own, other] = [1, 2].map(image);
    let named = |filesystems: &[DiskFilesystem], area, disks: &[(&str, &[u8])]| {
        let mut known = KnownDisk::all_of(filesystems, &[], &[area], &[])?;
        let given = recognize(&mut known, &mut found(disks))?;
        let at = given.iter().position(|disk| disk.is_some());
        Ok::<_, String>((at, known.len()))
    };
    let whole = || area(SDQ, 0, &own[..PAGE_SIZE]);
    let disks: [(&str, &[u8]); 2] = [("sdq", &other), ("sda", &own)];
    check(
        named(&[], whole(), &disks) == Ok((Some(1), 0)),
        "a swap area is not found",
    )?;
    let shorter = &own[..7 * PAGE_SIZE];
    check(
        named(&[], whole(), &[("sdq", shorter)]) == Ok((None, 1)),
        "a disk that is too short is taken",
    )?;

    // The first partition is behind the second one.
    let (part, files) = left(PAGE_SIZE)?;
    let sectors = (files.len() as u64 / SECTOR_SIZE) as u32;
    let mut both = partitioned(&files, START, sectors);
    let start = (both.len() as u64 / SECTOR_SIZE) as u32;
    both.extend_from_slice(&own);
    let entry = &mut both[446..462];
    entry[4] = 0x82;
    entry[8..12].copy_from_slice(&start.to_le_bytes());
    entry[12..].copy_from_slice(&(8 * PAGE_SIZE as u32 / 512).to_le_bytes());
    let files = [on_partition(&part, "sdq", SDQ, Dev::new(65, 2))];
    let first = |header| area(Dev::new(65, 1), 1, header);
    let has = |header| named(&files, first(header), &[("sda", &both)]);
    check(
        has(&own[..PAGE_SIZE]) == Ok((Some(0), 0)),
        "a disk with a filesystem and a swap area is not found",
    )?;
    check(
        has(&other[..PAGE_SIZE]) == Ok((None, 1)),
        "a disk with another swap area is taken",
    )
}

/// Of disks with the same on them the name says which one it is, and without
/// that nobody can.
pub(super) fn among_copies() -> TestResult {
    let (part, image) = left(PAGE_SIZE)?;
    let part = [on(&part, "sdq", SDQ)];
    let names = named(&part, &[("sda", &image), ("sdq", &image), ("sdr", &image)]);
    check(
        names == Ok((vec![None, Some("sdq".into()), None], 0)),
        "the name does not decide between copies",
    )?;
    let names = named(&part, &[("sda", &image), ("sdb", &image)]);
    check(
        names == Err("2 disks have what was on sdq: sda, sdb".into()),
        "one of two copies is taken",
    )
}

/// While a disk of the last kernel is not there, its numbers are nobody
/// else's, and it cannot have those of another one.
pub(super) fn with_its_numbers() -> TestResult {
    let (part, _) = left(PAGE_SIZE)?;
    let of_nvme = |minor| on_partition(&part, "nvme9n1", NVME, Dev::new(259, minor));
    let partition = on_partition(&part, "sdq", SDQ, Dev::new(65, 2));
    for record in [partition, of_nvme(701)] {
        let record = [record];
        let known = KnownDisk::all_of(&record, &[], &[], &[]);
        let known = known.map_err(|_| "a disk cannot have its number again")?;
        check(
            KnownDisk::all_of(&record, &[], &[], &[]).is_err(),
            "two disks have the same number",
        )?;
        drop(known);
        check(
            KnownDisk::all_of(&record, &[], &[], &[]).is_ok(),
            "a number is not given back",
        )?;
    }
    let wrong = [
        on(&part, "sdq", Dev::new(65, 16)),
        on(&part, "sdq", NVME),
        on(&part, "nvme9n1", SDQ),
        on(&part, "sd", SDQ),
        on(&part, "sdQ", SDQ),
        on(&part, "loop0", SDQ),
        on(&part, "", SDQ),
        on_partition(&part, "sdq", SDQ, Dev::new(65, 3)),
        of_nvme(700),
    ];
    let mut wrong = wrong.iter().map(core::slice::from_ref);
    check(
        wrong.all(|record| KnownDisk::all_of(record, &[], &[], &[]).is_err()),
        "a disk has a number that is not its own",
    )?;
    // No driver finds these.
    let made = [
        on(&part, "loop0", Dev::new(7, 0)),
        on(&part, "dm-0", Dev::new(253, 0)),
    ];
    let known = KnownDisk::all_of(&made, &[], &[], &[]);
    check(
        known.is_ok_and(|known| known.is_empty()),
        "a disk that is made of others is looked for",
    )
}

/// What a disk below others starts with tells it from all others, whatever it is
/// called, and of two that start with the same it is neither.
pub(super) fn by_their_first_bytes() -> TestResult {
    let lower = |partition, device: Dev, image: &[u8]| LowerDisk {
        part: DiskPart {
            name: Bytes(b"sdq".into()),
            disk: SDQ.encode(),
            is_disk_protected: false,
            partition,
            device: device.encode(),
            is_protected: false,
            len: image.len() as u64,
        },
        first: !checksum::crc32c(!0, &image[..image.len().min(PAGE_SIZE)]),
    };
    let own = pattern(1, 4 * PAGE_SIZE);
    let mut other = own.clone();
    other[PAGE_SIZE - 1] ^= 1;
    let mut longer = own.clone();
    longer.extend_from_slice(&other);
    longer[PAGE_SIZE] ^= 1;
    let named = |lower, disks: &[(&str, &[u8])]| {
        let mut known = KnownDisk::all_of(&[], &[], &[], &[lower])?;
        let given = recognize(&mut known, &mut found(disks))?;
        let at = given.iter().position(|disk| disk.is_some());
        Ok::<_, String>((at, known.first().map(KnownDisk::others)))
    };
    let whole = || lower(0, SDQ, &own);
    for disk in [&own, &longer] {
        check(
            named(whole(), &[("sdq", &other), ("sda", disk)]) == Ok((Some(1), None)),
            "a disk is not found by its first bytes",
        )?;
    }
    let why = ": on sdq the disk starts with something else, \
               on sda the disk has 12288 bytes, not 16384";
    let shorter = &own[..3 * PAGE_SIZE];
    check(
        named(whole(), &[("sdq", &other), ("sda", shorter)]) == Ok((None, Some(why.into()))),
        "nobody says which disks are another one",
    )?;
    check(
        named(whole(), &[("sdb", &other), ("sda", &longer), ("sdq", &own)])
            == Err("2 disks have what was on sdq: sda, sdq".into()),
        "one of two that start with the same is taken",
    )?;

    // Less than a page.
    let short = &own[..PAGE_SIZE / 2];
    let sectors = (short.len() as u64 / SECTOR_SIZE) as u32;
    let table = partitioned(&own, START, sectors);
    let has = |image: &[u8]| {
        let lower = lower(PARTITION, Dev::new(65, 2), image);
        named(lower, &[("sda", &own), ("sdb", &table)]).map(|(at, _)| at)
    };
    check(has(short) == Ok(Some(1)), "a partition is not found")?;
    let mut wrong = short.to_vec();
    wrong[0] ^= 1;
    check(has(&wrong) == Ok(None), "another partition is taken")
}

/// NVMe disks are called after their controllers. Where one has the name of
/// another, that and all after it get others, and no two the same.
pub(super) fn beside_others() -> TestResult {
    let (part, _) = left(PAGE_SIZE)?;
    let record = [
        on(&part, "nvme1n1", NVME),
        on(&part, "nvme3n1", Dev::new(259, 701)),
    ];
    let known = KnownDisk::all_of(&record, &[], &[], &[]);
    let mut known = known.map_err(|_| "the disks cannot have their numbers")?;
    let missing = known.split_off(1);
    let mut given: Vec<Option<KnownDisk>> = vec![known.pop()];
    given.resize_with(5, || None);
    let nvme = |controller| Kind::Nvme {
        controller,
        namespace: 1,
    };
    let kinds: Vec<Kind> = (0..5).map(nvme).collect();
    let named = name_each(&kinds, given, &missing);
    let names: Vec<&str> = named.iter().map(|named| named.name()).collect();
    check(
        names == ["nvme1n1", "nvme2n1", "nvme4n1", "nvme5n1", "nvme6n1"],
        "two disks have the same name, or one that another has to get",
    )
}

/// A disk that nobody has mounted is known by its place and its number there,
/// also if it has grown. Of two in one place its length says which one it is.
pub(super) fn by_their_places() -> TestResult {
    const PATH: &str = "devices/pci0000:00/0000:00:05.0/nvme/nvme1";
    let (device, _) = ram_device(vec![0; 1 << 20], 128);
    let disk = &device.disk;
    let of = |namespace, sectors, read_ahead| DiskSettings {
        place: Bytes(b"devices/pci0000:00/0000:00:05.0/nvme/nvme".into()),
        namespace,
        sectors,
        read_ahead,
        is_protected: true,
        protected_partitions: Vec::new(),
    };
    let mut known = vec![
        of(Some(1), disk.sectors, 8),
        of(None, disk.sectors + 8, 16),
        of(None, disk.sectors - 8, 24),
        of(None, disk.sectors, 32),
    ];
    let other = "devices/pci0000:00/0000:00:06.0/nvme/nvme1";
    check(
        take_from(&mut known, other, disk).is_none(),
        "a disk gets the settings of another place",
    )?;
    let mut ahead = || take_from(&mut known, PATH, disk).map(|left| left.read_ahead);
    check(
        [ahead(), ahead(), ahead()] == [Some(32), Some(24), None],
        "a disk gets the settings of another one",
    )?;
    check(known.len() == 2, "settings of other disks are gone")
}
