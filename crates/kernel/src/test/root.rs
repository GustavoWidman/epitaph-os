//! Selecting the disk root before any userspace program has run.

use super::{check, Test, TestResult};
use crate::{
    block::Partition,
    cmdline,
    fs::root::{matches, Volume},
};

pub(super) const TESTS: &[Test] = &[
    ("arguments", arguments),
    ("volume", volume),
    ("partition", partition),
];

fn arguments() -> TestResult {
    let line = "root=LABEL=old root=/dev/vda1 rw --other --\t--activate /plan -- root=ignored";
    check(
        cmdline::value_in(line, "root") == Some("/dev/vda1"),
        "wrong root option",
    )?;
    check(
        cmdline::value_in("root=LABEL=disk", "root") == Some("LABEL=disk"),
        "lost label",
    )?;
    check(
        cmdline::init_args(line).eq(["--activate", "/plan", "--", "root=ignored"]),
        "lost or misplaced init arguments",
    )?;
    check(
        cmdline::init_args("root=/dev/vda1 --other")
            .next()
            .is_none(),
        "option became an init argument",
    )?;
    check(
        matches("/dev/vda1", "vda1", "", &Volume::default())
            && !matches("vda1", "vda1", "", &Volume::default())
            && !matches("/dev/vda", "vda1", "", &Volume::default()),
        "device path did not select the exact node",
    )
}

fn volume() -> TestResult {
    let mut bytes = [0; 136];
    bytes[0x68..0x78].copy_from_slice(b"abcdefghijklmnop");
    bytes[0x78..].copy_from_slice(b"root\0ignoredname");
    let label = "LABEL=root";
    let uuid = "UUID=61626364-6566-6768-696A-6B6C6D6E6F70";
    check(
        !matches(label, "vda1", "", &Volume::parse(&bytes)),
        "accepted bad ext4 magic",
    )?;
    bytes[0x38..0x3a].copy_from_slice(&[0x53, 0xef]);
    let volume = Volume::parse(&bytes);
    check(
        matches(label, "vda1", "", &volume)
            && matches(uuid, "vda1", "", &volume)
            && !matches("LABEL=Root", "vda1", "", &volume)
            && !matches("UUID=", "vda", "", &Volume::default()),
        "wrong filesystem identity",
    )?;
    bytes[0x78..].copy_from_slice(b"abcdefghijklmnop");
    check(
        matches("LABEL=abcdefghijklmnop", "vda1", "", &Volume::parse(&bytes)),
        "truncated a full volume name",
    )
}

fn partition() -> TestResult {
    let mut disk = [[0u8; 512]; 3];
    disk[0][450] = 0xee;
    disk[0][510..].copy_from_slice(&[0x55, 0xaa]);
    let entry = &mut disk[2][..128];
    entry[0] = 1;
    entry[16..32].copy_from_slice(b"abcdefghijklmnop");
    entry[32] = 3;
    entry[40] = 8;
    let entries_crc = gpt::crc32(entry);
    let header = &mut disk[1][..92];
    header[..8].copy_from_slice(b"EFI PART");
    header[12] = 92;
    header[24] = 1;
    header[32] = 10;
    header[40] = 3;
    header[48] = 8;
    header[72] = 2;
    header[80] = 1;
    header[84] = 128;
    header[88..].copy_from_slice(&entries_crc.to_le_bytes());
    let crc = gpt::crc32(header);
    header[16..20].copy_from_slice(&crc.to_le_bytes());
    let table = gpt::read_partitions(512, 11, |lba, sector| {
        sector.copy_from_slice(disk.get(lba as usize).ok_or(())?);
        Ok::<_, ()>(())
    })
    .map_err(|_| "unreadable GPT")?
    .ok_or("missing GPT")?;
    let guid = Partition::gpt_uuid(table.first().ok_or("missing GPT entry")?.unique_guid);
    let root = "PARTUUID=64636261-6665-6867-696A-6B6C6D6E6F70";
    check(
        matches(root, "vda1", &guid, &Volume::default())
            && !matches(root, "vda", "", &Volume::default()),
        "wrong GPT byte order or whole disk matched",
    )
}
