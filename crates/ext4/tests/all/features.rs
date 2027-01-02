//! Which superblock features open, open read-only only, or refuse.

use crate::common;

use common::*;
use ext4::{DataMode, Error, Filesystem, Options};

const COMPAT_HAS_JOURNAL: u32 = 0x4;
const INCOMPAT_RECOVER: u32 = 0x4;
const INCOMPAT_META_BG: u32 = 0x10;
const INCOMPAT_MMP: u32 = 0x100;
const RO_COMPAT_GDT_CSUM: u32 = 0x10;
const RO_COMPAT_METADATA_CSUM: u32 = 0x400;

fn base() -> Vec<u8> {
    sample(1024, false).image
}

fn open_with(image: &[u8], read_only: bool) -> Result<Filesystem<Disk<'_>>, Error> {
    Filesystem::open(Disk::new(image), Options { read_only })
}

fn with_superblock(edit: impl FnOnce(&mut [u8])) -> Vec<u8> {
    let mut image = base();
    patch_superblock(&mut image, edit);
    image
}

fn or_word(at: usize, bits: u32) -> impl FnOnce(&mut [u8]) {
    move |sb| set32(sb, at, le32(sb, at) | bits)
}

#[test]
fn incompat_features_without_support_are_refused_by_name() {
    for (bit, name) in [
        (0x1, "compression"),
        (0x8, "journal_dev"),
        (0x400, "ea_inode"),
        (0x1000, "dirdata"),
        (0x10000, "encrypt"),
        (0x20000, "casefold"),
        (0x8000_0000, "unknown incompat feature"),
    ] {
        let image = with_superblock(or_word(0x60, bit));
        for read_only in [true, false] {
            assert_eq!(
                open_with(&image, read_only).err(),
                Some(Error::Unsupported(name))
            );
        }
    }
}

#[test]
fn bigalloc_and_large_blocks_are_refused() {
    let image = with_superblock(or_word(0x64, 0x200));
    assert_eq!(
        open_with(&image, true).err(),
        Some(Error::Unsupported("bigalloc"))
    );
    let image = with_superblock(|sb| {
        set32(sb, 0x18, 3);
        set32(sb, 0x1C, 3);
    });
    assert_eq!(
        open_with(&image, true).err(),
        Some(Error::Unsupported("block size"))
    );
}

#[test]
fn unknown_ro_compat_features_only_bar_writing() {
    for (bit, name) in [
        (0x8000_0000, "unknown ro_compat feature"),
        (0x1000, "read-only"),
        (0x4000, "shared_blocks"),
        (0x8000, "verity"),
    ] {
        let image = with_superblock(or_word(0x64, bit));
        assert!(open_with(&image, true).is_ok());
        assert_eq!(
            open_with(&image, false).err(),
            Some(Error::Unsupported(name))
        );
    }
    let image = with_superblock(or_word(0x60, INCOMPAT_MMP));
    assert!(open_with(&image, true).is_ok());
    assert_eq!(
        open_with(&image, false).err(),
        Some(Error::Unsupported("mmp"))
    );
}

#[test]
fn the_superblock_has_mount_options() {
    for (bits, data, grpid, discard) in [
        (0x00c, None, false, false),
        (0x022, Some(DataMode::Journal), true, false),
        (0x440, Some(DataMode::Ordered), false, true),
        (0x060, Some(DataMode::Writeback), false, false),
    ] {
        let image = with_superblock(|sb| set32(sb, 0x100, bits));
        let defaults = open_with(&image, true).unwrap().defaults();
        assert_eq!(defaults.data, data);
        assert_eq!((defaults.grpid, defaults.discard), (grpid, discard));
        assert_eq!(defaults.options(), b"");
    }
    for options in [&b"data=journal,grpid"[..], &[b'x'; 64]] {
        let image = with_superblock(|sb| sb[0x200..][..options.len()].copy_from_slice(options));
        let defaults = open_with(&image, true).unwrap().defaults();
        assert_eq!(defaults.options(), options);
    }
}

#[test]
fn a_journal_that_needs_recovery_opens_read_only() {
    let image = with_superblock(|sb| {
        or_word(0x5C, COMPAT_HAS_JOURNAL)(sb);
        or_word(0x60, INCOMPAT_RECOVER)(sb);
    });
    let fs = open_with(&image, true).unwrap();
    assert!(fs.needs_recovery());
    assert_eq!(
        open_with(&image, false).err(),
        Some(Error::Unsupported("needs_recovery"))
    );

    let image = with_superblock(or_word(0x60, INCOMPAT_RECOVER));
    assert!(matches!(open_with(&image, true), Err(Error::Corrupt(_))));
}

#[test]
fn superblock_damage_fails_its_checksum() {
    let mut image = base();
    image[1024 + 0x20] ^= 1;
    assert_eq!(
        open_with(&image, true).err(),
        Some(Error::Checksum("superblock"))
    );
    let mut image = base();
    image[1024 + 0x38] ^= 1;
    assert_eq!(
        open_with(&image, true).err(),
        Some(Error::Corrupt("superblock magic"))
    );
}

/// The CRC-16 e2fsprogs computes for `gdt_csum`, written bit by bit.
fn crc16(mut crc: u16, data: &[u8]) -> u16 {
    for &byte in data {
        crc ^= byte as u16;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xA001
            } else {
                crc >> 1
            };
        }
    }
    crc
}

/// The base image with `gdt_csum` instead of `metadata_csum`: CRC-16
/// descriptor checksums and no others.
fn gdt_csum_image() -> Vec<u8> {
    let mut image = with_superblock(|sb| {
        let ro_compat = le32(sb, 0x64);
        set32(
            sb,
            0x64,
            (ro_compat & !RO_COMPAT_METADATA_CSUM) | RO_COMPAT_GDT_CSUM,
        );
    });
    let uuid: [u8; 16] = image[1024 + 0x68..1024 + 0x78].try_into().unwrap();
    // One group; its 64-byte descriptor starts block 2.
    let desc = &mut image[2048..2048 + 64];
    let mut crc = crc16(crc16(crc16(!0, &uuid), &0u32.to_le_bytes()), &desc[..0x1E]);
    crc = crc16(crc, &desc[0x20..]);
    desc[0x1E..0x20].copy_from_slice(&crc.to_le_bytes());
    image
}

#[test]
fn gdt_csum_descriptors_verify_with_crc16() {
    let clean = walk(&open(&base())).unwrap();
    let image = gdt_csum_image();
    assert_eq!(walk(&open(&image)).unwrap(), clean);
    let mut damaged = image.clone();
    damaged[2048 + 0x0C] ^= 1;
    assert_eq!(
        open_with(&damaged, true).err(),
        Some(Error::Checksum("group descriptor"))
    );
}

#[test]
fn meta_bg_finds_descriptors_in_their_meta_group() {
    let clean = walk(&open(&base())).unwrap();
    let image = with_superblock(|sb| {
        or_word(0x60, INCOMPAT_META_BG)(sb);
        set32(sb, 0x104, 0);
    });
    assert_eq!(walk(&open(&image)).unwrap(), clean);
}

#[test]
fn encrypted_inodes_are_refused() {
    // Without metadata_csum the inode can be patched in place.
    let sample = sample(1024, false);
    let mut image = sample.image.clone();
    patch_superblock(&mut image, |sb| {
        set32(sb, 0x64, le32(sb, 0x64) & !RO_COMPAT_METADATA_CSUM)
    });
    let ino = sample.ino("hello.txt");
    // The inode table of the only group, from its descriptor at block 2.
    let table = le32(&image, 2048 + 0x08) as usize;
    let at = table * 1024 + (ino as usize - 1) * 256 + 0x20;
    let flags = le32(&image, at);
    set32(&mut image, at, flags | 0x800);
    let fs = open(&image);
    assert_eq!(fs.inode(ino), Err(Error::Unsupported("encrypt")));
}
