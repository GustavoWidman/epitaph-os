#![no_main]

use cairn::fuzz::{load_superblock, parse_superblock};
use cairn::BLOCK;
use cairn_fuzz::{SparseDisk, SUPER};
use crc32c::crc32c;
use libfuzzer_sys::fuzz_target;

fn make_slot(raw: &[u8], seal_crc: bool, zero_pad: bool) -> [u8; BLOCK] {
    let mut buf = [0u8; BLOCK];
    let n = raw.len().min(BLOCK);
    buf[..n].copy_from_slice(&raw[..n]);
    if zero_pad {
        // Of what the checksum is about, there are fields before this only.
        buf[156..SUPER].fill(0);
        buf[SUPER + 4..].fill(0);
    }
    if seal_crc && buf != [0u8; BLOCK] {
        let sum = crc32c(&buf[..SUPER]);
        buf[SUPER..SUPER + 4].copy_from_slice(&sum.to_le_bytes());
    }
    buf
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 5 {
        return;
    }
    let flags = data[0];
    let blocks = u32::from_le_bytes(data[1..5].try_into().unwrap());
    let rest = &data[5..];

    // Raw length check on unpadded slice.
    let _ = parse_superblock(rest, blocks);

    let split = if flags & 0x10 != 0 {
        rest.len().min(SUPER + 4)
    } else {
        rest.len().min(BLOCK)
    };
    let (raw0, raw1) = rest.split_at(split);
    let slot0 = make_slot(raw0, flags & 0x01 != 0, flags & 0x04 != 0);
    let slot1 = make_slot(raw1, flags & 0x02 != 0, flags & 0x08 != 0);

    let _ = parse_superblock(&slot0, blocks);
    let _ = parse_superblock(&slot1, blocks);

    // Exercise two-slot superblock selection and generation checks.
    if blocks >= 2 {
        let mut disk = SparseDisk::new(blocks);
        disk.set_block(0, &slot0);
        disk.set_block(1, &slot1);
        disk.read_only = true;
        let _ = load_superblock(&mut disk);
    }
});
