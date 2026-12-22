#![no_main]

use cairn::{Volume, BLOCK, SECTOR};
use cairn_fuzz::{walk_and_read, SparseDisk, BASE, GROUP, LOG, LOG_START, MAGIC, NODE, SUPER};
use crc32c::crc32c;
use libfuzzer_sys::fuzz_target;

const MAX_SMALL_CAP: u32 = BASE + 2 * GROUP + 256;

fn seal_image(disk: &mut SparseDisk) {
    disk.seal_superblock(0);
    disk.seal_superblock(1);

    // Pick best superblock to repair tree root and log chain CRCs if requested.
    let mut best_slot = None;
    let mut best_gen = 0u64;
    for slot in 0..2u32 {
        let b = disk.get_block(slot);
        if &b[..8] == MAGIC {
            let g = u64::from_le_bytes(b[8..16].try_into().unwrap());
            if g > best_gen {
                best_gen = g;
                best_slot = Some((slot, b));
            }
        }
    }
    let Some((slot, mut sb)) = best_slot else {
        return;
    };

    // Repair root node checksum in superblock if root block fits in device.
    let root_blk = u32::from_le_bytes(sb[32..36].try_into().unwrap());
    if root_blk >= BASE && u64::from(root_blk) + 4 <= u64::from(disk.capacity) {
        let mut node = [0u8; NODE];
        for i in 0..4u32 {
            let page = disk.get_block(root_blk + i);
            node[i as usize * BLOCK..(i as usize + 1) * BLOCK].copy_from_slice(&page);
        }
        sb[36..40].copy_from_slice(&crc32c(&node).to_le_bytes());
    }

    // Repair map root checksum in superblock if map root block fits in device.
    let map_blk = u32::from_le_bytes(sb[48..52].try_into().unwrap());
    if map_blk >= BASE && map_blk < disk.capacity {
        let page = disk.get_block(map_blk);
        sb[52..56].copy_from_slice(&crc32c(&page).to_le_bytes());
    }

    let sum = crc32c(&sb[..SUPER]);
    sb[SUPER..SUPER + 4].copy_from_slice(&sum.to_le_bytes());
    sb[SUPER + 4..].fill(0);
    disk.set_block(slot, &sb);

    // Repair up to 4 log records' CRCs starting from head.
    let head = u32::from_le_bytes(sb[24..28].try_into().unwrap());
    if head >= LOG {
        return;
    }
    let mut used = 0u32;
    let mut prev_sum = 0u32;
    let mut expected_gen = best_gen;
    for _ in 0..4 {
        if used >= LOG {
            break;
        }
        let at = (head + used) % LOG;
        let Some(first) = disk.sectors.get(&(LOG_START + u64::from(at))) else {
            break;
        };
        let len = u32::from_le_bytes(first[0..4].try_into().unwrap()) as usize;
        if !(20..=64 * 1024).contains(&len) {
            break;
        }
        let sectors = len.div_ceil(SECTOR) as u32;
        if sectors > LOG - used {
            break;
        }
        let mut rec = vec![0u8; sectors as usize * SECTOR];
        for i in 0..sectors {
            let s = LOG_START + u64::from((head + used + i) % LOG);
            if let Some(buf) = disk.sectors.get(&s) {
                rec[i as usize * SECTOR..(i as usize + 1) * SECTOR].copy_from_slice(buf);
            }
        }
        expected_gen = expected_gen.saturating_add(1);
        rec[4..12].copy_from_slice(&expected_gen.to_le_bytes());
        rec[12..16].copy_from_slice(&prev_sum.to_le_bytes());
        let sum = crc32c(&rec[..len - 4]);
        rec[len - 4..len].copy_from_slice(&sum.to_le_bytes());
        for i in 0..sectors {
            let s = LOG_START + u64::from((head + used + i) % LOG);
            disk.set_sector(s, &rec[i as usize * SECTOR..(i as usize + 1) * SECTOR]);
        }
        prev_sum = sum;
        used += sectors;
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((flags, mut disk)) = SparseDisk::decode_compact(data, Some(MAX_SMALL_CAP)) else {
        return;
    };

    if flags & 0x01 != 0 {
        disk.seal_superblock(0);
        disk.seal_superblock(1);
    }
    if flags & 0x02 != 0 {
        seal_image(&mut disk);
    }
    disk.read_only = true;

    let mut check_disk = disk.clone();
    let report = cairn_check::check(&mut check_disk);

    // Cross-check Volume::mount when capacity fits comfortably in RAM.
    if disk.capacity <= MAX_SMALL_CAP {
        match Volume::mount(disk) {
            Ok(mut fs) => {
                let walk = walk_and_read(&mut fs);
                if report.is_clean() {
                    assert!(
                        walk.is_ok(),
                        "cairn-check clean but Volume::mount walk failed: {walk:?}"
                    );
                }
            }
            Err(err) => {
                assert!(
                    !report.is_clean(),
                    "cairn-check clean but Volume::mount failed: {err:?}"
                );
            }
        }
    }
});
