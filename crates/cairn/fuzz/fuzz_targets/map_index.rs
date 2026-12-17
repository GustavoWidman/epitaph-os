#![no_main]

use cairn::fuzz::load_map_index;
use cairn::BLOCK;
use cairn_fuzz::{SparseDisk, BASE, GROUP};
use crc32c::crc32c;
use libfuzzer_sys::fuzz_target;

fn map_levels(blocks: u32) -> Vec<u32> {
    let groups = (blocks - BASE - 19) / GROUP + 1;
    let mut levels = vec![groups * 8];
    while *levels.last().unwrap() > 1 {
        levels.push(levels.last().unwrap().div_ceil(512));
    }
    levels
}

fn home(levels: &[u32], depth: usize, i: u32) -> u32 {
    if depth == 0 {
        BASE + (i / 8) * GROUP + 2 * (i % 8)
    } else {
        let ordinal = levels[1..depth].iter().sum::<u32>() + i;
        BASE + ordinal * GROUP + 16
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 13 {
        return;
    }
    let flags = data[0];
    let raw_blocks = u32::from_le_bytes(data[1..5].try_into().unwrap());
    let mut root_link: [u8; 8] = data[5..13].try_into().unwrap();
    let mut rest = &data[13..];

    // Pick capacity: cover invalid small sizes, 1-group, short tail fragments,
    // 2-group, and 65-group (3-level index) without unbounded bitmap RAM.
    let capacity = match flags & 0x07 {
        0 => raw_blocks.min(BASE + 2 * GROUP + 64),
        1 => BASE + 22 + (raw_blocks % 256),
        2 => BASE + GROUP + (raw_blocks % 32), // exercises <= 18 fragment boundary
        3 => BASE + 65 * GROUP + 32,           // 3-level map index!
        _ => raw_blocks % (BASE + 64),         // invalid/tiny capacities
    };

    let mut disk = SparseDisk::new(capacity);

    // Populate map/index blocks from compact sparse records.
    if capacity >= BASE + 22 {
        let levels = map_levels(capacity);
        let groups = (capacity - BASE - 19) / GROUP + 1;

        // Optionally start from valid empty-volume bitmaps so 3-level (65-group)
        // inputs stay small and fast while still exercising every index level.
        if flags & 0x40 != 0 {
            let tail = (capacity - BASE) % GROUP;
            let end = if tail <= 18 {
                capacity - tail
            } else {
                capacity
            };
            for g in 0..groups {
                let start = BASE + g * GROUP;
                let len = GROUP.min(end - start) as usize;
                for p in 0..8usize {
                    let mut page = [0u8; BLOCK];
                    let first = p * 32768;
                    let plen = len.saturating_sub(first).min(32768);
                    page[..plen / 8].fill(255);
                    if !plen.is_multiple_of(8) {
                        page[plen / 8] = (1 << (plen % 8)) - 1;
                    }
                    if p == 0 {
                        page[..2].fill(0);
                        page[2] &= !3;
                    }
                    disk.set_block(start + 2 * p as u32, &page);
                }
            }
        }

        let mut written = 0usize;
        while rest.len() >= 4 && written < 128 {
            let slot = u16::from_le_bytes(rest[0..2].try_into().unwrap()) as u32;
            let len = u16::from_le_bytes(rest[2..4].try_into().unwrap()) as usize;
            rest = &rest[4..];
            let take = len.min(rest.len()).min(BLOCK);
            let payload = &rest[..take];
            rest = &rest[take..];

            let g = (slot / 18) % groups;
            let rel = slot % 18;
            let blk = BASE + g * GROUP + rel;
            if blk < capacity {
                let mut page = [0u8; BLOCK];
                page[..take].copy_from_slice(payload);
                disk.set_block(blk, &page);
                written += 1;
            }
        }

        // If auto-seal bit is set, recompute valid CRCs bottom-up along the map index
        // so libFuzzer can mutate link block numbers, padding, and bitmap bits freely.
        if flags & 0x08 != 0 {
            let mut child_links: Vec<(u32, u32)> = Vec::new();
            for i in 0..levels[0] {
                let h = home(&levels, 0, i);
                let blk = if disk.get_block(h + 1) != [0u8; BLOCK] {
                    h + 1
                } else {
                    h
                };
                let page = disk.get_block(blk);
                child_links.push((blk, crc32c(&page)));
            }
            for depth in 1..levels.len() {
                let mut next_links = Vec::new();
                for i in 0..levels[depth] {
                    let h = home(&levels, depth, i);
                    let mut page = disk.get_block(h);
                    let alt = disk.get_block(h + 1);
                    let blk = if alt != [0u8; BLOCK] {
                        page = alt;
                        h + 1
                    } else {
                        h
                    };
                    let start = (i as usize) * 512;
                    let end = (start + 512).min(child_links.len());
                    for (j, &(cb, cs)) in child_links[start..end].iter().enumerate() {
                        // Only patch checksum when block already points at valid home,
                        // or when bit 4 asks to rewrite links to valid homes.
                        if flags & 0x10 != 0 {
                            page[j * 8..j * 8 + 4].copy_from_slice(&cb.to_le_bytes());
                            page[j * 8 + 4..j * 8 + 8].copy_from_slice(&cs.to_le_bytes());
                        } else {
                            let existing =
                                u32::from_le_bytes(page[j * 8..j * 8 + 4].try_into().unwrap());
                            if existing == cb
                                || existing == home(&levels, depth - 1, (start + j) as u32)
                                || existing == home(&levels, depth - 1, (start + j) as u32) + 1
                            {
                                let bdata = disk.get_block(existing);
                                page[j * 8 + 4..j * 8 + 8]
                                    .copy_from_slice(&crc32c(&bdata).to_le_bytes());
                            }
                        }
                    }
                    if flags & 0x20 != 0 {
                        page[(end - start) * 8..].fill(0);
                    }
                    disk.set_block(blk, &page);
                    next_links.push((blk, crc32c(&page)));
                }
                child_links = next_links;
            }
            if flags & 0x10 != 0 {
                let (rb, rs) = child_links[0];
                root_link[0..4].copy_from_slice(&rb.to_le_bytes());
                root_link[4..8].copy_from_slice(&rs.to_le_bytes());
            } else {
                let rb = u32::from_le_bytes(root_link[0..4].try_into().unwrap());
                if rb < capacity {
                    let rdata = disk.get_block(rb);
                    root_link[4..8].copy_from_slice(&crc32c(&rdata).to_le_bytes());
                }
            }
        }
    }

    disk.read_only = true;
    let _ = load_map_index(&mut disk, &root_link);
});
