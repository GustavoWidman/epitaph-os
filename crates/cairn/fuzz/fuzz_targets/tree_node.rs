#![no_main]

use cairn::fuzz::{load_tree, parse_tree_node};
use cairn_fuzz::{SparseDisk, BASE, NODE};
use crc32c::crc32c;
use libfuzzer_sys::fuzz_target;

fn take_u32(data: &mut &[u8]) -> Option<u32> {
    let (head, rest) = data.split_at_checked(4)?;
    *data = rest;
    Some(u32::from_le_bytes(head.try_into().unwrap()))
}

fn take_u64(data: &mut &[u8]) -> Option<u64> {
    let (head, rest) = data.split_at_checked(8)?;
    *data = rest;
    Some(u64::from_le_bytes(head.try_into().unwrap()))
}

fn take_key(data: &mut &[u8]) -> Option<(u64, u8, u64)> {
    let id = take_u64(data)?;
    let (&tag, rest) = data.split_first()?;
    *data = rest;
    let arg = take_u64(data)?;
    Some((id, tag, arg))
}

fuzz_target!(|data: &[u8]| {
    let mut input = data;
    let Some((&flags, rest)) = input.split_first() else {
        return;
    };
    input = rest;

    if flags & 0x01 == 0 {
        // Single-node parser mode.
        let Some(blocks) = take_u32(&mut input) else {
            return;
        };
        let Some(block) = take_u32(&mut input) else {
            return;
        };
        let Some(generation) = take_u64(&mut input) else {
            return;
        };
        let Some(low) = take_key(&mut input) else {
            return;
        };
        let Some((&high_flag, rest)) = input.split_first() else {
            return;
        };
        input = rest;
        let high = if high_flag & 1 != 0 {
            Some(match take_key(&mut input) {
                Some(k) => k,
                None => return,
            })
        } else {
            None
        };
        let Some((&exp, rest)) = input.split_first() else {
            return;
        };
        input = rest;
        let expected = if exp < 8 { Some(exp) } else { None };
        let Some(raw_sum) = take_u32(&mut input) else {
            return;
        };

        if flags & 0x08 != 0 {
            // Test arbitrary buffer length directly.
            let _ = parse_tree_node(
                input, block, raw_sum, generation, low, high, expected, blocks,
            );
            return;
        }

        let mut buf = vec![0u8; NODE];
        let n = input.len().min(NODE);
        buf[..n].copy_from_slice(&input[..n]);
        if flags & 0x04 != 0 && buf.len() >= 5 {
            let len = u32::from_le_bytes(buf[1..5].try_into().unwrap()) as usize;
            if (5..=NODE).contains(&len) {
                buf[len..].fill(0);
            }
        }
        let sum = if flags & 0x02 != 0 {
            crc32c(&buf)
        } else {
            raw_sum
        };
        let _ = parse_tree_node(&buf, block, sum, generation, low, high, expected, blocks);
    } else {
        // Multi-node Tree::load mode on a small sparse volume.
        let Some((cap_bytes, rest)) = input.split_at_checked(2) else {
            return;
        };
        input = rest;
        let extra = u16::from_le_bytes(cap_bytes.try_into().unwrap()) as u32 % 512;
        let capacity = BASE + 22 + extra;
        let Some(root_block_rel) = take_u32(&mut input) else {
            return;
        };
        let root_block = if root_block_rel < BASE {
            BASE + (root_block_rel % (22 + extra))
        } else {
            root_block_rel
        };
        let Some(root_gen) = take_u64(&mut input) else {
            return;
        };
        let Some(raw_root_sum) = take_u32(&mut input) else {
            return;
        };

        let mut disk = SparseDisk::new(capacity);
        let mut nodes = Vec::new();
        while input.len() >= 4 && nodes.len() < 64 {
            let rel = u16::from_le_bytes(input[0..2].try_into().unwrap()) as u32;
            let len = u16::from_le_bytes(input[2..4].try_into().unwrap()) as usize;
            input = &input[4..];
            let take = len.min(input.len()).min(NODE);
            let payload = &input[..take];
            input = &input[take..];
            let blk = BASE + (rel % (22 + extra));
            if blk.checked_add(4).is_some_and(|end| end <= capacity) {
                let mut buf = vec![0u8; NODE];
                buf[..take].copy_from_slice(payload);
                if flags & 0x04 != 0 {
                    let used = u32::from_le_bytes(buf[1..5].try_into().unwrap()) as usize;
                    if (5..=NODE).contains(&used) {
                        buf[used..].fill(0);
                    }
                }
                disk.set_block(blk, &buf);
                nodes.push((blk, buf));
            }
        }

        // If auto-CRC is enabled, stamp child checksums from the blocks placed on disk
        // so libFuzzer can mutate multi-level branch nodes without breaking CRC.
        if flags & 0x02 != 0 {
            let mut sums = std::collections::BTreeMap::new();
            for (blk, buf) in &nodes {
                sums.insert(*blk, crc32c(buf));
            }
            for (blk, buf) in nodes.iter_mut().rev() {
                if buf[0] > 0 && buf[0] < 8 {
                    let used = u32::from_le_bytes(buf[1..5].try_into().unwrap()) as usize;
                    if (5..=NODE).contains(&used) {
                        let mut pos = 5;
                        while pos + 33 <= used {
                            let child_blk =
                                u32::from_le_bytes(buf[pos + 17..pos + 21].try_into().unwrap());
                            if let Some(&child_sum) = sums.get(&child_blk) {
                                buf[pos + 21..pos + 25].copy_from_slice(&child_sum.to_le_bytes());
                            }
                            pos += 33;
                        }
                        disk.set_block(*blk, buf);
                        sums.insert(*blk, crc32c(buf));
                    }
                }
            }
        }

        let root_sum =
            if flags & 0x02 != 0 && root_block.checked_add(4).is_some_and(|end| end <= capacity) {
                let mut root_buf = vec![0u8; NODE];
                for i in 0..4u32 {
                    let b = disk.get_block(root_block + i);
                    root_buf[i as usize * 4096..(i as usize + 1) * 4096].copy_from_slice(&b);
                }
                crc32c(&root_buf)
            } else {
                raw_root_sum
            };

        disk.read_only = true;
        let _ = load_tree(&mut disk, root_block, root_sum, root_gen);
    }
});
