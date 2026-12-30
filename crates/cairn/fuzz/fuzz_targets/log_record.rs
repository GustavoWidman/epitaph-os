#![no_main]

use cairn::fuzz::parse_log_changes;
use cairn::{Volume, BLOCK, ROOT, SECTOR};
use cairn_fuzz::{format, walk_and_read, SparseDisk, BASE, LOG, LOG_START, MAGIC, SUPER};
use crc32c::crc32c;
use libfuzzer_sys::fuzz_target;
use std::cell::RefCell;
use std::sync::OnceLock;

const CAP: u32 = BASE + 128;

thread_local! {
    /// The decoder reads nothing of the volume and leaves it as it is.
    static VOLUME: RefCell<Volume<SparseDisk>> =
        RefCell::new(format(SparseDisk::new(CAP)).unwrap());
}

fn base_disk(populated: bool, wrapped: bool) -> SparseDisk {
    static EMPTY: OnceLock<SparseDisk> = OnceLock::new();
    static POP: OnceLock<SparseDisk> = OnceLock::new();
    static WRAP: OnceLock<SparseDisk> = OnceLock::new();

    let build = |pop: bool, wrap: bool| {
        let mut fs = format(SparseDisk::new(CAP)).unwrap();
        if pop {
            let dir = fs.mkdir(ROOT, b"d").unwrap();
            fs.file(dir, b"small", b"hello").unwrap();
            fs.symlink(dir, b"sym", b"small").unwrap();
            fs.file(ROOT, b"big", &[0x11; 4 * BLOCK]).unwrap();
            fs.checkpoint().unwrap();
        }
        if wrap {
            // Re-checkpoint after moving head near the end of the log ring by
            // using a second checkpoint with a pre-patched superblock head?
            // Simpler: patch head in the latest superblock and reseal it.
            let mut disk = fs.into_device();
            for slot in 0..2u32 {
                let mut b = disk.get_block(slot);
                if b != [0u8; BLOCK] {
                    b[24..28].copy_from_slice(&(LOG - 2).to_le_bytes());
                    let sum = crc32c(&b[..SUPER]);
                    b[SUPER..SUPER + 4].copy_from_slice(&sum.to_le_bytes());
                    disk.set_block(slot, &b);
                }
            }
            return disk;
        }
        fs.into_device()
    };

    match (populated, wrapped) {
        (false, false) => EMPTY.get_or_init(|| build(false, false)).clone(),
        (true, false) => POP.get_or_init(|| build(true, false)).clone(),
        (_, true) => WRAP.get_or_init(|| build(true, true)).clone(),
    }
}

fn latest_super_info(disk: &SparseDisk) -> (u64, u32) {
    let mut best_gen = 0u64;
    let mut best_head = 0u32;
    for slot in 0..2u32 {
        let b = disk.get_block(slot);
        if &b[..8] == MAGIC {
            let g = u64::from_le_bytes(b[8..16].try_into().unwrap());
            let h = u32::from_le_bytes(b[24..28].try_into().unwrap());
            if g > best_gen {
                best_gen = g;
                best_head = h;
            }
        }
    }
    (best_gen, best_head)
}

fn write_log_ring(disk: &mut SparseDisk, head: u32, used: u32, bytes: &[u8]) {
    let sectors = bytes.len().div_ceil(SECTOR);
    for i in 0..sectors {
        let at = (head + used + i as u32) % LOG;
        let start = i * SECTOR;
        let end = (start + SECTOR).min(bytes.len());
        disk.set_sector(LOG_START + u64::from(at), &bytes[start..end]);
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&flags, mut rest)) = data.split_first() else {
        return;
    };

    // Always exercise the low-level change-list decoder on raw bytes.
    let _ = VOLUME.with_borrow_mut(|volume| parse_log_changes(volume, rest));
    if flags & 0x01 != 0 {
        return;
    }

    let populated = flags & 0x04 != 0;
    let wrapped = flags & 0x08 != 0;
    let seal = flags & 0x02 != 0;
    let mut disk = base_disk(populated, wrapped);
    let (mut gen, head) = latest_super_info(&disk);

    // Optionally place a couple of fuzzer-supplied direct data blocks into the
    // free area so NEW records can reference real checksummed data blocks.
    if flags & 0x10 != 0 && rest.len() >= 4 {
        let rel = u16::from_le_bytes(rest[0..2].try_into().unwrap()) as u32 % 80;
        let len = (u16::from_le_bytes(rest[2..4].try_into().unwrap()) as usize).min(2 * BLOCK);
        rest = &rest[4..];
        let take = len.min(rest.len());
        let blk = BASE + 40 + rel;
        if blk < CAP {
            let mut page = vec![0u8; take.div_ceil(BLOCK).max(1) * BLOCK];
            page[..take].copy_from_slice(&rest[..take]);
            let blocks_avail = (CAP - blk) as usize * BLOCK;
            let n = page.len().min(blocks_avail);
            disk.set_block(blk, &page[..n]);
        }
        rest = &rest[take..];
    }

    if !seal {
        // Raw log sector bytes written starting at checkpoint head.
        let n = rest.len().min(64 * 1024);
        write_log_ring(&mut disk, head, 0, &rest[..n]);
    } else {
        // Framed records with auto-sealed headers, generations, chains and CRCs.
        let mut chain = 0u32;
        let mut used = 0u32;
        let mut count = 0usize;
        while rest.len() >= 2 && count < 16 {
            let len = u16::from_le_bytes(rest[0..2].try_into().unwrap()) as usize;
            rest = &rest[2..];
            let take = len.min(rest.len());
            let body = &rest[..take];
            rest = &rest[take..];
            count += 1;

            gen = gen.wrapping_add(1);
            let total = 20 + body.len();
            let sectors = total.div_ceil(SECTOR) as u32;
            if used + sectors > LOG {
                break;
            }
            let mut rec = Vec::with_capacity(sectors as usize * SECTOR);
            rec.extend_from_slice(&(total as u32).to_le_bytes());
            rec.extend_from_slice(&gen.to_le_bytes());
            rec.extend_from_slice(&chain.to_le_bytes());
            rec.extend_from_slice(body);
            let sum = crc32c(&rec);
            rec.extend_from_slice(&sum.to_le_bytes());
            rec.resize(sectors as usize * SECTOR, 0);
            write_log_ring(&mut disk, head, used, &rec);
            chain = sum;
            used += sectors;
        }
    }

    disk.read_only = true;
    let mut check_disk = disk.clone();
    let report = cairn_check::check(&mut check_disk);
    match Volume::mount(disk) {
        Ok(mut fs) => {
            let walk = walk_and_read(&mut fs);
            if report.is_clean() {
                assert!(
                    walk.is_ok(),
                    "cairn-check clean but walk failed after log replay: {walk:?}"
                );
            }
        }
        Err(err) => {
            assert!(
                !report.is_clean(),
                "cairn-check clean but mount failed after log replay: {err:?}"
            );
        }
    }
});
