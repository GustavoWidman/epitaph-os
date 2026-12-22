//! Generate seed corpora from real Cairn test volumes for all five fuzz targets.
#![forbid(unsafe_code)]

use cairn::{Kind, New, Volume, BLOCK, RENAME_EXCHANGE, ROOT, SECTOR};
use cairn_fuzz::{format, SparseDisk, BASE, GROUP, LOG, LOG_START, MAGIC, NODE, SUPER};
use crc32c::crc32c;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

fn write_seed(dir: &Path, name: &str, bytes: &[u8]) {
    fs::create_dir_all(dir).unwrap();
    fs::write(dir.join(name), bytes).unwrap();
}

fn clean(disk: &SparseDisk) {
    let report = cairn_check::check(&mut disk.read_only_clone());
    assert!(report.is_clean(), "{report:?}");
}

fn build_empty() -> SparseDisk {
    format(SparseDisk::new(BASE + 24)).unwrap().into_device()
}

fn build_rich(capacity: u32, with_log: bool, wrapped: bool) -> SparseDisk {
    let mut fs = format(SparseDisk::new(capacity)).unwrap();
    let dir = fs.mkdir(ROOT, b"store").unwrap();
    for i in 0..8u8 {
        let name = format!("f{i}");
        let perm = if i % 2 == 0 { 0o755 } else { 0o644 };
        let id = fs
            .create(dir, name.as_bytes(), &New::of(Kind::File, perm), &[i; 1024])
            .unwrap();
        fs.set_attribute(id, b"user.seed", Some(&[i; 20])).unwrap();
    }
    fs.symlink(dir, b"sym", b"f0").unwrap();
    let db = fs.file(ROOT, b"db", &[0x22; 8 * BLOCK]).unwrap();
    fs.create(dir, b"pipe", &New::of(Kind::Fifo, 0o600), &[])
        .unwrap();
    fs.link(db, dir, b"again").unwrap();
    fs.write(db, 12 * BLOCK, &[0x23; 100]).unwrap();
    fs.checkpoint().unwrap();

    fs.write(db, BLOCK, &[0x44; 2 * BLOCK]).unwrap();
    fs.fsync(db).unwrap();
    let tmp = fs.file(dir, b"tmp", &[0x55; 2000]).unwrap();
    fs.rename(dir, b"tmp", dir, b"kept", 0).unwrap();
    fs.truncate(tmp, 5000).unwrap();
    fs.rename(dir, b"f0", dir, b"f1", RENAME_EXCHANGE).unwrap();
    fs.checkpoint().unwrap();

    if wrapped {
        let mut disk = fs.into_device();
        for slot in 0..2u32 {
            let mut b = disk.get_block(slot);
            if &b[..8] == MAGIC {
                b[24..28].copy_from_slice(&(LOG - 2).to_le_bytes());
                let sum = crc32c(&b[..SUPER]);
                b[SUPER..SUPER + 4].copy_from_slice(&sum.to_le_bytes());
                disk.set_block(slot, &b);
            }
        }
        fs = Volume::mount(disk).unwrap();
    }

    if with_log {
        let f = fs.file(ROOT, b"logged", &[0x77; 2 * BLOCK]).unwrap();
        fs.fsync(f).unwrap();
        fs.write(db, 2 * BLOCK, &[0x88; BLOCK]).unwrap();
        fs.fsync(db).unwrap();
        let big = fs.file(ROOT, b"direct", &[0x99; 65536]).unwrap();
        fs.fsync(big).unwrap();
        fs.remove(dir, b"f2").unwrap();
        fs.unlink(dir, b"f3", true).unwrap();
        fs.fsync(ROOT).unwrap();
    }
    let disk = fs.into_device();
    clean(&disk);
    disk
}

fn build_multilevel() -> SparseDisk {
    let mut fs = format(SparseDisk::new(BASE + 160)).unwrap();
    let dir = fs.mkdir(ROOT, b"many").unwrap();
    // Enough inline files to split leaves and create an internal root node.
    for i in 0..32u16 {
        let name = format!("item-{i:03}");
        fs.file(dir, name.as_bytes(), &[i as u8; 1500]).unwrap();
    }
    fs.checkpoint().unwrap();
    let disk = fs.into_device();
    clean(&disk);
    disk
}

fn build_65_groups() -> SparseDisk {
    let fs = format(SparseDisk::new(BASE + 65 * GROUP + 32)).unwrap();
    let disk = fs.into_device();
    clean(&disk);
    disk
}

fn best_super(disk: &SparseDisk) -> [u8; BLOCK] {
    let mut best = [0u8; BLOCK];
    let mut best_gen = 0u64;
    for slot in 0..2u32 {
        let b = disk.get_block(slot);
        if &b[..8] == MAGIC {
            let g = u64::from_le_bytes(b[8..16].try_into().unwrap());
            if g > best_gen {
                best_gen = g;
                best = b;
            }
        }
    }
    best
}

fn read_node(disk: &SparseDisk, blk: u32) -> [u8; NODE] {
    let mut out = [0u8; NODE];
    for i in 0..4u32 {
        let page = disk.get_block(blk + i);
        out[i as usize * BLOCK..(i as usize + 1) * BLOCK].copy_from_slice(&page);
    }
    out
}

fn collect_tree_nodes(
    disk: &SparseDisk,
    blk: u32,
    out: &mut Vec<(u32, [u8; NODE])>,
    seen: &mut BTreeSet<u32>,
) {
    if !seen.insert(blk) {
        return;
    }
    let node = read_node(disk, blk);
    let level = node[0];
    let used = u32::from_le_bytes(node[1..5].try_into().unwrap()) as usize;
    if level > 0 && level < 8 && (5..=NODE).contains(&used) {
        let mut pos = 5;
        while pos + 33 <= used {
            let child = u32::from_le_bytes(node[pos + 17..pos + 21].try_into().unwrap());
            collect_tree_nodes(disk, child, out, seen);
            pos += 33;
        }
    }
    out.push((blk, node));
}

fn seed_superblock(out_dir: &Path, name: &str, disk: &SparseDisk) {
    let s0 = disk.get_block(0);
    let s1 = disk.get_block(1);
    for (suffix, flags) in [("raw", 0x10u8), ("sealed", 0x1f)] {
        let mut buf = Vec::new();
        buf.push(flags);
        buf.extend_from_slice(&disk.capacity.to_le_bytes());
        buf.extend_from_slice(&s0[..SUPER + 4]);
        buf.extend_from_slice(&s1[..SUPER + 4]);
        write_seed(out_dir, &format!("{name}_{suffix}"), &buf);
    }
}

fn seed_tree_node(out_dir: &Path, name: &str, disk: &SparseDisk) {
    let sb = best_super(disk);
    let root_blk = u32::from_le_bytes(sb[32..36].try_into().unwrap());
    let root_sum = u32::from_le_bytes(sb[36..40].try_into().unwrap());
    let root_gen = u64::from_le_bytes(sb[40..48].try_into().unwrap());

    let mut nodes = Vec::new();
    collect_tree_nodes(disk, root_blk, &mut nodes, &mut BTreeSet::new());

    // Single-node seeds for each real node in the tree.
    for (idx, &(blk, ref node)) in nodes.iter().enumerate() {
        let used = u32::from_le_bytes(node[1..5].try_into().unwrap()) as usize;
        let sum = crc32c(node);
        for (suffix, flags) in [("raw", 0x00u8), ("sealed", 0x06)] {
            let mut buf = Vec::new();
            buf.push(flags);
            buf.extend_from_slice(&disk.capacity.to_le_bytes());
            buf.extend_from_slice(&blk.to_le_bytes());
            buf.extend_from_slice(&root_gen.to_le_bytes());
            buf.extend_from_slice(&[0u8; 17]); // low key = (0, 0, 0)
            buf.push(0); // high = None
            buf.push(8); // expected = None
            buf.extend_from_slice(&sum.to_le_bytes());
            buf.extend_from_slice(&node[..used.min(NODE)]);
            write_seed(out_dir, &format!("{name}_n{idx}_{suffix}"), &buf);
        }
    }

    // Multi-node Tree::load seed.
    let extra = disk.capacity.saturating_sub(BASE + 22).min(511) as u16;
    let mut multi = Vec::new();
    multi.push(0x07); // multi-node + auto-CRC + zero-pad
    multi.extend_from_slice(&extra.to_le_bytes());
    multi.extend_from_slice(&root_blk.to_le_bytes());
    multi.extend_from_slice(&root_gen.to_le_bytes());
    multi.extend_from_slice(&root_sum.to_le_bytes());
    for &(blk, ref node) in &nodes {
        let used = u32::from_le_bytes(node[1..5].try_into().unwrap()) as usize;
        let rel = (blk - BASE) as u16;
        multi.extend_from_slice(&rel.to_le_bytes());
        multi.extend_from_slice(&(used as u16).to_le_bytes());
        multi.extend_from_slice(&node[..used.min(NODE)]);
    }
    write_seed(out_dir, &format!("{name}_tree"), &multi);
}

fn seed_log_record(out_dir: &Path, name: &str, disk: &SparseDisk, wrapped: bool) {
    let sb = best_super(disk);
    let head = u32::from_le_bytes(sb[24..28].try_into().unwrap());
    let mut raw_ring = Vec::new();
    let mut framed = Vec::new();
    let mut used = 0u32;

    let base_flags = 0x04u8 | if wrapped { 0x08 } else { 0x00 };
    framed.push(base_flags | 0x02); // auto-seal framed records

    for idx in 0..16 {
        let at = (head + used) % LOG;
        let Some(first) = disk.sectors.get(&(LOG_START + u64::from(at))) else {
            break;
        };
        let len = u32::from_le_bytes(first[0..4].try_into().unwrap()) as usize;
        if !(20..=64 * 1024).contains(&len) {
            break;
        }
        let sectors = len.div_ceil(SECTOR) as u32;
        let mut rec = vec![0u8; sectors as usize * SECTOR];
        for i in 0..sectors {
            let s = LOG_START + u64::from((head + used + i) % LOG);
            if let Some(sec) = disk.sectors.get(&s) {
                rec[i as usize * SECTOR..(i as usize + 1) * SECTOR].copy_from_slice(sec);
            }
        }
        let body = &rec[16..len - 4];
        // Direct changes() seed.
        let mut direct = vec![0x01u8];
        direct.extend_from_slice(body);
        write_seed(out_dir, &format!("{name}_changes_{idx}"), &direct);

        if body.len() <= u16::MAX as usize {
            framed.extend_from_slice(&(body.len() as u16).to_le_bytes());
            framed.extend_from_slice(body);
        }
        raw_ring.extend_from_slice(&rec);
        used += sectors;
    }

    if !raw_ring.is_empty() {
        let mut raw_seed = vec![base_flags];
        raw_seed.extend_from_slice(&raw_ring);
        write_seed(out_dir, &format!("{name}_raw"), &raw_seed);
        write_seed(out_dir, &format!("{name}_framed"), &framed);
    }
}

fn seed_map_index(
    out_dir: &Path,
    name: &str,
    disk: &SparseDisk,
    mode_bits: u8,
    compact_three: bool,
) {
    let sb = best_super(disk);
    let root_link = &sb[48..56];
    let groups = (disk.capacity - BASE - 19) / GROUP + 1;
    let extra_set: &[(&str, u8)] = if compact_three {
        &[("sealed", 0x78u8)]
    } else {
        &[("raw", 0x00u8), ("sealed", 0x28u8)]
    };
    for &(suffix, extra_flags) in extra_set {
        let mut buf = Vec::new();
        buf.push(mode_bits | extra_flags);
        buf.extend_from_slice(&disk.capacity.to_le_bytes());
        buf.extend_from_slice(root_link);
        if !compact_three {
            for g in 0..groups {
                for rel in 0..18u32 {
                    let blk = BASE + g * GROUP + rel;
                    let page = disk.get_block(blk);
                    let len = page.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
                    if len == 0 {
                        continue;
                    }
                    let slot = (g * 18 + rel) as u16;
                    buf.extend_from_slice(&slot.to_le_bytes());
                    buf.extend_from_slice(&(len as u16).to_le_bytes());
                    buf.extend_from_slice(&page[..len]);
                }
            }
        }
        write_seed(out_dir, &format!("{name}_{suffix}"), &buf);
    }
}

fn main() {
    let root = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("corpus"));

    let empty = build_empty();
    let rich_empty = build_rich(BASE + 128, false, false);
    let rich_log = build_rich(BASE + 128, true, false);
    let rich_wrap = build_rich(BASE + 128, true, true);
    let multilevel = build_multilevel();
    let twogroup = build_rich(BASE + GROUP + 64, true, false);
    let fragment = build_rich(BASE + GROUP + 12, false, false);
    let g65 = build_65_groups();

    for (name, disk) in [
        ("empty", &empty),
        ("rich_empty", &rich_empty),
        ("rich_log", &rich_log),
        ("rich_wrap", &rich_wrap),
        ("multilevel", &multilevel),
        ("twogroup", &twogroup),
        ("fragment", &fragment),
    ] {
        seed_superblock(&root.join("superblock"), name, disk);
        seed_tree_node(&root.join("tree_node"), name, disk);
        write_seed(
            &root.join("cairn_check"),
            &format!("{name}_raw"),
            &disk.encode_compact(0x00),
        );
        write_seed(
            &root.join("cairn_check"),
            &format!("{name}_sealed"),
            &disk.encode_compact(0x03),
        );
    }

    seed_log_record(&root.join("log_record"), "partly", &rich_log, false);
    seed_log_record(&root.join("log_record"), "wrapped", &rich_wrap, true);

    seed_map_index(
        &root.join("map_index"),
        "onegroup",
        &rich_empty,
        0x00,
        false,
    );
    seed_map_index(&root.join("map_index"), "twogroup", &twogroup, 0x00, false);
    seed_map_index(&root.join("map_index"), "fragment", &fragment, 0x00, false);
    seed_map_index(&root.join("map_index"), "threelevel", &g65, 0x03, true);
}
