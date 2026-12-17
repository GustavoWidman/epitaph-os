//! Construct the bytes directly from the format. Recompute all enclosing
//! checksums for semantic errors so the check must reach the bad field.
use cairn_check::check;
use cairn_device::{Device, Result};
use crc32c::crc32c;
use std::collections::BTreeMap;
use std::io::{Seek, SeekFrom, Write};

const BASE: u32 = 65538;
const LEAF: u32 = BASE + 18;
const DATA: u32 = LEAF + 4;
const END: u32 = BASE + 32;
const B: usize = 4096;

struct Image(BTreeMap<u32, Vec<u8>>);

impl Device for Image {
    fn blocks(&self) -> u32 {
        END
    }
    fn read_sectors(&mut self, sector: u64, out: &mut [u8]) -> Result<()> {
        assert!(sector * 512 + out.len() as u64 <= u64::from(END) * 4096);
        for (i, part) in out.chunks_mut(512).enumerate() {
            let n = sector as usize + i;
            if let Some(b) = self.0.get(&((n / 8) as u32)) {
                let pos = n % 8 * 512;
                part.copy_from_slice(&b[pos..pos + 512]);
            } else {
                part.fill(0);
            }
        }
        Ok(())
    }
    fn write_sectors(&mut self, _: u64, _: &[u8]) -> Result<()> {
        panic!("checker wrote to disk")
    }
    fn flush(&mut self) -> Result<()> {
        panic!("checker flushed disk")
    }
}

type Item = (u64, u8, u64, Vec<u8>);

fn entry((id, tag, arg, v): &Item) -> Vec<u8> {
    let mut b = id.to_le_bytes().to_vec();
    b.push(*tag);
    b.extend(arg.to_le_bytes());
    b.extend((v.len() as u32).to_le_bytes());
    b.extend(v);
    b
}

fn inode(kind: u8, size: u64) -> Vec<u8> {
    let mut b = vec![kind];
    b.extend(size.to_le_bytes());
    b.extend(1u64.to_le_bytes());
    b.push(0);
    b
}

fn extent(block: u32) -> Vec<u8> {
    let mut b = block.to_le_bytes().to_vec();
    b.extend(1u64.to_le_bytes());
    b.extend(crc32c(&[0; B]).to_le_bytes());
    b
}

fn name(byte: u8) -> Item {
    let mut b = 2u64.to_le_bytes().to_vec();
    b.extend([1, byte]);
    (
        1,
        2,
        (0xcbf29ce484222325u64 ^ u64::from(byte)).wrapping_mul(0x100000001b3),
        b,
    )
}

fn tree() -> Vec<Item> {
    vec![
        (1, 1, 0, inode(0, 0)),
        name(b'x'),
        (2, 1, 0, inode(1, 8192)),
        (2, 4, 0, extent(DATA)),
        (2, 4, 1, extent(DATA + 1)),
        (2, 5, 1, b"x".to_vec()),
    ]
}

fn image(items: Vec<Item>, free: u32) -> Image {
    let mut disk = BTreeMap::new();
    let mut node = vec![0; 5];
    for item in &items {
        node.extend(entry(item));
    }
    let len = node.len() as u32;
    node[1..5].copy_from_slice(&len.to_le_bytes());
    node.resize(4 * B, 0);
    for (i, block) in node.chunks(B).enumerate() {
        disk.insert(LEAF + i as u32, block.to_vec());
    }
    let mut index = Vec::new();
    for page in 0..8 {
        let mut map = vec![0; B];
        if page == 0 {
            map[..4].copy_from_slice(&free.to_le_bytes());
        }
        let home = BASE + page * 2;
        index.extend(home.to_le_bytes());
        index.extend(crc32c(&map).to_le_bytes());
        disk.insert(home, map);
    }
    index.resize(B, 0);
    let mut header = b"CAIRN003".to_vec();
    header.extend(1u64.to_le_bytes());
    header.extend(3u64.to_le_bytes());
    header.extend(0u32.to_le_bytes());
    header.extend(END.to_le_bytes());
    header.extend(LEAF.to_le_bytes());
    header.extend(crc32c(&node).to_le_bytes());
    header.extend(1u64.to_le_bytes());
    header.extend((BASE + 16).to_le_bytes());
    header.extend(crc32c(&index).to_le_bytes());
    header.extend(crc32c(&header).to_le_bytes());
    header.resize(B, 0);
    disk.insert(0, header);
    disk.insert(BASE + 16, index);
    Image(disk)
}

const FREE: u32 = 0xff00_0000;

fn expect(mut disk: Image, location: &str, issue: &str) {
    let report = check(&mut disk);
    assert!(!report.is_clean());
    assert!(
        report
            .errors
            .iter()
            .chain(&report.interrupted)
            .any(|e| e.contains(location) && e.contains(issue)),
        "expected {location} {issue}, got {report:?}"
    );
}

#[test]
fn checksums() {
    let mut good = image(tree(), FREE);
    assert!(check(&mut good).is_clean());
    for (block, byte, location) in [
        (0, 56, "superblock 0"),
        (BASE + 16, 4, "map block 65554"),
        (BASE, 0, "map block 65538"),
        (LEAF, 30, "node 65556"),
        (DATA, 17, "data block 65560"),
    ] {
        let mut disk = image(tree(), FREE);
        disk.0.entry(block).or_insert_with(|| vec![0; B])[byte] ^= 1;
        expect(disk, location, "checksum");
    }
}

#[test]
fn free_space_and_extent_ownership() {
    expect(image(tree(), FREE | 1 << 22), "block 65560", "marked free");
    expect(
        image(tree(), FREE & !(1 << 25)),
        "block 65563",
        "marked allocated",
    );
    expect(image(tree(), FREE | 1 << 18), "block 65556", "marked free");
    expect(image(tree(), FREE | 1), "block 65538", "reserved");
    let mut t = tree();
    t[4].3 = extent(DATA);
    expect(image(t, FREE), "65560", "used twice");
    let mut t = tree();
    t[3].3 = extent(END);
    expect(image(t, FREE), "node 65556", "outside data area");
    let mut t = tree();
    t[3].3.extend(crc32c(&[0; B]).to_le_bytes());
    expect(image(t, FREE), "node 65556", "overlaps");
    let mut t = tree();
    t[4].2 = u64::MAX;
    expect(image(t, FREE), "node 65556", "outside data area");
}

#[test]
fn framing_and_namespace() {
    let mut t = tree();
    t.swap(2, 3);
    expect(image(t, FREE), "node 65556", "out of order");
    let mut t = tree();
    t[5].3 = vec![1; B + 1];
    expect(image(t, FREE), "node 65556", "invalid item");
    let mut t = tree();
    t[2].3 = inode(1, 4096);
    expect(image(t, FREE), "inode 2", "size");
    let mut t = tree();
    t.remove(2);
    expect(image(t, FREE), "checkpoint", "entry without inode 2");
    let mut t = tree();
    t.remove(1);
    expect(image(t, FREE), "inode 2", "wrong link count 0");
    let mut t = tree();
    t.push(name(b'y'));
    t.sort();
    expect(image(t, FREE), "inode 2", "wrong link count 2");
    let mut t = tree();
    t[5].3 = b"y".to_vec();
    expect(image(t, FREE), "inode 2", "parent disagree");
    let mut t = tree();
    t[1].2 ^= 1;
    expect(image(t, FREE), "node 65556", "invalid item");
}

fn record(generation: u64, previous: u32, item: Item) -> Vec<u8> {
    let change = entry(&item);
    let mut bytes = (20 + change.len() as u32).to_le_bytes().to_vec();
    bytes.extend(generation.to_le_bytes());
    bytes.extend(previous.to_le_bytes());
    bytes.extend(change);
    bytes.extend(crc32c(&bytes).to_le_bytes());
    bytes.resize(512, 0);
    bytes
}

#[test]
fn log_chain_and_replay() {
    let mut disk = image(tree(), FREE);
    let update = (2, 1, 0, inode(1, 8192));
    let mut log = record(2, 0, update.clone());
    let sum = crc32c(&log[..55]);
    log.extend(record(3, sum, update.clone()));
    log.resize(B, 0);
    disk.0.insert(2, log);
    let report = check(&mut disk);
    assert!(report.is_clean(), "{report:?}");
    for (generation, prev, item, issue) in [
        (3, sum ^ 1, update.clone(), "broken record chain"),
        (4, sum, update, "broken record chain"),
        (
            3,
            sum,
            (0, 7, DATA.into(), 1u32.to_le_bytes().to_vec()),
            "allocation disagrees",
        ),
        (3, sum, (2, 1, 0, inode(1, 0)), "size"),
        (3, sum, (2, 8, 4, vec![1]), "invalid log operation"),
    ] {
        let mut copy = Image(disk.0.clone());
        copy.0.get_mut(&2).unwrap()[512..1024].copy_from_slice(&record(generation, prev, item));
        expect(copy, "log sector 17", issue);
    }
    disk.0.get_mut(&2).unwrap()[550] ^= 1;
    expect(disk, "log sector 17", "record checksum");
}

#[test]
fn cli_is_read_only_and_reports_multiple_faults() {
    let path = std::env::temp_dir().join(format!("cairn-{}.img", std::process::id()));
    let mut file = std::fs::File::create_new(&path).unwrap();
    file.set_len(u64::from(END) * 4096).unwrap();
    let disk = image(tree(), FREE);
    for (block, bytes) in disk.0 {
        file.seek(SeekFrom::Start(u64::from(block) * 4096)).unwrap();
        file.write_all(&bytes).unwrap();
    }
    let run = || {
        std::process::Command::new(env!("CARGO_BIN_EXE_cairn-check"))
            .arg(&path)
            .output()
            .unwrap()
    };
    let good = run();
    for block in [DATA, DATA + 1] {
        file.seek(SeekFrom::Start(u64::from(block) * 4096)).unwrap();
        file.write_all(&[7]).unwrap();
    }
    let bad = run();
    let again = run();
    std::fs::remove_file(path).unwrap();
    assert!(good.status.success(), "{good:?}");
    assert!(!bad.status.success());
    assert_eq!(bad.stderr, again.stderr);
    let text = String::from_utf8(bad.stderr).unwrap();
    assert!(
        text.contains("block 65560") && text.contains("block 65561"),
        "{text}"
    );
}

fn seal(header: &mut [u8]) {
    let sum = crc32c(&header[..56]);
    header[56..60].copy_from_slice(&sum.to_le_bytes());
}

#[test]
fn both_headers_are_checked_but_only_one_owns_blocks() {
    let mut disk = image(tree(), FREE);
    let mut newer = disk.0[&0].clone();
    newer[8..16].copy_from_slice(&2u64.to_le_bytes());
    seal(&mut newer);
    disk.0.insert(1, newer);
    let older = disk.0.get_mut(&0).unwrap();
    older[36] ^= 1; // The stale tree's blocks can have other contents.
    seal(older);
    assert!(check(&mut disk).is_clean());
    let older = disk.0.get_mut(&0).unwrap();
    older[48..52].copy_from_slice(&END.to_le_bytes());
    seal(older);
    expect(disk, "superblock 0", "map root pointer");
}

#[test]
fn malformed_frames_stop_at_their_boundary() {
    let mut disk = image(tree(), FREE);
    let leaf = disk.0.get_mut(&LEAF).unwrap();
    leaf[22..26].copy_from_slice(&u32::MAX.to_le_bytes());
    let mut bytes = leaf.clone();
    bytes.resize(4 * B, 0);
    let header = disk.0.get_mut(&0).unwrap();
    header[36..40].copy_from_slice(&crc32c(&bytes).to_le_bytes());
    seal(header);
    expect(disk, "node 65556 byte 5", "outside node");

    let mut disk = image(tree(), FREE);
    let mut log = record(2, 0, (2, 1, 0, inode(1, 8192)));
    log[33..37].copy_from_slice(&0xffff_fffe_u32.to_le_bytes());
    let sum = crc32c(&log[..55]);
    log[55..59].copy_from_slice(&sum.to_le_bytes());
    log.resize(B, 0);
    disk.0.insert(2, log);
    expect(disk, "log sector 16 byte 16", "outside record");
}
