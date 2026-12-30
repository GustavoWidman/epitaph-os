//! Construct the bytes directly from the format. Recompute all enclosing
//! checksums for semantic errors so the check must reach the bad field.
use cairn_check::check;
use cairn_device::{Device, Result};
use crc32c::crc32c;
use std::collections::BTreeMap;
#[allow(deprecated)]
use std::hash::{Hasher, SipHasher};
use std::io::{Seek, SeekFrom, Write};

const BASE: u32 = 65538;
const LEAF: u32 = BASE + 20;
const DATA: u32 = LEAF + 4;
const END: u32 = BASE + 32;
const B: usize = 4096;

struct Image(BTreeMap<u32, Vec<u8>>);

impl Device for Image {
    type Block = cairn_device::HeapBlock;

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
    linked(kind, 1, size)
}

fn linked(kind: u8, links: u32, size: u64) -> Vec<u8> {
    let mut b = vec![kind];
    b.extend(0o755u16.to_le_bytes());
    b.extend([0; 16]); // flags, user, group, device
    b.extend(links.to_le_bytes());
    b.extend(size.to_le_bytes());
    b.extend(1u64.to_le_bytes());
    b.extend([0; 32]); // times
    b
}

fn extent(block: u32) -> Vec<u8> {
    let mut b = block.to_le_bytes().to_vec();
    b.extend(1u64.to_le_bytes());
    b.extend(crc32c(&[0; B]).to_le_bytes());
    b
}

/// The secret of the volumes here, which their hashes have as the key.
const SECRET: [u64; 2] = [3, 5];

#[allow(deprecated)]
fn hash(bytes: &[u8]) -> u64 {
    let mut hasher = SipHasher::new_with_keys(SECRET[0], SECRET[1]);
    hasher.write(bytes);
    hasher.finish() >> 9 << 7
}

fn name(byte: u8) -> Item {
    let mut b = 2u64.to_le_bytes().to_vec();
    b.extend([1, byte]);
    (1, 2, hash(&[byte]), b)
}

fn parent(byte: u8) -> Item {
    let mut b = 1u64.to_le_bytes().to_vec();
    b.push(byte);
    (2, 5, hash(&b), b)
}

fn attribute(name: &[u8], value: &[u8]) -> Item {
    let mut b = vec![name.len() as u8];
    b.extend(name);
    b.extend(value);
    (2, 6, hash(name), b)
}

fn tree() -> Vec<Item> {
    vec![
        (1, 1, 0, inode(0, 0)),
        name(b'x'),
        (2, 1, 0, inode(1, 8192)),
        (2, 4, 0, extent(DATA)),
        (2, 4, 1, extent(DATA + 1)),
        parent(b'x'),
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
    let mut header = b"CAIRN006".to_vec();
    header.extend(1u64.to_le_bytes());
    header.extend(3u64.to_le_bytes());
    header.extend(0u32.to_le_bytes());
    header.extend(END.to_le_bytes());
    header.extend(LEAF.to_le_bytes());
    header.extend(crc32c(&node).to_le_bytes());
    header.extend(1u64.to_le_bytes());
    header.extend((BASE + 16).to_le_bytes());
    header.extend(crc32c(&index).to_le_bytes());
    header.extend([7; 16]);
    header.extend([0; 64]);
    header.extend(SECRET.map(u64::to_le_bytes).as_flattened());
    header.resize(508, 0);
    header.extend(crc32c(&header).to_le_bytes());
    header.resize(B, 0);
    disk.insert(0, header.clone());
    disk.insert(1, header);
    disk.insert(BASE + 16, index);
    Image(disk)
}

const FREE: u32 = 0xfc0c_0000;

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
        (0, 508, "superblock 0"),
        (BASE + 16, 4, "map block 65554"),
        (BASE, 0, "map block 65538"),
        (LEAF, 30, "node 65558"),
        (DATA, 17, "data block 65562"),
    ] {
        let mut disk = image(tree(), FREE);
        disk.0.entry(block).or_insert_with(|| vec![0; B])[byte] ^= 1;
        expect(disk, location, "checksum");
    }
}

#[test]
fn free_space_and_extent_ownership() {
    expect(image(tree(), FREE | 1 << 24), "block 65562", "marked free");
    expect(
        image(tree(), FREE & !(1 << 27)),
        "block 65565",
        "marked allocated",
    );
    expect(image(tree(), FREE | 1 << 20), "block 65558", "marked free");
    expect(image(tree(), FREE | 1), "block 65538", "reserved");
    let mut t = tree();
    t[4].3 = extent(DATA);
    expect(image(t, FREE), "65562", "used twice");
    let mut t = tree();
    t[3].3 = extent(END);
    expect(image(t, FREE), "node 65558", "outside data area");
    let mut t = tree();
    t[3].3.extend(crc32c(&[0; B]).to_le_bytes());
    expect(image(t, FREE), "node 65558", "overlaps");
    let mut t = tree();
    t[4].2 = u64::MAX;
    expect(image(t, FREE), "node 65558", "outside data area");
}

#[test]
fn framing_and_namespace() {
    let mut t = tree();
    t.swap(2, 3);
    expect(image(t, FREE), "node 65558", "out of order");
    let mut t = tree();
    t[5].3 = vec![1; B + 1];
    expect(image(t, FREE), "node 65558", "invalid item");
    let mut t = tree();
    t[2].3 = inode(1, 4096);
    expect(image(t, FREE), "inode 2", "size");
    let mut t = tree();
    t.remove(2);
    expect(image(t, FREE), "checkpoint", "entry without inode 2");
    let mut t = tree();
    t.remove(1);
    expect(image(t, FREE), "inode 2", "wrong link count 1 with 0 names");
    let mut t = tree();
    t.push(name(b'y'));
    t.sort();
    expect(image(t, FREE), "inode 2", "wrong link count 1 with 2 names");
    let mut t = tree();
    t[5].3 = parent(b'y').3;
    expect(image(t, FREE), "inode 2", "parent disagree");
    let mut t = tree();
    t[1].2 ^= 128;
    expect(image(t, FREE), "node 65558", "invalid item");
}

fn accept(items: Vec<Item>) {
    let report = check(&mut image(items, FREE));
    assert!(report.is_clean(), "{report:?}");
}

#[test]
fn links_are_counted() {
    let mut t = tree();
    t[2].3 = linked(1, 2, 8192);
    expect(image(t.clone(), FREE), "inode 2", "wrong link count 2");
    t.extend([name(b'y'), parent(b'y')]);
    t.sort();
    accept(t.clone());
    t.retain(|item| *item != parent(b'x'));
    expect(image(t, FREE), "inode 2", "parent disagree");
    let mut t = tree();
    t[0].3 = linked(0, 0, 0);
    expect(image(t, FREE), "inode 1", "wrong link count 0");
}

#[test]
fn an_object_without_a_name_is_an_orphan() {
    let orphan = (0, 7, 2, Vec::new());
    let mut t = tree();
    t.retain(|item| item.1 != 2 && item.1 != 5);
    t[1].3 = linked(1, 0, 8192);
    expect(image(t.clone(), FREE), "inode 2", "orphans");
    t.insert(0, orphan.clone());
    accept(t);
    let mut t = tree();
    t.insert(0, orphan);
    expect(image(t.clone(), FREE), "inode 2", "orphans");
    t[0].3 = vec![1];
    expect(image(t.clone(), FREE), "node 65558", "invalid item");
    t[0] = (0, 7, 3, Vec::new());
    expect(image(t.clone(), FREE), "node 65558", "invalid item key");
    t[0] = (2, 7, 2, Vec::new());
    t.sort();
    expect(image(t, FREE), "node 65558", "invalid item key");
}

#[test]
fn a_directory_without_a_name_is_an_orphan() {
    let with = |links: u32, more: Option<Item>| {
        let mut t = vec![
            (0, 7, 2, Vec::new()),
            (1, 1, 0, inode(0, 0)),
            (2, 1, 0, linked(0, links, 0)),
        ];
        t.extend(more);
        t
    };
    let image = |items| image(items, FREE | 3 << 24);
    let report = check(&mut image(with(0, None)));
    assert!(report.is_clean(), "{report:?}");
    expect(image(with(2, None)), "inode 2", "wrong link count 2");
    let named = (2, 2, hash(b"y"), name(b'y').3);
    expect(image(with(0, Some(named))), "inode 2", "wrong link count 0");
}

#[test]
fn a_file_that_is_being_truncated_has_the_size_to_come() {
    let with = |goal: u64, links: u32| {
        let mut t = tree();
        t[2].3 = linked(1, links, 8192);
        t.insert(0, (0, 7, 2, goal.to_le_bytes().to_vec()));
        t
    };
    accept(with(0, 1));
    accept(with(8191, 1));
    expect(image(with(8192, 1), FREE), "inode 2", "orphans");
    expect(image(with(0, 0), FREE), "inode 2", "orphans");
    let mut t = with(0, 1);
    t[0] = (0, 7, 1, vec![0; 8]);
    expect(image(t, FREE), "inode 1", "orphans");
}

#[test]
fn attributes_hash_to_their_key() {
    let good = attribute(b"user.a", b"value");
    let mut t = tree();
    t.push(good.clone());
    accept(t.clone());
    // Another slot of the same hash is as good, but not for the same name.
    let mut second = good.clone();
    second.2 += 1;
    *t.last_mut().unwrap() = second.clone();
    accept(t.clone());
    t.insert(t.len() - 1, good.clone());
    expect(image(t, FREE), "node 65558", "invalid item");
    for (key, value) in [
        (good.2 + 128, good.3.clone()),
        (good.2, vec![9, b'x']),
        (good.2, vec![]),
        (good.2, vec![0, b'x']),
    ] {
        let mut t = tree();
        t.push((2, 6, key, value));
        expect(image(t, FREE), "node 65558", "invalid item");
    }
}

#[test]
fn holes_are_no_fault() {
    // The first block, one in the middle and the end have no extent.
    let mut t = tree();
    t[2].3 = inode(1, 1 << 40);
    t[3].2 = 5;
    t[4].2 = 9;
    accept(t.clone());
    t[2].3 = inode(1, 10 * 4096 - 1);
    accept(t.clone());
    t[2].3 = inode(1, 9 * 4096);
    expect(image(t.clone(), FREE), "inode 2", "size");
    t[2].3 = inode(1, 1 << 63);
    expect(image(t, FREE), "node 65558", "invalid item");
}

#[test]
fn inodes_of_every_kind() {
    for (kind, device, good) in [
        (3, 0x0103, true),
        (4, 0x0801, true),
        (5, 0, true),
        (6, 0, true),
        (5, 1, false),
        (7, 0, false),
    ] {
        let mut t = tree();
        t.retain(|item| item.1 != 4);
        t[1].3[8] = kind;
        t[2].3 = linked(kind, 1, 0);
        t[2].3[15..19].copy_from_slice(&u32::to_le_bytes(device));
        let mut disk = image(t, FREE | 3 << 24);
        assert_eq!(check(&mut disk).is_clean(), good, "kind {kind}");
    }
    let mut t = tree();
    t[2].3[2] = 0x10;
    expect(image(t, FREE), "node 65558", "invalid item");
    let mut t = tree();
    t[2].3.push(0);
    expect(image(t, FREE), "node 65558", "invalid item");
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
    let sum = crc32c(&log[..108]);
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
            (0, 9, DATA.into(), 1u32.to_le_bytes().to_vec()),
            "allocation disagrees",
        ),
        (3, sum, (2, 1, 0, inode(1, 0)), "size"),
        (3, sum, (2, 10, 4, vec![1]), "invalid log operation"),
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
        text.contains("block 65562") && text.contains("block 65563"),
        "{text}"
    );
}

fn seal(header: &mut [u8]) {
    let sum = crc32c(&header[..508]);
    header[508..512].copy_from_slice(&sum.to_le_bytes());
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
fn a_volume_that_cannot_be_read_says_why() {
    let change = |at: usize, bytes: &[u8]| {
        let mut disk = image(tree(), FREE);
        for slot in 0..2 {
            let header = disk.0.get_mut(&slot).unwrap();
            header[at..at + bytes.len()].copy_from_slice(bytes);
            seal(header);
        }
        disk
    };
    expect(change(0, b"CAIRN005"), "superblock 0", "CAIRN005");
    expect(
        change(0, b"CAIRN005"),
        "superblock 1",
        "make the volume again",
    );
    expect(change(152, &[0, 0, 2, 0]), "superblock 0", "0x20000");
    expect(change(156, &[1]), "superblock 0", "padding");

    // One of them is enough for a mount to refuse the volume.
    let mut disk = image(tree(), FREE);
    let header = disk.0.get_mut(&1).unwrap();
    header[152] = 1;
    seal(header);
    let report = check(&mut disk);
    assert!(report.errors[0].contains("not known: 0x1"), "{report:?}");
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
    expect(disk, "node 65558 byte 5", "outside node");

    let mut disk = image(tree(), FREE);
    let mut log = record(2, 0, (2, 1, 0, inode(1, 8192)));
    log[33..37].copy_from_slice(&0xffff_fffe_u32.to_le_bytes());
    let sum = crc32c(&log[..108]);
    log[108..112].copy_from_slice(&sum.to_le_bytes());
    log.resize(B, 0);
    disk.0.insert(2, log);
    expect(disk, "log sector 16 byte 16", "outside record");
}
