//! The same sequence of operations on the host and in the Linux guest.
#![forbid(unsafe_code)]

use rustix::time::{clock_gettime, ClockId};
use std::time::Instant;

pub const COUNT: usize = 10000;
pub const MIB: usize = 1 << 20;
pub const PAGE: usize = 8192;
pub const SIZE: usize = 1024 * MIB;

pub enum Node<'a> {
    Directory,
    File(&'a [u8], bool),
    Link(&'a str),
}
pub type Archive<'a> = Vec<(String, Node<'a>)>;

// NAR is a nested sequence of length-prefixed strings aligned on eight
// bytes. Decode the fixture once, outside the timed region.
pub fn unpack(mut nar: &[u8]) -> Archive<'_> {
    fn string<'a>(nar: &mut &'a [u8]) -> &'a [u8] {
        let n = u64::from_le_bytes(nar[..8].try_into().unwrap()) as usize;
        let v = &nar[8..8 + n];
        *nar = &nar[8 + n.next_multiple_of(8)..];
        v
    }
    fn node<'a>(nar: &mut &'a [u8], path: String, entries: &mut Archive<'a>) {
        assert_eq!(string(nar), b"(");
        assert_eq!(string(nar), b"type");
        match string(nar) {
            b"directory" => {
                entries.push((path.clone(), Node::Directory));
                loop {
                    match string(nar) {
                        b")" => return,
                        b"entry" => (),
                        _ => panic!("bad directory"),
                    }
                    assert_eq!(string(nar), b"(");
                    assert_eq!(string(nar), b"name");
                    let name = std::str::from_utf8(string(nar)).unwrap();
                    assert!(!matches!(name, "" | "." | "..") && !name.contains('/'));
                    assert_eq!(string(nar), b"node");
                    node(nar, format!("{path}/{name}"), entries);
                    assert_eq!(string(nar), b")");
                }
            }
            b"regular" => {
                let mut field = string(nar);
                let exec = field == b"executable";
                if exec {
                    assert_eq!(string(nar), b"");
                    field = string(nar);
                }
                assert_eq!(field, b"contents");
                entries.push((path, Node::File(string(nar), exec)));
            }
            b"symlink" => {
                assert_eq!(string(nar), b"target");
                entries.push((path, Node::Link(std::str::from_utf8(string(nar)).unwrap())));
            }
            _ => panic!("bad node"),
        }
        assert_eq!(string(nar), b")");
    }
    let mut entries = Vec::new();
    assert_eq!(string(&mut nar), b"nix-archive-1");
    node(&mut nar, "store".into(), &mut entries);
    assert!(nar.is_empty());
    entries
}

#[derive(Default, Clone, Copy)]
pub struct Stats {
    pub reads: u64,
    pub writes: u64,
    pub bytes: u64,
    pub flushes: u64,
}

pub trait Files {
    type Handle;
    fn stats(&self) -> Stats;
    fn mkdir(&mut self, path: &str);
    fn file(&mut self, path: &str, data: &[u8], exec: bool) -> Self::Handle;
    fn symlink(&mut self, path: &str, target: &str);
    fn append(&mut self, file: &mut Self::Handle, data: &[u8]);
    fn overwrite(&mut self, file: &Self::Handle, offset: usize, data: &[u8]);
    fn sync(&mut self, file: &Self::Handle, data_only: bool);
    fn sync_directory(&mut self, path: &str);
    fn checkpoint(&mut self);
    fn remove(&mut self, path: &str, dir: bool);
    fn verify(&mut self, _: Stage, _: &Archive<'_>) {}
}

#[derive(PartialEq, Eq, PartialOrd, Ord, Clone, Copy)]
pub enum Stage {
    Store,
    Small,
    Append,
    Database,
    Empty,
}

fn cpu() -> u64 {
    let ts = clock_gettime(ClockId::ProcessCPUTime);
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

fn measure<F: Files>(fs: &mut F, name: &str, count: usize, op: impl FnOnce(&mut F)) -> String {
    let before = fs.stats();
    let start = Instant::now();
    let used = cpu();
    op(fs);
    let cpu = cpu() - used;
    let wall = start.elapsed().as_nanos();
    let after = fs.stats();
    format!(
        "cairn {name} {count} {} {} {} {wall} {cpu} {}",
        after.writes - before.writes,
        after.bytes - before.bytes,
        after.flushes - before.flushes,
        after.reads - before.reads
    )
}

pub fn offsets() -> impl Iterator<Item = usize> {
    let mut x = 0xca17_2026_0123_4567u64;
    (0..COUNT).map(move |_| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x as usize % (SIZE / PAGE) * PAGE
    })
}

pub fn pattern<const N: usize>(i: usize) -> [u8; N] {
    let mut data = [i as u8; N];
    data[..8].copy_from_slice(&(i as u64).to_le_bytes());
    data
}

pub fn small(fs: &mut impl Files) {
    fs.mkdir("small");
    for i in 0..COUNT {
        let file = fs.file(&format!("small/{i}"), &pattern::<1024>(i), false);
        fs.sync(&file, false);
    }
    fs.sync_directory("small");
}

pub fn append(fs: &mut impl Files) {
    let mut file = fs.file("append", &[], false);
    for i in 0..COUNT {
        fs.append(&mut file, &pattern::<4096>(i));
        fs.sync(&file, true);
    }
}

fn store(fs: &mut impl Files, archive: &Archive<'_>) {
    for (path, node) in archive {
        match node {
            Node::Directory => fs.mkdir(path),
            Node::Link(target) => fs.symlink(path, target),
            Node::File(bytes, exec) => {
                fs.file(path, bytes, *exec);
            }
        }
    }
    fs.checkpoint();
}

fn remove_store(fs: &mut impl Files, archive: &Archive<'_>) {
    for (path, node) in archive.iter().rev() {
        fs.remove(path, matches!(node, Node::Directory));
    }
}

pub fn run(fs: &mut impl Files, archive: &Archive<'_>) -> Vec<String> {
    let mut results = vec![measure(fs, "store", archive.len(), |fs| store(fs, archive))];
    fs.verify(Stage::Store, archive);
    results.push(measure(fs, "small", COUNT, small));
    fs.verify(Stage::Small, archive);
    results.push(measure(fs, "append", COUNT, append));
    fs.verify(Stage::Append, archive);

    let mut db = None;
    results.push(measure(fs, "prepare", SIZE / MIB, |fs| {
        let mut file = fs.file("db", &[], false);
        let mut chunk = vec![0; MIB];
        for i in 0..SIZE / MIB {
            chunk.fill(i as u8);
            chunk[..8].copy_from_slice(&(i as u64).to_le_bytes());
            fs.append(&mut file, &chunk);
        }
        fs.checkpoint();
        db = Some(file);
    }));
    let db = db.unwrap();
    results.push(measure(fs, "database", COUNT, |fs| {
        for (i, offset) in offsets().enumerate() {
            fs.overwrite(&db, offset, &pattern::<PAGE>(i + COUNT));
            if i % 8 == 7 {
                fs.sync(&db, true);
            }
        }
    }));
    drop(db);
    fs.verify(Stage::Database, archive);
    // Charge deferred writeback as a separate measurement before removal
    // can make the dirty pages unnecessary.
    results.push(measure(fs, "drain", COUNT, |fs| fs.checkpoint()));
    fs.verify(Stage::Database, archive);
    results.push(measure(fs, "remove", archive.len() + COUNT + 3, |fs| {
        remove_store(fs, archive);
        for i in 0..COUNT {
            fs.remove(&format!("small/{i}"), false);
        }
        fs.remove("small", true);
        fs.remove("append", false);
        fs.remove("db", false);
        fs.checkpoint();
    }));
    fs.verify(Stage::Empty, archive);

    // Isolate the cost of deleting just the store path, with its own barrier.
    store(fs, archive);
    results.push(measure(fs, "unlink_store", archive.len(), |fs| {
        remove_store(fs, archive);
        fs.checkpoint();
    }));
    fs.verify(Stage::Empty, archive);
    results
}
