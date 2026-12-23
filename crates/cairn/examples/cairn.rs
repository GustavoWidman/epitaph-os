//! The host half of cargo xtask bench cairn.
#![forbid(unsafe_code)]
use cairn::{Device, Error, Format, Inode, Kind, New, Result, Volume, BLOCK, ROOT, SECTOR};
use cairn_loads::{offsets, pattern, Archive, Files, Node, Stage, Stats, COUNT, MIB, PAGE, SIZE};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::os::unix::fs::FileExt;
use std::path::Path;

const CAPACITY: usize = 2 << 30;

enum Backing<'a> {
    File(&'a Path, File),
    Memory(&'a RefCell<Vec<u8>>),
}

struct Disk<'a> {
    backing: Backing<'a>,
    counts: Stats,
}

fn position(sector: u64, len: usize) -> Result<usize> {
    let at = usize::try_from(sector)
        .ok()
        .and_then(|s| s.checked_mul(SECTOR))
        .ok_or(Error::Corrupt)?;
    if !len.is_multiple_of(SECTOR) || at > CAPACITY || len > CAPACITY - at {
        return Err(Error::Corrupt);
    }
    Ok(at)
}

impl Device for Disk<'_> {
    type Block = cairn::HeapBlock;

    fn blocks(&self) -> u32 {
        (CAPACITY / BLOCK) as u32
    }
    fn read_sectors(&mut self, sector: u64, data: &mut [u8]) -> Result<()> {
        self.counts.reads += 1;
        let at = position(sector, data.len())?;
        match &self.backing {
            Backing::File(_, file) => file.read_exact_at(data, at as u64).map_err(|_| Error::Io),
            Backing::Memory(bytes) => {
                data.copy_from_slice(
                    bytes
                        .borrow()
                        .get(at..at + data.len())
                        .ok_or(Error::Corrupt)?,
                );
                Ok(())
            }
        }
    }
    fn write_sectors(&mut self, sector: u64, data: &[u8]) -> Result<()> {
        self.counts.writes += 1;
        self.counts.bytes += data.len() as u64;
        let at = position(sector, data.len())?;
        match &self.backing {
            Backing::File(_, file) => file.write_all_at(data, at as u64).map_err(|_| Error::Io),
            Backing::Memory(bytes) => {
                bytes
                    .borrow_mut()
                    .get_mut(at..at + data.len())
                    .ok_or(Error::Corrupt)?
                    .copy_from_slice(data);
                Ok(())
            }
        }
    }
    fn flush(&mut self) -> Result<()> {
        self.counts.flushes += 1;
        // Use the POSIX file barrier. File::sync_all requests the much
        // stronger F_FULLFSYNC on Darwin.
        match &self.backing {
            Backing::File(_, file) => rustix::fs::fsync(file).map_err(|_| Error::Io),
            Backing::Memory(_) => Ok(()),
        }
    }
}

struct Host<'a> {
    fs: Volume<Disk<'a>>,
}

impl Host<'_> {
    fn parent<'a>(&mut self, path: &'a str) -> (u64, &'a [u8]) {
        let mut parent = ROOT;
        let mut parts = path.split('/');
        let name = parts.next_back().unwrap();
        for part in parts {
            parent = self.lookup(parent, part.as_bytes());
        }
        (parent, name.as_bytes())
    }

    fn lookup(&mut self, parent: u64, name: &[u8]) -> u64 {
        self.fs.look(|fs| fs.lookup(parent, name)).unwrap()
    }

    fn inode(&mut self, id: u64) -> Inode {
        self.fs.look(|fs| fs.inode(id)).unwrap()
    }

    fn walk(&mut self, dir: u64, prefix: &str, all: &mut BTreeMap<String, (Kind, u64)>) {
        let entries = self.fs.look(|fs| {
            let entries = fs.list(dir, 0)?;
            entries
                .map(|e| e.map(|e| (e.name.to_vec(), e.kind, e.id)))
                .collect::<Result<Vec<_>>>()
        });
        for (name, kind, id) in entries.unwrap() {
            let path = format!("{prefix}{}", std::str::from_utf8(&name).unwrap());
            assert_eq!(self.inode(id).kind, kind);
            if kind == Kind::Directory {
                self.walk(id, &format!("{path}/"), all);
            }
            assert!(all.insert(path, (kind, id)).is_none());
        }
    }

    fn check(&mut self, id: u64, offset: usize, data: &[u8]) {
        let mut buf = vec![0; data.len()];
        assert_eq!(self.fs.read(id, offset, &mut buf).unwrap(), data.len());
        assert!(buf == data, "object {id}, offset {offset}");
    }

    fn stat(&mut self, id: u64) -> (Kind, usize) {
        let inode = self.inode(id);
        (inode.kind, inode.size)
    }

    fn database(&mut self, id: u64) {
        assert_eq!(self.stat(id), (Kind::File, SIZE));
        let mut last = vec![None; SIZE / PAGE];
        for (i, offset) in offsets().enumerate() {
            last[offset / PAGE] = Some(i);
        }
        let mut chunk = vec![0; MIB];
        for i in 0..SIZE / MIB {
            chunk.fill(i as u8);
            chunk[..8].copy_from_slice(&(i as u64).to_le_bytes());
            for (j, page) in chunk.as_chunks_mut::<PAGE>().0.iter_mut().enumerate() {
                if let Some(n) = last[i * (MIB / PAGE) + j] {
                    *page = pattern(n + COUNT);
                }
            }
            self.check(id, i * MIB, &chunk);
        }
    }
}

impl Files for Host<'_> {
    type Handle = u64;
    fn stats(&self) -> Stats {
        self.fs.device().counts
    }
    fn mkdir(&mut self, path: &str) {
        let (p, name) = self.parent(path);
        self.fs.mkdir(p, name).unwrap();
    }
    fn file(&mut self, path: &str, data: &[u8], exec: bool) -> u64 {
        let (p, name) = self.parent(path);
        let new = New::of(Kind::File, if exec { 0o755 } else { 0o644 });
        self.fs.create(p, name, &new, data).unwrap()
    }
    fn symlink(&mut self, path: &str, target: &str) {
        let (p, name) = self.parent(path);
        self.fs.symlink(p, name, target.as_bytes()).unwrap();
    }
    fn append(&mut self, id: &mut u64, data: &[u8]) {
        self.fs.append(*id, data).unwrap();
    }
    fn overwrite(&mut self, id: &u64, offset: usize, data: &[u8]) {
        self.fs.write(*id, offset, data).unwrap();
    }
    fn sync(&mut self, id: &u64, _: bool) {
        self.fs.fsync(*id).unwrap();
    }
    fn sync_directory(&mut self, path: &str) {
        let (p, name) = self.parent(path);
        let id = self.lookup(p, name);
        self.fs.fsync(id).unwrap();
    }
    fn checkpoint(&mut self) {
        self.fs.checkpoint().unwrap();
    }
    fn remove(&mut self, path: &str, _: bool) {
        let (p, name) = self.parent(path);
        self.fs.remove(p, name).unwrap();
    }

    fn verify(&mut self, stage: Stage, archive: &Archive<'_>) {
        let disk = Disk {
            backing: match &self.fs.device().backing {
                Backing::File(path, _) => Backing::File(
                    path,
                    OpenOptions::new()
                        .read(true)
                        .write(true)
                        .open(path)
                        .unwrap(),
                ),
                Backing::Memory(bytes) => Backing::Memory(bytes),
            },
            counts: self.stats(),
        };
        self.fs = Volume::mount(disk).unwrap();
        let mut all = BTreeMap::new();
        self.walk(ROOT, "", &mut all);
        if stage == Stage::Empty {
            assert!(all.is_empty());
            return;
        }
        for (path, node) in archive {
            let (kind, id) = all.remove(path).unwrap();
            let bytes = match node {
                Node::Directory => {
                    assert_eq!(kind, Kind::Directory);
                    continue;
                }
                Node::File(bytes, exec) => {
                    assert_eq!(kind, Kind::File);
                    assert_eq!((self.inode(id).perm & 0o111 != 0), *exec);
                    *bytes
                }
                Node::Link(target) => {
                    assert_eq!(kind, Kind::Symlink);
                    target.as_bytes()
                }
            };
            assert_eq!(self.inode(id).size, bytes.len());
            self.check(id, 0, bytes);
        }
        if stage >= Stage::Small {
            assert_eq!(all.remove("small").unwrap().0, Kind::Directory);
            for i in 0..COUNT {
                let (_, id) = all.remove(&format!("small/{i}")).unwrap();
                assert_eq!(self.stat(id), (Kind::File, 1024));
                self.check(id, 0, &pattern::<1024>(i));
            }
        }
        if stage >= Stage::Append {
            let (_, id) = all.remove("append").unwrap();
            assert_eq!(self.stat(id), (Kind::File, COUNT * BLOCK));
            for i in 0..COUNT {
                self.check(id, i * BLOCK, &pattern::<BLOCK>(i));
            }
        }
        if stage == Stage::Database {
            self.database(all.remove("db").unwrap().1);
        }
        assert!(all.is_empty());
    }
}

fn main() {
    let mut args = std::env::args_os().skip(1);
    let nar = std::fs::read(args.next().unwrap()).unwrap();
    let archive = cairn_loads::unpack(&nar);
    let path = args.next();
    let memory;
    let backing = if let Some(path) = path.as_deref() {
        let file = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(path)
            .unwrap();
        file.set_len(CAPACITY as u64).unwrap();
        Backing::File(Path::new(path), file)
    } else {
        // Fault in the device before charging any operation for its writes.
        memory = RefCell::new(vec![0xff; CAPACITY]);
        Backing::Memory(&memory)
    };
    let disk = Disk {
        backing,
        counts: Stats::default(),
    };
    let fs = Volume::format(
        disk,
        &Format {
            uuid: [0; 16],
            label: b"",
            secret: [0; 16],
            now: 0,
        },
    )
    .unwrap();
    let mut host = Host { fs };
    for line in cairn_loads::run(&mut host, &archive) {
        println!("{line}");
    }
}

#[test]
fn outside_the_device() {
    let memory = RefCell::new(vec![0; SECTOR]);
    let mut disk = Disk {
        backing: Backing::Memory(&memory),
        counts: Stats::default(),
    };
    for sector in [1, (CAPACITY / SECTOR) as u64, u64::MAX] {
        assert_eq!(
            disk.read_sectors(sector, &mut [0; SECTOR]),
            Err(Error::Corrupt)
        );
        assert_eq!(
            disk.write_sectors(sector, &[0; SECTOR]),
            Err(Error::Corrupt)
        );
    }
}
