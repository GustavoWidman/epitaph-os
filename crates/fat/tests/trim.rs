//! Discarding free clusters. The device leaves junk in what it discards,
//! so a cluster that is still in use shows, and loses what it was not told
//! to flush, so nothing may be discarded before a flush.

use fat::{BlockDevice, Error, Filesystem, Result, ShortName};
use std::{
    cell::{Cell, RefCell},
    process::Command,
};

const CLUSTER: u64 = 2048;

struct Memory {
    bytes: RefCell<Vec<u8>>,
    discards: RefCell<Vec<(u64, u64)>>,
    flushed: Cell<bool>,
}

impl BlockDevice for &Memory {
    fn bytes(&self) -> u64 {
        self.bytes.borrow().len() as u64
    }
    fn read(&self, at: u64, data: &mut [u8]) -> Result<()> {
        data.copy_from_slice(&self.bytes.borrow()[at as usize..][..data.len()]);
        Ok(())
    }
    fn write(&self, at: u64, data: &[u8]) -> Result<()> {
        self.bytes.borrow_mut()[at as usize..][..data.len()].copy_from_slice(data);
        self.flushed.set(false);
        Ok(())
    }
    fn flush(&self) -> Result<()> {
        self.flushed.set(true);
        Ok(())
    }
    fn discard(&self, at: u64, len: u64) -> Result<()> {
        assert!(self.flushed.get(), "a crash gives the clusters back");
        self.bytes.borrow_mut()[at as usize..][..len as usize].fill(0xDD);
        self.discards.borrow_mut().push((at, len));
        Ok(())
    }
}

/// A 16 MiB volume, or nothing without mkfs.fat.
fn volume() -> Option<Memory> {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let file = std::env::temp_dir().join(format!("fat-trim-{}-{n}", std::process::id()));
    std::fs::write(&file, vec![0; 16 << 20]).unwrap();
    let made = Command::new("mkfs.fat")
        .args(["-F", "16", "-s", "4"])
        .arg(&file)
        .output();
    let bytes = std::fs::read(&file).unwrap();
    std::fs::remove_file(&file).unwrap();
    if made.is_err() {
        eprintln!("skipped: missing mkfs.fat");
        return None;
    }
    assert!(made.unwrap().status.success());
    Some(Memory {
        bytes: RefCell::new(bytes),
        discards: RefCell::default(),
        flushed: Cell::new(true),
    })
}

fn trim(fs: &mut Filesystem<&Memory>, start: u64, len: u64, shortest: u64) -> Result<u64> {
    let mut trimming = fs.trim(start, len, shortest)?;
    while fs.trim_step(&mut trimming)? {}
    Ok(trimming.trimmed())
}

fn make(fs: &mut Filesystem<&Memory>, name: &str, clusters: u64) {
    let root = fs.root();
    let entry = fs.create(root, name, false, false, 0).unwrap();
    let mut file = fs.open(&entry).unwrap();
    let data = vec![name.as_bytes()[0]; (clusters * CLUSTER) as usize];
    fs.write(&mut file, 0, &data, 0).unwrap();
}

fn holds(fs: &mut Filesystem<&Memory>, name: &str, clusters: u64) {
    let entry = fs.lookup(fs.root(), name).unwrap();
    let mut data = vec![0; (clusters * CLUSTER) as usize];
    let file = fs.open(&entry).unwrap();
    fs.read(&file, 0, &mut data).unwrap();
    assert!(data.iter().all(|&byte| byte == name.as_bytes()[0]));
}

#[test]
fn trims_free_clusters_alone() {
    let Some(memory) = volume() else { return };
    let mut fs = Filesystem::mount(&memory, true, ShortName::Mixed).unwrap();
    for name in ["a", "b", "c", "d"] {
        make(&mut fs, name, 10);
    }
    for name in ["a", "c"] {
        let root = fs.root();
        let entry = fs.remove(root, name, false).unwrap();
        let file = fs.open(&entry).unwrap();
        fs.release(file).unwrap();
    }
    let free = u64::from(fs.stats().free) * CLUSTER;
    assert_eq!(
        trim(&mut fs, 0, u64::MAX, 11 * CLUSTER),
        Ok(free - 20 * CLUSTER)
    );
    assert_eq!(trim(&mut fs, 0, u64::MAX, 0), Ok(free));
    // Cluster 2 is the first there is.
    assert_eq!(trim(&mut fs, 0, 10 * CLUSTER, 0), Ok(10 * CLUSTER));
    assert_eq!(trim(&mut fs, 0, 4 * CLUSTER, 0), Ok(4 * CLUSTER));
    assert_eq!(trim(&mut fs, 0, CLUSTER - 1, 0), Err(Error::Invalid));
    let end = u64::from(fs.stats().clusters + 2) * CLUSTER;
    assert_eq!(trim(&mut fs, end, u64::MAX, 0), Err(Error::Invalid));
    assert_eq!(trim(&mut fs, end - CLUSTER, u64::MAX, 0), Ok(CLUSTER));
    for name in ["b", "d"] {
        holds(&mut fs, name, 10);
    }
    let size = memory.bytes.borrow().len() as u64;
    let discards = memory.discards.borrow();
    assert!(discards.iter().all(|&(at, len)| at + len <= size));
}
