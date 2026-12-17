//! Runs inside a disposable Linux guest with one blank virtio disk.
#![forbid(unsafe_code)]
use cairn_loads::{Files, Stats};
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    os::unix::fs::{symlink, FileExt, OpenOptionsExt},
    process::Command,
};

struct Linux;

impl Files for Linux {
    type Handle = File;
    fn stats(&self) -> Stats {
        let stat = fs::read_to_string("/sys/block/vda/stat").unwrap();
        let fields: Vec<u64> = stat
            .split_whitespace()
            .map(|v| v.parse().unwrap())
            .collect();
        Stats {
            reads: fields[0],
            writes: fields[4],
            bytes: fields[6] * 512,
            flushes: fields[15],
        }
    }
    fn mkdir(&mut self, path: &str) {
        fs::create_dir(path).unwrap();
    }
    fn file(&mut self, path: &str, data: &[u8], exec: bool) -> File {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(if exec { 0o755 } else { 0o644 })
            .open(path)
            .unwrap();
        file.write_all(data).unwrap();
        file
    }
    fn symlink(&mut self, path: &str, target: &str) {
        symlink(target, path).unwrap();
    }
    fn append(&mut self, file: &mut File, data: &[u8]) {
        file.write_all(data).unwrap();
    }
    fn overwrite(&mut self, file: &File, offset: usize, data: &[u8]) {
        file.write_all_at(data, offset as u64).unwrap();
    }
    fn sync(&mut self, file: &File, data_only: bool) {
        if data_only {
            file.sync_data()
        } else {
            file.sync_all()
        }
        .unwrap();
    }
    fn sync_directory(&mut self, path: &str) {
        File::open(path).unwrap().sync_all().unwrap();
    }
    fn checkpoint(&mut self) {
        rustix::fs::syncfs(File::open(".").unwrap()).unwrap();
    }
    fn remove(&mut self, path: &str, dir: bool) {
        if dir {
            fs::remove_dir(path)
        } else {
            fs::remove_file(path)
        }
        .unwrap();
    }
}

fn main() {
    assert!(Command::new("mount")
        .args(["-t", "sysfs", "sysfs", "/sys"])
        .status()
        .unwrap()
        .success());
    let cmdline = fs::read_to_string("/proc/cmdline").unwrap();
    let kind = cmdline
        .split_whitespace()
        .find_map(|s| s.strip_prefix("cairn="))
        .unwrap();
    assert!(matches!(kind, "ext4" | "xfs" | "btrfs"));
    let kernel = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap();
    let mut console = OpenOptions::new().write(true).open("/dev/console").unwrap();
    writeln!(console, "Linux {} on {kind}", kernel.trim()).unwrap();
    let nar = fs::read("/store.nar").unwrap();
    let entries = cairn_loads::unpack(&nar);
    fs::create_dir("/bench").unwrap();
    let mut mkfs = Command::new(format!("/nix/profile/bin/mkfs.{kind}"));
    if kind == "ext4" {
        mkfs.args(["-E", "lazy_itable_init=0,lazy_journal_init=0"]);
    }
    assert!(mkfs.arg("/dev/vda").status().unwrap().success());
    assert!(Command::new("mount")
        .args(["-t", kind, "/dev/vda", "/bench"])
        .status()
        .unwrap()
        .success());
    std::env::set_current_dir("/bench").unwrap();
    Linux.checkpoint();
    for line in cairn_loads::run(&mut Linux, &entries) {
        writeln!(console, "{line}").unwrap();
    }
    std::env::set_current_dir("/").unwrap();
    assert!(Command::new("umount")
        .arg("/bench")
        .status()
        .unwrap()
        .success());
}
