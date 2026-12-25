//! Has the files of an initramfs go on under one kernel after another. Each
//! kernel starts this program anew as the first process, in the root that the
//! kernel before had. The program looks whether every file is as it was, and
//! changes some for the next one.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{CString, OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{symlink, FileExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use cases::fail;
use cases::identity::{expect, must};
use cases::memory::meminfo;
use cases::overlays::{attribute, set_attribute};
use cases::raw::{at, call, text, Sys};
use disk::kexec::{self, KEEP_PROGRAMS};
use disk::next::{archive_of, command_line, reboot, say, with_proc, INIT};
use disk::written::PAGE;

/// How many kernels have the files of the first.
const KERNELS: u32 = 6;
/// Where the root of the first kernel has one that leaves its files.
const INSTALLED: &str = "/etc/kexec-other-kernel";
/// Where it is in the initramfs, with this program and a file that goes at
/// once: only an archive that is unpacked again has it back.
const KERNEL: &str = "/kernel";
const UNPACKED: &str = "/unpacked";
const INITRAMFS: &str = "/next";
/// What the last kernel's program saw of all others.
const SEEN: &str = "/seen";
const FILES: &str = "/files";
/// Says on the command line which kernel it is.
const NUMBER: &str = "files.kernel=";
const ATTRIBUTE: &str = "trusted.stays";

fn main() {
    let own = std::env::args().next().expect("a program has a name");
    let line = command_line();
    if own != INIT {
        let archive = archive(INSTALLED, &own);
        must(fs::write(INITRAMFS, archive), "writing an initramfs");
        start(INSTALLED, &line, 1, 0);
    }
    let number = line
        .split_whitespace()
        .find_map(|it| it.strip_prefix(NUMBER));
    let number: u32 = number.and_then(|it| it.parse().ok()).expect("a number");
    match number {
        1 => {
            must(fs::remove_file(UNPACKED), UNPACKED);
            must(fs::write(INITRAMFS, archive(KERNEL, INIT)), INITRAMFS);
            must(fs::write(SEEN, ""), SEEN);
            fill();
        }
        _ => {
            expect(Path::new(UNPACKED).exists(), false, "a new initramfs");
            compare();
        }
    }
    say(&format!("kernel {number} has the files"));
    if number == KERNELS {
        say(&format!("the files went on under {KERNELS} kernels"));
        loop {
            std::thread::park();
        }
    }
    change(number);
    note();
    start(KERNEL, &line, number + 1, KEEP_PROGRAMS);
}

/// Starts `kernel` as the one with this `number`.
fn start(kernel: &str, line: &str, number: u32, flags: u64) -> ! {
    const NOT_OURS: [&str; 4] = ["root=", "init=", "epitaph.handover=", NUMBER];
    let is_ours = |option: &&str| !NOT_OURS.iter().any(|name| option.starts_with(name));
    let mut options: Vec<&str> = line.split_whitespace().filter(is_ours).collect();
    let number = format!("{NUMBER}{number}");
    options.extend(["epitaph.handover=nothing", &number]);
    let open = |path: &str| must(File::open(path), path);
    let loaded = kexec::load(&open(kernel), &open(INITRAMFS), &options.join(" "), flags);
    must(loaded, "loading a kernel");
    let failed = reboot();
    fail(format!("the next kernel does not start: {failed:?}"));
}

fn archive(kernel: &str, init: &str) -> Vec<u8> {
    let read = |path: &str| must(fs::read(path), path);
    let (kernel, init) = (read(kernel), read(init));
    archive_of(&[(KERNEL, &kernel), (INIT, &init), (UNPACKED, b"new")])
}

fn below(name: &str) -> PathBuf {
    Path::new(FILES).join(name)
}

/// Bytes that differ from file to file and from page to page.
fn pattern(seed: u64, len: usize) -> Vec<u8> {
    let word = |at: usize| (seed << 32 | at as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let words = (0..len.div_ceil(8)).flat_map(|at| word(at).to_le_bytes());
    words.take(len).collect()
}

/// Makes a file of each kind that a tmpfs has.
fn fill() {
    let many = below("many");
    must(fs::create_dir_all(&many), "making directories");
    for seed in 0..300 {
        let file = many.join(format!("file {seed}"));
        let data = pattern(seed, seed as usize * 61 % (3 * PAGE));
        must(fs::write(file, data), "writing a small file");
    }
    must(fs::write(below("large"), pattern(1000, 8 << 20)), "large");
    let holes = must(File::create(below("holes")), "holes");
    for page in [3, 700, 100_000] {
        let data = pattern(page, PAGE);
        must(holes.write_all_at(&data, page * PAGE as u64 + 5), "holes");
    }
    must(holes.set_len(1 << 40), "the length of a file with holes");
    must(
        fs::hard_link(below("large"), many.join("second name")),
        "a second name",
    );
    must(symlink("../large", many.join("link")), "a symbolic link");
    let odd = OsString::from_vec(vec![0xff, b'\n', 1]);
    must(fs::write(many.join(odd), "odd"), "an odd name");
    for (name, kind, dev) in [("fifo", 0o010000, 0), ("null", 0o020000, 0x103)] {
        let path = text(below(name).to_str().expect("text"));
        let args = [-100i64 as u64, at(&path), kind | 0o640, dev];
        must(call(Sys::mknodat, args), name);
    }
    must(fs::create_dir(below("sticky")), "sticky");
    let mode = fs::Permissions::from_mode(0o3751);
    must(fs::set_permissions(below("sticky"), mode), "sticky");
    must(
        std::os::unix::fs::chown(below("sticky"), Some(12), Some(34)),
        "chown",
    );
    let large = below("large");
    let set = set_attribute(large.to_str().expect("text"), ATTRIBUTE, b"value");
    must(set, "setting an attribute");
}

/// Has the next kernel find something new, something gone and something longer.
fn change(number: u32) {
    let mut log = OpenOptions::new();
    let mut log = must(log.append(true).create(true).open(below("log")), "log");
    let line = pattern(number.into(), 5000);
    must(log.write_all(&line), "writing the log");
    let many = below("many");
    let gone = many.join(format!("file {number}"));
    must(fs::remove_file(gone), "removing a file");
    let (from, to) = (format!("file {}", 100 + number), format!("moved {number}"));
    must(
        fs::rename(many.join(from), many.join(to)),
        "renaming a file",
    );
    let new = below(&format!("new {number}"));
    must(fs::create_dir(&new), "a new directory");
    must(fs::write(new.join("file"), line), "a new file");
}

/// Every file but those in `/dev` and [`SEEN`].
fn paths() -> BTreeSet<PathBuf> {
    let mut all = BTreeSet::new();
    let mut left = vec![PathBuf::from("/")];
    while let Some(path) = left.pop() {
        if [SEEN, "/dev"].iter().any(|other| path == Path::new(other)) {
            continue;
        }
        if must(fs::symlink_metadata(&path), "a file").is_dir() {
            let entries = must(fs::read_dir(&path), "a directory");
            left.extend(entries.map(|entry| must(entry, "an entry").path()));
        }
        all.insert(path);
    }
    all
}

/// What a program can see of the file at `path` but its bytes. A look changes
/// nothing, while each read sets the access time.
fn describe(path: &Path) -> String {
    let of = must(fs::symlink_metadata(path), "the metadata of a file");
    // The others are read to start a kernel.
    let accessed = path
        .starts_with(FILES)
        .then(|| (of.atime(), of.atime_nsec()));
    format!(
        "ino {} mode {:o} links {} owner {}:{} rdev {:x} size {} blocks {} modified {}.{} \
         changed {}.{} created {:x?} accessed {accessed:?}",
        of.ino(),
        of.mode(),
        of.nlink(),
        of.uid(),
        of.gid(),
        of.rdev(),
        of.size(),
        of.blocks(),
        of.mtime(),
        of.mtime_nsec(),
        of.ctime(),
        of.ctime_nsec(),
        born(path),
    )
}

/// The birth time, in seconds and nanoseconds, which the library leaves out.
fn born(path: &Path) -> [u32; 3] {
    const NO_FOLLOW: u64 = 0x100;
    const BIRTH: u32 = 0x800;
    let path = must(CString::new(path.as_os_str().as_bytes()), "a path");
    let mut stat = [0u32; 64];
    let (at, into) = (path.as_ptr() as u64, stat.as_mut_ptr() as u64);
    let args = [-100i64 as u64, at, NO_FOLLOW, BIRTH.into(), into];
    must(call(Sys::statx, args), "statx");
    expect(stat[0] & BIRTH, BIRTH, "a file has a birth time");
    [stat[20], stat[21], stat[22]]
}

/// Writes down all that the next kernel's program has to see.
fn note() {
    let paths = paths();
    let sums: Vec<u64> = paths.iter().map(|path| sum(path)).collect();
    let mut seen = Vec::new();
    for (path, sum) in paths.iter().zip(sums) {
        seen.extend(path.as_os_str().as_bytes());
        seen.extend(format!("\0{}\0{sum:x}\0", describe(path)).as_bytes());
    }
    must(fs::write(SEEN, seen), "writing down what is there");
}

/// Of the bytes of a file, but for one that is a hole for the most part.
fn sum(path: &Path) -> u64 {
    let metadata = must(fs::symlink_metadata(path), "the metadata of a file");
    let mut sum = 0xcbf2_9ce4_8422_2325;
    if metadata.is_file() && metadata.size() < 1 << 30 {
        for word in must(fs::read(path), "reading a file").chunks(8) {
            let mut bytes = [0; 8];
            bytes[..word.len()].copy_from_slice(word);
            sum = (sum ^ u64::from_le_bytes(bytes)).wrapping_mul(0x100_0000_01b3);
        }
    }
    sum
}

fn compare() {
    let seen = must(fs::read(SEEN), "what was there");
    let fields: Vec<&[u8]> = seen.split(|byte| *byte == 0).collect();
    let (files, _) = fields.as_chunks::<3>();
    let path = |name: &[u8]| PathBuf::from(OsStr::from_bytes(name));
    for [name, wanted, _] in files {
        let has = describe(&path(name));
        if has.as_bytes() != *wanted {
            let wanted = String::from_utf8_lossy(wanted);
            fail(format!("{:?}\nwas {wanted}\nis {has}", path(name)));
        }
    }
    for [name, _, wanted] in files {
        let has = format!("{:x}", sum(&path(name)));
        expect(has.as_bytes(), *wanted, &format!("{:?}", path(name)));
    }
    let names: BTreeSet<PathBuf> = files.iter().map(|[name, ..]| path(name)).collect();
    expect(paths() == names, true, "the names");
    let holes = must(File::open(below("holes")), "holes");
    for page in [3, 700, 100_000] {
        let mut data = vec![0; PAGE + 10];
        must(holes.read_exact_at(&mut data, page * PAGE as u64), "holes");
        let wanted = [&[0; 5][..], &pattern(page, PAGE), &[0; 5]].concat();
        expect(data == wanted, true, "a file with holes");
    }
    // Each page counts once.
    let mut paths = paths();
    paths.insert(PathBuf::from(SEEN));
    // By their inode numbers, as some have two names.
    let blocks: BTreeMap<u64, u64> = paths
        .iter()
        .map(|path| must(fs::symlink_metadata(path), "a file"))
        .map(|of| (of.ino(), of.blocks()))
        .collect();
    let taken = blocks.values().sum::<u64>() / 2;
    expect(with_proc(|| meminfo("Shmem")), taken, "Shmem");
    let large = below("large");
    let value = attribute(large.to_str().expect("text"), ATTRIBUTE);
    expect(value.as_deref(), Ok(&b"value"[..]), "an attribute");
}
