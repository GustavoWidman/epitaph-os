//! Mappings of files on a FAT volume: they show what others write, others read
//! what is stored to them, the disk has it once nobody maps the file any more,
//! and a file has nothing past its end that somebody stored there.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::Path;
use std::process::Command;
use std::time::{Duration, SystemTime};

use cases::fail;
use cases::identity::{expect, must};
use cases::memory::{fault, Region, MAP_PRIVATE, MAP_SHARED, PAGE, PROT_READ, PROT_RW, SIGBUS};
use cases::raw::{call, Sys};
use cases::sys::SIGSEGV;
use disk::stay::{make, mount, unmount, RDONLY, REMOUNT};
use disk::written::Rng;

const IMAGE: &str = "/fat-mappings.img";
const ROOT: &str = "/fat-mappings";
const FILE: &str = "/fat-mappings/a mapped file";
/// More than one request of the disk has.
const PAGES: usize = 80;
const PROT_EXEC: i32 = 4;
const MS_SYNC: u64 = 4;
const DONTNEED: u64 = 4;
/// Has this program do nothing.
const END: &str = "end";

/// What a tool prints.
fn run(tool: &str, args: &[&str]) -> String {
    let output = Command::new(format!("/nix/profile/disk/{tool}"))
        .args(args)
        .output();
    let output = must(output, tool);
    if !output.status.success() {
        fail(format!("{tool} {args:?} failed: {output:?}"));
    }
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

fn open() -> File {
    let file = OpenOptions::new().read(true).write(true).open(FILE);
    must(file, FILE)
}

fn map(file: &File, prot: i32, flags: i32) -> Region {
    let region = Region::map(PAGES, prot, flags, file.as_raw_fd());
    region.unwrap_or_else(|errno| fail(format!("mmap: error {errno}")))
}

fn bytes(region: &Region) -> Vec<u8> {
    (0..region.pages * PAGE)
        // SAFETY: the mapping has them, and the file goes as far.
        .map(|at| unsafe { region.at.add(at).read_volatile() })
        .collect()
}

fn store(region: &Region, at: usize, value: u8) {
    // SAFETY: the callers stay inside of the mapping.
    unsafe { region.at.add(at).write_volatile(value) };
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some(END) {
        return;
    }
    if !Path::new("/sys/block").exists() {
        // Where findfs looks for the disks.
        make("/sys");
        mount("none", "/sys", "sysfs", 0, "");
    }
    let volume = run("findfs", &["LABEL=TESTESP"]);
    let mut volume = must(File::open(volume), "the volume");
    let mut image = must(File::create(IMAGE), "the image");
    must(io::copy(&mut volume, &mut image), "a copy of the volume");
    drop(image);
    let device = run("losetup", &["--find", "--show", IMAGE]);
    make(ROOT);
    mount(&device, ROOT, "vfat", 0, "");

    let mut content = Rng(5).bytes(PAGES * PAGE);
    must(fs::write(FILE, &content), FILE);
    shown(&mut content);
    let again = || {
        must(unmount(ROOT, 0), "umount");
        mount(&device, ROOT, "vfat", 0, "");
    };
    again();
    same(&content, "after another mount");
    let_go(&mut content);
    again();
    same(&content, "after a mapping went and another mount");
    ends(&content);
    runs();
    removed();
    read_only();

    must(unmount(ROOT, 0), "umount");
    run("losetup", &["-d", &device]);
    must(fs::remove_file(IMAGE), "removing the image");
}

/// The file has `content`, and nothing else.
fn same(content: &[u8], when: &str) {
    let found = must(fs::read(FILE), FILE);
    if found != content {
        let at = found.iter().zip(content).position(|(one, two)| one != two);
        let lens = (found.len(), content.len());
        fail(format!(
            "the file is another {when}: {lens:?}, from {at:?} on"
        ));
    }
}

/// Mappings, reads and writes are of the same bytes.
fn shown(content: &mut [u8]) {
    let file = open();
    let long_ago = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    must(file.set_modified(long_ago), "utimensat");
    let shared = map(&file, PROT_RW, MAP_SHARED);
    let own = map(&file, PROT_RW, MAP_PRIVATE);
    expect(bytes(&shared) == *content, true, "a shared mapping");
    expect(bytes(&own) == *content, true, "a private one");
    store(&own, 7, !content[7]);
    same(content, "after a store to a private mapping");
    expect(
        must(file.metadata(), FILE).mtime(),
        1_700_000_000,
        "its time",
    );

    for at in [0, 5 * PAGE + 3, 70 * PAGE - 1] {
        content[at] = !content[at];
        store(&shared, at, content[at]);
    }
    same(content, "after stores to a shared mapping");
    // Over a part of a page that has a store, and into one that has none.
    let new = Rng(6).bytes(2 * PAGE);
    must(file.write_all_at(&new, (5 * PAGE + 100) as u64), "pwrite");
    content[5 * PAGE + 100..][..2 * PAGE].copy_from_slice(&new);
    expect(bytes(&shared) == *content, true, "a mapping after a write");
    same(content, "after a write");
    let time = || must(file.metadata(), FILE).mtime();
    expect(time() > 1_700_000_000, true, "a later time");

    must(file.set_modified(long_ago), "utimensat");
    content[9 * PAGE] = !content[9 * PAGE];
    store(&shared, 9 * PAGE, content[9 * PAGE]);
    let args = [shared.at as u64, (PAGES * PAGE) as u64, MS_SYNC];
    must(call(Sys::msync, args), "msync");
    expect(time() > 1_700_000_000, true, "the time after msync");
    // What is in memory may go now, and comes back from the disk.
    let args = [file.as_raw_fd() as u64, 0, 0, DONTNEED];
    must(call(Sys::fadvise64, args), "posix_fadvise");
    must(fs::write("/proc/sys/vm/drop_caches", "3"), "drop_caches");
    expect(bytes(&shared) == *content, true, "a mapping after msync");
    same(content, "after msync");
    expect(bytes(&own)[7], !content[7], "what only one process stored");
}

/// A store that nobody syncs is on the disk after the unmount.
fn let_go(content: &mut [u8]) {
    let shared = map(&open(), PROT_RW, MAP_SHARED);
    for page in 0..PAGES {
        let at = page * PAGE + page;
        content[at] = !content[at];
        store(&shared, at, content[at]);
    }
}

/// What a mapping has past the end of the file.
fn ends(content: &[u8]) {
    let file = open();
    let shared = map(&file, PROT_RW, MAP_SHARED);
    // SAFETY: as in `store`.
    let get = |at: usize| unsafe { shared.at.add(at).read_volatile() };
    store(&shared, 20 * PAGE, content[20 * PAGE]);
    let short = 3 * PAGE + 10;
    must(file.set_len(short as u64), "ftruncate");
    same(&content[..short], "cut short");
    expect(get(short), 0, "a byte past the end");
    store(&shared, short + 5, 1);
    let past = fault(|| _ = get(4 * PAGE)).map(|(signal, _)| signal);
    expect(past, Some(SIGBUS), "a page past the end");
    let past = fault(|| store(&shared, 20 * PAGE, 1)).map(|(signal, _)| signal);
    expect(past, Some(SIGBUS), "a store past the end");
    must(file.sync_all(), "fsync");
    expect(must(file.metadata(), FILE).len(), short as u64, "its size");

    // The gap has zeros, whatever was in the pages before.
    must(file.write_all_at(b"end", (6 * PAGE) as u64), "pwrite");
    let mut wanted = content[..short].to_vec();
    wanted.resize(6 * PAGE, 0);
    wanted.extend(b"end");
    same(&wanted, "after a write past the end");
    expect(get(short + 5), 0, "a byte in the gap");
    expect(get(6 * PAGE), b'e', "a byte that was written");
    must(file.set_len((PAGES * PAGE) as u64), "ftruncate");
    wanted.resize(PAGES * PAGE, 0);
    expect(bytes(&shared) == wanted, true, "a mapping of a longer file");
}

/// A program runs from the volume, with its code mapped.
fn runs() {
    let path = format!("{ROOT}/program");
    must(fs::copy("/proc/self/exe", &path), &path);
    let program = must(File::open(&path), &path);
    let code = Region::map(1, PROT_READ | PROT_EXEC, MAP_PRIVATE, program.as_raw_fd());
    let code = code.unwrap_or_else(|errno| fail(format!("mmap of code: error {errno}")));
    expect(code.get(0), 0x7f, "the start of a program");
    drop((code, program));
    let status = must(Command::new(&path).arg(END).status(), &path);
    expect(status.code(), Some(0), "the end of a program");
    must(fs::remove_file(&path), &path);
}

/// A file without a name keeps what is stored for as long as it is mapped, and
/// its clusters come back.
fn removed() {
    let free = || {
        let mut of = [0u64; 16];
        let path = format!("{ROOT}\0");
        let args = [path.as_ptr() as u64, of.as_mut_ptr() as u64];
        must(call(Sys::statfs, args), "statfs");
        of[3]
    };
    let file = open();
    let shared = map(&file, PROT_RW, MAP_SHARED);
    drop(file);
    must(fs::remove_file(FILE), FILE);
    let before = free();
    let other = format!("{ROOT}/other");
    must(fs::write(&other, vec![7; PAGES * PAGE]), &other);
    (0..PAGES).for_each(|page| store(&shared, page * PAGE, 9));
    expect(bytes(&shared)[PAGE], 9, "a file without a name");
    drop(shared);
    let has = must(fs::read(&other), &other);
    expect(has == vec![7; PAGES * PAGE], true, "another file");
    must(fs::remove_file(&other), &other);
    must(call(Sys::sync, []), "sync");
    expect(free() > before, true, "its clusters are free");
}

/// A volume that is mounted to read only takes no stores.
fn read_only() {
    must(fs::write(FILE, vec![1; PAGES * PAGE]), FILE);
    let shared = map(&open(), PROT_RW, MAP_SHARED);
    store(&shared, 0, 2);
    drop(shared);
    mount("none", ROOT, "", REMOUNT | RDONLY, "");
    let file = must(File::open(FILE), FILE);
    let shared = map(&file, PROT_READ, MAP_SHARED);
    expect(shared.get(0), 2, "what was stored before");
    let result = Region::map(PAGES, PROT_RW, MAP_SHARED, file.as_raw_fd());
    expect(result.err(), Some(13), "a mapping to store to");
    let past = fault(|| store(&shared, 0, 1)).map(|(signal, _)| signal);
    expect(past, Some(SIGSEGV), "a store");
}
