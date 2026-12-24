//! The guest side of xtask's replay tests, which look at what a power cut
//! leaves after every flush of a run.
//!
//! Of its disks, `/dev/vdb` has a filesystem as it was before all runs,
//! `/dev/vdc` is for the one that a run changes, and `/dev/vdd` has the logs,
//! each in a region of its own. Every seed is a run.
//!
//! `replay write <first seed> <seeds> <workload> <kernel> <fs>` mounts a copy
//! of the filesystem through a `log-writes` disk and runs the workload there:
//! one of `/libexec/crash`, which marks in the log what it made durable,
//! `orders`, or that beside `fsstress`, after it on Linux.
//!
//! `replay check <first seed> <seeds> <fs>` goes through each log, and after
//! each flush and each durable write it has the disk as it must be there
//! after a power cut at that moment. Until the next flush the disk may keep
//! any of the writes and lose the others, so it also takes the disk with none
//! of them, with all but one, and with some that the seed picks. The kernel
//! mounts a copy, every file must be what it may be by then, a new one is
//! written, and after the unmount `e2fsck` or `cairn-check` must find nothing
//! wrong. Each CPU takes its share.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use cairn_device::{Device, Error};
use cases::fail;
use cases::namespaces::{mount, umount};
use cases::raw::{at, call, text, Sys};
use disk::written::{must, Rng};

mod orders;

const BEFORE: &str = "/dev/vdb";
const SUBJECT: &str = "/dev/vdc";
const LOGS: &str = "/dev/vdd";
/// How much of the disk each log has. Must match xtask's.
const LOG_BYTES: u64 = 512 << 20;
/// Where the workloads write, and the name of the disk that logs it.
const ROOT: &str = "/crash";
const NAME: &str = "crash";
const TOOLS: &str = "/nix/profile/bin";
const SECTOR: usize = 512;
const PAGE: usize = 4096;
/// The first word of a log.
const MAGIC: u64 = 0x006a_7366_7773_6872;
const FLUSH: u64 = 1;
const FUA: u64 = 2;
const DISCARD: u64 = 4;
const MARK: u64 = 8;
/// What the log's last entry says.
const END: &str = "dm-log-writes-end";
/// What discarded sectors hold: nobody may rely on it.
const GARBAGE: u8 = 0xe5;
/// How many faults are told before the check gives up.
const FAULTS: usize = 5;
/// How many disks are looked at for the writes between two flushes.
const SUBSETS: usize = 8;
const SEEK_DATA: i32 = 3;
const SEEK_HOLE: i32 = 4;

extern "C" {
    fn lseek(fd: i32, offset: i64, whence: i32) -> i64;
}

fn say(line: &str) {
    if let Ok(mut console) = OpenOptions::new().write(true).open("/dev/console") {
        let _ = console.write_all(format!("replay: {line}\n").as_bytes());
    }
}

/// Runs a program that must succeed, and returns what it says.
fn run(tool: &str, args: &[&str]) -> String {
    let result = Command::new(tool).args(args).output();
    let output = must(result, tool);
    let said = |bytes: &[u8]| String::from_utf8_lossy(bytes).trim().to_string();
    if !output.status.success() {
        fail(format!(
            "{tool} {args:?} failed: {} {}",
            said(&output.stdout),
            said(&output.stderr)
        ));
    }
    said(&output.stdout)
}

fn tool(name: &str) -> String {
    format!("{TOOLS}/{name}")
}

/// Starts `fsstress` in a directory of its own.
fn fsstress(seed: u64, processes: usize) -> Child {
    let suite = must(fs::canonicalize(tool("xfstests-check")), "finding xfstests");
    let suite = suite.parent().and_then(|bin| bin.parent());
    let program = suite.map(|suite| suite.join("lib/xfstests/ltp/fsstress"));
    let dir = format!("{ROOT}/stress");
    must(fs::create_dir(&dir), "creating a directory");
    let child = Command::new(program.unwrap_or_default())
        .args([
            "-w",
            "-d",
            &dir,
            "-n",
            "300",
            "-p",
            &processes.to_string(),
            "-s",
            &seed.to_string(),
        ])
        .args(["-f", "fsync=20", "-f", "fdatasync=10"])
        .stdout(Stdio::null())
        .spawn();
    must(child, "fsstress")
}

/// Mounts the logged disk with `options`.
fn mount_logged(fs: &str, options: &str) -> Result<u64, i32> {
    let source = text(&format!("/dev/mapper/{NAME}"));
    let (target, fs, options) = (text(ROOT), text(fs), text(options));
    let args = [at(&source), at(&target), at(&fs), 0, at(&options)];
    call(Sys::mount, args)
}

fn write(n: u64, seed: u64, workload: &str, kernel: &str, fs: &str) {
    const LOG: &str = "log";
    let dmsetup = tool("dmsetup");
    // Nobody else makes the node.
    std::env::set_var("DM_DISABLE_UDEV", "1");
    must(copy(BEFORE, SUBJECT), "copying the filesystem");
    let sector = SECTOR as u64;
    let (from, sectors) = (n * LOG_BYTES / sector, LOG_BYTES / sector);
    let table = format!("0 {sectors} linear {LOGS} {from}");
    run(&dmsetup, &["create", LOG, "--table", &table]);
    let sectors = must(size(SUBJECT), SUBJECT) / sector;
    let table = format!("0 {sectors} log-writes {SUBJECT} /dev/mapper/{LOG}");
    run(&dmsetup, &["create", NAME, "--table", &table]);
    must(fs::create_dir_all(ROOT), "creating the mount point");
    // Linux's `log-writes` logs the writes that a flush covers when that flush
    // is over. If another began later and ended first, it stands before writes
    // that it made durable, and the log has disks that no power cut leaves. So
    // on Linux one program at a time asks for flushes, and the journal does not
    // commit by itself.
    let is_linux = kernel == "linux";
    let options = if is_linux { "commit=3600" } else { "" };
    if let Err(error) = mount_logged(fs, options) {
        fail(format!("mounting the disk failed with error {error}"));
    }
    let ended = |mut stress: Child| {
        if !must(stress.wait(), "fsstress").success() {
            fail("fsstress failed");
        }
    };
    match workload {
        "orders" => orders::run(ROOT, NAME, seed, is_linux),
        "fsstress" if is_linux => {
            ended(fsstress(seed, 1));
            orders::run(ROOT, NAME, seed, is_linux);
        }
        "fsstress" => {
            let stress = fsstress(seed, 4);
            orders::run(ROOT, NAME, seed, is_linux);
            ended(stress);
        }
        _ => {
            let result = Command::new("/libexec/crash")
                .args([&seed.to_string(), workload, kernel])
                .env("CRASH_LOG", NAME)
                .status();
            if !must(result, "crash").success() {
                fail("the workload failed");
            }
        }
    }
    if let Err(error) = umount(ROOT, 0) {
        fail(format!("unmounting the disk failed with error {error}"));
    }
    let status = run(&dmsetup, &["status", NAME]);
    if status.contains("logging_disabled") {
        fail(format!("the log is not whole: {status}"));
    }
    run(&dmsetup, &["remove", NAME]);
    run(&dmsetup, &["remove", LOG]);
    say(&format!("seed {seed} logged {status}"));
}

/// Makes the disk `to` the same as `from`.
fn copy(from: &str, to: &str) -> io::Result<()> {
    let mut bytes = vec![0; 1 << 20];
    let from = File::open(from)?;
    let to = OpenOptions::new().write(true).open(to)?;
    let len = size(BEFORE)?;
    for at in (0..len).step_by(bytes.len()) {
        from.read_exact_at(&mut bytes, at)?;
        to.write_all_at(&bytes, at)?;
    }
    to.sync_all()
}

fn size(path: &str) -> io::Result<u64> {
    File::open(path)?.seek(SeekFrom::End(0))
}

/// One entry of the log.
struct Entry {
    /// In bytes, on the device and of the data in the log.
    at: u64,
    len: usize,
    data: u64,
    flags: u64,
    mark: Option<Mark>,
}

/// What the workload said of a file.
struct Mark {
    path: String,
    state: String,
    /// Whether it may still be what it was as well.
    adds: bool,
}

impl Mark {
    fn from(text: &str) -> Option<Mark> {
        let (kind, file) = text.split_once(':')?;
        let (path, state) = file.split_once(':')?;
        let adds = match kind {
            "synced" => false,
            "may" => true,
            _ => return None,
        };
        Some(Mark {
            path: path.to_string(),
            state: state.to_string(),
            adds,
        })
    }
}

/// What each file may be, for those that the workload said something of.
type Files<'a> = BTreeMap<&'a str, Vec<&'a str>>;

/// Whether a file with `data`, or one that is missing, is what `state` says.
fn fits(state: &str, data: Option<&[u8]>) -> bool {
    match (state.strip_prefix(orders::GROWS), data) {
        (Some(seed), Some(data)) => {
            let seed = must(seed.parse().map_err(io::Error::other), "a seed");
            orders::grown(seed, data.len()) == data
        }
        (Some(_), None) => true,
        (None, None) => state == orders::GONE,
        (None, Some(data)) => state == orders::ANY || state == orders::state(data),
    }
}

impl Entry {
    fn read(&self, log: &File) -> Vec<u8> {
        let mut data = vec![GARBAGE; self.len];
        if self.flags & DISCARD == 0 {
            must(log.read_exact_at(&mut data, self.data), "reading the log");
        }
        data
    }

    fn is_cut(&self) -> bool {
        self.flags & (FLUSH | FUA) != 0
    }

    /// Whether the disk may lose it until the next flush.
    fn is_loose(&self) -> bool {
        self.flags & (FLUSH | FUA | MARK) == 0 && self.len > 0
    }

    fn describe(&self) -> &'static str {
        match self.flags & (FLUSH | FUA) {
            FLUSH => "flush",
            FUA => "durable write",
            _ => "durable write with a flush",
        }
    }
}

/// The log at `start` of the disk that has them all.
fn read_log(log: &File, start: u64) -> Vec<Entry> {
    let mut head = [0; SECTOR];
    must(log.read_exact_at(&mut head, start), "reading the log");
    let word = |head: &[u8], at: usize| {
        u64::from_le_bytes(head[at * 8..at * 8 + 8].try_into().expect("8 bytes"))
    };
    if word(&head, 0) != MAGIC || word(&head, 3) as u32 as usize != SECTOR {
        fail("no log");
    }
    let mut from = start + SECTOR as u64;
    let count = word(&head, 2);
    let mut entries = Vec::new();
    for _ in 0..count {
        must(log.read_exact_at(&mut head, from), "reading the log");
        let [sector, sectors, flags, mark] = [0, 1, 2, 3].map(|at| word(&head, at));
        let mark = match flags & MARK {
            0 => String::new(),
            _ => String::from_utf8_lossy(&head[32..32 + mark as usize]).into_owned(),
        };
        let data = from + SECTOR as u64;
        from = data;
        if flags & DISCARD == 0 {
            from += sectors * SECTOR as u64;
        }
        if entries.len() as u64 + 1 == count && mark != END {
            fail("the log has no end");
        }
        entries.push(Entry {
            at: sector * SECTOR as u64,
            len: sectors as usize * SECTOR,
            data,
            flags,
            mark: Mark::from(&mark),
        });
    }
    entries
}

/// The writes that the disk may lose, if they start at `index`. The log has
/// them right before the flush that keeps them, and after every durable write
/// and every mark that came before that flush was over. So a disk with those
/// and with any of these is one that a power cut can leave.
fn loose_from(entries: &[Entry], index: usize) -> &[Entry] {
    if index > 0 && entries[index - 1].is_loose() {
        return &[];
    }
    let from = &entries[index..];
    let len = from.iter().take_while(|entry| entry.is_loose()).count();
    &from[..len]
}

/// How many disks to look at for `loose` writes.
fn subsets(loose: &[Entry]) -> usize {
    let pages: usize = loose.iter().map(|entry| entry.len.div_ceil(PAGE)).sum();
    pages.min(SUBSETS)
}

/// The disk as a power cut leaves it, and the file that has it for a loop
/// device.
struct Copy {
    /// `None` for one that is zeroes.
    pages: Vec<Option<Box<[u8]>>>,
    file: File,
}

impl Copy {
    fn new(base: &File, path: &str) -> Copy {
        let len = must(size(BEFORE), BEFORE);
        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(true);
        let file = must(options.open(path), path);
        must(file.set_len(len), path);
        let mut copy = Copy {
            pages: vec![None; len as usize / PAGE],
            file,
        };
        let mut bytes = vec![0; 1 << 20];
        for at in (0..len).step_by(bytes.len()) {
            must(base.read_exact_at(&mut bytes, at), "reading the disk");
            for (index, page) in bytes.chunks(PAGE).enumerate() {
                if !is_zero(page) {
                    copy.write(at + (index * PAGE) as u64, page);
                }
            }
        }
        copy
    }

    fn write(&mut self, at: u64, data: &[u8]) {
        must(self.file.write_all_at(data, at), "writing the copy");
        let mut done = 0;
        while done < data.len() {
            let from = at as usize + done;
            let within = from % PAGE;
            let len = (PAGE - within).min(data.len() - done);
            let page = &mut self.pages[from / PAGE];
            let page = page.get_or_insert_with(|| vec![0; PAGE].into());
            page[within..within + len].copy_from_slice(&data[done..done + len]);
            done += len;
        }
    }

    fn apply(&mut self, entry: &Entry, log: &File) {
        if entry.flags & MARK == 0 && entry.len > 0 {
            self.write(entry.at, &entry.read(log));
        }
    }

    /// Writes some of `loose` to the file alone, for `restore` to take back:
    /// none for the first `subset`, all but one for the second, and for the
    /// others an eighth, half or seven eighths, with some writes of many pages
    /// torn. Returns what was lost.
    fn scatter(&self, loose: &[Entry], log: &File, subset: usize, seed: u64) -> String {
        const TOLD: usize = 16;
        let mut random = Rng(seed.wrapping_add(subset as u64));
        let missing = random.below(loose.len());
        let (mut lost, mut pages) = (Vec::new(), 0);
        for (index, entry) in loose.iter().enumerate() {
            let is_kept = match subset {
                0 => false,
                1 => index != missing,
                _ => random.below(8) < [4, 7, 1][subset % 3],
            };
            let is_torn = subset > 1 && entry.len > PAGE && random.below(4) == 0;
            let data = match is_kept || is_torn {
                true => entry.read(log),
                false => Vec::new(),
            };
            for from in (0..entry.len).step_by(PAGE) {
                let at = entry.at + from as u64;
                pages += 1;
                let is_there = match is_torn {
                    true => random.below(2) == 0,
                    false => is_kept,
                };
                if is_there {
                    let page = &data[from..entry.len.min(from + PAGE)];
                    must(self.file.write_all_at(page, at), "writing the copy");
                } else {
                    lost.push(at / PAGE as u64);
                }
            }
        }
        let blocks: Vec<String> = lost.iter().take(TOLD).map(u64::to_string).collect();
        let more = match lost.len() > TOLD {
            true => " ...",
            false => "",
        };
        format!(
            "{} of {pages} blocks lost: {}{more}",
            lost.len(),
            blocks.join(" ")
        )
    }

    /// Takes back what the mounted filesystem wrote to the file.
    fn restore(&mut self) {
        let zeroes = [0; PAGE];
        let mut bytes = vec![0; 1 << 20];
        let end = (self.pages.len() * PAGE) as i64;
        let mut at = 0;
        while at < end {
            // SAFETY: plain calls on an open descriptor.
            let (from, to) = unsafe {
                let from = lseek(self.file.as_raw_fd(), at, SEEK_DATA);
                (from, lseek(self.file.as_raw_fd(), from.max(at), SEEK_HOLE))
            };
            if from < 0 {
                return;
            }
            at = from;
            while at < to {
                let len = ((to - at) as usize).min(bytes.len());
                let bytes = &mut bytes[..len];
                must(
                    self.file.read_exact_at(bytes, at as u64),
                    "reading the copy",
                );
                for (index, page) in bytes.chunks(PAGE).enumerate() {
                    let at = at as usize + index * PAGE;
                    let wanted = self.pages[at / PAGE].as_deref().unwrap_or(&zeroes);
                    if !is_same(page, wanted) {
                        must(
                            self.file.write_all_at(wanted, at as u64),
                            "writing the copy",
                        );
                    }
                }
                at += len as i64;
            }
        }
    }
}

/// The C library compares a byte at a time.
fn is_same(a: &[u8], b: &[u8]) -> bool {
    let (a, b) = (a.as_chunks::<8>().0, b.as_chunks::<8>().0);
    a.iter()
        .zip(b)
        .all(|(a, b)| u64::from_ne_bytes(*a) == u64::from_ne_bytes(*b))
}

fn is_zero(page: &[u8]) -> bool {
    is_same(page, &[0; PAGE])
}

/// How long each part of a look at one moment took.
#[derive(Clone, Copy, Default)]
struct Times([Duration; 5]);

impl Times {
    const PARTS: [&str; 5] = ["mount", "files", "umount", "check", "restore"];

    fn add(&mut self, part: usize, since: &mut Instant) {
        let now = Instant::now();
        self.0[part] += now - *since;
        *since = now;
    }
}

/// Unmounts `dir`. A child that another thread starts has every open file until
/// it runs its program, so the mount can be busy for a moment.
fn unmount(dir: &str) -> Result<(), String> {
    const EBUSY: i32 = 16;
    const LONGEST: Duration = Duration::from_secs(5);
    let start = Instant::now();
    loop {
        match umount(dir, 0) {
            Ok(_) => return Ok(()),
            Err(EBUSY) if start.elapsed() < LONGEST => thread::sleep(Duration::from_millis(1)),
            Err(error) => return Err(format!("the unmount failed with error {error}")),
        }
    }
}

struct Checker<'a> {
    fs: &'a str,
    copy: Copy,
    path: String,
    device: String,
    dir: String,
    times: Times,
}

impl Checker<'_> {
    /// Looks at the disk as it is now, whose files must be what `files` says.
    fn look(&mut self, files: &Files) -> Result<(), String> {
        let mut since = Instant::now();
        if self.fs == "cairn" {
            self.cairn_check(false)?;
        }
        mount(&self.device, &self.dir, self.fs, 0)
            .map_err(|error| format!("the mount failed with error {error}"))?;
        self.times.add(0, &mut since);
        let whole = files
            .iter()
            .try_for_each(|(path, states)| self.look_at(path, states));
        let new = format!("{}/after", self.dir);
        let new = fs::write(&new, "the filesystem takes changes")
            .map_err(|err| format!("a new file could not be written: {err}"));
        self.times.add(1, &mut since);
        unmount(&self.dir)?;
        self.times.add(2, &mut since);
        whole.and(new)?;
        match self.fs {
            "cairn" => self.cairn_check(true)?,
            _ => self.e2fsck()?,
        }
        self.times.add(3, &mut since);
        Ok(())
    }

    fn look_at(&self, path: &str, states: &[&str]) -> Result<(), String> {
        let here = format!("{}{}", self.dir, path.strip_prefix(ROOT).unwrap_or(path));
        let data = match fs::read(here) {
            Ok(data) => Some(data),
            Err(err) if err.kind() == io::ErrorKind::NotFound => None,
            Err(err) => return Err(format!("reading {path}: {err}")),
        };
        if states.iter().any(|state| fits(state, data.as_deref())) {
            return Ok(());
        }
        let found = data.map_or(orders::GONE.to_string(), |data| orders::state(&data));
        Err(format!("{path} is {found}, not {}", states.join(" or ")))
    }

    fn e2fsck(&self) -> Result<(), String> {
        const STATE: u64 = 1024 + 0x3a;
        const CLEAN: u16 = 1;
        let mut state = [0; 2];
        must(
            self.copy.file.read_exact_at(&mut state, STATE),
            "reading the superblock",
        );
        if u16::from_le_bytes(state) != CLEAN {
            return Err(format!("the superblock's state is {state:?}"));
        }
        let output = Command::new(tool("e2fsck"))
            .args(["-fn", &self.path])
            .output();
        let output = must(output, "e2fsck");
        if output.status.success() {
            return Ok(());
        }
        let text = String::from_utf8_lossy(&output.stdout).into_owned();
        let lines: Vec<&str> = text.lines().filter(|line| !line.is_empty()).collect();
        Err(format!(
            "e2fsck -fn: {}",
            lines[..lines.len().min(12)].join("; ")
        ))
    }

    /// Faults of the volume; unless it is `unmounted`, a write that was cut
    /// off is none.
    fn cairn_check(&self, unmounted: bool) -> Result<(), String> {
        let report = cairn_check::check(&mut Volume(&self.copy));
        let cut = report.interrupted.iter().filter(|_| unmounted);
        let faults: Vec<String> = report
            .errors
            .iter()
            .chain(cut)
            .take(12)
            .map(|fault| fault.to_string())
            .collect();
        match faults.is_empty() {
            true => Ok(()),
            false => Err(format!("cairn-check: {}", faults.join("; "))),
        }
    }
}

/// Where the copies are.
const WORK: &str = "/replay";

/// The copy as `cairn-check` reads it.
struct Volume<'a>(&'a Copy);

impl Device for Volume<'_> {
    type Block = cairn_device::HeapBlock;

    fn blocks(&self) -> u32 {
        self.0.pages.len() as u32
    }

    fn read_sectors(&mut self, sector: u64, data: &mut [u8]) -> cairn_device::Result<()> {
        let at = sector * SECTOR as u64;
        self.0.file.read_exact_at(data, at).map_err(|_| Error::Io)
    }

    fn write_sectors(&mut self, _: u64, _: &[u8]) -> cairn_device::Result<()> {
        Err(Error::Io)
    }

    fn flush(&mut self) -> cairn_device::Result<()> {
        Err(Error::Io)
    }
}

fn check(n: u64, seed: u64, fs: &str) {
    let start = Instant::now();
    let log = must(File::open(LOGS), LOGS);
    let entries = read_log(&log, n * LOG_BYTES);
    let cuts = entries.iter().filter(|entry| entry.is_cut()).count();
    let some: usize = (0..entries.len())
        .map(|index| subsets(loose_from(&entries, index)))
        .sum();
    let marks = entries.iter().filter(|entry| entry.mark.is_some());
    say(&format!(
        "seed {seed}, {} entries, {cuts} cuts, {some} between them, {} marks",
        entries.len(),
        marks.count()
    ));
    let count = thread::available_parallelism().map_or(1, usize::from);
    let base = must(File::open(BEFORE), BEFORE);
    let checkers: Vec<Checker> = (0..count)
        .map(|n| {
            let (path, dir) = (format!("{WORK}/{n}.img"), format!("{WORK}/{n}"));
            must(fs::create_dir(&dir), "creating a directory");
            let copy = Copy::new(&base, &path);
            Checker {
                fs,
                copy,
                device: run(&tool("losetup"), &["-f", "--show", &path]),
                path,
                dir,
                times: Times::default(),
            }
        })
        .collect();
    let faults = Mutex::new(Vec::new());
    let over = AtomicBool::new(false);
    let work = |n: usize, mut checker: Checker| {
        let mut files = Files::new();
        let (mut disks, mut looks) = (0, 0);
        // Whether this thread is the one to look at the next disk.
        let mut is_mine = || {
            disks += 1;
            disks % count == n && !over.load(Ordering::Relaxed)
        };
        let mut look = |checker: &mut Checker, files: &Files, what: &str| {
            looks += 1;
            let found = checker.look(files);
            let mut since = Instant::now();
            checker.copy.restore();
            checker.times.add(4, &mut since);
            if let Err(fault) = found {
                let mut faults = faults.lock().expect("no panic");
                let fault = format!("seed {seed}, {what}: {fault}");
                say(&format!("FAULT {fault}"));
                faults.push(fault);
                // What it left mounted is in the way of the next one.
                let is_mounted = umount(&checker.dir, 0).is_ok();
                if is_mounted || faults.len() >= FAULTS {
                    over.store(true, Ordering::Relaxed);
                }
            }
            if n == 0 && looks % 500 == 0 {
                say(&format!("{looks} disks after {:?}", start.elapsed()));
            }
        };
        for (index, entry) in entries.iter().enumerate() {
            let loose = loose_from(&entries, index);
            for subset in 0..subsets(loose) {
                if is_mine() {
                    let seed = seed << 40 | (index as u64) << 8;
                    let lost = checker.copy.scatter(loose, &log, subset, seed);
                    let last = index + loose.len() - 1;
                    let what = format!("amid entries {index} to {last}, {lost}");
                    look(&mut checker, &files, &what);
                }
            }
            checker.copy.apply(entry, &log);
            if let Some(mark) = &entry.mark {
                let states = files.entry(&mark.path).or_insert(vec![orders::GONE]);
                if !mark.adds {
                    states.clear();
                }
                states.push(&mark.state);
            }
            if entry.is_cut() && is_mine() {
                let what = format!("after entry {index}, a {}", entry.describe());
                look(&mut checker, &files, &what);
            }
        }
        run(&tool("losetup"), &["-d", &checker.device]);
        must(fs::remove_file(&checker.path), "removing a copy");
        must(fs::remove_dir(&checker.dir), "removing a directory");
        (looks, checker.times)
    };
    let set_up = start.elapsed();
    let results: Vec<(usize, Times)> = thread::scope(|scope| {
        let threads: Vec<_> = checkers
            .into_iter()
            .enumerate()
            .map(|(n, checker)| scope.spawn(move || work(n, checker)))
            .collect();
        threads
            .into_iter()
            .map(|thread| thread.join().expect("no panic"))
            .collect()
    });
    let took = (start.elapsed() - set_up).as_secs_f64();
    let looks: usize = results.iter().map(|(looks, _)| looks).sum();
    let parts = Times::PARTS.iter().enumerate().map(|(part, name)| {
        let all: Duration = results.iter().map(|(_, times)| times.0[part]).sum();
        format!(
            "{name} {:.1}",
            all.as_secs_f64() * 1e3 / looks.max(1) as f64
        )
    });
    say(&format!(
        "seed {seed}: looked at {looks} disks in {took:.1} s, {:.0} a minute on {count} CPUs; ms each: {}",
        looks as f64 * 60.0 / took,
        parts.collect::<Vec<_>>().join(", ")
    ));
    let faults = faults.into_inner().expect("no panic");
    if !faults.is_empty() {
        fail(format!("{} faults, the first: {}", faults.len(), faults[0]));
    }
}

/// The runs that the arguments ask for, by number, and their seeds.
fn runs(first: &str, count: &str) -> impl Iterator<Item = (u64, u64)> {
    let number = |text: &str| must(text.parse::<u64>().map_err(io::Error::other), text);
    let first = number(first);
    (0..number(count)).map(move |n| (n, first + n))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[..] {
        ["write", first, count, workload, kernel, fs] => {
            runs(first, count).for_each(|(n, seed)| write(n, seed, workload, kernel, fs));
        }
        ["check", first, count, fs] => {
            must(fs::create_dir_all(WORK), "creating a directory");
            if let Err(error) = mount("none", WORK, "tmpfs", 0) {
                fail(format!("no tmpfs: error {error}"));
            }
            runs(first, count).for_each(|(n, seed)| check(n, seed, fs));
            say("checked");
        }
        _ => fail("replay write FIRST COUNT WORKLOAD KERNEL FS | replay check FIRST COUNT FS"),
    }
}
