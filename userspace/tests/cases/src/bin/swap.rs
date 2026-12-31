//! Swap of private anonymous memory.
//!
//! With no arguments it checks what holds while no swap area is on:
//! `swapon` and `swapoff` refuse what is not one, `/proc` reports no swap
//! and `MADV_PAGEOUT` keeps the data where it is.
//!
//! With a case and the path of a blank disk, which the swap boot gives it
//! on a small machine, it writes a swap header to the disk, turns it on,
//! runs the case and turns it off. Every page a case writes holds words
//! that name the page and a seed, and every byte of it is checked when it
//! comes back.

use std::ffi::{c_int, CString, OsStr};
use std::fs::{self, File, OpenOptions};
use std::io::{pipe, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::ops::Range;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use cases::bench::report;
use cases::corefile::{self, CoreFile};
use cases::groups::{self, spawn_in, Group};
use cases::identity::must;
use cases::kernel_log::KernelLog;
use cases::memory::{
    self, check, fault, vmsplice, Region, MAP_ANONYMOUS, MAP_PRIVATE, MAP_SHARED, PAGE, PROT_READ,
    PROT_RW, SIGBUS,
};
use cases::namespaces::{mount, umount};
use cases::raw::{at, call, text, Sys};
use cases::served::{self, Hook, Setup, Tree, S_IFREG};
use cases::supervise::{alive, close, end_with_parent, put_down, shared, until, PATIENCE, WEXITED};
use cases::turns::is_epitaph;
use cases::{cpu, fail, sys};
use fuse::proto::{flags, Opcode};

const MADV_WILLNEED: c_int = 3;
const MADV_DONTNEED: c_int = 4;
const MADV_FREE: c_int = 8;
const MADV_DONTFORK: c_int = 10;
const MADV_DONTDUMP: c_int = 16;
const MADV_COLD: c_int = 20;
const MADV_PAGEOUT: c_int = 21;
/// For `posix_fadvise`: that its pages in memory may go.
const DONTNEED: u64 = 4;
const MAP_DROPPABLE: c_int = 0x08;
const MAP_FIXED: c_int = 0x10;
const MREMAP_MAYMOVE: u64 = 1;
const MREMAP_FIXED: u64 = 2;

const EPERM: i32 = 1;
const ENOENT: i32 = 2;
const EINTR: i32 = 4;
const ENOMEM: i32 = 12;
const EBUSY: i32 = 16;
const EISDIR: i32 = 21;
const EAGAIN: i32 = 11;
const EFAULT: i32 = 14;
const EINVAL: i32 = 22;
const ETXTBSY: i32 = 26;
const ETIMEDOUT: i32 = 110;

/// Modes of `fallocate`: one that punches a hole and keeps the size, and one
/// that takes a range out.
const PUNCH_HOLE: u64 = 3;
const COLLAPSE_RANGE: u64 = 8;

const SWAP_FLAG_PREFER: u32 = 0x8000;
const SIGKILL: c_int = 9;

/// Bits of a `/proc/<pid>/pagemap` entry.
const PRESENT: u64 = 1 << 63;
const SWAPPED: u64 = 1 << 62;

const O_DIRECT: i32 = if cfg!(target_arch = "aarch64") {
    0o200000
} else {
    0o40000
};

const MIB: usize = 1 << 20;
const WORDS: usize = PAGE / 8;

/// The header line of `/proc/swaps`.
const SWAPS_HEAD: &str = "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n";

/// What the swap files of the cases are called on the root.
const SWAP_FILE: &str = "/swapfile";
/// Where `swap::peek` has a core dump written.
const CORE: &str = "/tmp/swap-core";
/// The swap boot's small disk that fails the writes of the pages in
/// `FAILED_WRITES` and the reads of those in `FAILED_READS`.
const FAULTY_DISK: &str = "/dev/vdc";
const FAILED_WRITES: Range<u64> = 1..257;
const FAILED_READS: Range<u64> = 257..513;
/// The steps of each thread of `swap::stress` by default.
fn stress_steps() -> usize {
    if cases::emulated() {
        2500
    } else {
        10_000
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        None => without_swap(),
        Some(case) => {
            let disk = args
                .get(2)
                .unwrap_or_else(|| fail("usage: swap [<case> <disk> [<seed> [<steps>]]]"));
            let number = |at: usize, default: u64| -> u64 {
                args.get(at).map_or(default, |text| {
                    text.parse()
                        .unwrap_or_else(|_| fail(format!("{text:?} is not a number")))
                })
            };
            let steps = args.get(4).map(|_| number(4, 0) as usize);
            run(case, disk, number(3, 0x5eed), steps);
        }
    }
}

/// Runs `case` on `disk`; the model and the stress take `seed` and make
/// `steps` steps, or as many as they make by default.
fn run(case: &str, disk: &str, seed: u64, steps: Option<usize>) {
    if case != "hold-args" {
        // What a case that failed left on.
        for area in swaps() {
            let _ = swapoff(&area.name);
        }
    }
    match case {
        "touch" => touch(disk),
        "fork" => forked(disk),
        "advice" => advice(disk),
        "remap" => remap(disk),
        "truncate" => truncate(disk),
        "lock" => lock(disk),
        "peek" => peek(disk),
        "off" => off(disk),
        "short" => short(disk),
        "priority" => priority(disk),
        "cgroup" => cgroup(disk),
        "model" => model(disk, seed, steps.unwrap_or(1500)),
        "small" => small(disk),
        "reach" => reach(disk),
        "limited" => limited(disk),
        "full" => full(disk),
        "small_blocks" => small_blocks(disk),
        "on_loop" => on_loop(disk),
        "failing" => failing(disk),
        "claim" => claim(disk),
        "racing_off" => racing_off(disk),
        "stress" => stress(disk, seed, steps.unwrap_or_else(stress_steps)),
        // What `reach` runs in a program of its own.
        "hold-args" => hold_args(),
        "tools" => tools(disk),
        "encrypted" => encrypted(disk),
        "timings" => timings(disk),
        "crypt_timings" => crypt_timings(disk),
        "hog" => hog(disk),
        "crowd" => crowd(disk, false),
        "crowd_beside_server" => crowd(disk, true),
        "streamed" => streamed(disk),
        "beside_idle" => beside_idle(disk),
        "crowded_files" => crowded_files(disk),
        "crowded_group" => crowded_group(disk),
        "killed" => killed(disk),
        "low" => low(disk),
        "swappiness" => swappiness(disk),
        "who_asks" => who_asks(),
        "kept_free" => kept_free(disk),
        "in_memory" => in_memory(seed, steps.unwrap_or_else(|| stress_steps() / 4)),
        "in_memory_hogs" => in_memory_hogs(),
        _ => fail(format!("no case {case}")),
    }
}

// What a case writes and checks.

/// The word at `at` of `page` for `seed`. Each page of each seed has
/// words of its own, so a page that comes back from the wrong slot, or a
/// word from the wrong place, differs.
fn word(seed: u64, page: usize, at: usize) -> u64 {
    seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ ((page as u64) << 12) ^ (at as u64) ^ 1
}

/// Writes the words of `seed` to the pages `pages` of the memory at `base`.
fn fill_at(base: *mut u8, pages: Range<usize>, seed: u64) {
    for page in pages {
        let words = base.wrapping_add(page * PAGE).cast::<u64>();
        for at in 0..WORDS {
            // SAFETY: the caller names pages of a mapping it may write.
            unsafe { words.add(at).write_volatile(word(seed, page, at)) };
        }
    }
}

/// The first word of `pages` at `base` that does not hold what `seed`
/// writes, or that is not zero for no seed.
fn wrong_at(
    base: *const u8,
    pages: Range<usize>,
    seed: Option<u64>,
) -> Option<(usize, usize, u64)> {
    for page in pages {
        let words = base.wrapping_add(page * PAGE).cast::<u64>();
        for at in 0..WORDS {
            // SAFETY: the caller names pages of a mapping it may read.
            let got = unsafe { words.add(at).read_volatile() };
            let wanted = seed.map_or(0, |seed| word(seed, page, at));
            if got != wanted {
                return Some((page, at, got));
            }
        }
    }
    None
}

fn fill(region: &Region, pages: Range<usize>, seed: u64) {
    fill_at(region.at, pages, seed);
}

/// Fails unless `pages` of `region` hold what `seed` wrote, or zeros.
fn expect(region: &Region, pages: Range<usize>, seed: Option<u64>, what: &str) {
    if let Some((page, at, got)) = wrong_at(region.at, pages, seed) {
        let wanted = seed.map_or(0, |seed| word(seed, page, at));
        fail(format!(
            "{what}: word {at} of page {page} is {got:#x}, not {wanted:#x}"
        ));
    }
}

/// Numbers that follow from a seed: splitmix64.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    /// A range of at most `most` pages of `pages`.
    fn range(&mut self, pages: usize, most: usize) -> Range<usize> {
        let start = self.below(pages);
        let len = 1 + self.below(most.min(pages - start));
        start..start + len
    }
}

/// Pages of new private memory.
fn private(pages: usize) -> Region {
    Region::anonymous(pages, MAP_PRIVATE)
}

/// Keep a mapping of its own in smaps. Linux can merge neighboring
/// anonymous mappings unless their flags differ.
fn private_for_smaps(pages: usize) -> Region {
    let region = private(pages);
    check(
        "MADV_DONTDUMP",
        region.advise(0..pages, MADV_DONTDUMP),
        Ok(()),
    );
    region
}

fn pages_of(bytes: u64) -> usize {
    (bytes / PAGE as u64) as usize
}

// What the kernel reports.

/// The value of `name` in `/proc/meminfo`, in kB.
fn meminfo(name: &str) -> u64 {
    field("/proc/meminfo", name)
}

/// The value of `name` in a file of `name: value kB` lines.
fn field(path: &str, name: &str) -> u64 {
    let text = fs::read_to_string(path).unwrap_or_else(|err| fail(format!("{path}: {err}")));
    text.lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(':'))
        .and_then(|rest| rest.split_whitespace().next()?.parse().ok())
        .unwrap_or_else(|| fail(format!("{path} says nothing of {name}")))
}

/// The value of `name` in `/proc/vmstat`.
fn vmstat(name: &str) -> u64 {
    let text =
        fs::read_to_string("/proc/vmstat").unwrap_or_else(|err| fail(format!("vmstat: {err}")));
    text.lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
        .and_then(|value| value.parse().ok())
        .unwrap_or_else(|| fail(format!("/proc/vmstat says nothing of {name}")))
}

/// `VmSwap` of process `pid`, in kB.
fn swapped_kib(pid: sys::Pid) -> u64 {
    field(&format!("/proc/{pid}/status"), "VmSwap")
}

fn own_swapped_kib() -> u64 {
    // SAFETY: getpid has no preconditions.
    swapped_kib(unsafe { sys::getpid() })
}

/// The memory of the machine, in bytes.
fn memory() -> u64 {
    meminfo("MemTotal") * 1024
}

/// Swap slots that are free, or that only hold a copy of a page in memory,
/// in kB.
fn swap_unused() -> u64 {
    meminfo("SwapFree") + meminfo("SwapCached")
}

/// A line of `/proc/swaps`.
#[derive(Debug, PartialEq)]
struct Swaps {
    name: String,
    kind: String,
    size: u64,
    used: u64,
    priority: i64,
}

fn swaps() -> Vec<Swaps> {
    let text =
        fs::read_to_string("/proc/swaps").unwrap_or_else(|err| fail(format!("/proc/swaps: {err}")));
    let Some(lines) = text.strip_prefix(SWAPS_HEAD) else {
        fail(format!("/proc/swaps starts with no header: {text:?}"));
    };
    lines
        .lines()
        .map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let number = |at: usize| -> i64 {
                fields
                    .get(at)
                    .and_then(|field| field.parse().ok())
                    .unwrap_or_else(|| fail(format!("/proc/swaps has {line:?}")))
            };
            Swaps {
                name: fields[0].to_string(),
                kind: fields[1].to_string(),
                size: number(2) as u64,
                used: number(3) as u64,
                priority: number(4),
            }
        })
        .collect()
}

/// The pagemap entries of `pages` of `region`.
fn pagemap(region: &Region, pages: Range<usize>) -> Vec<u64> {
    pagemap_at(region.page(pages.start) as u64, pages.len())
}

fn pagemap_at(first: u64, pages: usize) -> Vec<u64> {
    let file =
        File::open("/proc/self/pagemap").unwrap_or_else(|err| fail(format!("pagemap: {err}")));
    let mut bytes = vec![0u8; pages * 8];
    file.read_exact_at(&mut bytes, first / PAGE as u64 * 8)
        .unwrap_or_else(|err| fail(format!("reading pagemap: {err}")));
    bytes
        .chunks(8)
        .map(|entry| u64::from_ne_bytes(entry.try_into().unwrap()))
        .collect()
}

/// How many of `pages` of `region` are on swap.
fn count_swapped(region: &Region, pages: Range<usize>) -> usize {
    pagemap(region, pages)
        .iter()
        .filter(|&&entry| entry & SWAPPED != 0)
        .count()
}

/// The area and the slot of a swapped pagemap entry.
fn slot_of(entry: u64) -> (u64, u64) {
    let swap = entry & ((1 << 55) - 1);
    (swap & 0x1f, swap >> 5)
}

/// A private copy of a file's page goes with the end of the file, also from
/// swap. The one of a page that was punched out stays.
fn truncate(disk: &str) {
    const PAGES: usize = 1024;
    let area = Area::on(disk, 0);
    let file = memory::file(PAGES);
    let copies = Region::map(PAGES, PROT_RW, MAP_PRIVATE, file.as_raw_fd()).expect("a mapping");
    fill(&copies, 0..PAGES, 3);
    page_out(&copies, 0..PAGES);
    let half = PAGES / 2;
    let set_len = |pages: usize| file.set_len((pages * PAGE) as u64).expect("ftruncate");
    set_len(half);
    check(
        "copies past the end",
        count_swapped(&copies, half..PAGES),
        0,
    );
    let read = fault(|| {
        copies.get(half);
    });
    check(
        "a read past the end",
        read.map(|(signal, _)| signal),
        Some(SIGBUS),
    );
    set_len(PAGES);
    expect(&copies, half..PAGES, None, "the file's pages, new again");
    const KEEP_SIZE_AND_PUNCH: u64 = 3;
    let args = [
        file.as_raw_fd() as u64,
        KEEP_SIZE_AND_PUNCH,
        0,
        (half * PAGE) as u64,
    ];
    check("a hole", call(Sys::fallocate, args), Ok(0));
    expect(&copies, 0..half, Some(3), "copies of pages punched out");
    drop(copies);
    area.off();
}

/// Pushes `pages` of `region` out with `MADV_PAGEOUT` and fails unless
/// most of them went.
fn page_out(region: &Region, pages: Range<usize>) {
    region
        .advise(pages.clone(), MADV_PAGEOUT)
        .unwrap_or_else(|errno| fail(format!("MADV_PAGEOUT failed with {errno}")));
    let out = count_swapped(region, pages.clone());
    if out * 10 < pages.len() * 9 {
        fail(format!(
            "MADV_PAGEOUT left {} of {} pages",
            pages.len() - out,
            pages.len()
        ));
    }
}

// Swap areas.

fn swapon(path: &str, flags: u32) -> Result<(), i32> {
    let path = text(path);
    call(Sys::swapon, [at(&path), u64::from(flags)]).map(|_| ())
}

fn swapoff(path: &str) -> Result<(), i32> {
    let path = text(path);
    call(Sys::swapoff, [at(&path)]).map(|_| ())
}

/// Writes a version 1 swap header for `pages` pages, with the bad pages
/// `bad`, at the start of `path`.
fn mkswap(path: &str, pages: u64, bad: &[u32]) {
    let mut file = OpenOptions::new()
        .write(true)
        .open(path)
        .unwrap_or_else(|err| fail(format!("opening {path}: {err}")));
    let mut header = vec![0u8; PAGE];
    let mut put = |at: usize, value: u32| header[at..at + 4].copy_from_slice(&value.to_ne_bytes());
    put(1024, 1);
    put(1028, (pages - 1) as u32);
    put(1032, bad.len() as u32);
    for (index, &page) in bad.iter().enumerate() {
        put(1536 + 4 * index, page);
    }
    header[1036..1052].copy_from_slice(b"\x5e\x9a\x0b\x11swap\x00\x01\x02\x03\x04\x05\x06\x07");
    header[1052..1061].copy_from_slice(b"swaptests");
    header[PAGE - 10..].copy_from_slice(b"SWAPSPACE2");
    file.write_all_at(&header, 0)
        .and_then(|()| file.flush())
        .and_then(|()| file.sync_all())
        .unwrap_or_else(|err| fail(format!("writing the header of {path}: {err}")));
}

/// The size of the disk or file at `path`, in pages.
fn pages_in(path: &str) -> u64 {
    let mut file = File::open(path).unwrap_or_else(|err| fail(format!("opening {path}: {err}")));
    let bytes = file
        .seek(SeekFrom::End(0))
        .unwrap_or_else(|err| fail(format!("the size of {path}: {err}")));
    bytes / PAGE as u64
}

/// A swap area the case turned on, which it turns off when dropped.
struct Area {
    path: String,
}

impl Area {
    /// Makes the whole of `path` a swap area and turns it on with `flags`,
    /// after turning off what a case that failed left on.
    fn on(path: &str, flags: u32) -> Area {
        Area::with(path, pages_in(path), flags)
    }

    /// One for a case that needs swap to be full: the whole of `path`, or as
    /// much as the machine has memory where emulated CPUs would take most of
    /// a minute to fill all of it.
    fn to_fill(path: &str) -> Area {
        let pages = match cases::emulated() {
            true => pages_of(memory()) as u64,
            false => u64::MAX,
        };
        Area::with(path, pages.min(pages_in(path)), 0)
    }

    fn with(path: &str, pages: u64, flags: u32) -> Area {
        let _ = swapoff(path);
        mkswap(path, pages, &[]);
        swapon(path, flags)
            .unwrap_or_else(|errno| fail(format!("swapon {path} failed with {errno}")));
        Area { path: path.into() }
    }

    /// Turns the area off, which must succeed.
    fn off(self) {
        let path = self.path.clone();
        std::mem::forget(self);
        swapoff(&path).unwrap_or_else(|errno| fail(format!("swapoff {path} failed with {errno}")));
    }
}

impl Drop for Area {
    fn drop(&mut self) {
        let _ = swapoff(&self.path);
    }
}

/// Runs `child` in a process of its own and fails unless it exits with 0.
fn in_child(what: &str, child: impl FnOnce() -> c_int) {
    let pid = sys::spawn(child);
    let status = sys::wait(pid);
    if sys::exit_code(status) != Some(0) {
        fail(format!("{what}: the child ended with status {status:#x}"));
    }
}

/// Fails unless the slots that a child held were freed when it ended:
/// `before` is what `swap_unused` said before it started. Others may have
/// gone to swap meanwhile, for a few MiB.
fn freed(what: &str, before: u64) {
    let after = swap_unused();
    if after + 8 * 1024 < before {
        fail(format!(
            "{what}: {before} kB of swap were unused before and {after} kB after"
        ));
    }
}

/// The programs beside the hog, how often each answers, and how many answers
/// of each are kept.
const SERVICES: usize = 20;
const EACH: Duration = Duration::from_millis(100);
const ANSWERS: usize = 1500;

/// What the processes of [`hog`] say of themselves.
#[repr(C)]
struct Told {
    /// How many MiB the hog has.
    held: AtomicU64,
    is_over: AtomicU32,
    ready: AtomicU32,
    /// The longest answer of a service, and the latest that the locked
    /// sleeper was, as [`noted`] keeps them.
    longest: AtomicU64,
    late: AtomicU64,
    /// How often the reader had to wait for a page of its file.
    read_again: AtomicU64,
    /// How many answers each service gave, and how many µs each took from
    /// when it was due.
    answers: [AtomicU32; SERVICES],
    took: [[AtomicU32; ANSWERS]; SERVICES],
}

/// The time all CPUs spent in the kernel, and at all.
fn cpu_times() -> [f64; 2] {
    let text = fs::read_to_string("/proc/stat").unwrap_or_default();
    let line = text.lines().next().unwrap_or_default();
    let times: Vec<f64> = line
        .split_whitespace()
        .filter_map(|it| it.parse().ok())
        .collect();
    [times[2], times.iter().take(8).sum()]
}

/// Whether the child `pid` has ended, which leaves its status to be asked for.
fn has_ended(pid: sys::Pid) -> bool {
    const P_PID: u64 = 1;
    const WNOWAIT: u64 = 0x0100_0000;
    /// Where `siginfo_t` has the process.
    const PROCESS: usize = 4;
    let mut info = [0 as c_int; 32];
    let options = WEXITED | WNOWAIT | sys::WNOHANG as u64;
    let args = [P_PID, pid as u64, info.as_mut_ptr() as u64, options, 0];
    must(call(Sys::waitid, args), "waitid");
    info[PROCESS] == pid
}

/// Keeps the longest time in `most`, in µs, above when that was, in ms after
/// `epoch`.
fn note(most: &AtomicU64, took: u32, epoch: Instant) {
    let now = epoch.elapsed().as_millis() as u64;
    most.fetch_max(u64::from(took) << 32 | now, Ordering::SeqCst);
}

/// What [`note`] kept: how many ms it was, and when, in seconds after what is
/// `before` after the epoch.
fn noted(most: &AtomicU64, before: Duration) -> [f64; 2] {
    let most = most.load(Ordering::SeqCst);
    let when = (most & u64::from(u32::MAX)) as f64 / 1000.0;
    [(most >> 32) as f64 / 1000.0, when - before.as_secs_f64()]
}

/// Answers ten times a second as the service `me`, each time with `part`
/// pages of memory and as many of `file`, while five times as many lie idle.
fn serve(told: &Told, me: usize, file: &File, part: usize, epoch: Instant) {
    let bytes = part * PAGE;
    let of_file = (me * bytes) as u64;
    let args = [0, bytes as u64, 1, 1, file.as_raw_fd() as u64, of_file];
    let mapped = call(Sys::mmap, args).unwrap_or_else(|errno| fail(format!("mmap: {errno}")));
    let (used, idle) = (private(part), private(5 * part));
    fill(&idle, 0..idle.pages, 8);
    fill(&used, 0..part, 7);
    told.ready.fetch_add(1, Ordering::SeqCst);
    let mut due = Instant::now() + EACH * me as u32 / SERVICES as u32;
    for round in 0..ANSWERS {
        std::thread::sleep(due.saturating_duration_since(Instant::now()));
        if told.is_over.load(Ordering::SeqCst) != 0 {
            break;
        }
        for page in 0..part {
            used.set(page, round as u8);
            // SAFETY: the file is mapped there, and nobody shortens it.
            unsafe { ((mapped as usize + page * PAGE) as *const u8).read_volatile() };
        }
        let took = due.elapsed().as_micros() as u32;
        note(&told.longest, took, epoch);
        told.took[me][round].store(took, Ordering::SeqCst);
        told.answers[me].store(round as u32 + 1, Ordering::SeqCst);
        due = (due + EACH).max(Instant::now());
    }
}

/// Sleeps with its memory locked, has the kernel allocate some, and tells
/// how much longer than the sleep the two took at most.
fn sleep_locked(told: &Told, epoch: Instant) {
    while told.is_over.load(Ordering::SeqCst) == 0 {
        let before = Instant::now();
        std::thread::sleep(EACH);
        let mut text = [0; 4096];
        let read = File::open("/proc/self/stat").and_then(|mut stat| stat.read(&mut text));
        read.unwrap_or_else(|err| fail(format!("/proc/self/stat: {err}")));
        let late = before.elapsed().saturating_sub(EACH).as_micros() as u32;
        note(&told.late, late, epoch);
    }
}

/// Maps `file`, reads a word of each of its `pages` ten times a second, as a
/// program uses its code, and tells how often it had to wait for one that had
/// gone. Its own memory is locked, so that nothing else makes it wait.
fn read_mapped(told: &Told, file: &File, pages: usize) {
    let args = [0, (pages * PAGE) as u64, 1, 1, file.as_raw_fd() as u64, 0];
    let mapped = call(Sys::mmap, args).unwrap_or_else(|errno| fail(format!("mmap: {errno}")));
    let look = || {
        for page in 0..pages {
            // SAFETY: the file is mapped there, and nobody shortens it.
            unsafe { ((mapped as usize + page * PAGE) as *const u8).read_volatile() };
        }
    };
    look();
    let before = waits();
    told.ready.fetch_add(1, Ordering::SeqCst);
    while told.is_over.load(Ordering::SeqCst) == 0 {
        std::thread::sleep(EACH);
        look();
    }
    told.read_again.store(waits() - before, Ordering::SeqCst);
}

/// The major faults of the caller.
fn waits() -> u64 {
    let text = fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let rest = text.rsplit_once(") ").map_or("", |(_, rest)| rest);
    let field = rest.split(' ').nth(9).and_then(|field| field.parse().ok());
    field.unwrap_or_else(|| fail(format!("the major faults in {text:?}")))
}

/// Takes memory for as long as it lives.
fn take_all(told: &Told) -> ! {
    let step = pages_of(memory()) / 24;
    loop {
        let more = private(step);
        for part in 0..step.div_ceil(256) {
            let first = part * 256;
            fill(&more, first..(first + 256).min(step), 9);
            told.held.fetch_add(1, Ordering::SeqCst);
        }
        std::mem::forget(more);
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A program takes all memory and swap, on a disk that is slower than it,
/// while small ones answer ten times a second. It must end soon after the
/// swap is full, and nobody else may, or wait long.
fn hog(disk: &str) {
    const LOOK: Duration = Duration::from_millis(500);
    const LONGEST: Duration = Duration::from_secs(40);
    let area = Area::on(disk, 0);
    must_lock();
    let shared = Region::anonymous(size_of::<Told>().div_ceil(PAGE), memory::MAP_SHARED);
    // SAFETY: the pages are there until the case ends, and only used as this.
    let told = unsafe { &*shared.at.cast::<Told>() };
    let part = pages_of(memory()) / 512;
    const FILE: &str = "/hog-file";
    fs::write(FILE, vec![5; part * PAGE * SERVICES])
        .unwrap_or_else(|err| fail(format!("{FILE}: {err}")));
    let file = File::open(FILE).unwrap_or_else(|err| fail(format!("{FILE}: {err}")));
    let services = [(); SERVICES];
    let (epoch, mut me) = (Instant::now(), 0);
    let services = services.map(|()| {
        let service = sys::spawn(|| {
            end_with_parent();
            unlock();
            serve(told, me, &file, part, epoch);
            0
        });
        me += 1;
        service
    });
    const CODE: &str = "/hog-code";
    let read = 8 * part;
    fs::write(CODE, vec![6; read * PAGE]).unwrap_or_else(|err| fail(format!("{CODE}: {err}")));
    let code = File::open(CODE).unwrap_or_else(|err| fail(format!("{CODE}: {err}")));
    let reader = sys::spawn(|| {
        end_with_parent();
        lock_all(MCL_CURRENT);
        read_mapped(told, &code, read);
        0
    });
    until("the services are ready", || {
        told.ready.load(Ordering::SeqCst) == SERVICES as u32 + 1
    });
    let answers = || {
        told.answers
            .each_ref()
            .map(|it| it.load(Ordering::SeqCst) as usize)
    };
    let mut log = KernelLog::from_now();
    let sleeper = sys::spawn(|| {
        end_with_parent();
        must_lock();
        sleep_locked(told, epoch);
        0
    });
    std::thread::sleep(Duration::from_secs(1));

    let quiet = answers();
    for most in [&told.longest, &told.late] {
        most.store(0, Ordering::SeqCst);
    }
    let (cpu_before, start, began) = (cpu_times(), Instant::now(), epoch.elapsed());
    let before = [vmstat("pswpin"), vmstat("pswpout")];
    let taker = sys::spawn(|| {
        end_with_parent();
        unlock();
        take_all(told)
    });
    let moved = || [vmstat("pswpin") - before[0], vmstat("pswpout") - before[1]];
    let mut available = Vec::new();
    let mut looked = start;
    let mut has_gone = false;
    while start.elapsed() < LONGEST && !has_gone {
        std::thread::sleep(Duration::from_millis(5));
        has_gone = has_ended(taker);
        if has_gone || looked.elapsed() >= LOOK {
            looked = Instant::now();
            available.push(meminfo("MemAvailable") / 1024);
            eprintln!(
                "{:.2} s: {} MiB taken, {:?} pages in and out, {} kB free, {} kB of files, {} kB of swap free",
                start.elapsed().as_secs_f64(),
                told.held.load(Ordering::SeqCst),
                moved(),
                meminfo("MemFree"),
                meminfo("Cached"),
                meminfo("SwapFree"),
            );
        }
    }
    let ended = start.elapsed().as_secs_f64();
    let (cpu, [pages_in, pages_out]) = (cpu_times(), moved());
    if !has_gone {
        // SAFETY: a signal to a child that nobody has reaped.
        unsafe { sys::kill(taker, SIGKILL) };
        sys::wait(taker);
    }
    // The services get back to work.
    std::thread::sleep(Duration::from_secs(1));
    told.is_over.store(1, Ordering::SeqCst);
    let killed = services
        .map(sys::wait)
        .iter()
        .filter(|&&it| it != 0)
        .count();
    let others = [sleeper, reader].map(sys::wait);
    let read_again = told.read_again.load(Ordering::SeqCst);

    let mut took: Vec<f64> = Vec::new();
    for ((of_me, answers), quiet) in told.took.iter().zip(answers()).zip(quiet) {
        let of_me = of_me[quiet.min(answers)..answers].iter();
        took.extend(of_me.map(|it| f64::from(it.load(Ordering::SeqCst)) / 1000.0));
    }
    took.sort_by(f64::total_cmp);
    available.sort_unstable();
    let over = took.iter().filter(|&&took| took > 1000.0).count();
    let [longest, longest_at] = noted(&told.longest, began);
    let [late, late_at] = noted(&told.late, began);
    let system = 100.0 * (cpu[0] - cpu_before[0]) / (cpu[1] - cpu_before[1]);
    let mut bench = report();
    for (name, value, unit) in [
        ("ended", ended, "s"),
        ("answers", took.len() as f64, "answers"),
        ("answer_median", took[took.len() / 2], "ms"),
        ("answer_longest", longest, "ms"),
        ("answer_longest_at", longest_at, "s"),
        ("answers_over_1s", over as f64, "answers"),
        ("locked_late", late, "ms"),
        ("locked_late_at", late_at, "s"),
        ("read_again", read_again as f64 / read as f64, "times"),
        ("pages_in", pages_in as f64, "pages"),
        ("pages_out", pages_out as f64, "pages"),
        ("system", system, "%"),
        (
            "available_median",
            available[available.len() / 2] as f64,
            "MiB",
        ),
    ] {
        bench(&format!("swap_hog_{name}"), value, unit);
    }
    let _ = fs::remove_file(FILE);
    let _ = fs::remove_file(CODE);
    check("whether the hog ended by itself", has_gone, true);
    check("the services that ended with it", killed, 0);
    check("the locked sleeper and the reader", others, [0; 2]);
    if pages_in > pages_out / 10 {
        fail(format!(
            "{pages_in} pages came back from swap of the {pages_out} that went there"
        ));
    }
    if read_again > read as u64 / 4 {
        fail(format!(
            "the reader waited {read_again} times for one of its {read} pages"
        ));
    }
    let own = log.killed("Out of memory", taker, "swap");
    if own < 1024 {
        fail(format!("the hog had {own} kB in memory"));
    }
    area.off();
}

/// The processes of [`crowd`], the files they run, how many of those each
/// does, and how many answers of each are kept.
const CROWD: usize = 200;
const CROWD_FILES: usize = 400;
const FILES_OF_ONE: usize = 40;
const CROWD_ANSWERS: usize = 600;

/// What the processes of [`crowd`] say of themselves.
#[repr(C)]
struct CrowdTold {
    held: AtomicU64,
    is_over: AtomicU32,
    ready: AtomicU32,
    /// As in [`Told`].
    answers: [AtomicU32; CROWD],
    took: [[AtomicU32; CROWD_ANSWERS]; CROWD],
}

/// Maps `len` bytes, as a program does, and returns where.
fn mapped(len: usize, protection: u64, flags: u64, file: Option<&File>) -> usize {
    let file = file.map_or(u64::MAX, |file| file.as_raw_fd() as u64);
    let args = [0, len as u64, protection, flags, file, 0];
    call(Sys::mmap, args).unwrap_or_else(|errno| fail(format!("mmap: {errno}"))) as usize
}

/// Answers twice a second as the process `me` of the crowd. Its memory is
/// like that of a program with a large heap and little in it: `tables`
/// mappings of four pages, each under a page table of its own, two pages of
/// each in use at some time, and an eighth of the mappings in each answer. It
/// runs [`FILES_OF_ONE`] files of `pages` pages, each of which others run as
/// well, and uses some pages of each for an answer.
fn stand_by(told: &CrowdTold, me: usize, files: &[File], pages: usize, tables: usize) {
    const TABLE: usize = 512 * PAGE;
    const PERIOD: Duration = Duration::from_millis(500);
    const OF_FILE: usize = 8;
    // Nobody may use the addresses in between.
    let (none, reserve) = (0, 0x4022);
    let heap = mapped((tables + 1) * TABLE, none, reserve, None).next_multiple_of(TABLE);
    let place = |table: usize| heap + table * TABLE + (table * 37 % 500) * PAGE;
    for table in 0..tables {
        let args = [place(table) as u64, 4 * PAGE as u64, 3, 0, 0, 0];
        call(Sys::mprotect, args).unwrap_or_else(|errno| fail(format!("mprotect: {errno}")));
    }
    let use_table = |table: usize, value: u8| {
        for page in [0, 2] {
            // SAFETY: the page is this mapping's, which only this uses.
            unsafe { ((place(table) + page * PAGE) as *mut u8).write_volatile(value) };
        }
    };
    (0..tables).for_each(|table| use_table(table, 1));
    let (run, private) = (5, 2);
    let files: [usize; FILES_OF_ONE] = std::array::from_fn(|at| {
        let file = &files[(me * 7 + at * 11) % files.len()];
        mapped(pages * PAGE, run, private, Some(file))
    });
    let own = me * OF_FILE % (pages - OF_FILE);
    let use_files = || {
        for page in files
            .iter()
            .flat_map(|file| (own..own + OF_FILE).map(move |at| file + at * PAGE))
        {
            // SAFETY: the file is mapped there, and nobody shortens it.
            unsafe { (page as *const u8).read_volatile() };
        }
    };
    use_files();
    told.ready.fetch_add(1, Ordering::SeqCst);
    let mut due = Instant::now() + PERIOD * me as u32 / CROWD as u32;
    for round in 0..CROWD_ANSWERS {
        std::thread::sleep(due.saturating_duration_since(Instant::now()));
        if told.is_over.load(Ordering::SeqCst) != 0 {
            break;
        }
        (0..tables / 8).for_each(|table| use_table(table, round as u8));
        use_files();
        let took = due.elapsed().as_micros() as u32;
        told.took[me][round].store(took, Ordering::SeqCst);
        told.answers[me].store(round as u32 + 1, Ordering::SeqCst);
        due = (due + PERIOD).max(Instant::now());
    }
}

/// Writes `pages` pages of a file over and over, at a pace of a turn in two
/// seconds.
fn keep_writing(told: &CrowdTold, file: &File, pages: usize) {
    let data = vec![7; pages * PAGE / 16];
    for part in (0..16).cycle() {
        if told.is_over.load(Ordering::SeqCst) != 0 {
            break;
        }
        file.write_all_at(&data, (part * data.len()) as u64)
            .unwrap_or_else(|err| fail(format!("writing beside the hog: {err}")));
        std::thread::sleep(Duration::from_millis(125));
    }
}

/// A program takes all memory and swap as fast as it can on a machine with
/// [`CROWD`] others, whose many page tables have little in them. The kernel
/// must end it, soon and without most of the CPUs' time. With `has_server`,
/// pages are on their way to a server that never takes them, which must not put
/// that off for long.
fn crowd(disk: &str, has_server: bool) {
    const LOOK: Duration = Duration::from_millis(500);
    const LONGEST: Duration = Duration::from_secs(50);
    let area = Area::on(disk, 0);
    must_lock();
    let shared = Region::anonymous(size_of::<CrowdTold>().div_ceil(PAGE), memory::MAP_SHARED);
    // SAFETY: the pages are there until the case ends, and only used as this.
    let told = unsafe { &*shared.at.cast::<CrowdTold>() };
    let all = pages_of(memory());
    // A sixteenth of the memory is page tables, and a quarter the files.
    let (tables, pages) = (all / 16 / CROWD, all / 4 / CROWD_FILES);
    const DIR: &str = "/crowd";
    const WRITTEN: &str = "/crowd-written";
    fs::create_dir_all(DIR).unwrap_or_else(|err| fail(format!("{DIR}: {err}")));
    let files: Vec<File> = (0..CROWD_FILES)
        .map(|file| {
            let path = format!("{DIR}/{file}");
            let file = fs::write(&path, vec![5; pages * PAGE]).and_then(|()| File::open(&path));
            file.unwrap_or_else(|err| fail(format!("{path}: {err}")))
        })
        .collect();
    call(Sys::sync, [0; 6]).unwrap_or_else(|errno| fail(format!("sync: {errno}")));
    let mut me = 0;
    let crowd = [(); CROWD].map(|()| {
        let one = sys::spawn(|| {
            end_with_parent();
            unlock();
            stand_by(told, me, &files, pages, tables);
            0
        });
        me += 1;
        one
    });
    let written = File::create(WRITTEN).unwrap_or_else(|err| fail(format!("{WRITTEN}: {err}")));
    let writer = sys::spawn(|| {
        end_with_parent();
        unlock();
        keep_writing(told, &written, all / 64);
        0
    });
    until("the crowd is ready", || {
        told.ready.load(Ordering::SeqCst) == CROWD as u32
    });
    let answers = || {
        let given = told.answers.each_ref();
        given.map(|it| it.load(Ordering::SeqCst) as usize)
    };
    let server = has_server.then(SilentServer::start);
    let mut log = KernelLog::from_now();
    std::thread::sleep(Duration::from_secs(1));

    let quiet = answers();
    let (cpu_before, start) = (cpu_times(), Instant::now());
    let before = [vmstat("pswpin"), vmstat("pswpout")];
    let taker = sys::spawn(|| {
        end_with_parent();
        unlock();
        loop {
            let more = private(256);
            fill(&more, 0..256, 9);
            std::mem::forget(more);
            told.held.fetch_add(1, Ordering::SeqCst);
        }
    });
    let moved = || [vmstat("pswpin") - before[0], vmstat("pswpout") - before[1]];
    let mut looked = start;
    let mut has_gone = false;
    let mut full = None;
    while start.elapsed() < LONGEST && !has_gone {
        std::thread::sleep(Duration::from_millis(10));
        has_gone = has_ended(taker);
        if full.is_none() && meminfo("SwapFree") < 1024 {
            full = Some(start.elapsed().as_secs_f64());
        }
        if has_gone || looked.elapsed() >= LOOK {
            looked = Instant::now();
            eprintln!(
                "{:.2} s: {} MiB taken, {:?} pages in and out, {} kB free, {} kB of files, {} kB of swap free",
                start.elapsed().as_secs_f64(),
                told.held.load(Ordering::SeqCst),
                moved(),
                meminfo("MemFree"),
                meminfo("Cached"),
                meminfo("SwapFree"),
            );
        }
    }
    let ended = start.elapsed().as_secs_f64();
    let (cpu, [pages_in, pages_out]) = (cpu_times(), moved());
    if !has_gone {
        // SAFETY: a signal to a child that nobody has reaped.
        unsafe { sys::kill(taker, SIGKILL) };
        sys::wait(taker);
    }
    told.is_over.store(1, Ordering::SeqCst);
    let killed = crowd.map(sys::wait).iter().filter(|&&it| it != 0).count();
    let writer = sys::wait(writer);

    let mut took: Vec<f64> = Vec::new();
    for ((of_me, answers), quiet) in told.took.iter().zip(answers()).zip(quiet) {
        let of_me = of_me[quiet.min(answers)..answers].iter();
        took.extend(of_me.map(|it| f64::from(it.load(Ordering::SeqCst)) / 1000.0));
    }
    took.sort_by(f64::total_cmp);
    let system = 100.0 * (cpu[0] - cpu_before[0]) / (cpu[1] - cpu_before[1]);
    let of = if has_server {
        "crowd_beside_server"
    } else {
        "crowd"
    };
    let mut bench = report();
    for (name, value, unit) in [
        ("ended", ended, "s"),
        ("ended_after_full", ended - full.unwrap_or(ended), "s"),
        ("answer_median", took[took.len() / 2], "ms"),
        ("answer_longest", took[took.len() - 1], "ms"),
        ("pages_in", pages_in as f64, "pages"),
        ("pages_out", pages_out as f64, "pages"),
        ("pages_out_a_second", pages_out as f64 / ended, "pages"),
        ("system", system, "%"),
    ] {
        bench(&format!("swap_{of}_{name}"), value, unit);
    }
    let server_lives = server.is_none_or(SilentServer::end);
    let _ = fs::remove_dir_all(DIR);
    let _ = fs::remove_file(WRITTEN);
    check("whether the hog ended by itself", has_gone, true);
    check("the crowd that ended with it", killed, 0);
    check("the writer", writer, 0);
    check("whether the server lives", server_lives, true);
    log.killed("Out of memory", taker, "swap");
    area.off();
}

/// A filesystem whose server never answers a write, with changed pages on
/// their way to it.
struct SilentServer {
    server: sys::Pid,
    /// Wrote the pages, and waits for the answer.
    sender: sys::Pid,
}

impl SilentServer {
    const HERE: &str = "/crowd-served";

    fn start() -> SilentServer {
        const PAGES: usize = 1024;
        let asked = shared::<1>();
        let hook: Hook = Box::new(move |call, _| {
            if call.is(Opcode::Write) {
                asked[0].store(1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_secs(3600));
            }
            None
        });
        let setup = Setup {
            flags: Setup::default().flags | flags::WRITEBACK_CACHE,
            ..Setup::default()
        };
        let fill = |tree: &mut Tree| {
            // It may end for want of memory like any other.
            unlock();
            tree.put("file", S_IFREG | 0o644, b"");
        };
        let server = served::spawn(Self::HERE, setup, fill, hook);
        let sender = sys::spawn(|| {
            end_with_parent();
            unlock();
            // Nobody else has the file open: on Linux a process that ends
            // waits for the server before it closes it.
            let path = format!("{}/file", Self::HERE);
            let file = OpenOptions::new().write(true).open(&path);
            let file = file.unwrap_or_else(|err| fail(format!("{path}: {err}")));
            // Who has written that much waits, too, until the server has some.
            let written = file.write_all_at(&vec![1; PAGES * PAGE], 0);
            let _ = written.and_then(|()| file.sync_all());
            0
        });
        until("a page on its way", || asked[0].load(Ordering::SeqCst) == 1);
        SilentServer { server, sender }
    }

    /// Whether the server was still there.
    fn end(self) -> bool {
        let lives = alive(self.server);
        put_down(self.server);
        sys::wait(self.sender);
        must(umount(Self::HERE, 0), "the end of the mount");
        let _ = fs::remove_dir(Self::HERE);
        lives
    }
}

/// The same in a control group that is at its limit and has used up its part of
/// swap, on a machine with memory left: its files take half of the limit.
fn crowded_group(disk: &str) {
    const MEMBERS: usize = 30;
    const FILES: usize = 50;
    const LIMIT: usize = 32 * MIB;
    const SWAP: usize = LIMIT / 8;
    const DIR: &str = "/crowded-group";
    // The members read their files anew all the time, which takes emulated CPUs
    // many times as long.
    let longest = Duration::from_secs(if cases::emulated() { 120 } else { 40 });
    let area = Area::on(disk, 0);
    must_lock();
    let shared = Region::anonymous(size_of::<CrowdTold>().div_ceil(PAGE), memory::MAP_SHARED);
    // SAFETY: the pages are there until the case ends, and only used as this.
    let told = unsafe { &*shared.at.cast::<CrowdTold>() };
    let group = Group::new("crowded", "+memory");
    group.set("memory.max", LIMIT);
    group.set("memory.swap.max", SWAP);
    let pages = LIMIT / 2 / PAGE / FILES;
    fs::create_dir_all(DIR).unwrap_or_else(|err| fail(format!("{DIR}: {err}")));
    let files: Vec<File> = (0..FILES)
        .map(|file| {
            let path = format!("{DIR}/{file}");
            let file = fs::write(&path, vec![5; pages * PAGE]).and_then(|()| File::open(&path));
            file.unwrap_or_else(|err| fail(format!("{path}: {err}")))
        })
        .collect();
    call(Sys::sync, [0; 6]).unwrap_or_else(|errno| fail(format!("sync: {errno}")));
    // Whoever reads a page first has it counted for its group.
    for file in &files {
        let _ = call(Sys::fadvise64, [file.as_raw_fd() as u64, 0, 0, DONTNEED]);
    }
    let mut me = 0;
    let members = [(); MEMBERS].map(|()| {
        let one = spawn_in(&group, || {
            end_with_parent();
            unlock();
            stand_by(told, me, &files, pages, 8);
            0
        });
        me += 1;
        one
    });
    until("the group is ready", || {
        told.ready.load(Ordering::SeqCst) == MEMBERS as u32
    });
    let start = Instant::now();
    let taker = spawn_in(&group, || {
        end_with_parent();
        unlock();
        loop {
            let more = private(256);
            fill(&more, 0..256, 9);
            std::mem::forget(more);
            told.held.fetch_add(1, Ordering::SeqCst);
        }
    });
    let number = |name: &str| group.number(name, "");
    let (mut looked, mut has_gone, mut full) = (start, false, None);
    while start.elapsed() < longest && !has_gone {
        std::thread::sleep(Duration::from_millis(10));
        has_gone = has_ended(taker);
        if full.is_none() && number("memory.swap.current") > (SWAP - SWAP / 16) as u64 {
            full = Some(start.elapsed().as_secs_f64());
        }
        if has_gone || looked.elapsed() >= Duration::from_millis(500) {
            looked = Instant::now();
            eprintln!(
                "{:.2} s: {} MiB taken, {} kB in the group, {} kB of it in swap",
                start.elapsed().as_secs_f64(),
                told.held.load(Ordering::SeqCst),
                number("memory.current") / 1024,
                number("memory.swap.current") / 1024,
            );
        }
    }
    let ended = start.elapsed().as_secs_f64();
    if !has_gone {
        // SAFETY: a signal to a child that nobody has reaped.
        unsafe { sys::kill(taker, SIGKILL) };
        sys::wait(taker);
    }
    told.is_over.store(1, Ordering::SeqCst);
    let killed = members.map(sys::wait).iter().filter(|&&it| it != 0).count();
    let mut bench = report();
    bench("swap_crowded_group_ended", ended, "s");
    bench(
        "swap_crowded_group_ended_after_full",
        ended - full.unwrap_or(ended),
        "s",
    );
    let _ = fs::remove_dir_all(DIR);
    check("whether the hog ended by itself", has_gone, true);
    // Memory comes back a while after a process was ended for it, and Linux may
    // end one or two more until then.
    check(
        "whether most members stayed",
        (killed, killed <= MEMBERS / 10),
        (killed, true),
    );
    area.off();
}

/// A program reads through a mapped file of half the memory, over and over,
/// while another holds the rest of the memory and all but a sixteenth of the
/// swap. New pages of the file come for those that go, so nobody has to end.
fn streamed(disk: &str) {
    const FILE: &str = "/streamed";
    const LONG: Duration = Duration::from_secs(8);
    let area = Area::to_fill(disk);
    must_lock();
    let shared = Region::anonymous(1, memory::MAP_SHARED);
    // SAFETY: the page is there until the case ends, and only used as this.
    let [is_held, is_over, rounds] = unsafe { &*shared.at.cast::<[AtomicU32; 3]>() };
    let pages = pages_of(memory()) / 2;
    let mut file = File::create(FILE).unwrap_or_else(|err| fail(format!("{FILE}: {err}")));
    for page in 0..pages {
        file.write_all(&[(page % 251) as u8; PAGE])
            .unwrap_or_else(|err| fail(format!("{FILE}: {err}")));
    }
    let file = File::open(FILE).unwrap_or_else(|err| fail(format!("{FILE}: {err}")));
    call(Sys::sync, [0; 6]).unwrap_or_else(|errno| fail(format!("sync: {errno}")));

    let holder = sys::spawn(|| {
        end_with_parent();
        unlock();
        while meminfo("SwapFree") > meminfo("SwapTotal") / 16 {
            let more = private(256);
            fill(&more, 0..256, 9);
            std::mem::forget(more);
        }
        is_held.store(1, Ordering::SeqCst);
        while is_over.load(Ordering::SeqCst) == 0 {
            std::thread::sleep(Duration::from_millis(50));
        }
        0
    });
    while is_held.load(Ordering::SeqCst) == 0 && !has_ended(holder) {
        std::thread::sleep(Duration::from_millis(50));
    }
    check("the swap nearly full", is_held.load(Ordering::SeqCst), 1);

    let reader = sys::spawn(|| {
        end_with_parent();
        unlock();
        let at = mapped(pages * PAGE, 1, 1, Some(&file));
        let start = Instant::now();
        while start.elapsed() < LONG {
            for page in 0..pages {
                // SAFETY: the file is mapped there, and nobody shortens it.
                let got = unsafe { ((at + page * PAGE) as *const u8).read_volatile() };
                check(
                    "a page of the file",
                    (page, got),
                    (page, (page % 251) as u8),
                );
            }
            rounds.fetch_add(1, Ordering::SeqCst);
        }
        0
    });
    let reader = sys::wait(reader);
    eprintln!(
        "read {} times, {} kB of files, {} kB of swap free",
        rounds.load(Ordering::SeqCst),
        meminfo("Cached"),
        meminfo("SwapFree"),
    );
    check("the reader", reader, 0);
    check("whether the other one ended", has_ended(holder), false);
    is_over.store(1, Ordering::SeqCst);
    check("the other one", sys::wait(holder), 0);
    let _ = fs::remove_file(FILE);
    area.off();
}

/// Programs read more of a mapped file, over and over, than has room beside one
/// that fills swap and takes memory until files have little more than an eighth
/// of it. From then on that one stands still for eight seconds. The pages of the
/// file that go come right back, which is slow at worst, so nobody has to end.
fn crowded_files(disk: &str) {
    const FILE: &str = "/crowded-files";
    const LONG: Duration = Duration::from_secs(8);
    const READERS: usize = 4;
    let area = Area::to_fill(disk);
    must_lock();
    let shared = Region::anonymous(1, memory::MAP_SHARED);
    // SAFETY: the page is there until the case ends, and only used as this.
    let [is_held, is_over, rounds] = unsafe { &*shared.at.cast::<[AtomicU32; 3]>() };
    let left = memory() as usize / 64 * 9;
    let pages = pages_of((left / 4 * 5) as u64);
    let mut file = File::create(FILE).unwrap_or_else(|err| fail(format!("{FILE}: {err}")));
    for page in 0..pages {
        file.write_all(&[(page % 251) as u8; PAGE])
            .unwrap_or_else(|err| fail(format!("{FILE}: {err}")));
    }
    let file = File::open(FILE).unwrap_or_else(|err| fail(format!("{FILE}: {err}")));
    call(Sys::sync, [0; 6]).unwrap_or_else(|errno| fail(format!("sync: {errno}")));

    let readers = [(); READERS].map(|()| {
        sys::spawn(|| {
            end_with_parent();
            unlock();
            let at = mapped(pages * PAGE, 1, 1, Some(&file));
            while is_over.load(Ordering::SeqCst) == 0 {
                for page in 0..pages {
                    // SAFETY: the file is mapped there, and nobody shortens it.
                    let got = unsafe { ((at + page * PAGE) as *const u8).read_volatile() };
                    let wanted = (page % 251) as u8;
                    check("a page of the file", (page, got), (page, wanted));
                }
                rounds.fetch_add(1, Ordering::SeqCst);
            }
            0
        })
    });
    let holder = sys::spawn(|| {
        end_with_parent();
        unlock();
        while meminfo("SwapFree") > meminfo("SwapTotal") / 128
            || meminfo("Cached") as usize * 1024 > left
        {
            let more = private(32);
            fill(&more, 0..32, 9);
            std::mem::forget(more);
            if meminfo("SwapFree") <= meminfo("SwapTotal") / 128 {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
        is_held.store(1, Ordering::SeqCst);
        std::thread::sleep(LONG);
        0
    });
    while is_held.load(Ordering::SeqCst) == 0 && !has_ended(holder) {
        std::thread::sleep(Duration::from_millis(50));
    }
    let before = rounds.load(Ordering::SeqCst);
    let held = sys::wait(holder);
    eprintln!(
        "read {} times, {} kB of files, {} kB of swap free",
        rounds.load(Ordering::SeqCst) - before,
        meminfo("Cached"),
        meminfo("SwapFree"),
    );
    if !is_epitaph() && held == SIGKILL {
        cases::skip("Linux ended the one that stands still");
    }
    check("the one that stands still", held, 0);
    is_over.store(1, Ordering::SeqCst);
    for reader in readers {
        check("a reader", sys::wait(reader), 0);
    }
    let _ = fs::remove_file(FILE);
    area.off();
}

/// `memory.low` holds before the files that a program outside the group keeps
/// using: a process takes memory and all of a small swap area until that
/// program has much less of its file left, and the protected group still has
/// what it read once. Both files are holes, which need no disk.
///
/// Linux keeps this order in its classic reclaim. The multi-generational one
/// passes over a group within its `memory.low` once and then takes from it,
/// whatever others still have, so it is off meanwhile where the kernel has it.
fn low(disk: &str) {
    const FILE: &str = "/swap-low";
    const SYS: &str = "/swap-low-sys";
    const GENERATIONS: &str = "/swap-low-sys/kernel/mm/lru_gen/enabled";
    const AREA: usize = 48 * MIB;
    const OWN: usize = 16 * MIB;
    const USED: usize = 64 * MIB;
    const LEFT: usize = 40 * MIB;
    /// What every CPU may have charged ahead.
    const SPARE: usize = 4 * MIB;
    const STEP: usize = MIB / 4;
    /// How long the program rests between two looks at all of its file. Were
    /// it at it all the time, Linux would find every page in use, and so
    /// nothing to take but what `memory.low` keeps.
    const PERIOD: Duration = Duration::from_millis(500);
    let area = Area::with(disk, (AREA / PAGE) as u64, 0);
    must(fs::create_dir(SYS), SYS);
    must(mount("sysfs", SYS, "sysfs", 0), "a mount of sysfs");
    let generations = fs::read_to_string(GENERATIONS).ok();
    if generations.is_some() {
        must(fs::write(GENERATIONS, "0"), GENERATIONS);
    }
    must_lock();
    fs::write("/proc/sys/vm/drop_caches", "3")
        .unwrap_or_else(|err| fail(format!("drop_caches: {err}")));
    let [own, used] = [("kept", OWN), ("used", USED)].map(|(name, bytes)| {
        let file =
            File::create(format!("{FILE}-{name}")).and_then(|file| file.set_len(bytes as u64));
        file.unwrap_or_else(|err| fail(format!("{FILE}-{name}: {err}")));
        File::open(format!("{FILE}-{name}")).unwrap_or_else(|err| fail(format!("{FILE}: {err}")))
    });

    let kept = Group::new("kept", "+memory");
    kept.set("memory.low", OWN + SPARE);
    let mut piece = vec![1; STEP];
    let reader = spawn_in(&kept, || {
        let mut offsets = (0..OWN).step_by(STEP);
        i32::from(!offsets.all(|offset| own.read_exact_at(&mut piece, offset as u64).is_ok()))
    });
    check("reading", sys::wait(reader), 0);

    let other = Group::new("other", "+memory");
    let [rounds] = shared::<1>();
    let user = spawn_in(&other, || {
        end_with_parent();
        let at = mapped(USED, 1, 1, Some(&used));
        loop {
            for page in 0..USED / PAGE {
                // SAFETY: the file is mapped there, and nobody shortens it.
                unsafe { ((at + page * PAGE) as *const u8).read_volatile() };
            }
            rounds.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(PERIOD);
        }
    });
    until("the file in use", || rounds.load(Ordering::SeqCst) > 1);

    let has = |group: &Group| group.number("memory.current", "") as usize;
    let most = memory() as usize + AREA;
    let taker = sys::spawn(|| {
        end_with_parent();
        unlock();
        for _ in 0..most / STEP {
            if has(&other) <= LEFT {
                return 0;
            }
            let more = private(STEP / PAGE);
            fill(&more, 0..STEP / PAGE, 9);
            std::mem::forget(more);
            std::thread::sleep(Duration::from_millis(1));
        }
        1
    });
    let taken = sys::wait(taker);
    let sizes = [&kept, &other].map(has);
    // SAFETY: the process is a child that nobody waited for.
    unsafe { sys::kill(user, SIGKILL) };
    sys::wait(user);
    eprintln!("{sizes:?} bytes of the one protected and the other");
    check("the one that takes memory", taken, 0);
    check(
        "what the protected group keeps",
        sizes[0] + SPARE >= OWN,
        true,
    );
    for name in ["kept", "used"] {
        let _ = fs::remove_file(format!("{FILE}-{name}"));
    }
    if let Some(set) = generations {
        must(fs::write(GENERATIONS, set.trim()), GENERATIONS);
    }
    must(umount(SYS, 0), "the end of the mount of sysfs");
    let _ = fs::remove_dir(SYS);
    area.off();
}

/// Memory that its program does not use again stays with `vm.swappiness` 0 for as
/// long as pages of files can go, while the program reads a large file and then
/// while it takes more memory beside a file that it has mapped. With 200 much of
/// what it does not use, from before or since, goes to swap when the program
/// needs memory and goes on using that file.
fn swappiness(disk: &str) {
    const FILE: &str = "/swappiness";
    const SETTING: &str = "/proc/sys/vm/swappiness";
    let set = |value: u32| must(fs::write(SETTING, value.to_string()), SETTING);
    let area = Area::on(disk, 0);
    let all = pages_of(memory());
    let file = File::create(FILE).and_then(|file| file.set_len((2 * all * PAGE) as u64));
    must(file, FILE);
    let file = File::open(FILE).unwrap_or_else(|err| fail(format!("{FILE}: {err}")));
    let read = || {
        let mut piece = vec![0; 64 * PAGE];
        for at in (0..2 * all * PAGE).step_by(piece.len()) {
            must(file.read_at(&mut piece, at as u64), "a read");
        }
    };
    // Takes `more` pages in `steps`, before each of which it uses the file.
    let take = |more: usize, steps: usize| {
        let pages = all * 3 / 8;
        let at = mapped(pages * PAGE, 1, 1, Some(&file));
        let region = private(more);
        for step in 0..steps {
            for page in 0..pages {
                // SAFETY: the file is mapped there, and nobody shortens it.
                unsafe { ((at + page * PAGE) as *const u8).read_volatile() };
            }
            fill(&region, more * step / steps..more * (step + 1) / steps, 10);
        }
        region
    };
    must_lock();
    for (value, load) in [(0, "read"), (0, "mapped"), (200, "in use")] {
        set(value);
        must(fs::write("/proc/sys/vm/drop_caches", "3"), "drop_caches");
        in_child(load, || {
            unlock();
            let idle = private(all / 4);
            fill(&idle, 0..all / 4, 9);
            let more = match load {
                "read" => {
                    read();
                    0
                }
                "mapped" => count_swapped(&take(all / 4, 1), 0..all / 4),
                _ => count_swapped(&take(all / 2, 16), 0..all / 2),
            };
            let gone = count_swapped(&idle, 0..all / 4);
            eprintln!("{load}, {value}: {gone} and {more} of {all} pages on swap");
            let is_right = match value {
                0 => gone + more == 0,
                _ => gone + more > all / 16,
            };
            check("what went to swap", is_right, true);
            expect(&idle, 0..all / 4, Some(9), "memory that was idle");
            0
        });
    }
    set(60);
    let _ = fs::remove_file(FILE);
    area.off();
}

/// After a program took more than the memory, as much of it is free as
/// `vm.min_free_kbytes` says, and more with a large `vm.watermark_scale_factor`.
fn kept_free(disk: &str) {
    const AT_ONCE: usize = 32;
    let path = |name: &str| format!("/proc/sys/vm/{name}");
    let [least, part] = ["min_free_kbytes", "watermark_scale_factor"].map(path);
    let get = |path: &str| must(fs::read_to_string(path), path);
    let before = [&least, &part].map(|path| get(path));
    let area = Area::on(disk, 0);
    let all = pages_of(memory());
    must_lock();
    // A multiple of what a page has also as an eighth.
    let kib = (all * PAGE / 1024) as u64 / 128 * 128;
    // An eighth of the memory, and a tenth on top of a 32nd.
    for (kept, of_all, free) in [(kib / 8, 10, kib / 8), (kib / 32, 1000, kib / 10)] {
        must(fs::write(&least, kept.to_string()), &least);
        must(fs::write(&part, of_all.to_string()), &part);
        check("vm.min_free_kbytes", get(&least), format!("{kept}\n"));
        check(
            "vm.watermark_scale_factor",
            get(&part),
            format!("{of_all}\n"),
        );
        in_child("what takes the memory", || {
            unlock();
            let more = private(2 * all);
            fill(&more, 0..all, 9);
            // Linux only looks whether enough is free when somebody takes some,
            // and its kernel thread may have given up until somebody who takes
            // more has to free it.
            let mut next = (all..2 * all).step_by(AT_ONCE);
            until("enough is free", || {
                next.next()
                    .inspect(|&page| fill(&more, page..(page + AT_ONCE).min(2 * all), 9));
                meminfo("MemFree") >= free
            });
            0
        });
    }
    for (path, value) in [(&least, "-1"), (&part, "0"), (&part, "3001")] {
        check(path, fs::write(path, value).is_err(), true);
    }
    must(fs::write(&least, &before[0]), &least);
    must(fs::write(&part, &before[1]), &part);
    area.off();
}

/// With `vm.oom_kill_allocating_task` a machine without swap that is out of memory
/// ends who asks for more, and not a larger program that rests.
fn who_asks() {
    const SETTING: &str = "/proc/sys/vm/oom_kill_allocating_task";
    must(fs::write(SETTING, "1"), SETTING);
    must_lock();
    let [is_held] = shared::<1>();
    let all = pages_of(memory());
    let large = sys::spawn(|| {
        end_with_parent();
        unlock();
        let held = private(all / 2);
        fill(&held, 0..all / 2, 9);
        is_held.store(1, Ordering::SeqCst);
        loop {
            std::thread::sleep(Duration::from_secs(1));
        }
    });
    until("the large one", || is_held.load(Ordering::SeqCst) == 1);
    let asks = sys::spawn(|| {
        end_with_parent();
        unlock();
        let more = private(all);
        fill(&more, 0..all, 10);
        0
    });
    let status = sys::wait(asks);
    let lives = !has_ended(large);
    // SAFETY: the process is a child that nobody waited for.
    unsafe { sys::kill(large, SIGKILL) };
    sys::wait(large);
    must(fs::write(SETTING, "0"), SETTING);
    check("the one that asks", sys::term_signal(status), Some(SIGKILL));
    check("the larger one lives", lives, true);
}

/// A program writes a file of twice the memory that is left and reads it, while
/// swap is full of memory that another took and does not use. Halfway that one
/// takes an eighth of what is left as well. All of it is slow at worst, so nobody
/// has to end.
fn beside_idle(disk: &str) {
    const FILE: &str = "/beside-idle";
    const LONG: Duration = Duration::from_secs(8);
    const AT_ONCE: usize = 64;
    let hold = |pages: usize| {
        let more = private(pages);
        fill(&more, 0..pages, 9);
        std::mem::forget(more);
    };
    let area = Area::to_fill(disk);
    must_lock();
    let shared = Region::anonymous(1, memory::MAP_SHARED);
    // SAFETY: the page is there until the case ends, and only used as this.
    let [is_held, is_over, rounds] = unsafe { &*shared.at.cast::<[AtomicU32; 3]>() };
    let idle = sys::spawn(|| {
        end_with_parent();
        unlock();
        while meminfo("SwapFree") > meminfo("SwapTotal") / 128 {
            hold(64);
        }
        is_held.store(1, Ordering::SeqCst);
        let (start, mut has_more) = (Instant::now(), false);
        while is_over.load(Ordering::SeqCst) == 0 {
            std::thread::sleep(Duration::from_millis(50));
            if !has_more && start.elapsed() > LONG / 2 {
                // Slow enough for the files to go in time.
                for _ in 0..pages_of(meminfo("MemAvailable") * 1024) / 8 / 32 {
                    hold(32);
                    std::thread::sleep(Duration::from_millis(5));
                }
                has_more = true;
                is_held.store(2, Ordering::SeqCst);
            }
        }
        0
    });
    while is_held.load(Ordering::SeqCst) == 0 && !has_ended(idle) {
        std::thread::sleep(Duration::from_millis(50));
    }
    check("the swap full", is_held.load(Ordering::SeqCst), 1);

    let left = meminfo("MemAvailable").max(meminfo("MemTotal") / 16);
    let parts = pages_of(2 * left * 1024) / AT_ONCE;
    let copier = sys::spawn(|| {
        end_with_parent();
        unlock();
        let open = |options: &mut OpenOptions| {
            let file = options.open(FILE);
            file.unwrap_or_else(|err| fail(format!("{FILE}: {err}")))
        };
        let file = open(OpenOptions::new().read(true).write(true).create(true));
        file.set_len((parts * AT_ONCE * PAGE) as u64)
            .unwrap_or_else(|err| fail(format!("{FILE}: {err}")));
        let at = mapped(parts * AT_ONCE * PAGE, 1, 1, Some(&file));
        let mut data = vec![0; AT_ONCE * PAGE];
        let start = Instant::now();
        while start.elapsed() < LONG {
            let round = rounds.load(Ordering::SeqCst) as usize;
            let of = |part: usize| ((part + round) % 251) as u8;
            let place = |part: usize| (part * AT_ONCE * PAGE) as u64;
            for part in 0..parts {
                data.fill(of(part));
                file.write_all_at(&data, place(part))
                    .unwrap_or_else(|err| fail(format!("{FILE}: {err}")));
            }
            // Every other time through a mapping.
            let is_mapped = !round.is_multiple_of(2);
            let (pages, parts) = match is_mapped {
                true => (parts * AT_ONCE, 0),
                false => (0, parts),
            };
            for page in 0..pages {
                // SAFETY: the file is mapped there, and nobody shortens it.
                let got = unsafe { ((at + page * PAGE) as *const u8).read_volatile() };
                check("a page of it", (page, got), (page, of(page / AT_ONCE)));
            }
            for part in 0..parts {
                file.read_exact_at(&mut data, place(part))
                    .unwrap_or_else(|err| fail(format!("{FILE}: {err}")));
                let wrong = data.iter().find(|&&got| got != of(part));
                check("a part of the file", (part, wrong), (part, None));
            }
            rounds.fetch_add(1, Ordering::SeqCst);
        }
        0
    });
    let copier = sys::wait(copier);
    eprintln!(
        "wrote and read {} MiB {} times, {} kB of files, {} kB of swap free",
        parts * AT_ONCE * PAGE / MIB,
        rounds.load(Ordering::SeqCst),
        meminfo("Cached"),
        meminfo("SwapFree"),
    );
    check("the program with the file", copier, 0);
    if !is_epitaph() && has_ended(idle) {
        // It does so at times, more on some hosts than on others.
        cases::skip("Linux ended the idle one");
    }
    check("whether the idle one ended", has_ended(idle), false);
    check("whether it got more", is_held.load(Ordering::SeqCst), 2);
    is_over.store(1, Ordering::SeqCst);
    check("the idle one", sys::wait(idle), 0);
    let _ = fs::remove_file(FILE);
    area.off();
}

/// Processes are killed whose robust lists are in swap, while another takes
/// all memory and most of the swap. The kernel reads the lists on their way
/// out, for which it must find a page, and marks the futexes that they held.
fn killed(disk: &str) {
    const HOLDERS: usize = 256;
    const AT_ONCE: usize = 32;
    const OWNER_DIED: u32 = 0x4000_0000;
    /// The head of a robust list, and its one entry.
    #[repr(C)]
    struct List {
        first: u64,
        futex_offset: i64,
        pending: u64,
        next: u64,
    }
    let area = Area::on(disk, 0);
    must_lock();
    let shared = Region::anonymous(1, memory::MAP_SHARED);
    // SAFETY: the page is there until the case ends, and only used as this.
    let futexes = unsafe { &*shared.at.cast::<[AtomicU32; HOLDERS]>() };
    let mut me = 0;
    let holders = [(); HOLDERS].map(|()| {
        let holder = sys::spawn(|| {
            end_with_parent();
            unlock();
            let cpus = must(cpu::affinity(), "the CPUs");
            if !is_epitaph() {
                // A page is new to one CPU of Linux at first, and leaves it
                // for swap only when asked on that CPU.
                cpu::pin(cpu::current());
            }
            let region = private(1);
            let list = region.at.cast::<List>();
            let entry = list as u64 + std::mem::offset_of!(List, next) as u64;
            // SAFETY: the page is this process's, and nothing else is in it.
            unsafe {
                list.write(List {
                    first: entry,
                    futex_offset: futexes[me].as_ptr() as i64 - entry as i64,
                    pending: 0,
                    next: list as u64,
                });
            }
            let size = 24;
            call(Sys::set_robust_list, [list as u64, size])
                .unwrap_or_else(|errno| fail(format!("set_robust_list: {errno}")));
            page_out(&region, 0..1);
            must(cpu::set_affinity(&cpus), "the CPUs again");
            let tid = call(Sys::gettid, [0; 6]).unwrap_or_default() as u32;
            futexes[me].store(tid, Ordering::SeqCst);
            loop {
                std::thread::sleep(Duration::from_secs(60));
            }
        });
        me += 1;
        holder
    });
    while futexes.iter().any(|it| it.load(Ordering::SeqCst) == 0) {
        std::thread::sleep(Duration::from_millis(10));
    }
    // It kills some for each tenth of the swap that it takes, so that they end
    // while there is too little memory, however few CPUs there are.
    let (all, tenth) = (
        pages_of(memory()),
        pages_of(meminfo("SwapTotal") * 1024 / 10),
    );
    let taker = sys::spawn(|| {
        end_with_parent();
        unlock();
        let take = |pages| {
            let more = private(pages);
            fill(&more, 0..pages, 9);
            std::mem::forget(more);
        };
        take(all / 4 * 3);
        for some in holders.chunks(AT_ONCE) {
            for &holder in some {
                // SAFETY: a signal to a child of the parent, which has not
                // reaped it.
                unsafe { sys::kill(holder, SIGKILL) };
            }
            take(tenth);
        }
        loop {
            std::thread::sleep(Duration::from_secs(60));
        }
    });
    for holder in holders {
        check("how a holder ended", sys::wait(holder), SIGKILL);
    }
    let left = futexes.each_ref().map(|it| it.load(Ordering::SeqCst));
    check("the futexes", left, [OWNER_DIED; HOLDERS]);
    // SAFETY: as above.
    unsafe { sys::kill(taker, SIGKILL) };
    sys::wait(taker);
    area.off();
}

/// Keeps the caller's memory from going to swap, and the caller from ending
/// for memory.
fn must_lock() {
    lock_all(MCL_CURRENT | MCL_FUTURE);
}

const MCL_CURRENT: u64 = 1;
const MCL_FUTURE: u64 = 2;

fn lock_all(which: u64) {
    let _ = fs::write("/proc/self/oom_score_adj", "-1000");
    call(Sys::mlockall, [which])
        .unwrap_or_else(|errno| fail(format!("mlockall failed with {errno}")));
}

/// Undoes [`must_lock`].
fn unlock() {
    let _ = fs::write("/proc/self/oom_score_adj", "0");
    call(Sys::munlockall, [])
        .unwrap_or_else(|errno| fail(format!("munlockall failed with {errno}")));
}

// The cases without a swap area.

fn without_swap() {
    check(
        "/proc/swaps",
        fs::read_to_string("/proc/swaps").ok(),
        Some(SWAPS_HEAD.into()),
    );
    if !swaps().is_empty() || meminfo("SwapTotal") != 0 {
        // A machine with swap of its own: what follows expects none.
        cases::skip("a swap area is on");
    }
    check("SwapFree", meminfo("SwapFree"), 0);
    meminfo("SwapCached");
    vmstat("pswpin");
    vmstat("pswpout");
    check(
        "page-cluster",
        fs::read_to_string("/proc/sys/vm/page-cluster").ok(),
        Some("3\n".into()),
    );

    let file = "/tmp/swap-without";
    fs::write(file, vec![0u8; 64 * PAGE]).unwrap_or_else(|err| fail(format!("{file}: {err}")));
    check(
        "swapon with unknown flags",
        swapon(file, 1 << 30),
        Err(EINVAL),
    );
    check(
        "swapon of nothing",
        swapon("/tmp/nothing-here", 0),
        Err(ENOENT),
    );
    check("swapon of a directory", swapon("/tmp", 0), Err(EISDIR));
    check(
        "swapon of a character device",
        swapon("/dev/null", 0),
        Err(EINVAL),
    );
    check("swapon without a header", swapon(file, 0), Err(EINVAL));
    // A file of a filesystem that does not say where its blocks are.
    mkswap(file, 64, &[]);
    check("swapon of a file in memory", swapon(file, 0), Err(EINVAL));
    check("swapoff of what is not on", swapoff(file), Err(EINVAL));
    check(
        "swapoff of nothing",
        swapoff("/tmp/nothing-here"),
        Err(ENOENT),
    );
    in_child("swapon without privilege", || {
        if call(Sys::setuid, [65534]).is_err() {
            return 2;
        }
        match swapon(file, 0) {
            Err(EPERM) => 0,
            _ => 1,
        }
    });
    let _ = fs::remove_file(file);

    let region = private(256);
    fill(&region, 0..256, 1);
    for advice in [MADV_COLD, MADV_PAGEOUT] {
        check("madvise", region.advise(0..256, advice), Ok(()));
    }
    expect(&region, 0..256, Some(1), "after MADV_PAGEOUT without swap");
    check("pages on swap", count_swapped(&region, 0..256), 0);
    let ([swap, pss], _) = region.smaps(["Swap", "SwapPss"]);
    check("Swap and SwapPss", (swap, pss), (0, 0));
    check("VmSwap", own_swapped_kib(), 0);
}

// The cases on the swap boot.

/// Writes and reads back half again as much memory as the machine has,
/// in a child that then runs another program: the slots of the pages it
/// left on swap are freed.
fn touch(disk: &str) {
    let area = Area::on(disk, 0);
    let size = swaps()[0].size;
    check("SwapTotal", meminfo("SwapTotal"), size);
    let pages = pages_of(memory() * 3 / 2);
    let (pswpin, pswpout) = (vmstat("pswpin"), vmstat("pswpout"));
    let unused = swap_unused();
    in_child("touching memory", || {
        let region = private(pages);
        fill(&region, 0..pages, 7);
        let swapped = own_swapped_kib();
        if swapped == 0 {
            eprintln!("nothing went to swap");
            return 1;
        }
        if swaps()[0].used == 0 {
            eprintln!("/proc/swaps says nothing is used");
            return 1;
        }
        expect(&region, 0..pages, Some(7), "memory that went to swap");
        // Once more, after the second half pushed the first out again.
        expect(&region, 0..pages / 4, Some(7), "memory read twice");
        let error = std::os::unix::process::CommandExt::exec(
            Command::new("/bin/sh").args(["-c", "exit 0"]),
        );
        eprintln!("exec: {error}");
        1
    });
    if vmstat("pswpout") <= pswpout || vmstat("pswpin") <= pswpin {
        fail("pswpin and pswpout did not grow");
    }
    freed("a child that ran another program", unused);
    area.off();
    check("SwapTotal when off", meminfo("SwapTotal"), 0);
}

/// A parent and its child share what went to swap before the fork, and
/// what either writes afterwards is its own, while both together need
/// more memory than the machine has.
fn forked(disk: &str) {
    let area = Area::on(disk, 0);
    // Pages on swap before the fork count half for each.
    let region = private_for_smaps(1024);
    fill(&region, 0..1024, 3);
    page_out(&region, 0..1024);
    let (ready, done) = sys::pipe_pair();
    let (hold, stop) = sys::pipe_pair();
    let holder = sys::spawn(|| {
        close(ready);
        close(stop);
        close(done);
        let _ = sys::read_to_end(hold);
        0
    });
    close(hold);
    close(ready);
    close(done);
    let ([swap, pss], _) = region.smaps(["Swap", "SwapPss"]);
    if swap < 3600 || pss * 2 > swap + 64 || pss * 2 + 64 < swap {
        fail(format!(
            "Swap {swap} kB and SwapPss {pss} kB of pages a child shares"
        ));
    }
    close(stop);
    check("the holder", sys::exit_code(sys::wait(holder)), Some(0));
    expect(&region, 0..1024, Some(3), "pages shared before the fork");
    drop(region);

    let unused = swap_unused();
    let pages = pages_of(memory() * 4 / 5);
    let region = private(pages);
    fill(&region, 0..pages, 11);
    let child = sys::spawn(|| {
        for page in (1..pages).step_by(2) {
            fill(&region, page..page + 1, 12);
        }
        for page in 0..pages {
            let seed = if page % 2 == 1 { 12 } else { 11 };
            if let Some((page, at, got)) = wrong_at(region.at, page..page + 1, Some(seed)) {
                eprintln!("the child's word {at} of page {page} is {got:#x}");
                return 1;
            }
        }
        0
    });
    expect(
        &region,
        0..pages,
        Some(11),
        "the parent's pages while its child writes",
    );
    check("the child", sys::exit_code(sys::wait(child)), Some(0));
    expect(
        &region,
        0..pages,
        Some(11),
        "the parent's pages after its child",
    );
    drop(region);
    freed("a parent and its child", unused);
    area.off();
}

/// A pipe has the last page of `region`, which is on swap, and gets what is
/// stored there later, also if the page was to go to swap again meanwhile.
fn lent(region: &Region) {
    let last = region.pages - 1;
    let (mut reader, writer) = must(pipe(), "pipe");
    let part = [(region.page(last) as u64, 1)];
    check("vmsplice", vmsplice(&writer, &part, 0), Ok(1));
    let kept = region.get(last);
    let advised = region.advise(last..last + 1, MADV_PAGEOUT);
    check("MADV_PAGEOUT of a page in a pipe", advised, Ok(()));
    region.set(last, !kept);
    let mut got = [0];
    must(reader.read_exact(&mut got), "read");
    check("what the pipe has", got, [!kept]);
    region.set(last, kept);
}

/// What `madvise` does to pages on swap, and how `/proc` reports them.
fn advice(disk: &str) {
    let area = Area::on(disk, 0);
    let pages = 4096;
    let region = private_for_smaps(pages);
    fill(&region, 0..pages, 5);
    let pswpout = vmstat("pswpout");
    page_out(&region, 0..pages);
    if vmstat("pswpout") < pswpout + pages as u64 * 9 / 10 {
        fail("pswpout did not count the pages MADV_PAGEOUT wrote");
    }
    let mut slots: Vec<(u64, u64)> = pagemap(&region, 0..pages)
        .into_iter()
        .filter(|entry| entry & SWAPPED != 0)
        .map(slot_of)
        .collect();
    if slots.iter().any(|&(area, slot)| area != 0 || slot == 0) {
        fail(format!(
            "swap entries in pagemap outside the area's slots: {:?}",
            &slots[..4]
        ));
    }
    slots.sort_unstable();
    slots.dedup();
    if slots.len() * 10 < pages * 9 {
        fail("pages on swap share slots");
    }
    let ([swap, pss], _) = region.smaps(["Swap", "SwapPss"]);
    if swap < 14_000 || pss != swap {
        fail(format!(
            "Swap {swap} kB and SwapPss {pss} kB of 16 MiB on swap"
        ));
    }
    if own_swapped_kib() < swap {
        fail("VmSwap counts less than smaps");
    }

    lent(&region);

    // Read back: in memory again. Linux may still have them in its swap
    // cache, being written, and read none.
    expect(&region, 0..1024, Some(5), "pages read back");
    // A page being migrated can briefly have a non-present entry.
    // Observe pagemap alone so we never fault a missing page back in.
    let limit = Duration::from_secs(if cases::emulated() { 5 } else { 1 });
    let start = Instant::now();
    let present = loop {
        let count = pagemap(&region, 0..1024)
            .iter()
            .filter(|&&entry| entry & PRESENT != 0 && entry & SWAPPED == 0)
            .count();
        if count == 1024 || start.elapsed() >= limit {
            break count;
        }
        std::thread::sleep(Duration::from_millis(1));
    };
    check("pages present after a read", present, 1024);

    // Pages dropped while on swap read as zeros, and free their slots. Linux
    // leaves a page that is still in memory as it is with MADV_FREE, until it
    // needs the memory.
    let kept: Vec<usize> = (2048..3072)
        .zip(pagemap(&region, 2048..3072))
        .filter(|(_, entry)| entry & SWAPPED == 0 && !is_epitaph())
        .map(|(page, _)| page)
        .collect();
    check(
        "MADV_DONTNEED",
        region.advise(1024..2048, MADV_DONTNEED),
        Ok(()),
    );
    check("MADV_FREE", region.advise(2048..3072, MADV_FREE), Ok(()));
    check(
        "pages on swap after MADV_DONTNEED and MADV_FREE",
        count_swapped(&region, 1024..3072),
        0,
    );
    let ([left], _) = region.smaps(["Swap"]);
    if left > swap - 7000 {
        fail(format!(
            "Swap went from {swap} to {left} kB for 8 MiB dropped"
        ));
    }
    for page in (1024..3072).filter(|page| !kept.contains(page)) {
        expect(&region, page..page + 1, None, "a page dropped on swap");
    }

    // Cold and willing pages stay what they were.
    check("MADV_COLD", region.advise(3072..3584, MADV_COLD), Ok(()));
    check(
        "MADV_WILLNEED",
        region.advise(3584..4096, MADV_WILLNEED),
        Ok(()),
    );
    expect(&region, 3072..4096, Some(5), "cold pages");

    // Locked pages never go.
    let locked = 0..256;
    call(
        Sys::mlock,
        [region.page(0) as u64, (locked.len() * PAGE) as u64],
    )
    .unwrap_or_else(|errno| fail(format!("mlock failed with {errno}")));
    check(
        "MADV_PAGEOUT of locked pages",
        region.advise(locked.clone(), MADV_PAGEOUT),
        Err(EINVAL),
    );
    check(
        "locked pages on swap",
        count_swapped(&region, locked.clone()),
        0,
    );
    let _ = call(
        Sys::munlock,
        [region.page(0) as u64, (locked.len() * PAGE) as u64],
    );

    // Droppable pages are dropped, never written.
    let droppable = Region::map(1024, PROT_RW, MAP_DROPPABLE | MAP_ANONYMOUS, -1);
    match droppable {
        Err(EINVAL) => eprintln!("no MAP_DROPPABLE"),
        Err(errno) => fail(format!("MAP_DROPPABLE failed with {errno}")),
        Ok(droppable) => {
            fill(&droppable, 0..1024, 9);
            check(
                "MADV_PAGEOUT",
                droppable.advise(0..1024, MADV_PAGEOUT),
                Ok(()),
            );
            check(
                "droppable pages on swap",
                count_swapped(&droppable, 0..1024),
                0,
            );
            for page in 0..1024 {
                if wrong_at(droppable.at, page..page + 1, Some(9)).is_some() {
                    expect(&droppable, page..page + 1, None, "a dropped page");
                }
            }
        }
    }
    drop(region);
    check("VmSwap after munmap", own_swapped_kib(), 0);
    area.off();
}

/// `mremap`, `munmap` and `mprotect` of pages on swap.
fn remap(disk: &str) {
    let area = Area::on(disk, 0);
    let pages = 8192;
    let region = private(pages);
    fill(&region, 0..pages, 21);
    page_out(&region, 0..pages);
    let swapped = count_swapped(&region, 0..pages);
    let before = own_swapped_kib();
    // Linux adds up `VmSwap` from a part for each CPU, some of which it leaves
    // out.
    if is_epitaph() {
        check("VmSwap", before, swapped as u64 * 4);
    }

    // Grown and moved: the pages go along on swap.
    let reserve = private(pages + 4096);
    let moved = call(
        Sys::mremap,
        [
            region.at as u64,
            (pages * PAGE) as u64,
            ((pages + 4096) * PAGE) as u64,
            MREMAP_MAYMOVE | MREMAP_FIXED,
            reserve.at as u64,
        ],
    );
    let moved = moved.unwrap_or_else(|errno| fail(format!("mremap failed with {errno}")));
    check("where mremap moved to", moved, reserve.at as u64);
    std::mem::forget(region);
    let region = reserve;
    check("VmSwap after the move", own_swapped_kib(), before);
    check(
        "pages on swap after the move",
        count_swapped(&region, 0..pages),
        swapped,
    );
    expect(&region, pages..pages + 4096, None, "the grown part");
    expect(&region, 0..1024, Some(21), "pages moved on swap");

    // Shrunk in place: the slots of the end are freed.
    let shrunk = call(
        Sys::mremap,
        [
            region.at as u64,
            ((pages + 4096) * PAGE) as u64,
            (4096 * PAGE) as u64,
            0,
        ],
    );
    check("mremap shrinking", shrunk, Ok(region.at as u64));
    let region = Region {
        at: region.at,
        pages: 4096,
    };
    let swapped = own_swapped_kib();
    if swapped > 4096 * 4 {
        fail(format!(
            "VmSwap is {swapped} kB with at most 16 MiB on swap"
        ));
    }

    // Unmapped: freed too.
    region.unmap(2048..4096);
    let region = Region {
        at: region.at,
        pages: 2048,
    };
    let swapped = own_swapped_kib();
    if swapped > 2048 * 4 {
        fail(format!("VmSwap is {swapped} kB with at most 8 MiB on swap"));
    }

    // Read-only pages read back; writable again, they take writes.
    page_out(&region, 1024..2048);
    region.protect(0..2048, PROT_READ);
    expect(&region, 0..2048, Some(21), "read-only pages on swap");
    page_out(&region, 0..2048);
    region.protect(0..2048, PROT_RW);
    fill(&region, 0..1024, 22);
    expect(&region, 0..1024, Some(22), "pages written after mprotect");
    expect(&region, 1024..2048, Some(21), "pages left on swap");

    // Replaced by a new mapping: freed.
    page_out(&region, 0..2048);
    let replaced = call(
        Sys::mmap,
        [
            region.at as u64,
            (2048 * PAGE) as u64,
            PROT_RW as u64,
            (MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED) as u64,
            u64::MAX,
            0,
        ],
    );
    check("mmap over pages on swap", replaced, Ok(region.at as u64));
    check("VmSwap after mmap over it", own_swapped_kib(), 0);
    expect(&region, 0..2048, None, "the new mapping");
    drop(region);
    area.off();
}

/// Locked pages stay in memory while others go to swap.
fn lock(disk: &str) {
    let area = Area::on(disk, 0);
    let locked = private(2048);
    fill(&locked, 0..2048, 31);
    call(Sys::mlock, [locked.at as u64, (2048 * PAGE) as u64])
        .unwrap_or_else(|errno| fail(format!("mlock failed with {errno}")));
    let pages = pages_of(memory() * 6 / 5);
    let other = private(pages);
    fill(&other, 0..pages, 32);
    if own_swapped_kib() == 0 {
        fail("nothing went to swap");
    }
    check("locked pages on swap", count_swapped(&locked, 0..2048), 0);
    let present = pagemap(&locked, 0..2048)
        .iter()
        .filter(|&&entry| entry & PRESENT != 0)
        .count();
    check("locked pages present", present, 2048);
    expect(&locked, 0..2048, Some(31), "locked pages");
    expect(&other, 0..pages, Some(32), "pages beside them");
    drop(other);
    drop(locked);
    area.off();
}

/// Another process reads and writes pages on swap with
/// `process_vm_readv`, `process_vm_writev`, `/proc/<pid>/mem` and
/// `PTRACE_PEEKDATA`, and a core dump holds them.
fn peek(disk: &str) {
    let area = Area::on(disk, 0);
    let pages = 4096;
    let region = private(pages);
    let (ready, done) = sys::pipe_pair();
    let (hold, stop) = sys::pipe_pair();
    let child = sys::spawn(|| {
        end_with_parent();
        close(ready);
        close(stop);
        fill(&region, 0..pages, 41);
        page_out(&region, 0..pages);
        close(done);
        let _ = sys::read_to_end(hold);
        for (range, seed) in [
            (0..512, 42),
            (512..1024, 41),
            (1024..1536, 43),
            (1536..pages, 41),
        ] {
            if let Some((page, at, got)) = wrong_at(region.at, range, Some(seed)) {
                eprintln!("the child's word {at} of page {page} is {got:#x}");
                return 1;
            }
        }
        0
    });
    close(done);
    close(hold);
    let _ = sys::read_to_end(ready);
    close(ready);
    if swapped_kib(child) < 14_000 {
        fail(format!("the child has {} kB on swap", swapped_kib(child)));
    }
    let local = private(512);

    // process_vm_readv of pages on swap.
    let vectors = |local: &Region, remote: usize, count: usize| {
        let local = [local.at as u64, (count * PAGE) as u64];
        let remote = [region.page(remote) as u64, (count * PAGE) as u64];
        (local, remote)
    };
    let (mine, theirs) = vectors(&local, 2048, 512);
    let read = call(
        Sys::process_vm_readv,
        [
            child as u64,
            mine.as_ptr() as u64,
            1,
            theirs.as_ptr() as u64,
            1,
            0,
        ],
    );
    check("process_vm_readv", read, Ok((512 * PAGE) as u64));
    expect_shifted(&local, 2048, 41, "process_vm_readv");

    // process_vm_writev into pages on swap.
    fill(&local, 0..512, 42);
    let (mine, theirs) = vectors(&local, 0, 512);
    let written = call(
        Sys::process_vm_writev,
        [
            child as u64,
            mine.as_ptr() as u64,
            1,
            theirs.as_ptr() as u64,
            1,
            0,
        ],
    );
    check("process_vm_writev", written, Ok((512 * PAGE) as u64));

    // /proc/<pid>/mem.
    let mem = OpenOptions::new()
        .read(true)
        .write(true)
        .open(format!("/proc/{child}/mem"))
        .unwrap_or_else(|err| fail(format!("/proc/{child}/mem: {err}")));
    let mut bytes = vec![0u8; 512 * PAGE];
    mem.read_exact_at(&mut bytes, region.page(512) as u64)
        .unwrap_or_else(|err| fail(format!("reading /proc/{child}/mem: {err}")));
    for (index, chunk) in bytes.chunks(8).enumerate() {
        let (page, at) = (512 + index / WORDS, index % WORDS);
        if u64::from_ne_bytes(chunk.try_into().unwrap()) != word(41, page, at) {
            fail(format!(
                "/proc/<pid>/mem read word {at} of page {page} wrong"
            ));
        }
    }
    for (index, chunk) in bytes.chunks_mut(8).enumerate() {
        let (page, at) = (1024 + index / WORDS, index % WORDS);
        chunk.copy_from_slice(&word(43, page, at).to_ne_bytes());
    }
    mem.write_all_at(&bytes, region.page(1024) as u64)
        .unwrap_or_else(|err| fail(format!("writing /proc/{child}/mem: {err}")));

    // PTRACE_PEEKDATA.
    const PTRACE_PEEKDATA: u64 = 2;
    const PTRACE_ATTACH: u64 = 16;
    const PTRACE_DETACH: u64 = 17;
    call(Sys::ptrace, [PTRACE_ATTACH, child as u64, 0, 0])
        .unwrap_or_else(|errno| fail(format!("PTRACE_ATTACH failed with {errno}")));
    let status = sys::wait(child);
    if status & 0xff != 0x7f {
        fail(format!("the child did not stop: {status:#x}"));
    }
    for page in 3000..3016 {
        let mut value = 0u64;
        let address = region.page(page) as u64 + 8 * 5;
        let peek = call(
            Sys::ptrace,
            [
                PTRACE_PEEKDATA,
                child as u64,
                address,
                &mut value as *mut u64 as u64,
            ],
        );
        check("PTRACE_PEEKDATA", peek, Ok(0));
        check("a word that PTRACE_PEEKDATA read", value, word(41, page, 5));
    }
    call(Sys::ptrace, [PTRACE_DETACH, child as u64, 0, 0])
        .unwrap_or_else(|errno| fail(format!("PTRACE_DETACH failed with {errno}")));

    close(stop);
    check("the child", sys::exit_code(sys::wait(child)), Some(0));
    drop(region);

    // The core dump of a process with pages on swap holds them.
    let pattern = corefile::get(corefile::PATTERN);
    corefile::set(corefile::PATTERN, CORE);
    let _ = fs::remove_file(CORE);
    let pages = 1024;
    let region = private(pages);
    let child = sys::spawn(|| {
        corefile::limit(u64::MAX);
        fill(&region, 0..pages, 44);
        page_out(&region, 0..pages);
        corefile::end_by(corefile::SIGABRT)
    });
    let status = sys::wait(child);
    corefile::set(corefile::PATTERN, &pattern);
    check(
        "the status of the child that dumped core",
        status,
        corefile::SIGABRT | corefile::DUMPED,
    );
    let core = CoreFile::open(CORE);
    let _ = fs::remove_file(CORE);
    let dumped = core
        .memory(region.at as u64, pages * PAGE)
        .unwrap_or_else(|| fail("the core file leaves out the pages on swap"));
    for (index, chunk) in dumped.chunks(8).enumerate() {
        let (page, at) = (index / WORDS, index % WORDS);
        if u64::from_ne_bytes(chunk.try_into().unwrap()) != word(44, page, at) {
            fail(format!("the core file has word {at} of page {page} wrong"));
        }
    }
    area.off();
}

/// Fails unless the pages of `local` hold what `seed` wrote to the pages
/// from `first` on of another region.
fn expect_shifted(local: &Region, first: usize, seed: u64, what: &str) {
    for page in 0..local.pages {
        let words = local.page(page).cast::<u64>();
        for at in 0..WORDS {
            // SAFETY: the page is in the local region.
            let got = unsafe { words.add(at).read_volatile() };
            if got != word(seed, first + page, at) {
                fail(format!(
                    "{what}: word {at} of page {} is {got:#x}",
                    first + page
                ));
            }
        }
    }
}

/// `swapoff` while a process holds pages on the area brings them back.
fn off(disk: &str) {
    let area = Area::on(disk, 0);
    let (ready, done) = sys::pipe_pair();
    let (hold, stop) = sys::pipe_pair();
    let pages = 8192;
    let holder = sys::spawn(|| {
        end_with_parent();
        close(ready);
        close(stop);
        let region = private(pages);
        fill(&region, 0..pages, 51);
        page_out(&region, 0..pages);
        close(done);
        let _ = sys::read_to_end(hold);
        if own_swapped_kib() != 0 || count_swapped(&region, 0..pages) != 0 {
            eprintln!("pages stayed on swap after swapoff");
            return 1;
        }
        match wrong_at(region.at, 0..pages, Some(51)) {
            Some((page, at, got)) => {
                eprintln!("word {at} of page {page} is {got:#x} after swapoff");
                1
            }
            None => 0,
        }
    });
    close(done);
    close(hold);
    let _ = sys::read_to_end(ready);
    close(ready);
    if swapped_kib(holder) < 30_000 {
        fail(format!("the holder has {} kB on swap", swapped_kib(holder)));
    }

    area.off();
    check("swap areas after swapoff", swaps(), Vec::new());
    check("SwapTotal after swapoff", meminfo("SwapTotal"), 0);
    check("the holder's VmSwap after swapoff", swapped_kib(holder), 0);
    close(stop);
    check("the holder", sys::exit_code(sys::wait(holder)), Some(0));

    // How long swapoff takes with half the memory on the area.
    let area = Area::on(disk, 0);
    let pages = pages_of(memory() / 2);
    let (ready, done) = sys::pipe_pair();
    let (hold, stop) = sys::pipe_pair();
    let holder = sys::spawn(|| {
        end_with_parent();
        close(ready);
        close(stop);
        let region = private(pages);
        fill(&region, 0..pages, 52);
        page_out(&region, 0..pages);
        close(done);
        let _ = sys::read_to_end(hold);
        match wrong_at(region.at, 0..pages, Some(52)) {
            Some(_) => 1,
            None => 0,
        }
    });
    close(done);
    close(hold);
    let _ = sys::read_to_end(ready);
    close(ready);
    let start = Instant::now();
    area.off();
    let elapsed = start.elapsed().as_secs_f64() * 1000.0;
    cases::bench::report()(&format!("swap_off_{pages}_pages"), elapsed, "ms");
    close(stop);
    check(
        "the larger holder",
        sys::exit_code(sys::wait(holder)),
        Some(0),
    );
}

/// `swapoff` with less memory than the pages on the area need fails, and
/// leaves the area and the pages as they were. Linux may kill the process
/// that calls it instead, which is the first it picks when out of memory.
/// Others that need a little memory meanwhile get it, and nobody else ends.
fn short(disk: &str) {
    let _area = Area::on(disk, 0);
    let (ready, done) = sys::pipe_pair();
    let (hold, stop) = sys::pipe_pair();
    let pages = pages_of(memory() * 3 / 2);
    let holder = sys::spawn(|| {
        end_with_parent();
        close(ready);
        close(stop);
        let region = private(pages);
        fill(&region, 0..pages, 61);
        close(done);
        let _ = sys::read_to_end(hold);
        match wrong_at(region.at, 0..pages, Some(61)) {
            Some((page, at, got)) => {
                eprintln!("word {at} of page {page} is {got:#x} after swapoff failed");
                1
            }
            None => 0,
        }
    });
    close(done);
    close(hold);
    let _ = sys::read_to_end(ready);
    close(ready);
    let [over] = shared();
    let others = [71, 72, 73].map(|seed| {
        sys::spawn(move || {
            end_with_parent();
            while over.load(Ordering::Relaxed) == 0 {
                fill(&private(64), 0..64, seed);
            }
            0
        })
    });
    let path = disk.to_string();
    let trier = sys::spawn(move || match swapoff(&path) {
        Err(ENOMEM) | Err(EINTR) => 0,
        Ok(()) => 2,
        Err(_) => 3,
    });
    let status = sys::wait(trier);
    if sys::exit_code(status) != Some(0) && sys::term_signal(status) != Some(SIGKILL) {
        fail(format!(
            "swapoff without the memory for it ended with {status:#x}"
        ));
    }
    check("swap areas after a failed swapoff", swaps().len(), 1);
    over.store(1, Ordering::Relaxed);
    for other in others {
        let end = sys::exit_code(sys::wait(other));
        check("who needed a little memory", end, Some(0));
    }
    close(stop);
    check("the holder", sys::exit_code(sys::wait(holder)), Some(0));
}

fn open_writable(path: &str, flags: i32) -> File {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(flags)
        .open(path);
    file.unwrap_or_else(|err| fail(format!("opening {path} to write it: {err}")))
}

/// What changes the data of an area's file is refused, through `held`, which
/// is open since before `swapon`, and through one opened later. The file may
/// grow, by a page here.
fn used(held: &File) {
    let len = held.metadata().map_or(0, |meta| meta.len());
    let page = PAGE as u64;
    let region = private(1);
    check("swapon of it again", swapon(SWAP_FILE, 0), Err(EBUSY));
    let later = open_writable(SWAP_FILE, 0);
    let direct = open_writable(SWAP_FILE, O_DIRECT);
    for (file, name) in [(held, "held"), (&later, "later"), (&direct, "direct")] {
        let fd = file.as_raw_fd() as u64;
        let write = |len| {
            let args = [fd, region.page(0) as u64, len, page];
            call(Sys::pwrite64, args)
        };
        let fallocate = |mode| call(Sys::fallocate, [fd, mode, page, page]);
        let map = |prot: c_int| {
            let args = [0, page, prot as u64, MAP_SHARED as u64, fd, 0];
            call(Sys::mmap, args)
        };
        let truncate = |len| {
            let result = file.set_len(len);
            result
                .map(|()| 0)
                .map_err(|err| err.raw_os_error().unwrap_or(0))
        };
        let refused = [
            ("a write", write(page)),
            ("a write of nothing", write(0)),
            ("a truncate", truncate(page)),
            ("a truncate to its size", truncate(len)),
            ("fallocate", fallocate(0)),
            ("punching a hole", fallocate(PUNCH_HOLE)),
            ("collapsing a range", fallocate(COLLAPSE_RANGE)),
            ("a shared mapping to write", map(PROT_RW)),
        ];
        for (what, got) in refused {
            check(&format!("{what} ({name})"), got, Err(ETXTBSY));
        }
        let mapped = map(PROT_READ);
        let mapped = mapped.unwrap_or_else(|errno| fail(format!("a mapping to read: {errno}")));
        check("munmap", call(Sys::munmap, [mapped, page]), Ok(0));
    }
    let copy = |from: &File, to: &File| {
        let (from, to) = (from.as_raw_fd() as u64, to.as_raw_fd() as u64);
        call(Sys::copy_file_range, [from, 0, to, 0, page, 0])
    };
    let other = "/swapfile-copy";
    let written = fs::write(other, [1; PAGE]);
    written.unwrap_or_else(|err| fail(format!("writing {other}: {err}")));
    let another = open_writable(other, 0);
    check("copying to it", copy(&another, held), Err(ETXTBSY));
    check("copying from it", copy(held, &another), Err(ETXTBSY));
    let _ = fs::remove_file(other);
    let grown = held.set_len(len + page).map_err(|err| err.raw_os_error());
    check("a truncate that makes it longer", grown, Ok(()));
}

/// The table keeps an area on one line in one field, whatever its name.
fn named() {
    let name = OsStr::from_bytes(b"/swap \t\n\\#\xff");
    let shown = b"\n/swap\\040\\011\\012\\134#\xff ";
    let must = |result: std::io::Result<()>, what| {
        result.unwrap_or_else(|err| fail(format!("{what}: {err}")));
    };
    mkswap(SWAP_FILE, pages_in(SWAP_FILE), &[]);
    must(fs::rename(SWAP_FILE, name), "renaming an area's file");
    let path = CString::new(name.as_bytes()).expect("no NUL inside");
    let on = call(Sys::swapon, [at(&path), 0]);
    let table = fs::read("/proc/swaps").unwrap_or_default();
    let kept = [fs::rename(name, SWAP_FILE), fs::remove_file(name)];
    let kept = kept.map(|result| result.map_err(|err| err.raw_os_error()));
    let off = call(Sys::swapoff, [at(&path)]);
    must(fs::rename(name, SWAP_FILE), "renaming it back");
    check("swapon and swapoff by that name", (on, off), (Ok(0), Ok(0)));
    check(
        "renaming and removing the file of an area",
        kept,
        [Err(Some(EPERM)); 2],
    );
    if !table.windows(shown.len()).any(|part| part == shown) {
        fail(format!("/proc/swaps shows it as {}", table.escape_ascii()));
    }
}

/// Two areas: the one of higher priority takes pages first, an ext4 file
/// can be one, and the bad pages a header lists stay unused. A disk without
/// a header, or one already on, is no new area.
fn priority(disk: &str) {
    let _ = swapoff(disk);
    let _ = swapoff(SWAP_FILE);
    // A blank page where the header goes.
    let blank = OpenOptions::new().write(true).open(disk);
    blank
        .and_then(|file| {
            file.write_all_at(&[0u8; PAGE], 0)
                .and_then(|()| file.sync_all())
        })
        .unwrap_or_else(|err| fail(format!("blanking {disk}: {err}")));
    check("swapon without a header", swapon(disk, 0), Err(EINVAL));
    let bad = [1, 2, 3, 100];
    let disk_pages = pages_in(disk);
    mkswap(disk, disk_pages, &bad);
    swapon(disk, SWAP_FLAG_PREFER | 5)
        .unwrap_or_else(|errno| fail(format!("swapon {disk} failed with {errno}")));
    let device = Area { path: disk.into() };
    check("swapon of an area that is on", swapon(disk, 0), Err(EBUSY));

    let pages: u64 = 8192;
    let mut file =
        File::create(SWAP_FILE).unwrap_or_else(|err| fail(format!("{SWAP_FILE}: {err}")));
    let zeros = vec![0u8; MIB];
    for _ in 0..pages as usize * PAGE / MIB {
        file.write_all(&zeros)
            .unwrap_or_else(|err| fail(format!("writing {SWAP_FILE}: {err}")));
    }
    file.sync_all()
        .unwrap_or_else(|err| fail(format!("syncing {SWAP_FILE}: {err}")));
    drop(file);
    // A file has no bad pages.
    mkswap(SWAP_FILE, pages, &bad);
    check(
        "swapon of a file with bad pages",
        swapon(SWAP_FILE, 0),
        Err(EINVAL),
    );
    mkswap(SWAP_FILE, pages, &[]);
    // Who writes the file already does not keep it from swap.
    let held = open_writable(SWAP_FILE, 0);
    let mapped = Region::map(2, PROT_RW, MAP_SHARED, held.as_raw_fd())
        .unwrap_or_else(|errno| fail(format!("mapping {SWAP_FILE}: {errno}")));
    // The first page holds the header.
    fill(&mapped, 1..2, 72);
    swapon(SWAP_FILE, SWAP_FLAG_PREFER | 10)
        .unwrap_or_else(|errno| fail(format!("swapon {SWAP_FILE} failed with {errno}")));
    for page in 0..2 {
        let child = sys::spawn(|| {
            fill(&mapped, page..page + 1, 73);
            0
        });
        check(
            "a store through a mapping from before",
            sys::term_signal(sys::wait(child)),
            Some(SIGBUS),
        );
    }
    drop(mapped);
    let areas = swaps();
    let wanted = [
        (disk.to_string(), "partition".to_string(), 5),
        (SWAP_FILE.to_string(), "file".to_string(), 10),
    ];
    let got: Vec<(String, String, i64)> = areas
        .iter()
        .map(|area| (area.name.clone(), area.kind.clone(), area.priority))
        .collect();
    check("the areas", got, wanted.to_vec());
    let sizes = (areas[0].size, areas[1].size);
    let wanted = ((disk_pages - 1 - bad.len() as u64) * 4, (pages - 1) * 4);
    check("the sizes of the areas", sizes, wanted);
    check("SwapTotal", meminfo("SwapTotal"), sizes.0 + sizes.1);

    used(&held);

    let region = private(2048);
    fill(&region, 0..2048, 71);
    page_out(&region, 0..2048);
    let entries = pagemap(&region, 0..2048);
    let file_area = slot_of(entries[0]).0;
    for &entry in entries.iter().filter(|&&entry| entry & SWAPPED != 0) {
        let (area, slot) = slot_of(entry);
        if area != file_area || slot == 0 || slot >= pages {
            fail(format!("a page went to slot {slot} of area {area}"));
        }
    }
    // Each CPU of Linux goes on in the 2 MiB of the area it took slots of last,
    // whatever its priority.
    let most = if is_epitaph() { 0 } else { 2048 };
    if swaps()[1].used == 0 || swaps()[0].used > most {
        fail(format!(
            "the area of lower priority took pages first: {:?}",
            swaps()
        ));
    }

    // Off with pages on it: they come back, and the file is a file again.
    swapoff(SWAP_FILE)
        .unwrap_or_else(|errno| fail(format!("swapoff {SWAP_FILE} failed with {errno}")));
    check(
        "pages on swap after swapoff",
        count_swapped(&region, 0..2048),
        0,
    );
    expect(
        &region,
        0..2048,
        Some(71),
        "pages of a file's area after swapoff",
    );
    let shortened = held.set_len(pages * PAGE as u64);
    shortened.unwrap_or_else(|err| fail(format!("truncating {SWAP_FILE} after swapoff: {err}")));
    drop(held);
    named();
    fs::write(SWAP_FILE, b"a file again")
        .unwrap_or_else(|err| fail(format!("writing {SWAP_FILE} after swapoff: {err}")));
    fs::remove_file(SWAP_FILE).unwrap_or_else(|err| fail(format!("removing {SWAP_FILE}: {err}")));

    // The device takes what goes out next, past its bad pages.
    page_out(&region, 0..2048);
    for &entry in pagemap(&region, 0..2048)
        .iter()
        .filter(|&&entry| entry & SWAPPED != 0)
    {
        let (area, slot) = slot_of(entry);
        if area == file_area || slot == 0 || bad.contains(&(slot as u32)) {
            fail(format!("a page went to slot {slot} of area {area}"));
        }
    }
    expect(&region, 0..2048, Some(71), "pages of the device's area");
    drop(region);
    device.off();
}

/// `memory.swap.max` limits what a group puts on swap, and the
/// `memory.swap` files report it.
fn cgroup(disk: &str) {
    let area = Area::on(disk, 0);
    let group = Group::new("swap", "+memory +io");
    group.set("memory.max", 32 * MIB);
    group.set("memory.swap.max", 8 * MIB);
    check(
        "memory.swap.max",
        group.read("memory.swap.max"),
        format!("{}\n", 8 * MIB),
    );
    let unused = swap_unused();

    // More than memory.max and memory.swap.max together: killed.
    let child = spawn_in(&group, || {
        let region = private(64 * MIB / PAGE);
        fill(&region, 0..region.pages, 81);
        0
    });
    let status = sys::wait(child);
    check(
        "the child over memory.swap.max",
        sys::term_signal(status),
        Some(SIGKILL),
    );
    // Linux may not try to put more there at all, and count nothing.
    let events = group.read("memory.swap.events");
    let keys: Vec<&str> = events
        .lines()
        .filter_map(|line| line.split(' ').next())
        .collect();
    check(
        "the keys of memory.swap.events",
        keys,
        vec!["high", "max", "fail"],
    );
    let peak = group.number("memory.swap.peak", "");
    if peak > 8 * MIB as u64 {
        fail(format!("memory.swap.peak is {peak} past memory.swap.max"));
    }
    // A swap slot can stay charged after wait when its page was still
    // being written. Let reclaim release it once writeback finishes.
    let deadline = Instant::now() + PATIENCE;
    loop {
        let current = group.number("memory.swap.current", "");
        if current <= 2 * MIB as u64 {
            break;
        }
        if Instant::now() >= deadline {
            fail(format!(
                "memory.swap.current is {current} with nothing in the group"
            ));
        }
        match group.write("memory.reclaim", current) {
            Ok(()) | Err(EAGAIN) => {}
            Err(errno) => fail(format!("memory.reclaim failed with {errno}")),
        }
        std::thread::sleep(Duration::from_millis(1));
    }

    // Without the limit: a group's pages go to swap and come back.
    group.set("memory.swap.max", "max");
    let (ready, done) = sys::pipe_pair();
    let (hold, stop) = sys::pipe_pair();
    let child = spawn_in(&group, || {
        close(ready);
        close(stop);
        let region = private(64 * MIB / PAGE);
        fill(&region, 0..region.pages, 82);
        close(done);
        let _ = sys::read_to_end(hold);
        match wrong_at(region.at, 0..region.pages, Some(82)) {
            Some(_) => 1,
            None => 0,
        }
    });
    close(done);
    close(hold);
    let _ = sys::read_to_end(ready);
    close(ready);
    let current = group.number("memory.swap.current", "");
    if current < 24 * MIB as u64 {
        fail(format!(
            "memory.swap.current is {current} with 32 MiB over memory.max"
        ));
    }
    let peak = group.number("memory.swap.peak", "");
    if peak < current {
        fail(format!("memory.swap.peak is {peak}, below {current}"));
    }
    // Whoever sent the pages there, they are written for the group.
    until("the writes of the pages in swap in io.stat", || {
        group.sent("wbytes") >= current
    });
    close(stop);
    check(
        "the child within the limits",
        sys::exit_code(sys::wait(child)),
        Some(0),
    );
    drop(group);
    freed("a group's processes", unused);
    area.off();
}

/// Writes, reads, pushes out, drops, protects, moves and forks pages of a
/// region at random, from `seed`, and checks them against what they
/// should hold.
fn model(disk: &str, seed: u64, steps: usize) {
    #[derive(Clone, Copy, PartialEq)]
    enum Page {
        Zero,
        Data(u64),
        /// Given to `MADV_FREE`: the data or zeros until written.
        Either(u64),
    }

    fn agrees(base: *const u8, page: usize, state: Page) -> bool {
        match state {
            Page::Zero => wrong_at(base, page..page + 1, None).is_none(),
            Page::Data(seed) => wrong_at(base, page..page + 1, Some(seed)).is_none(),
            Page::Either(seed) => {
                wrong_at(base, page..page + 1, Some(seed)).is_none()
                    || wrong_at(base, page..page + 1, None).is_none()
            }
        }
    }

    println!("seed {seed}, {steps} steps");
    let area = Area::on(disk, 0);
    let pages = 16384;
    let mut rng = Rng(seed);
    let mut states = vec![Page::Zero; pages];
    let mut region = private(pages);
    let mut version = 1u64;
    let mut pressures = 0;
    let check_all = |region: &Region, states: &[Page], step: usize| {
        for (page, &state) in states.iter().enumerate() {
            if !agrees(region.at, page, state) {
                fail(format!("seed {seed}, step {step}: page {page} differs"));
            }
        }
    };
    for step in 0..steps {
        match rng.below(100) {
            0..30 => {
                let range = rng.range(pages, 16);
                version += 1;
                fill(&region, range.clone(), version);
                states[range].fill(Page::Data(version));
            }
            30..50 => {
                for page in rng.range(pages, 64) {
                    if !agrees(region.at, page, states[page]) {
                        fail(format!("seed {seed}, step {step}: page {page} differs"));
                    }
                }
            }
            50..60 => {
                let range = rng.range(pages, 512);
                check("MADV_PAGEOUT", region.advise(range, MADV_PAGEOUT), Ok(()));
            }
            60..65 => {
                let range = rng.range(pages, 256);
                check(
                    "MADV_DONTNEED",
                    region.advise(range.clone(), MADV_DONTNEED),
                    Ok(()),
                );
                states[range].fill(Page::Zero);
            }
            65..70 => {
                let range = rng.range(pages, 256);
                check("MADV_FREE", region.advise(range.clone(), MADV_FREE), Ok(()));
                for state in &mut states[range] {
                    if let Page::Data(seed) = *state {
                        *state = Page::Either(seed);
                    }
                }
            }
            70..75 => {
                let range = rng.range(pages, 256);
                region.protect(range.clone(), PROT_READ);
                let page = range.start;
                if !agrees(region.at, page, states[page]) {
                    fail(format!(
                        "seed {seed}, step {step}: read-only page {page} differs"
                    ));
                }
                region.protect(range, PROT_RW);
            }
            75..80 => {
                let range = rng.range(pages, 512);
                check("MADV_COLD", region.advise(range, MADV_COLD), Ok(()));
            }
            80..84 => {
                let mut picks: Vec<usize> = (0..128).map(|_| rng.below(pages)).collect();
                picks.sort_unstable();
                picks.dedup();
                let child_version = version + 1_000_000;
                let child = sys::spawn(|| {
                    for &page in &picks {
                        if !agrees(region.at, page, states[page]) {
                            return 1;
                        }
                        fill(&region, page..page + 1, child_version);
                    }
                    0
                });
                check(
                    "a forked child's pages",
                    sys::exit_code(sys::wait(child)),
                    Some(0),
                );
                for &page in &picks {
                    if !agrees(region.at, page, states[page]) {
                        fail(format!(
                            "seed {seed}, step {step}: page {page} changed by a child"
                        ));
                    }
                }
            }
            84..87 => {
                let reserve = private(pages);
                let moved = call(
                    Sys::mremap,
                    [
                        region.at as u64,
                        (pages * PAGE) as u64,
                        (pages * PAGE) as u64,
                        MREMAP_MAYMOVE | MREMAP_FIXED,
                        reserve.at as u64,
                    ],
                );
                check("mremap", moved, Ok(reserve.at as u64));
                std::mem::forget(std::mem::replace(&mut region, reserve));
            }
            87..91 => {
                let range = rng.range(pages, 256);
                let replaced = call(
                    Sys::mmap,
                    [
                        region.page(range.start) as u64,
                        (range.len() * PAGE) as u64,
                        PROT_RW as u64,
                        (MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED) as u64,
                        u64::MAX,
                        0,
                    ],
                );
                check(
                    "mmap over pages",
                    replaced,
                    Ok(region.page(range.start) as u64),
                );
                states[range].fill(Page::Zero);
            }
            91..93 if pressures < 1 + steps / 1000 => {
                pressures += 1;
                let bytes = memory() * 9 / 10;
                in_child("pressure", || {
                    let other = private(pages_of(bytes));
                    fill(&other, 0..other.pages, 0);
                    0
                });
            }
            _ => {
                let page = rng.below(pages);
                if !agrees(region.at, page, states[page]) {
                    fail(format!("seed {seed}, step {step}: page {page} differs"));
                }
            }
        }
        if step % 500 == 499 {
            check_all(&region, &states, step);
        }
    }
    check_all(&region, &states, steps);
    // Pages of the program itself may be on swap too, after a pressure,
    // and come back when it touches them: the count of the region's comes
    // first, so that what reads VmSwap twice touches the same pages twice.
    let in_region = count_swapped(&region, 0..pages) as u64 * 4;
    let swapped = own_swapped_kib();
    drop(region);
    check("VmSwap at the end", own_swapped_kib(), swapped - in_region);
    area.off();
}

/// The area is a dm-crypt disk, which must take pages when there is no memory
/// left to encrypt them into.
fn encrypted(disk: &str) {
    on_crypt(disk, "512", |mapped| {
        for case in [touch, short, off] {
            case(mapped);
        }
    });
}

/// Does `work` with a dm-crypt disk on `disk` whose sectors have `sector`
/// bytes.
fn on_crypt(disk: &str, sector: &str, work: impl FnOnce(&str)) {
    const TOOL: &str = "/nix/profile/disk/cryptsetup";
    const KEY: &str = "/tmp/swap-key";
    let run = |args: &[&str]| {
        let output = Command::new(TOOL)
            .args(args)
            .output()
            .unwrap_or_else(|err| fail(format!("{TOOL}: {err}")));
        if !output.status.success() {
            let said = String::from_utf8_lossy(&output.stderr);
            fail(format!("cryptsetup {args:?}: {}: {said}", output.status));
        }
    };
    fs::write(KEY, [7; 64]).unwrap_or_else(|err| fail(format!("{KEY}: {err}")));
    let _ = fs::create_dir("/run");
    let open = ["open", "--type", "plain", "--cipher", "aes-xts-plain64"];
    let key = ["--key-size", "512", "--key-file", KEY];
    let of = ["--sector-size", sector, disk, "crypt"];
    run(&[&open[..], &key, &of].concat());
    work("/dev/mapper/crypt");
    run(&["close", "crypt"]);
}

/// How fast 4 KiB and 1 MiB go to and from the disk past the page cache, one
/// at a time and 32 at once: as it is, and with dm-crypt on it.
fn crypt_timings(disk: &str) {
    device_timings("raw", disk);
    for sector in ["512", "4096"] {
        let name = format!("crypt{sector}");
        on_crypt(disk, sector, |mapped| device_timings(&name, mapped));
    }
}

fn device_timings(name: &str, disk: &str) {
    /// What is read and written, of which the host may keep all in memory.
    const SPAN: usize = 256 << 20;
    const TIME: Duration = Duration::from_millis(500);
    let mut report = cases::bench::report();
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(O_DIRECT)
        .open(disk)
        .unwrap_or_else(|err| fail(format!("{disk}: {err}")));
    let fill = vec![0x5a; 1 << 20];
    for (size, size_name) in [(1 << 20, "1m"), (4096, "4k")] {
        for (writes, op) in [(true, "write"), (false, "read")] {
            for depth in [1, 32] {
                let next = AtomicU64::new(0);
                let start = Instant::now();
                std::thread::scope(|scope| {
                    for _ in 0..depth {
                        scope.spawn(|| {
                            let mut memory = vec![0u8; size + PAGE];
                            let from = memory.as_ptr().align_offset(PAGE);
                            let buffer = &mut memory[from..from + size];
                            buffer.copy_from_slice(&fill[..size]);
                            while start.elapsed() < TIME {
                                let turn = next.fetch_add(1, Ordering::Relaxed);
                                let at = turn * size as u64 % SPAN as u64;
                                let done = match writes {
                                    true => file.write_all_at(buffer, at),
                                    false => file.read_exact_at(buffer, at),
                                };
                                done.unwrap_or_else(|err| fail(format!("{op} of {disk}: {err}")));
                            }
                        });
                    }
                });
                let bytes = next.load(Ordering::Relaxed) as f64 * size as f64;
                report(
                    &format!("{name}_{op}_{size_name}_qd{depth}"),
                    bytes / start.elapsed().as_secs_f64() / (1 << 20) as f64,
                    "MiB/s",
                );
            }
        }
    }
}

/// util-linux makes the area with a label and a UUID that blkid finds and
/// turns it on, and `swapon --show` and `free` report it.
fn tools(disk: &str) {
    const UUID: &str = "5e9a0b11-7377-4170-8a00-010203040506";
    let run = |program: &str, args: &[&str]| -> String {
        let path = format!("/nix/profile/disk/{program}");
        let output = Command::new(&path)
            .args(args)
            .output()
            .unwrap_or_else(|err| fail(format!("{program}: {err}")));
        if !output.status.success() {
            fail(format!(
                "{program} {args:?}: {}: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        String::from_utf8_lossy(&output.stdout).into_owned()
    };
    let _ = swapoff(disk);
    run("mkswap", &["-L", "epitaph-swap", "-U", UUID, disk]);
    let found = run("blkid", &["-o", "export", disk]);
    for line in ["TYPE=swap", "LABEL=epitaph-swap", &format!("UUID={UUID}")] {
        if !found.lines().any(|found| found == line) {
            fail(format!("blkid says {found:?}, without {line}"));
        }
    }
    run("swapon", &["-p", "3", disk]);
    let shown = run(
        "swapon",
        &["--show=NAME,TYPE,SIZE,USED,PRIO", "--bytes", "--noheadings"],
    );
    let size = swaps()[0].size * 1024;
    let fields: Vec<&str> = shown.split_whitespace().collect();
    check(
        "swapon --show",
        fields,
        vec![disk, "partition", &size.to_string(), "0", "3"],
    );
    let free = run("free", &["-b"]);
    let total = free
        .lines()
        .find_map(|line| line.strip_prefix("Swap:"))
        .and_then(|rest| rest.split_whitespace().next()?.parse::<u64>().ok())
        .unwrap_or_else(|| fail(format!("free says {free:?}")));
    check("the swap free reports", total, size);
    run("swapoff", &[disk]);
    check("swap areas after swapoff", swaps(), Vec::new());
}

/// Times a program that needs half again and three times the memory of
/// the machine, a fault on a page in swap, and a sequential read of pages
/// in swap with and without the neighbouring slots read ahead, for
/// `cargo xtask bench`.
fn timings(disk: &str) {
    let mut report = cases::bench::report();
    let area = Area::on(disk, 0);
    for (name, times) in [("1_5x", 3), ("3x", 6)] {
        let pages = pages_of(memory() * times / 2);
        let (pswpin, pswpout) = (vmstat("pswpin"), vmstat("pswpout"));
        let start = Instant::now();
        in_child("touching memory", || {
            // The longest that 256 KiB of it took, written or read: how
            // long a program may stand still on the way.
            let mut longest = 0f64;
            let mut step = |each: &mut dyn FnMut(Range<usize>)| {
                for first in (0..pages).step_by(64) {
                    let start = Instant::now();
                    each(first..(first + 64).min(pages));
                    longest = longest.max(start.elapsed().as_secs_f64());
                }
            };
            let region = private(pages);
            step(&mut |part| fill(&region, part, 91));
            step(&mut |part| expect(&region, part, Some(91), "memory that went to swap"));
            cases::bench::report()(
                &format!("swap_touch_{name}_longest"),
                longest * 1000.0,
                "ms",
            );
            0
        });
        let elapsed = start.elapsed();
        report(
            &format!("swap_touch_{name}"),
            elapsed.as_secs_f64() * 1000.0,
            "ms",
        );
        report(
            &format!("swap_pswpout_{name}"),
            (vmstat("pswpout") - pswpout) as f64,
            "pages",
        );
        report(
            &format!("swap_pswpin_{name}"),
            (vmstat("pswpin") - pswpin) as f64,
            "pages",
        );
    }

    // 64 MiB pushed out by other memory, so that neither kernel has them
    // in its swap cache. The child that takes the memory has no share of
    // them, which would keep them there.
    let pages = 16384;
    let region = private(pages);
    check(
        "MADV_DONTFORK",
        region.advise(0..pages, MADV_DONTFORK),
        Ok(()),
    );
    fill(&region, 0..pages, 92);
    // Pages that were used since the kernel last looked stay the first time it
    // comes by, and it may have enough before it does so again. So one child
    // after the other presses until most are out.
    let pressed = |region: &Region| {
        const PRESSES: usize = 3;
        let mut out = 0;
        for _ in 0..PRESSES {
            in_child("pressing", || {
                let other = private(pages_of(memory()));
                fill(&other, 0..other.pages, 0);
                0
            });
            out = count_swapped(region, 0..region.pages);
            if out * 2 >= region.pages {
                return;
            }
        }
        fail(format!("only {out} of {} pages went to swap", region.pages));
    };

    // Faults at random pages, each of which reads its page alone.
    let cluster = |pages: u32| {
        fs::write("/proc/sys/vm/page-cluster", format!("{pages}\n"))
            .unwrap_or_else(|err| fail(format!("page-cluster: {err}")))
    };
    cluster(0);
    pressed(&region);
    report(
        "swap_cached_after_pressure",
        meminfo("SwapCached") as f64,
        "kB",
    );
    let entries = pagemap(&region, 0..pages);
    let mut out: Vec<usize> = (0..pages)
        .filter(|&page| entries[page] & SWAPPED != 0)
        .collect();
    let mut at = 0x9e37_79b9u64;
    for last in (1..out.len()).rev() {
        at = at
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        out.swap(last, (at >> 33) as usize % (last + 1));
    }
    out.truncate(2048);
    let start = Instant::now();
    for &page in &out {
        // SAFETY: the page is in the region.
        let first = unsafe { region.page(page).cast::<u64>().read_volatile() };
        if first != word(92, page, 0) {
            fail(format!("page {page} came back wrong"));
        }
    }
    let micros = start.elapsed().as_secs_f64() * 1e6 / out.len() as f64;
    report("swap_fault_random", micros, "us");

    // Every page in order, without and with reading ahead.
    for ahead in [0, 3] {
        cluster(ahead);
        pressed(&region);
        let start = Instant::now();
        expect(&region, 0..pages, Some(92), "pages read in order");
        let elapsed = start.elapsed();
        report(
            &format!("swap_read_cluster{ahead}"),
            cases::bench::mib_per_second(pages * PAGE, elapsed),
            "MiB/s",
        );
    }
    drop(region);
    area.off();
}

// Swap on a disk in memory.

/// A disk in memory with a size, which goes with this.
struct InMemory {
    number: String,
    path: String,
}

impl InMemory {
    /// Compressed as the kernel does unless told otherwise. Linux has zstd then,
    /// and runs out of memory in `forked` with lz4.
    fn of(bytes: u64) -> InMemory {
        InMemory::with(None, bytes)
    }

    fn with(algorithm: Option<&str>, bytes: u64) -> InMemory {
        if !std::path::Path::new("/sys/class").exists() {
            must(mount("sysfs", "/sys", "sysfs", 0), "a mount of sysfs");
        }
        let number = fs::read_to_string("/sys/class/zram-control/hot_add")
            .unwrap_or_else(|err| fail(format!("hot_add: {err}")));
        let number = number.trim().to_string();
        let path = format!("/dev/zram{number}");
        let disk = InMemory { number, path };
        if let Some(name) = algorithm {
            disk.set("comp_algorithm", name);
        }
        disk.set("disksize", &bytes.to_string());
        disk
    }

    fn file(&self, name: &str) -> String {
        format!("/sys/block/zram{}/{name}", self.number)
    }

    fn set(&self, name: &str, value: &str) {
        fs::write(self.file(name), value).unwrap_or_else(|err| fail(format!("{name}: {err}")));
    }

    /// The bytes written to it, what they came to, and the memory for that.
    fn holds(&self) -> [u64; 3] {
        let text = fs::read_to_string(self.file("mm_stat"))
            .unwrap_or_else(|err| fail(format!("mm_stat: {err}")));
        let mut numbers = text.split_whitespace().map(|word| word.parse().ok());
        [(); 3].map(|()| {
            let number = numbers.next().flatten();
            number.unwrap_or_else(|| fail(format!("mm_stat says {text:?}")))
        })
    }
}

impl Drop for InMemory {
    fn drop(&mut self) {
        let _ = swapoff(&self.path);
        let _ = fs::write("/sys/class/zram-control/hot_remove", &self.number);
    }
}

/// How many words of a page follow from another each, as a divisor: all of them
/// are like noise, or one in four, so that the page comes to a third.
const NOISE: usize = 1;
const TEXT: usize = 4;

fn mixed_word(page: usize, at: usize, like: usize) -> u64 {
    match at % like {
        0 => Rng(((page * WORDS + at) as u64) << 1).next(),
        _ => 0x6170_2061_206e_6920,
    }
}

fn fill_mixed(region: &Region, pages: Range<usize>, like: usize) {
    for page in pages {
        let words = region.page(page).cast::<u64>();
        for at in 0..WORDS {
            // SAFETY: the caller names pages of the region.
            unsafe { words.add(at).write_volatile(mixed_word(page, at, like)) };
        }
    }
}

fn expect_mixed(region: &Region, pages: Range<usize>, like: usize, what: &str) {
    for page in pages {
        let words = region.page(page).cast::<u64>();
        for at in 0..WORDS {
            // SAFETY: the caller names pages of the region.
            let got = unsafe { words.add(at).read_volatile() };
            if got != mixed_word(page, at, like) {
                fail(format!("{what}: word {at} of page {page} is {got:#x}"));
            }
        }
    }
}

/// Swap on a disk in memory: what other cases do on a disk, more pages than the
/// machine has memory for, and pages that the disk may not take.
fn in_memory(seed: u64, steps: usize) {
    let disk = InMemory::of(memory() * 2);
    forked(&disk.path);
    racing_off(&disk.path);
    stress(&disk.path, seed, steps);
    compressed(&disk);
    drop(disk);
    let disk = InMemory::with(Some("zstd"), memory() * 2);
    stress(&disk.path, seed, steps);
    compressed(&disk);
}

fn compressed(disk: &InMemory) {
    let area = Area::on(&disk.path, 0);
    let pages = pages_of(memory() * 3 / 2);
    in_child("memory that is compressed", || {
        let region = private(pages);
        fill_mixed(&region, 0..pages, TEXT);
        let [written, packed, used] = disk.holds();
        if written < memory() / 4 || packed * 2 > written || used * 2 > written {
            fail(format!(
                "{written} bytes came to {packed}, which take {used}"
            ));
        }
        expect_mixed(&region, 0..pages, TEXT, "compressed memory");
        0
    });
    // What is left are the header of the area and pages of other programs.
    until("the program's pages are gone from the disk", || {
        disk.holds()[0] <= memory() / 16
    });

    let region = private(4096);
    fill_mixed(&region, 0..region.pages, NOISE);
    disk.set("mem_limit", "4M");
    let _ = region.advise(0..region.pages, MADV_PAGEOUT);
    let [_, _, used] = disk.holds();
    if used > 4 * MIB as u64 {
        fail(format!("{used} bytes in use, and 4 MiB allowed"));
    }
    expect_mixed(&region, 0..region.pages, NOISE, "pages with a limit");
    disk.set("mem_limit", "0");
    page_out(&region, 0..region.pages);
    expect_mixed(&region, 0..region.pages, NOISE, "pages without a limit");
    drop(region);
    area.off();
}

/// A program takes all memory while swap is a disk in memory, with pages that
/// become smaller there and with pages that do not. It must end by itself, also
/// if the disk has slots left and only no memory for them.
fn in_memory_hogs() {
    const LONGEST: Duration = Duration::from_secs(40);
    let mut report = report();
    must_lock();
    for (name, like) in [("text", TEXT), ("noise", NOISE)] {
        let disk = InMemory::of(memory() * 2);
        let area = Area::on(&disk.path, 0);
        let held = shared::<1>();
        let start = Instant::now();
        let taker = sys::spawn(|| {
            end_with_parent();
            unlock();
            loop {
                let more = private(256);
                fill_mixed(&more, 0..more.pages, like);
                std::mem::forget(more);
                held[0].fetch_add(1, Ordering::SeqCst);
            }
        });
        let mut most = [0; 3];
        let mut has_gone = false;
        while !has_gone && start.elapsed() < LONGEST {
            std::thread::sleep(Duration::from_millis(10));
            let holds = disk.holds();
            most = [0, 1, 2].map(|at| holds[at].max(most[at]));
            has_gone = has_ended(taker);
        }
        let took = start.elapsed().as_secs_f64();
        if !has_gone {
            // SAFETY: a signal to a child that nobody has reaped.
            unsafe { sys::kill(taker, SIGKILL) };
        }
        sys::wait(taker);
        let held = held[0].load(Ordering::SeqCst) as f64;
        let mib = |bytes: u64| bytes as f64 / MIB as f64;
        for (what, value, unit) in [
            ("ended", took, "s"),
            ("held", held, "MiB"),
            ("written", mib(most[0]), "MiB"),
            ("used", mib(most[2]), "MiB"),
        ] {
            report(&format!("swap_in_memory_{name}_{what}"), value, unit);
        }
        check("whether the hog ended by itself", has_gone, true);
        area.off();
    }
    unlock();
}

// What the review of swap's failure paths and races checks.

/// An area of fewer slots than a reclaim looks at in one go: a group's
/// `memory.reclaim` sends its pages there and they come back, and pages
/// that do not fit stay in memory.
fn small(disk: &str) {
    let _ = swapoff(disk);
    let pages: u64 = 2048;
    mkswap(disk, pages, &[]);
    swapon(disk, 0).unwrap_or_else(|errno| fail(format!("swapon {disk} failed with {errno}")));
    let area = Area { path: disk.into() };
    check("the size of a small area", swaps()[0].size, (pages - 1) * 4);
    let group = Group::new("small", "+memory");
    let (ready, done) = sys::pipe_pair();
    let (hold, stop) = sys::pipe_pair();
    let held = 1024;
    let child = spawn_in(&group, move || {
        close(ready);
        close(stop);
        let region = private(held);
        fill(&region, 0..held, 93);
        close(done);
        let _ = sys::read_to_end(hold);
        match wrong_at(region.at, 0..held, Some(93)) {
            Some((page, at, got)) => {
                eprintln!("word {at} of page {page} is {got:#x} after memory.reclaim");
                1
            }
            None => 0,
        }
    });
    close(done);
    close(hold);
    let _ = sys::read_to_end(ready);
    close(ready);
    match group.write("memory.reclaim", 2 * MIB) {
        Ok(()) | Err(EAGAIN) => {}
        Err(errno) => fail(format!("memory.reclaim failed with {errno}")),
    }
    if group.number("memory.swap.current", "") == 0 {
        fail("memory.reclaim put nothing of the group on a small area");
    }
    close(stop);
    check("the child", sys::exit_code(sys::wait(child)), Some(0));
    drop(group);

    let region = private(3000);
    fill(&region, 0..3000, 94);
    let _ = region.advise(0..3000, MADV_PAGEOUT);
    let out = count_swapped(&region, 0..3000) as u64;
    if out == 0 || out > pages - 1 {
        fail(format!(
            "{out} pages went to an area of {} slots",
            pages - 1
        ));
    }
    expect(&region, 0..3000, Some(94), "pages beyond a full small area");
    drop(region);
    area.off();
}

/// What a word on swap starts with, in the first four bytes of its page.
const UNTOUCHED: u32 = 0x5a5a_5a5a;

/// A page of its own, on swap, whose first four bytes hold `UNTOUCHED`.
fn word_on_swap() -> Region {
    let region = private(1);
    fill(&region, 0..1, 95);
    // SAFETY: the page is the region's.
    unsafe { region.at.cast::<u32>().write_volatile(UNTOUCHED) };
    swap_one(region.at as u64, PAGE as u64, "the word on swap");
    region
}

/// The first four bytes of `region`.
fn first_word(region: &Region) -> u32 {
    // SAFETY: the region has a page.
    unsafe { region.at.cast::<u32>().read_volatile() }
}

/// What the kernel reads and writes of a program's memory for it reaches
/// pages on swap: the word that `set_tid_address` names when the thread
/// ends, which `pthread_join` waits on, the one `CLONE_CHILD_SETTID`
/// names in a child, futex words, and the arguments and environment that
/// `/proc/<pid>/cmdline` and `environ` show.
fn reach(disk: &str) {
    let area = Area::on(disk, 0);
    // Linux batches new pages per CPU. MADV_PAGEOUT drains only the
    // local batch, so stay on the CPU that faults the words in and
    // have hold-args inherit that affinity before exec fills its stack.
    cpu::pin(cpu::current());
    cleared_at_exit();
    set_in_child();
    futex_words();
    arguments();
    area.off();
}

/// Put at least one page of this range on swap before the kernel reads
/// it. MADV_PAGEOUT can skip a busy page. Ask again without touching
/// the pages and faulting them in.
fn swap_one(first: u64, len: u64, what: &str) {
    until(what, || {
        call(Sys::madvise, [first, len, MADV_PAGEOUT as u64])
            .unwrap_or_else(|errno| fail(format!("MADV_PAGEOUT failed with {errno}")));
        pagemap_at(first, len as usize / PAGE)
            .iter()
            .any(|entry| entry & SWAPPED != 0)
    });
}

/// A thread whose `clear_child_tid` word is on swap ends: the word is 0.
fn cleared_at_exit() {
    let region = word_on_swap();
    let address = region.at as u64;
    let (tid_of, tid) = std::sync::mpsc::channel();
    let _ = std::thread::spawn(move || {
        let _ = tid_of.send(call(Sys::gettid, []).unwrap_or(0));
        let _ = call(Sys::set_tid_address, [address]);
        // Ends this thread alone, before the C library would.
        let _ = call(Sys::exit, [0]);
        unreachable!("exit returned");
    });
    let tid = tid
        .recv()
        .unwrap_or_else(|_| fail("the thread said no tid"));
    // Without a look at the word, which would bring it back.
    let start = Instant::now();
    while fs::exists(format!("/proc/self/task/{tid}")).unwrap_or(false) {
        if start.elapsed() > Duration::from_secs(10) {
            fail("a thread that called exit goes on");
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    check(
        "the clear_child_tid word on swap of a thread that ended",
        first_word(&region),
        0,
    );
}

/// A child of `clone` with `CLONE_CHILD_SETTID` finds its tid in the word,
/// which was on swap.
fn set_in_child() {
    const CLONE_CHILD_SETTID: u64 = 0x0100_0000;
    const SIGCHLD: u64 = 17;
    let region = word_on_swap();
    let (flags, address) = (CLONE_CHILD_SETTID | SIGCHLD, region.at as u64);
    let args = match cfg!(target_arch = "x86_64") {
        true => [flags, 0, 0, address, 0],
        false => [flags, 0, 0, 0, address],
    };
    match call(Sys::clone, args) {
        Ok(0) => {
            let tid = call(Sys::gettid, []).unwrap_or(0) as u32;
            let status = if first_word(&region) == tid { 0 } else { 1 };
            // SAFETY: the child ends here, as a child of fork would.
            unsafe { sys::_exit(status) }
        }
        Ok(child) => check(
            "the word on swap that CLONE_CHILD_SETTID names, in the child",
            sys::exit_code(sys::wait(child as sys::Pid)),
            Some(0),
        ),
        Err(errno) => fail(format!("clone failed with {errno}")),
    }
}

/// `FUTEX_WAIT` and `FUTEX_CMP_REQUEUE` compare a word on swap.
fn futex_words() {
    const FUTEX_WAIT_PRIVATE: u64 = 128;
    const FUTEX_CMP_REQUEUE_PRIVATE: u64 = 4 | 128;
    let region = word_on_swap();
    let address = region.at as u64;
    let timeout = [0i64, 20_000_000];
    let waited = call(
        Sys::futex,
        [
            address,
            FUTEX_WAIT_PRIVATE,
            u64::from(UNTOUCHED),
            timeout.as_ptr() as u64,
            0,
            0,
        ],
    );
    check("FUTEX_WAIT on a word on swap", waited, Err(ETIMEDOUT));
    swap_one(region.at as u64, PAGE as u64, "the word on swap");
    let requeued = call(
        Sys::futex,
        [
            address,
            FUTEX_CMP_REQUEUE_PRIVATE,
            1,
            1,
            address + 4,
            u64::from(UNTOUCHED),
        ],
    );
    check("FUTEX_CMP_REQUEUE on a word on swap", requeued, Ok(0));
}

/// A program whose arguments and environment are on swap: `cmdline` and
/// `environ` show them.
fn arguments() {
    let argument = "a".repeat(8 * PAGE);
    let variable = "e".repeat(8 * PAGE);
    let mut child = Command::new("/libexec/swap")
        .args(["hold-args", &argument])
        .env("SWAP_HELD", &variable)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap_or_else(|err| fail(format!("/libexec/swap hold-args: {err}")));
    let mut line = String::new();
    let out = child.stdout.take().expect("a pipe");
    BufReader::new(out)
        .read_line(&mut line)
        .unwrap_or_else(|err| fail(format!("reading what hold-args says: {err}")));
    if line != "ready\n" {
        fail(format!("hold-args says {line:?}"));
    }
    let pid = child.id();
    let read = |file: &str| {
        fs::read(format!("/proc/{pid}/{file}"))
            .unwrap_or_else(|err| fail(format!("/proc/{pid}/{file}: {err}")))
    };
    let wanted = format!("/libexec/swap\0hold-args\0{argument}\0");
    let cmdline = read("cmdline");
    if cmdline != wanted.as_bytes() {
        fail(format!(
            "cmdline of arguments on swap is {} bytes and not {}",
            cmdline.len(),
            wanted.len()
        ));
    }
    let wanted = format!("SWAP_HELD={variable}\0");
    let environ = read("environ");
    if !environ
        .windows(wanted.len())
        .any(|place| place == wanted.as_bytes())
    {
        fail(format!(
            "environ of an environment on swap, of {} bytes, leaves out SWAP_HELD",
            environ.len()
        ));
    }
    drop(child.stdin.take());
    let status = child
        .wait()
        .unwrap_or_else(|err| fail(format!("waiting for hold-args: {err}")));
    check("hold-args", status.code(), Some(0));
}

/// Pushes the pages that hold nothing but the arguments and environment of
/// this program out, says `ready`, and waits for the end of its input.
fn hold_args() {
    let stat = fs::read_to_string("/proc/self/stat")
        .unwrap_or_else(|err| fail(format!("/proc/self/stat: {err}")));
    let after = &stat[stat.rfind(')').expect("a name") + 2..];
    // The first is field 3; `arg_start` is 48 and `env_end` 51.
    let fields: Vec<u64> = after
        .split_whitespace()
        .map(|field| field.parse().unwrap_or(0))
        .collect();
    let (start, end) = (fields[45], fields[48]);
    let page = PAGE as u64;
    let (first, last) = (start.div_ceil(page) * page, end / page * page);
    if last <= first {
        fail(format!(
            "arguments from {start:#x} to {end:#x} fill no page"
        ));
    }
    swap_one(first, last - first, "a page of the arguments on swap");
    println!("ready");
    let _ = std::io::stdout().flush();
    let _ = std::io::Read::read_to_end(&mut std::io::stdin(), &mut Vec::new());
}

/// A group that may put nothing on swap, at its limit over and over, and
/// whose `memory.reclaim` fails, leaves swap to the others: a process of
/// another group that reads into more memory than its limit, and needs
/// swap for it, goes on.
fn limited(disk: &str) {
    let area = Area::on(disk, 0);
    let stuck = Group::new("stuck", "+memory");
    stuck.set("memory.max", 8 * MIB);
    stuck.set("memory.swap.max", 0);
    let needy = Group::new("needy", "+memory");
    needy.set("memory.max", 32 * MIB);

    // What the needy one reads, in memory before it does, so that those
    // pages are not its group's to give back.
    const SOURCE: &str = "/swap-source";
    let source = private(256);
    fill(&source, 0..256, 96);
    // SAFETY: the region is 256 pages long.
    let bytes = unsafe { std::slice::from_raw_parts(source.at, 256 * PAGE) };
    fs::write(SOURCE, bytes).unwrap_or_else(|err| fail(format!("{SOURCE}: {err}")));
    drop(source);
    let _ = fs::read(SOURCE);

    let done = shared::<1>();
    let pressing = sys::spawn(|| {
        end_with_parent();
        let _held = spawn_in(&stuck, || {
            let region = private(4 * MIB / PAGE);
            fill(&region, 0..region.pages, 97);
            loop {
                // SAFETY: pause only waits.
                unsafe { sys::pause() };
            }
        });
        while done[0].load(Ordering::SeqCst) == 0 {
            let _ = stuck.write("memory.reclaim", MIB);
            let over = spawn_in(&stuck, || {
                let region = private(16 * MIB / PAGE);
                fill(&region, 0..region.pages, 98);
                0
            });
            let _ = sys::wait(over);
        }
        0
    });

    let reader = spawn_in(&needy, || {
        let file = File::open(SOURCE).unwrap_or_else(|err| fail(format!("{SOURCE}: {err}")));
        let chunks = 64;
        let region = private(chunks * 256);
        for round in 0..3 {
            for chunk in 0..chunks {
                // SAFETY: the chunk lies in the region.
                let into =
                    unsafe { std::slice::from_raw_parts_mut(region.page(chunk * 256), 256 * PAGE) };
                if let Err(err) = file.read_exact_at(into, 0) {
                    eprintln!("reading chunk {chunk} of round {round}: {err}");
                    return 1;
                }
            }
            for chunk in 0..chunks {
                let base = region.page(chunk * 256);
                if let Some((page, at, got)) = wrong_at(base, 0..256, Some(96)) {
                    eprintln!(
                        "round {round}: word {at} of page {page} of chunk {chunk} is {got:#x}"
                    );
                    return 1;
                }
            }
        }
        0
    });
    let status = sys::wait(reader);
    done[0].store(1, Ordering::SeqCst);
    let _ = sys::wait(pressing);
    let _ = fs::remove_file(SOURCE);
    if sys::exit_code(status) != Some(0) {
        fail(format!(
            "a process that needed swap beside a group that may have none ended with {status:#x}"
        ));
    }
    drop((stuck, needy));
    area.off();
}

/// A process whose group has both its memory and its swap in use, with nobody
/// left to end, needs its pages back from swap or from a file. It gets no
/// signal and goes on once there is room.
///
/// The pages have to be out of memory by then, or the faults take no more of
/// it. Linux keeps a page that it wrote to swap until it looks for some to
/// free, and does not look at private memory in a group that has all its swap.
/// So the group may have more swap until the pages are gone.
///
/// A CPU of Linux has up to 64 pages that count as the group's already and go
/// to a fault past the limit, also ones that it took back after the limit was
/// set. So some of the pages may come there, but not all.
fn full(disk: &str) {
    const FILE: &str = "/swap-full";
    const PAGES: usize = 2 * MIB / PAGE;
    let area = Area::on(disk, 0);
    fs::write(FILE, vec![1; PAGES * PAGE]).unwrap_or_else(|err| fail(format!("{FILE}: {err}")));
    let file = File::open(FILE).unwrap_or_else(|err| fail(format!("{FILE}: {err}")));
    let _ = file.sync_all();
    for of_file in [false, true] {
        let whose = if of_file { "a file" } else { "swap" };
        let group = Group::new("full", "+memory");
        group.set("memory.max", 16 * MIB);
        group.set("memory.swap.max", 4 * MIB);
        let [step, got] = shared::<2>();
        let child = spawn_in(&group, || {
            end_with_parent();
            groups::adjust(-1000);
            // `memory.reclaim` takes pages of the program as well, and one that
            // it needs while the group is full would not come back.
            lock_all(MCL_CURRENT);
            let rest = groups::memfd();
            let mapped = Region::map(PAGES, PROT_READ, MAP_SHARED, file.as_raw_fd());
            let mapped = mapped.unwrap_or_else(|errno| fail(format!("mmap failed with {errno}")));
            let region = private(PAGES);
            fill(&region, 0..PAGES, 99);
            let _ = region.advise(0..PAGES, MADV_PAGEOUT);
            let in_memory = |region: &Region| {
                let resident = region.resident();
                let resident =
                    resident.unwrap_or_else(|errno| fail(format!("mincore failed with {errno}")));
                resident.contains(&true)
            };
            until("the pages of swap and of the file out of memory", || {
                let _ = call(Sys::fadvise64, [file.as_raw_fd() as u64, 0, 0, DONTNEED]);
                let _ = group.write("memory.reclaim", MIB);
                let entries = pagemap(&region, 0..PAGES);
                entries.iter().all(|entry| entry & SWAPPED != 0)
                    && !in_memory(&region)
                    && !in_memory(&mapped)
            });
            group.set("memory.swap.max", 0);
            let filled = groups::fill(&rest, 32 * MIB as u64);
            let error = filled.err().and_then(|err| err.raw_os_error());
            check("a group that is full", error, Some(ENOMEM));
            step.store(1, Ordering::SeqCst);
            until("a lower limit", || step.load(Ordering::SeqCst) == 2);
            for page in 0..PAGES {
                match of_file {
                    true => check("a page of the file", mapped.get(page), 1),
                    false => expect(&region, page..page + 1, Some(99), "a page from swap"),
                }
                got.store(page as u64 + 1, Ordering::SeqCst);
            }
            step.store(3, Ordering::SeqCst);
            0
        });
        until("a full group", || {
            step.load(Ordering::SeqCst) != 0 || !alive(child)
        });
        group.set("memory.max", 8 * MIB);
        step.store(2, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(200));
        if !alive(child) {
            let status = sys::wait(child);
            fail(format!(
                "a process that needed pages of {whose} ended with {status:#x}"
            ));
        }
        check(
            &format!("the pages of {whose} past the limit"),
            step.load(Ordering::SeqCst),
            2,
        );
        if is_epitaph() {
            check("pages past the limit", got.load(Ordering::SeqCst), 0);
        }
        group.set("memory.max", 64 * MIB);
        check(
            &format!("a process with room for the pages of {whose}"),
            sys::exit_code(sys::wait(child)),
            Some(0),
        );
    }
    let _ = fs::remove_file(FILE);
    area.off();
}

fn shell(script: &str) {
    let status = Command::new("/bin/sh")
        .args([
            "-c",
            &format!("PATH=/nix/profile/disk:/nix/profile/bin:/bin; {script}"),
        ])
        .status()
        .unwrap_or_else(|err| fail(format!("{script}: {err}")));
    if !status.success() {
        fail(format!("{script}: {status}"));
    }
}

/// Swap files on a filesystem with blocks of 1 KiB, whose extents need not
/// start on a page of the disk. Swap takes the pages that the file has whole,
/// and writes to nothing else there.
fn small_blocks(disk: &str) {
    const MOUNT: &str = "/swap-blocks";
    const FILE: &str = "/swap-blocks/swapfile";
    const OTHER: &str = "/swap-blocks/other";
    const PAGES: usize = 2048;
    /// Not a multiple of a page.
    const PIECE: usize = 5 << 10;
    let _ = swapoff(disk);
    // With blocks this small, mke2fs makes a larger orphan file than Linux
    // mounts.
    shell(&format!(
        "umount {MOUNT} 2>/dev/null; mkfs.ext4 -q -F -b 1024 -O ^orphan_file {disk} && \
         mkdir -p {MOUNT} && \
         mount -t ext4 {disk} {MOUNT}"
    ));
    // Both files grow by turns, so that the blocks of one are beside those of
    // the other.
    let create = |path| File::create(path).unwrap_or_else(|err| fail(format!("{path}: {err}")));
    let (mut file, mut other) = (create(FILE), create(OTHER));
    let mut left = PAGES * PAGE;
    while left != 0 {
        let len = left.min(PIECE * 100);
        for (to, byte) in [(&mut file, 0), (&mut other, 7)] {
            for piece in vec![byte; len].chunks(PIECE) {
                let written = to.write_all(piece).and_then(|()| match left % 3 {
                    0 => to.sync_data(),
                    _ => Ok(()),
                });
                written.unwrap_or_else(|err| fail(format!("writing below {MOUNT}: {err}")));
            }
        }
        left -= len;
    }
    drop((file, other));
    mkswap(FILE, PAGES as u64, &[]);
    swapon(FILE, 0).unwrap_or_else(|errno| fail(format!("swapon {FILE} failed with {errno}")));
    let area = Area { path: FILE.into() };
    let size = swaps()[0].size;
    if size == 0 || size > (PAGES as u64 - 1) * 4 {
        fail(format!("an area of {size} KiB in a file of {PAGES} pages"));
    }
    let region = private(PAGES * 2);
    fill(&region, 0..PAGES * 2, 111);
    let _ = region.advise(0..PAGES * 2, MADV_PAGEOUT);
    let out = count_swapped(&region, 0..PAGES * 2) as u64;
    if out == 0 || out > size / 4 {
        fail(format!("{out} pages went to an area of {size} KiB"));
    }
    expect(&region, 0..PAGES * 2, Some(111), "pages of the file");
    drop(region);
    area.off();
    // The filesystem's own check reads the disk, and this the other file.
    shell(&format!(
        "umount {MOUNT} && e2fsck -fn {disk} && mount -t ext4 {disk} {MOUNT}"
    ));
    let kept = fs::read(OTHER).unwrap_or_else(|err| fail(format!("{OTHER}: {err}")));
    check("the length of the other file", kept.len(), PAGES * PAGE);
    if let Some(at) = kept.iter().position(|&byte| byte != 7) {
        fail(format!("byte {at} of the other file is {}", kept[at]));
    }

    // A hole behind what the header asks for.
    let file = open_writable(FILE, 0);
    let grown = file.set_len((PAGES * PAGE * 2) as u64);
    grown.unwrap_or_else(|err| fail(format!("truncating {FILE}: {err}")));
    drop(file);
    check("swapon of a file with a hole", swapon(FILE, 0), Err(EINVAL));
    shell(&format!("umount {MOUNT} && rmdir {MOUNT}"));
}

/// A swap file on an ext4 filesystem that a loop device holds is refused,
/// as a loop device is: writing to it allocates memory. Linux takes it.
fn on_loop(_disk: &str) {
    const IMAGE: &str = "/swap-loop.img";
    const MOUNT: &str = "/swap-loop";
    const FILE: &str = "/swap-loop/swapfile";
    shell(&format!(
        "umount {MOUNT} 2>/dev/null; rm -f {IMAGE}; truncate -s 32M {IMAGE} && \
         mkfs.ext4 -q -F -b 4096 {IMAGE} && mkdir -p {MOUNT} && \
         mount -t ext4 -o loop {IMAGE} {MOUNT} && \
         dd if=/dev/zero of={FILE} bs=1M count=8 conv=fsync status=none"
    ));
    mkswap(FILE, 2048, &[]);
    let result = swapon(FILE, 0);
    if result.is_ok() {
        swapoff(FILE).unwrap_or_else(|errno| fail(format!("swapoff {FILE} failed with {errno}")));
    }
    let wanted = if is_epitaph() { Err(EINVAL) } else { Ok(()) };
    check("swapon of a file on a loop device", result, wanted);
    shell(&format!("umount {MOUNT} && rm -f {IMAGE} && rmdir {MOUNT}"));
}

/// The slots on swap of `pages` of `region` in process `pid`, as its
/// pagemap says.
fn slots_in(pid: sys::Pid, region: &Region, pages: Range<usize>) -> Vec<Option<u64>> {
    let path = format!("/proc/{pid}/pagemap");
    let file = File::open(&path).unwrap_or_else(|err| fail(format!("{path}: {err}")));
    let mut bytes = vec![0u8; pages.len() * 8];
    let first = region.page(pages.start) as u64 / PAGE as u64;
    file.read_exact_at(&mut bytes, first * 8)
        .unwrap_or_else(|err| fail(format!("reading {path}: {err}")));
    bytes
        .chunks(8)
        .map(|entry| u64::from_ne_bytes(entry.try_into().unwrap()))
        .map(|entry| (entry & SWAPPED != 0).then(|| slot_of(entry).1))
        .collect()
}

/// `process_vm_readv` of `pages` of `region` in process `pid` into `local`.
fn read_remote(
    pid: sys::Pid,
    local: &Region,
    region: &Region,
    pages: Range<usize>,
) -> Result<u64, i32> {
    let len = (pages.len() * PAGE) as u64;
    let mine = [local.at as u64, len];
    let theirs = [region.page(pages.start) as u64, len];
    call(
        Sys::process_vm_readv,
        [
            pid as u64,
            mine.as_ptr() as u64,
            1,
            theirs.as_ptr() as u64,
            1,
            0,
        ],
    )
}

/// Turns on the small disk that fails some writes and reads, with `bad`
/// pages that are never used.
fn faulty_area(bad: &[u32]) -> Area {
    let _ = swapoff(FAULTY_DISK);
    mkswap(FAULTY_DISK, pages_in(FAULTY_DISK), bad);
    swapon(FAULTY_DISK, 0)
        .unwrap_or_else(|errno| fail(format!("swapon {FAULTY_DISK} failed with {errno}")));
    Area {
        path: FAULTY_DISK.into(),
    }
}

/// A disk that fails some writes and reads. Pages whose writes failed stay
/// in memory and hold what they did, and those whose reads fail cannot be
/// read with `process_vm_readv`. Once nothing names them their slots are
/// free and the group's swap is given back, also when the last entry goes
/// while the write or the read is under way.
fn failing(_disk: &str) {
    let group = Group::new("failing", "+memory");

    // Slots are given out from the first, whose writes fail.
    let area = faulty_area(&[]);
    let writer = spawn_in(&group, || {
        let region = private(64);
        fill(&region, 0..64, 101);
        let _ = region.advise(0..64, MADV_PAGEOUT);
        expect(&region, 0..64, Some(101), "pages whose writes failed");
        drop(region);
        // munmap while MADV_PAGEOUT writes.
        for round in 0..24usize {
            let region = private(8);
            fill(&region, 0..8, 102);
            let (at, len) = (region.at as u64, (8 * PAGE) as u64);
            let started = AtomicBool::new(false);
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    started.store(true, Ordering::SeqCst);
                    let _ = call(Sys::madvise, [at, len, MADV_PAGEOUT as u64]);
                });
                scope.spawn(|| {
                    while !started.load(Ordering::SeqCst) {
                        std::hint::spin_loop();
                    }
                    for _ in 0..(round % 8) * 2000 {
                        std::hint::spin_loop();
                    }
                    let _ = call(Sys::munmap, [at, len]);
                });
            });
            std::mem::forget(region);
        }
        0
    });
    check("the writer", sys::exit_code(sys::wait(writer)), Some(0));
    all_given_back(&group, "after failed writes");
    area.off();

    // Past the slots whose writes fail, to those whose reads do: each
    // round's child frees its pages while another process reads them.
    let skipped: Vec<u32> = (FAILED_WRITES.start as u32..FAILED_WRITES.end as u32).collect();
    let area = faulty_area(&skipped);
    for round in 0..24usize {
        let (ready, done) = sys::pipe_pair();
        let (go, going) = sys::pipe_pair();
        let pages = 8;
        let region = private(pages);
        let child = spawn_in(&group, || {
            end_with_parent();
            close(ready);
            close(going);
            fill(&region, 0..pages, 103);
            let _ = region.advise(0..pages, MADV_PAGEOUT);
            close(done);
            let mut byte = [0u8];
            // SAFETY: a read into a byte of this function.
            unsafe { sys::read(go, byte.as_mut_ptr().cast(), 1) };
            for _ in 0..(round % 8) * 1000 {
                std::hint::spin_loop();
            }
            region.unmap(0..pages);
            0
        });
        close(done);
        close(go);
        let _ = sys::read_to_end(ready);
        close(ready);
        let local = private(pages);
        sys::write_all(going, b"g").unwrap_or_else(|err| fail(format!("go: {err}")));
        let _ = read_remote(child, &local, &region, 0..pages);
        close(going);
        check(
            "a child that freed pages being read",
            sys::exit_code(sys::wait(child)),
            Some(0),
        );
    }
    all_given_back(&group, "after failed reads");

    // Each page reads back as it was, unless its slot fails reads.
    let (ready, done) = sys::pipe_pair();
    let (hold, stop) = sys::pipe_pair();
    let pages = 128;
    let region = private(pages);
    let child = spawn_in(&group, || {
        end_with_parent();
        close(ready);
        close(stop);
        fill(&region, 0..pages, 104);
        let _ = region.advise(0..pages, MADV_PAGEOUT);
        close(done);
        let _ = sys::read_to_end(hold);
        0
    });
    close(done);
    close(hold);
    let _ = sys::read_to_end(ready);
    close(ready);
    let slots = slots_in(child, &region, 0..pages);
    let local = private(1);
    let mut failed = 0;
    for (page, slot) in slots.into_iter().enumerate() {
        let read = read_remote(child, &local, &region, page..page + 1);
        let fails = slot.is_some_and(|slot| FAILED_READS.contains(&slot));
        match read {
            Ok(_) => {
                let base = local.at.wrapping_sub(page * PAGE);
                if let Some((_, at, got)) = wrong_at(base, page..page + 1, Some(104)) {
                    fail(format!("word {at} of page {page} read back as {got:#x}"));
                }
                // Linux may still have the page in memory.
                if fails && is_epitaph() {
                    fail(format!(
                        "page {page} read back from slot {slot:?}, which fails"
                    ));
                }
            }
            Err(EFAULT) if fails => failed += 1,
            Err(errno) => fail(format!(
                "reading page {page} in slot {slot:?} failed with {errno}"
            )),
        }
    }
    if is_epitaph() && failed == 0 {
        fail("no page went to a slot that fails reads");
    }
    close(stop);
    check("the child", sys::exit_code(sys::wait(child)), Some(0));
    all_given_back(&group, "at the end");
    drop(group);
    area.off();
}

/// Fails unless no slot of the only area is used, and `group`, whose
/// processes ended, has nothing on swap. Linux frees the slots of pages
/// that its swap cache still holds only when it takes those pages back,
/// whenever that is.
fn all_given_back(group: &Group, when: &str) {
    if is_epitaph() {
        check(&format!("swap used {when}"), swaps()[0].used, 0);
        check(
            &format!("the group's swap {when}"),
            group.number("memory.swap.current", ""),
            0,
        );
    }
}

/// `swapoff` and `swapon` over and over while a process pushes its pages
/// out and writes them: each `swapoff` ends, and every page holds what was
/// last written to it.
/// Stores to pages that came back read-only from swap while another thread
/// drops the same pages, one by one in the same order: the store's fault
/// takes the page from the swap cache as the drop lets the mapping's
/// reference go. Each page ends with the store or with zeros.
fn claim(disk: &str) {
    const PAGES: usize = 256;
    const ROUNDS: u64 = 200;
    const MARK: u64 = 0x00c1_a1a1_c1a1_a100;
    let area = Area::on(disk, 0);
    let region = private(PAGES);
    // SAFETY: the first word of a page of the region, which is aligned and
    // which both threads only reach as an atomic.
    let first = |page: usize| unsafe { AtomicU64::from_ptr(region.page(page).cast()) };
    for round in 1..=ROUNDS {
        fill(&region, 0..PAGES, round);
        // Linux may keep pages that faulted in a moment ago: those that go
        // are enough.
        if let Err(errno) = region.advise(0..PAGES, MADV_PAGEOUT) {
            fail(format!("MADV_PAGEOUT failed with {errno}"));
        }
        let out = count_swapped(&region, 0..PAGES);
        if out < PAGES / 2 {
            fail(format!(
                "round {round}: MADV_PAGEOUT left {} of {PAGES} pages",
                PAGES - out
            ));
        }
        // Back read-only, in the swap cache.
        expect(&region, 0..PAGES, Some(round), "a page read back");
        let go = AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                while !go.load(Ordering::Acquire) {
                    std::hint::spin_loop();
                }
                for page in 0..PAGES {
                    first(page).store(MARK, Ordering::Relaxed);
                }
            });
            scope.spawn(|| {
                while !go.load(Ordering::Acquire) {
                    std::hint::spin_loop();
                }
                for page in 0..PAGES {
                    if let Err(errno) = region.advise(page..page + 1, MADV_DONTNEED) {
                        fail(format!("MADV_DONTNEED failed with {errno}"));
                    }
                }
            });
            go.store(true, Ordering::Release);
        });
        for page in 0..PAGES {
            let got = first(page).load(Ordering::Relaxed);
            if got != MARK && got != 0 {
                fail(format!("round {round}, page {page}: got {got:#x}"));
            }
        }
    }
    drop(region);
    area.off();
}

fn racing_off(disk: &str) {
    let area = Area::on(disk, 0);
    let done = shared::<1>();
    let pages = 4096;
    let worker = sys::spawn(|| {
        end_with_parent();
        let region = private(pages);
        let mut seeds = vec![0u64; pages];
        let mut rng = Rng(0x0ff);
        let mut version = 1;
        let differs = |seeds: &[u64], range: Range<usize>| {
            range.into_iter().find_map(|page| {
                let seed = Some(seeds[page]).filter(|&seed| seed != 0);
                wrong_at(region.at, page..page + 1, seed)
            })
        };
        let mut steps = 0u64;
        while done[0].load(Ordering::SeqCst) == 0 {
            let range = rng.range(pages, 64);
            match rng.below(3) {
                0 => {
                    version += 1;
                    fill(&region, range.clone(), version);
                    seeds[range].fill(version);
                }
                1 => {
                    let _ = region.advise(range, MADV_PAGEOUT);
                }
                _ => {
                    if let Some((page, at, got)) = differs(&seeds, range) {
                        eprintln!("step {steps}: word {at} of page {page} is {got:#x}");
                        return 1;
                    }
                }
            }
            steps += 1;
        }
        if let Some((page, at, got)) = differs(&seeds, 0..pages) {
            eprintln!("at the end: word {at} of page {page} is {got:#x}");
            return 1;
        }
        0
    });
    let mut longest = Duration::ZERO;
    for round in 0..20 {
        std::thread::sleep(Duration::from_millis(20));
        let start = Instant::now();
        swapoff(disk).unwrap_or_else(|errno| fail(format!("swapoff {round} failed with {errno}")));
        longest = longest.max(start.elapsed());
        swapon(disk, 0).unwrap_or_else(|errno| fail(format!("swapon {round} failed with {errno}")));
    }
    let longest = longest.as_secs_f64() * 1000.0;
    cases::bench::report()("swap_racing_off_longest", longest, "ms");
    done[0].store(1, Ordering::SeqCst);
    check("the worker", sys::exit_code(sys::wait(worker)), Some(0));
    area.off();
}

/// Threads of one process, and of a child it forks, write and check pages
/// of a region that both together have no room for in memory, drop pieces
/// of it with `MADV_DONTNEED` and `MADV_FREE` and rewrite them, and push
/// pieces out with `MADV_PAGEOUT`, all at once. Each page has one thread
/// that writes it, which checks every word of it against what it last
/// wrote there, or zero where a drop came near it. From `seed`, `steps`
/// steps of each thread.
fn stress(disk: &str, seed: u64, steps: usize) {
    println!("seed {seed}, {steps} steps");
    let area = Area::on(disk, 0);
    // More than the machine holds, so that pages go out while they change.
    let pages = pages_of(memory() * 5 / 4);
    let region = private(pages);
    fill(&region, 0..pages, 1);
    let child = sys::spawn(|| {
        end_with_parent();
        stress_process(&region, seed ^ 0xc41d, steps, "the child");
        0
    });
    stress_process(&region, seed, steps, "the parent");
    check(
        "the forked child of the stress",
        sys::exit_code(sys::wait(child)),
        Some(0),
    );
    drop(region);
    area.off();
}

/// The threads of `stress` that write pages, each its own part of them.
const STRESS_WRITERS: usize = 3;

/// The threads of one process of `stress` on `region`, all of whose pages
/// hold what seed 1 writes.
fn stress_process(region: &Region, seed: u64, steps: usize, who: &str) {
    let pages = region.pages;
    // How often a drop of each page began or ended: odd while one is on.
    let drops: Vec<AtomicU32> = (0..pages).map(|_| AtomicU32::new(0)).collect();
    let part = pages.div_ceil(STRESS_WRITERS);
    std::thread::scope(|scope| {
        for writer in 0..STRESS_WRITERS {
            let drops = &drops;
            scope.spawn(move || {
                let own = writer * part..((writer + 1) * part).min(pages);
                Owner::new(region, drops, own, seed, writer, who).run(steps);
            });
        }
        scope.spawn(|| {
            let mut rng = Rng(seed ^ 0x9a9e_0047);
            for _ in 0..steps {
                let range = rng.range(pages, 256);
                let advice = match rng.below(8) {
                    0 => MADV_COLD,
                    _ => MADV_PAGEOUT,
                };
                if let Err(errno) = region.advise(range, advice) {
                    fail(format!("{who}: madvise {advice} failed with {errno}"));
                }
            }
        });
    });
}

/// One thread of `stress` that writes pages: what it knows of them.
struct Owner<'a> {
    region: &'a Region,
    drops: &'a [AtomicU32],
    own: Range<usize>,
    rng: Rng,
    seed: u64,
    writer: usize,
    who: &'a str,
    /// What each page of `own` was last written with.
    seeds: Vec<u64>,
    /// The count of drops of each page of `own` if none began or ended
    /// while it was last written: the page holds all of what was written
    /// while the count stays.
    settled: Vec<Option<u32>>,
    /// The seed of the next write, unique to the thread and the process.
    next: u64,
    step: usize,
}

impl<'a> Owner<'a> {
    fn new(
        region: &'a Region,
        drops: &'a [AtomicU32],
        own: Range<usize>,
        seed: u64,
        writer: usize,
        who: &'a str,
    ) -> Owner<'a> {
        let len = own.len();
        Owner {
            region,
            drops,
            own,
            rng: Rng(seed ^ (writer as u64 + 1) << 32),
            seed,
            writer,
            who,
            seeds: vec![1; len],
            settled: vec![Some(0); len],
            next: (seed & 0xff_ffff) << 32 | (writer as u64 + 1) << 28,
            step: 0,
        }
    }

    fn run(mut self, steps: usize) {
        let pages = self.region.pages;
        for step in 0..steps {
            self.step = step;
            match self.rng.below(20) {
                0..10 => {
                    let page = self.own.start + self.rng.below(self.own.len());
                    self.check(page);
                    self.write(page);
                }
                10..13 => {
                    for page in self.own_range(16) {
                        self.check(page);
                    }
                }
                13..15 => {
                    let range = self.own_range(32);
                    self.drop_pages(range.clone());
                    for page in range {
                        self.check(page);
                        self.write(page);
                    }
                }
                15..18 => {
                    let range = self.rng.range(pages, 32);
                    self.drop_pages(range);
                }
                _ => {
                    for page in self.own_range(32) {
                        self.check(page);
                        self.write(page);
                    }
                }
            }
        }
        self.step = steps;
        for page in self.own.clone() {
            self.check(page);
        }
    }

    /// A range of at most `most` of the thread's own pages.
    fn own_range(&mut self, most: usize) -> Range<usize> {
        let range = self.rng.range(self.own.len(), most);
        self.own.start + range.start..self.own.start + range.end
    }

    /// `MADV_DONTNEED` or `MADV_FREE` of `range`, whose pages may be
    /// others'.
    fn drop_pages(&mut self, range: Range<usize>) {
        let advice = match self.rng.below(2) {
            0 => MADV_DONTNEED,
            _ => MADV_FREE,
        };
        for page in range.clone() {
            self.drops[page].fetch_add(1, Ordering::SeqCst);
        }
        if let Err(errno) = self.region.advise(range.clone(), advice) {
            fail(format!(
                "{}: madvise {advice} failed with {errno}",
                self.who
            ));
        }
        for page in range {
            self.drops[page].fetch_add(1, Ordering::SeqCst);
        }
    }

    fn write(&mut self, page: usize) {
        let index = page - self.own.start;
        let before = self.drops[page].load(Ordering::SeqCst);
        self.next += 1;
        fill_at(self.region.at, page..page + 1, self.next);
        let after = self.drops[page].load(Ordering::SeqCst);
        self.seeds[index] = self.next;
        self.settled[index] = (before == after && before.is_multiple_of(2)).then_some(after);
    }

    /// Fails unless every word of `page` holds what was last written there,
    /// or 0 where a drop came near it since.
    fn check(&self, page: usize) {
        let index = page - self.own.start;
        let before = self.drops[page].load(Ordering::SeqCst);
        let words = self.region.page(page).cast::<u64>();
        let mut zeros = 0;
        for at in 0..WORDS {
            // SAFETY: the page is the region's, and only this thread
            // writes it.
            let got = unsafe { words.add(at).read_volatile() };
            let wanted = word(self.seeds[index], page, at);
            if got == wanted {
                continue;
            }
            if got != 0 {
                fail(format!(
                    "{}, seed {}, writer {}, step {}: word {at} of page {page} is {got:#x}, not {wanted:#x}",
                    self.who, self.seed, self.writer, self.step
                ));
            }
            zeros += 1;
        }
        let after = self.drops[page].load(Ordering::SeqCst);
        if zeros > 0 && before == after && self.settled[index] == Some(before) {
            fail(format!(
                "{}, seed {}, writer {}, step {}: {zeros} words of page {page} are 0 with no drop near it",
                self.who, self.seed, self.writer, self.step
            ));
        }
    }
}
