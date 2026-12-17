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

use std::ffi::c_int;
use std::fs::{self, File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::ops::Range;
use std::os::unix::fs::FileExt;
use std::process::Command;
use std::time::Instant;

use cases::corefile::{self, CoreFile};
use cases::groups::{spawn_in, Group};
use cases::memory::{check, Region, MAP_ANONYMOUS, MAP_PRIVATE, PAGE, PROT_READ, PROT_RW};
use cases::raw::{at, call, text, Sys};
use cases::supervise::{close, end_with_parent};
use cases::{fail, sys};

const MADV_WILLNEED: c_int = 3;
const MADV_DONTNEED: c_int = 4;
const MADV_FREE: c_int = 8;
const MADV_DONTFORK: c_int = 10;
const MADV_COLD: c_int = 20;
const MADV_PAGEOUT: c_int = 21;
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
const EINVAL: i32 = 22;
const ETXTBSY: i32 = 26;

const SWAP_FLAG_PREFER: u32 = 0x8000;
const SIGKILL: c_int = 9;

/// Bits of a `/proc/<pid>/pagemap` entry.
const PRESENT: u64 = 1 << 63;
const SWAPPED: u64 = 1 << 62;

const MIB: usize = 1 << 20;
const WORDS: usize = PAGE / 8;

/// The header line of `/proc/swaps`.
const SWAPS_HEAD: &str = "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n";

/// What the swap files of the cases are called on the root.
const SWAP_FILE: &str = "/swapfile";
/// Where `swap::peek` has a core dump written.
const CORE: &str = "/tmp/swap-core";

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
            run(case, disk, number(3, 0x5eed), number(4, 1500) as usize);
        }
    }
}

/// Runs `case` on `disk`; the model takes `seed` and makes `steps` steps.
fn run(case: &str, disk: &str, seed: u64, steps: usize) {
    match case {
        "touch" => touch(disk),
        "fork" => forked(disk),
        "advice" => advice(disk),
        "remap" => remap(disk),
        "lock" => lock(disk),
        "peek" => peek(disk),
        "off" => off(disk),
        "short" => short(disk),
        "priority" => priority(disk),
        "cgroup" => cgroup(disk),
        "model" => model(disk, seed, steps),
        "tools" => tools(disk),
        "timings" => timings(disk),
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

/// Pages of new private memory.
fn private(pages: usize) -> Region {
    Region::anonymous(pages, MAP_PRIVATE)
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
    let file =
        File::open("/proc/self/pagemap").unwrap_or_else(|err| fail(format!("pagemap: {err}")));
    let mut bytes = vec![0u8; pages.len() * 8];
    let first = region.page(pages.start) as u64 / PAGE as u64;
    file.read_exact_at(&mut bytes, first * 8)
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
        let _ = swapoff(path);
        mkswap(path, pages_in(path), &[]);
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
    let region = private(1024);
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

/// What `madvise` does to pages on swap, and how `/proc` reports them.
fn advice(disk: &str) {
    let area = Area::on(disk, 0);
    let pages = 4096;
    let region = private(pages);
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

    // Read back: in memory again. Linux may still have them in its swap
    // cache, being written, and read none.
    expect(&region, 0..1024, Some(5), "pages read back");
    let present = pagemap(&region, 0..1024)
        .iter()
        .filter(|&&entry| entry & PRESENT != 0 && entry & SWAPPED == 0)
        .count();
    check("pages present after a read", present, 1024);

    // Pages dropped while on swap read as zeros, and free their slots.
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
    expect(&region, 1024..3072, None, "pages dropped on swap");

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
    let before = own_swapped_kib();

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
        before as usize / 4,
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
}

/// `swapoff` with less memory than the pages on the area need fails, and
/// leaves the area and the pages as they were. Linux may kill the process
/// that calls it instead, which is the first it picks when out of memory.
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
    close(stop);
    check("the holder", sys::exit_code(sys::wait(holder)), Some(0));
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
    swapon(SWAP_FILE, SWAP_FLAG_PREFER | 10)
        .unwrap_or_else(|errno| fail(format!("swapon {SWAP_FILE} failed with {errno}")));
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

    // Writing to the file of an area is refused.
    let written = OpenOptions::new()
        .write(true)
        .open(SWAP_FILE)
        .and_then(|file| file.write_all_at(b"x", 0));
    match written {
        Err(err) if err.raw_os_error() == Some(ETXTBSY) => {}
        other => fail(format!("writing to an area's file: {other:?}")),
    }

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
    if swaps()[1].used == 0 || swaps()[0].used != 0 {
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
    let group = Group::new("swap", "+memory");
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
    let current = group.number("memory.swap.current", "");
    if current > 2 * MIB as u64 {
        fail(format!(
            "memory.swap.current is {current} with nothing in the group"
        ));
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
        fn range(&mut self, pages: usize, most: usize) -> Range<usize> {
            let start = self.below(pages);
            let len = 1 + self.below(most.min(pages - start));
            start..start + len
        }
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
    // Pages of the program itself may be on swap too, after a pressure.
    let swapped = own_swapped_kib();
    let in_region = count_swapped(&region, 0..pages) as u64 * 4;
    drop(region);
    check("VmSwap at the end", own_swapped_kib(), swapped - in_region);
    area.off();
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
    let pressed = |region: &Region| {
        in_child("pressing", || {
            let other = private(pages_of(memory()));
            fill(&other, 0..other.pages, 0);
            0
        });
        let out = count_swapped(region, 0..region.pages);
        if out * 2 < region.pages {
            fail(format!("only {out} of {} pages went to swap", region.pages));
        }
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
