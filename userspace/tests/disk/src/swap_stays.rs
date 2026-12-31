//! Has programs go on with pages in swap under one kernel after another. The
//! areas are a partition, a slow disk, one that is encrypted with a key that
//! nobody else has, a disk in memory and a file, and stay on. Each program looks
//! itself whether its memory is as it was, also of pages that others have as
//! well, and one never stops to send pages out and to bring them back.
//!
//! Other disks in memory go on as well: one with a filesystem, one that a
//! program has open, and one without a size. All but the first have zstd.

use std::fs::{self, File};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, PermissionsExt};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::{self, sleep};
use std::time::{Duration, Instant};

use cases::fail;
use cases::groups::{map, Group};
use cases::identity::{expect, must};
use cases::kernel_log::KernelLog;
use cases::pty::{self, TIOCSCTTY};
use cases::raw::{at, call, text, Sys, EBUSY};
use disk::next::{self, say, Next};
use disk::stay::{self, compare, make, mount, Child, NODEV, NOEXEC, NOSUID, RDONLY, REMOUNT};
use disk::written::Rng;

/// How many kernels they go on under.
const KERNELS: u32 = 6;
/// The one that has no more memory to begin with than the last one counted.
const TIGHT: u32 = 4;
const PAGE: usize = 4096;
/// The words of a page.
const WORDS: usize = PAGE / 8;
const MIB: usize = 1 << 20;
const MADV_PAGEOUT: u64 = 21;
const TOOLS: &str = "/nix/profile/disk";
const FILE: &str = "/swapfile";
const FILE_MIB: usize = 48;
/// `SWAP_FLAG_PREFER` with a priority that two areas share.
const PREFER: u64 = 0x8000 | 5;
/// `BLKROSET`.
const SET_READ_ONLY: u64 = 0x125d;
/// Where a header of swap has its label.
const LABEL: u64 = 1052;
/// The number of the partition with an area, and where on the disk it begins.
const PARTITION: u64 = 2;
/// The encrypted disk, which is on the partition before that one.
const SECRET: &str = "/dev/mapper/secret";
const START_MIB: u64 = 5;
/// `BLKDISCARD`.
const DISCARD: u64 = 0x1277;

fn main() -> ! {
    let next = Next::on_disk();
    must(pty::set(0, TIOCSCTTY, 0), "TIOCSCTTY");
    stay::begin();
    mount_all();
    let areas = Areas::new();
    let (children, group, shared) = children();
    let mut in_memory = InMemory::new();
    is_refused_with_another_header(&next, &areas, &children);
    for number in 1..=KERNELS {
        let options = match number {
            TIGHT => "epitaph.handover=tight",
            _ => "",
        };
        next.load_with(number, options);
        in_memory.write(number);
        let before = (areas.describe(), counted(&group), in_memory.describe());
        expect(next::reboot(), Ok(0), "starting the next kernel");
        next::look_at_count(number);
        compare(&before.0, &areas.describe());
        is_counted(before.1, counted(&group));
        compare(&before.2, &in_memory.describe());
        in_memory.is_whole();
        children.iter().for_each(Child::look);
        shared.is_whole();
        shared.push_out();
        say(&format!("pages in swap go on under kernel {number}"));
    }
    // Without swap all pages of the group are in memory. One more would end it.
    group.set("memory.max", 24 * MIB);
    areas.off();
    children.iter().for_each(Child::look);
    shared.is_whole();
    children.into_iter().for_each(Child::end);
    in_memory.end();
    // Another one gets on as well.
    swapon(FILE, 0);
    swapoff(FILE);
    must(fs::remove_file(FILE), FILE);
    mount("none", "/", "", REMOUNT | RDONLY, "");
    say(&format!("pages in swap went on under {KERNELS} kernels"));
    loop {
        thread::park();
    }
}

fn mount_all() {
    let bare = NOSUID | NODEV | NOEXEC;
    make("/sys");
    mount("devtmpfs", "/dev", "devtmpfs", NOSUID, "");
    mount("proc", "/proc", "proc", bare, "");
    mount("sysfs", "/sys", "sysfs", bare, "");
}

/// Runs a tool with `input`.
fn tool(name: &str, arguments: &[&str], input: &str) {
    let mut command = Command::new(format!("{TOOLS}/{name}"));
    command.args(arguments).stdin(Stdio::piped());
    // Nobody else makes the nodes of the disks.
    command.env("DM_DISABLE_UDEV", "1");
    let mut child = must(command.stdout(Stdio::null()).spawn(), name);
    let mut stdin = child.stdin.take().expect("it is a pipe");
    must(stdin.write_all(input.as_bytes()), name);
    drop(stdin);
    let status = must(child.wait(), name);
    expect(status.success(), true, &format!("{name} {arguments:?}"));
}

fn swapon(path: &str, flags: u64) {
    must(call(Sys::swapon, [at(&text(path)), flags]), path);
}

fn swapoff(path: &str) {
    must(call(Sys::swapoff, [at(&text(path))]), path);
}

/// A line on all areas, and one on each.
fn table() -> String {
    must(fs::read_to_string("/proc/swaps"), "/proc/swaps")
}

/// A partition, a whole disk that is slow, an encrypted one, one in memory, and a
/// file on the root.
struct Areas([String; 5]);

impl Areas {
    fn new() -> Self {
        let (whole, slow) = (stay::disk(0), stay::disk(1));
        let table = format!("1M,4M,L\n{START_MIB}M,8M,S\n");
        tool("sfdisk", &["-q", &whole], &table);
        let part = format!("{whole}{PARTITION}");
        let start = Instant::now();
        while !Path::new(&part).exists() {
            if start.elapsed() > Duration::from_secs(10) {
                fail("the partition does not come");
            }
            sleep(Duration::from_millis(20));
        }
        must(fs::write(FILE, vec![0; FILE_MIB * MIB]), FILE);
        must(
            fs::set_permissions(FILE, fs::Permissions::from_mode(0o600)),
            FILE,
        );
        must(must(File::open(FILE), FILE).sync_all(), FILE);
        encrypt(&format!("{whole}1"));
        let memory = in_memory("zstd", "16M");
        for path in [&part, &slow, SECRET, &memory, FILE] {
            tool("mkswap", &["-q", path], "");
        }
        swapon(&part, PREFER);
        swapon(&slow, PREFER);
        swapon(SECRET, PREFER);
        swapon(&memory, PREFER);
        swapon(FILE, 0);
        // That keeps nobody from writing to an area that is on.
        let device = must(File::open(&slow), &slow);
        let on = 1_u32;
        let args = [
            device.as_raw_fd() as u64,
            SET_READ_ONLY,
            &raw const on as u64,
        ];
        must(call(Sys::ioctl, args), "BLKROSET");
        // The table of areas has what the name leads to.
        let secret = must(fs::canonicalize(SECRET), SECRET);
        Self([
            part,
            slow,
            secret.display().to_string(),
            memory,
            FILE.into(),
        ])
    }

    /// The areas but for what is in them, and what there is of swap.
    fn describe(&self) -> Vec<(String, String)> {
        let table = table();
        let line = |line: &str| -> String {
            let words: Vec<_> = line.split_whitespace().collect();
            [&words[..3], &words[4..]].concat().join(" ")
        };
        let table: Vec<_> = table.lines().map(line).collect();
        expect(table.len(), 1 + self.0.len(), "how many areas there are");
        let meminfo = must(fs::read_to_string("/proc/meminfo"), "/proc/meminfo");
        let total = meminfo.lines().find(|line| line.starts_with("SwapTotal:"));
        vec![
            ("/proc/swaps".into(), table.join("\n")),
            ("/proc/meminfo".into(), total.unwrap_or_default().into()),
        ]
    }

    /// Each has pages. They all come back.
    fn off(&self) {
        let used = |path: &String| {
            let table = table();
            let mut lines = table.lines();
            let line = lines.find(|line| line.split_whitespace().next() == Some(path));
            let line = line.unwrap_or_else(|| fail(format!("{path} is not in {table}")));
            line.split_whitespace().nth(3) != Some("0")
        };
        for path in &self.0 {
            expect(used(path), true, &format!("whether anything is in {path}"));
        }
        self.0.iter().for_each(|path| swapoff(path));
        tool("dmsetup", &["remove", "secret"], "");
        let table = table();
        expect(
            table.lines().count(),
            1,
            "how many lines there are for none",
        );
    }
}

/// Makes [`SECRET`] on `below`.
fn encrypt(below: &str) {
    let mut key = [0; 64];
    let random = must(File::open("/dev/urandom"), "/dev/urandom");
    must(random.read_exact_at(&mut key, 0), "a key");
    let key: String = key.iter().map(|byte| format!("{byte:02x}")).collect();
    let sectors = 4 * MIB / 512;
    let table = format!("0 {sectors} crypt aes-xts-plain64 {key} 0 {below} 0\n");
    tool("dmsetup", &["create", "secret"], &table);
}

/// The directory of the disk `path` below `/sys`.
fn attributes(path: &str) -> String {
    path.replacen("/dev", "/sys/block", 1)
}

fn set(path: &str, name: &str, value: &str) {
    let file = format!("{}/{name}", attributes(path));
    must(fs::write(&file, value), &file);
}

/// Adds a disk in memory that has as many bytes as `size` says, or none, and
/// makes its pages smaller with `algorithm`. Returns its path.
fn in_memory(algorithm: &str, size: &str) -> String {
    const ADD: &str = "/sys/class/zram-control/hot_add";
    let number = must(fs::read_to_string(ADD), ADD);
    let path = format!("/dev/zram{}", number.trim());
    set(&path, "comp_algorithm", algorithm);
    if !size.is_empty() {
        set(&path, "disksize", size);
    }
    path
}

/// Disks in memory that are no areas, and what is on them.
struct InMemory {
    /// It has a filesystem, which is mounted at [`InMemory::PLACE`].
    mounted: String,
    /// It is open, and has these pages.
    path: String,
    open: File,
    pages: Vec<[u8; PAGE]>,
    /// It has no size.
    new: String,
    rng: Rng,
}

impl InMemory {
    const PLACE: &str = "/memory";
    const MIB: usize = 4;

    fn new() -> Self {
        let mounted = in_memory("lz4", "32M");
        tool("mkfs.ext4", &["-q", &mounted], "");
        make(Self::PLACE);
        mount(&mounted, Self::PLACE, "ext4", 0, "");
        let path = in_memory("zstd", "4M");
        set(&path, "mem_limit", "3M");
        set(&path, "queue/read_ahead_kb", "64");
        let mut options = File::options();
        let open = must(options.read(true).write(true).open(&path), &path);
        let mut own = Self {
            mounted,
            path,
            open,
            pages: vec![[0; PAGE]; Self::MIB * MIB / PAGE],
            new: in_memory("zstd", ""),
            rng: Rng(300),
        };
        (0..own.pages.len()).for_each(|page| own.write_page(page));
        own
    }

    /// Fills `page` with text, with the same four bytes over and over, or with
    /// noise.
    fn write_page(&mut self, page: usize) {
        let seed = self.rng.word();
        let mut words = Rng(seed | 1);
        let text = format!("page {page} of a disk in memory, as {seed:x} has it. ");
        let mut text = text.bytes().cycle();
        let bytes = &mut self.pages[page];
        for (at, byte) in bytes.iter_mut().enumerate() {
            *byte = match seed % 5 {
                0 => words.word() as u8,
                1 => seed.to_le_bytes()[at % 4],
                _ => text.next().expect("it has no end"),
            };
        }
        let written = self.open.write_all_at(bytes, (page * PAGE) as u64);
        must(written, &self.path);
    }

    /// Writes something for the kernel with this `number` to go on with.
    fn write(&mut self, number: u32) {
        for _ in 0..100 {
            let page = self.rng.below(self.pages.len());
            self.write_page(page);
        }
        must(self.open.sync_all(), &self.path);
        let page = self.rng.below(self.pages.len());
        self.pages[page] = [0; PAGE];
        let range = [(page * PAGE) as u64, PAGE as u64];
        let args = [self.open.as_raw_fd() as u64, DISCARD, range.as_ptr() as u64];
        must(call(Sys::ioctl, args), "BLKDISCARD");
        must(fs::write(Self::file(number), Self::text(number)), "a file");
    }

    fn file(number: u32) -> String {
        format!("{}/{number}", Self::PLACE)
    }

    /// What is in the file that is there from the start of kernel `number` on.
    fn text(number: u32) -> String {
        let line = |line: u32| format!("line {line} for kernel {number}\n");
        (0..number * 5000).map(line).collect()
    }

    /// What `/sys` says of the disks. Nobody writes to the last two, and nothing
    /// is said of what is in the first.
    fn describe(&self) -> Vec<(String, String)> {
        const ALL: [&str; 7] = [
            "disksize",
            "initstate",
            "comp_algorithm",
            "queue/read_ahead_kb",
            "diskseq",
            "size",
            "ro",
        ];
        let read = |path: &str, name: &str| {
            let file = format!("{}/{name}", attributes(path));
            let text = must(fs::read_to_string(&file), &file);
            (file, text)
        };
        let all = [&self.mounted, &self.path, &self.new];
        let all = all
            .into_iter()
            .flat_map(|path| ALL.map(|name| read(path, name)));
        let quiet = [&self.path, &self.new];
        let quiet = quiet
            .into_iter()
            .flat_map(|path| ["mm_stat", "io_stat"].map(|name| read(path, name)));
        all.chain(quiet).collect()
    }

    fn is_whole(&self) {
        for (page, wanted) in self.pages.iter().enumerate() {
            let mut found = [0; PAGE];
            let read = self.open.read_exact_at(&mut found, (page * PAGE) as u64);
            must(read, &self.path);
            expect(
                found == *wanted,
                true,
                &format!("whether page {page} is whole"),
            );
        }
        for number in (1..).take_while(|&number| Path::new(&Self::file(number)).exists()) {
            let text = must(fs::read_to_string(Self::file(number)), "a file");
            expect(text == Self::text(number), true, "whether a file is whole");
        }
    }

    /// Nobody holds them any more than they should, so all can go.
    fn end(self) {
        self.is_whole();
        must(stay::unmount(Self::PLACE, 0), Self::PLACE);
        tool("e2fsck", &["-fn", &self.mounted], "");
        let Self {
            mounted,
            path,
            open,
            new,
            ..
        } = self;
        drop(open);
        for path in [mounted, path, new] {
            let number = path.trim_start_matches("/dev/zram");
            let removed = fs::write("/sys/class/zram-control/hot_remove", number);
            must(removed, "hot_remove");
        }
    }
}

/// Memory of which each page has numbers of its own.
struct Pattern {
    start: u64,
    /// What the words of each page are made from.
    seeds: Vec<u64>,
    rng: Rng,
}

impl Pattern {
    fn new(bytes: usize, seed: u64) -> Self {
        let mut own = Self {
            start: map(bytes as u64),
            seeds: vec![0; bytes / PAGE],
            rng: Rng(seed),
        };
        (0..own.seeds.len()).for_each(|page| own.write(page));
        own
    }

    fn page(&self, page: usize) -> *mut u64 {
        (self.start as usize + page * PAGE) as *mut u64
    }

    /// Fills `page` with other numbers.
    fn write(&mut self, page: usize) {
        let seed = self.rng.word();
        for word in 0..WORDS {
            // SAFETY: the page is in the mapping, which nobody else uses.
            unsafe { self.page(page).add(word).write_volatile(of(seed, word)) };
        }
        self.seeds[page] = seed;
    }

    fn look_at(&self, page: usize) {
        let seed = self.seeds[page];
        for word in 0..WORDS {
            // SAFETY: as in `write`.
            let found = unsafe { self.page(page).add(word).read_volatile() };
            if found != of(seed, word) {
                let wanted = of(seed, word);
                fail(format!(
                    "word {word} of page {page} is {found:x} and not {wanted:x}"
                ));
            }
        }
    }

    fn is_whole(&self) {
        (0..self.seeds.len()).for_each(|page| self.look_at(page));
    }

    fn push_out(&self) {
        self.push_out_part(0, self.seeds.len());
    }

    fn push_out_part(&self, first: usize, pages: usize) {
        let start = self.start + (first * PAGE) as u64;
        let args = [start, (pages * PAGE) as u64, MADV_PAGEOUT];
        must(call(Sys::madvise, args), "MADV_PAGEOUT");
    }
}

fn of(seed: u64, word: usize) -> u64 {
    seed.rotate_left(word as u32 % 64) ^ word as u64
}

/// How much of the caller's memory is in swap, in KiB.
fn in_swap() -> u64 {
    let status = must(fs::read_to_string("/proc/self/status"), "its status");
    let line = status.lines().find_map(|line| line.strip_prefix("VmSwap:"));
    let kib = line.and_then(|line| line.trim().strip_suffix(" kB")?.parse().ok());
    kib.unwrap_or_else(|| fail(format!("no VmSwap in {status}")))
}

/// One with `mib` of memory that is in swap most of the time. It changes one of
/// `every` pages before they go there again.
fn with_pattern(mib: usize, seed: u64, every: usize) -> impl FnMut() {
    let mut pattern = Pattern::new(mib * MIB, seed);
    pattern.push_out();
    let mut turn = 0;
    move || {
        let kib = in_swap();
        let is_there = kib >= (mib * 1024 / 2) as u64 || table().lines().count() == 1;
        expect(is_there, true, &format!("whether {kib} KiB are half"));
        pattern.is_whole();
        turn += 1;
        for page in (turn % every..pattern.seeds.len()).step_by(every) {
            pattern.write(page);
        }
        pattern.push_out();
    }
}

fn children() -> (Vec<Child>, Group, Pattern) {
    // The areas that share a priority have room for this one, so some of its
    // pages are always on their way to or from the slow disk.
    let busy = Child::new("that never stops", never_stops);
    // All that come next have these pages as well.
    let shared = Pattern::new(4 * MIB, 1);
    shared.push_out();
    let group = Group::new("swapped", "+memory");
    group.set("memory.max", 4 * MIB);
    group.set("memory.swap.max", 24 * MIB);
    let inside = || {
        group.set("cgroup.procs", 0);
        with_pattern(12, 2, 5)
    };
    let of_first = || shared.page(0) as u64;
    let writes = || {
        let mut own = Pattern {
            start: of_first(),
            seeds: shared.seeds.clone(),
            rng: Rng(3),
        };
        let mut turn = 0;
        move || {
            own.is_whole();
            for page in (turn..own.seeds.len()).step_by(9) {
                own.write(page);
            }
            turn += 1;
            own.push_out();
        }
    };
    let reads = || {
        let own = Pattern {
            start: of_first(),
            seeds: shared.seeds.clone(),
            rng: Rng(4),
        };
        move || {
            own.is_whole();
            own.push_out();
        }
    };
    let children = vec![
        busy,
        Child::new("that writes to shared pages", writes),
        Child::new("that reads shared pages", reads),
        Child::new("in a group", inside),
        Child::new("with much in swap", || with_pattern(24, 5, 7)),
    ];
    (children, group, shared)
}

/// Threads that change pages, send them to swap and read them again.
fn never_stops() -> impl FnMut() {
    const THREADS: u64 = 4;
    const PAGES: usize = 512;
    let done = Arc::new([const { AtomicU64::new(0) }; THREADS as usize]);
    for own in 0..THREADS {
        let done = done.clone();
        thread::spawn(move || {
            let mut pattern = Pattern::new(PAGES * PAGE, 100 + own);
            let mut rng = Rng(200 + own);
            loop {
                let first = rng.below(PAGES);
                let pages = (1 + rng.below(64)).min(PAGES - first);
                for page in first..first + pages {
                    match rng.below(3) {
                        0 => pattern.look_at(page),
                        _ => pattern.write(page),
                    }
                }
                pattern.push_out_part(first, pages);
                pattern.look_at(rng.below(PAGES));
                done[own as usize].fetch_add(1, Ordering::Relaxed);
            }
        });
    }
    move || {
        let seen = done.each_ref().map(|done| done.load(Ordering::Relaxed));
        let start = Instant::now();
        while (0..seen.len()).any(|at| done[at].load(Ordering::Relaxed) < seen[at] + 2) {
            if start.elapsed() > Duration::from_secs(40) {
                fail("a thread does not go on");
            }
            sleep(Duration::from_millis(5));
        }
    }
}

/// What the group has in swap, and how much of all that is in memory too.
fn counted(group: &Group) -> [u64; 2] {
    let meminfo = must(fs::read_to_string("/proc/meminfo"), "/proc/meminfo");
    let cached = meminfo
        .lines()
        .find_map(|line| line.strip_prefix("SwapCached:"));
    let cached = cached.and_then(|line| line.trim().strip_suffix(" kB")?.parse::<u64>().ok());
    let cached = cached.expect("the kernel says that") * 1024;
    [group.number("memory.swap.current", ""), cached]
}

/// The next kernel begins without pages that are in both places. Nobody in the
/// group does anything meanwhile.
fn is_counted(before: [u64; 2], after: [u64; 2]) {
    let [before, cached] = before;
    let fits = after[0] <= before && after[0] + cached >= before && after[0] > 0;
    let what = format!("whether the group has {} of {before} in swap", after[0]);
    expect(fits, true, &format!("{what}, and {cached} were cached"));
}

/// A kernel that finds another header would not know the area again, so this
/// one starts none, and all go on.
fn is_refused_with_another_header(next: &Next, areas: &Areas, children: &[Child]) {
    // Nobody can write to the partition itself.
    let whole = &stay::disk(0);
    let label = |byte: u8| {
        let disk = must(File::options().write(true).open(whole), whole);
        let place = START_MIB * MIB as u64 + LABEL;
        must(disk.write_all_at(&[byte], place), "changing the label");
        must(disk.sync_all(), "syncing the disk");
    };
    label(b'x');
    next.load(1);
    let before = areas.describe();
    expect(next::reboot(), Err(EBUSY), "a start with another header");
    let name = areas.0[0].trim_start_matches("/dev/");
    let why = format!(
        "Epitaph cannot leave its files: {name}: \
         the swap area has another header than at swapon"
    );
    let is_told = KernelLog::whole().any(|line| line == why);
    expect(is_told, true, "whether the log says why");
    label(0);
    compare(&before, &areas.describe());
    children.iter().for_each(Child::look);
    say("no kernel starts with another header");
}
