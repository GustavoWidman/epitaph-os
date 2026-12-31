//! Has many programs go on that run from, map and have open files in hundreds of
//! directories of the root, as those of a machine with a store of packages do.
//! The next kernel begins with nothing of that disk in memory, and all stand
//! still until it has made them. So its log says what each step of the way read
//! and wrote, and this looks for steps that wait for the disk.
//!
//! No program looks a file up by its name until the last kernel runs. So each
//! one has to read the directories before the next one can start, and has to do
//! so while programs run.

use std::fs::{self, File};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use cases::fail;
use cases::identity::{expect, must};
use cases::kernel_log::KernelLog;
use cases::pty::{self, TIOCSCTTY};
use cases::raw::{call, Sys};
use disk::next::{self, say, Next};
use disk::stay::{self, make, mount, Child, NODEV, NOEXEC, NOSUID, RDONLY, REMOUNT};

/// How many kernels they go on under.
const KERNELS: u32 = 4;
const PACKAGES: usize = 400;
const CHILDREN: usize = 40;
/// How many files a child has mapped, half of which are open as well.
const MAPPED: usize = 24;
/// How many files a new version of something brings just before each start.
const NEW: usize = 600;
const PAGE: usize = 4096;
/// How many reads of a step may be of a disk at a USB port, which is found while
/// programs are made.
const OTHERS: u64 = 4;
/// The steps in which a kernel writes the programs down, and in which the next
/// one makes them and what they have.
const MAKING: [&str; 7] = [
    "programs recorded",
    "views and credentials",
    "mapped files",
    "address spaces",
    "processes and threads",
    "processes in their places",
    "open files",
];

fn main() -> ! {
    let next = Next::on_disk();
    must(pty::set(0, TIOCSCTTY, 0), "TIOCSCTTY");
    stay::begin();
    mount_all();
    (0..PACKAGES).for_each(package);
    let children: Vec<Child> = (0..CHILDREN)
        .map(|child| Child::new("with files of packages", || uses(child)))
        .collect();
    let longest = watch_the_clock();
    for number in 1..=KERNELS {
        next.load(number);
        deploy(number);
        longest.store(0, Ordering::Relaxed);
        expect(next::reboot(), Ok(0), "starting the next kernel");
        let steps = steps();
        children.iter().for_each(Child::look);
        let gap = longest.load(Ordering::Relaxed) / 1000;
        say(&format!("under kernel {number} after {gap} ms"));
        look_at(&steps);
    }
    children.into_iter().for_each(Child::end);
    mount("none", "/", "", REMOUNT | RDONLY, "");
    say(&format!(
        "no program waited for the disk under {KERNELS} kernels"
    ));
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

/// Where the package `number` is. Its name is as long as those of nix.
fn directory(number: usize) -> String {
    let hash = (number as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    format!("/store/{hash:032x}-package-{number}.0.1/lib")
}

fn file(number: usize) -> String {
    format!("{}/lib{number}.so.1", directory(number))
}

fn package(number: usize) {
    make(&directory(number));
    let page = [number as u8; PAGE];
    must(fs::write(file(number), page), "writing a file");
}

/// Writes many small files and leaves them to the kernel.
fn deploy(version: u32) {
    for number in 0..NEW {
        let directory = format!("/store/version-{version}/{}", number / 8);
        if number % 8 == 0 {
            make(&directory);
        }
        let path = format!("{directory}/{number}");
        let mut file = must(File::create(&path), &path);
        must(file.write_all(&[version as u8; 3000]), "writing");
    }
}

/// Maps and opens files of some packages, and is in the directory of one.
fn uses(child: usize) -> impl FnMut() {
    let mut all = Vec::new();
    for at in 0..MAPPED {
        let number = (child * 10 + at * at) % PACKAGES;
        let file = must(File::open(file(number)), "a file of a package");
        let args = [0, PAGE as u64, 5, 2, file.as_raw_fd() as u64, 0];
        let place = must(call(Sys::mmap, args), "mapping a file");
        let inode = must(file.metadata(), "a file").ino();
        all.push((number, place, inode, (at % 2 == 0).then_some(file)));
    }
    let own = directory(child * 10 % PACKAGES);
    must(std::env::set_current_dir(&own), &own);
    // It looks once under the first kernel, before any other starts.
    let mut looks = 0;
    move || {
        looks += 1;
        let is_last = looks > KERNELS;
        for (number, place, inode, open) in &all {
            // SAFETY: a page is mapped there for as long as this process lives.
            let byte = unsafe { (*place as *const u8).add(PAGE - 1).read_volatile() };
            expect(byte, *number as u8, "the page of a file");
            if is_last {
                let named = must(fs::metadata(file(*number)), "a file by its name");
                expect(named.ino(), *inode, "the inode of a name");
            }
            if let Some(open) = open {
                let own = must(open.metadata(), "an open file");
                expect(own.ino(), *inode, "the inode of an open file");
            }
        }
        let here = must(std::env::current_dir(), "getcwd");
        expect(here.to_str(), Some(&*own), "where it is");
    }
}

/// The longest time in us that a program that sleeps for 1 ms did not run.
fn watch_the_clock() -> Arc<AtomicU64> {
    let longest = Arc::new(AtomicU64::new(0));
    let own = longest.clone();
    thread::spawn(move || loop {
        let start = Instant::now();
        thread::sleep(Duration::from_millis(1));
        own.fetch_max(start.elapsed().as_micros() as u64, Ordering::Relaxed);
    });
    longest
}

struct Step {
    name: String,
    us: u64,
    reads: u64,
    writes: u64,
}

/// What this kernel says of the way to it.
fn steps() -> Vec<Step> {
    let start = Instant::now();
    loop {
        let mut steps = Vec::new();
        let mut is_whole = false;
        for line in KernelLog::whole() {
            // What came before is of an earlier kernel.
            if line.starts_with("Epitaph kernel entered ") {
                steps.clear();
                is_whole = false;
            }
            is_whole |= line.starts_with("Epitaph had its programs stand still for ");
            steps.extend(step_of(&line));
        }
        if is_whole {
            return steps;
        }
        if start.elapsed() > Duration::from_secs(30) {
            fail("the kernel does not say what took how long");
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn step_of(line: &str) -> Option<Step> {
    let (us, rest) = line
        .strip_prefix("Epitaph took ")?
        .split_once(" us for \"")?;
    let (name, counts) = rest.split_once("\", with ")?;
    let words: Vec<&str> = counts.split(' ').collect();
    let [reads, "reads", "and", writes, "writes", ..] = words[..] else {
        return None;
    };
    let number = |word: &str| must(word.parse(), "a number");
    Some(Step {
        name: name.into(),
        us: number(us),
        reads: number(reads),
        writes: number(writes),
    })
}

fn look_at(steps: &[Step]) {
    for step in steps {
        let Step {
            name,
            us,
            reads,
            writes,
        } = step;
        say(&format!(
            "{us:>8} us {reads:>5} reads {writes:>5} writes  {name}"
        ));
    }
    for name in MAKING {
        let Some(step) = steps.iter().find(|step| step.name == name) else {
            fail(format!("the kernel says nothing of {name}"));
        };
        if step.reads > OTHERS {
            fail(format!("the disk was read {} times for {name}", step.reads));
        }
    }
}
