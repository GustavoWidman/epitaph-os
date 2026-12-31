//! When a program wants more memory than is free, what the kernel keeps of
//! files that nobody uses goes before the pages of a file that is read all the
//! time.
//!
//! A page is in use if somebody read it since the kernel last looked for memory
//! there. So the file is read once more between any two pieces of memory that
//! the program takes, however slow the reader is beside it. The program stops
//! while some of what nobody uses is left: after that the file has to go.

use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::FileExt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use cases::fail;
use cases::identity::must;
use cases::memory::{available, meminfo, Region, MAP_PRIVATE, PAGE};
use cases::raw::{call, Sys};
use disk::device;
use disk::many::Many;

const DIR: &str = "/files-give-way";
const FILES: usize = 30_000;
/// The file that is read all the time.
const HOT: usize = 16 << 20;
const PIECE: usize = 1 << 20;
/// More than the kernel keeps free. It looks for memory only once there is
/// less.
const KEPT: usize = 80 << 20;

fn forget() {
    must(call(Sys::sync, [0; 0]), "sync");
    must(fs::write("/proc/sys/vm/drop_caches", "3"), "drop_caches");
}

fn read_all(file: &File) {
    let mut piece = vec![0; PIECE];
    for at in (0..HOT).step_by(PIECE) {
        must(file.read_exact_at(&mut piece, at as u64), "read");
    }
}

/// Takes memory for as long as `goes_on` says so, but no more than a program can
/// have beside the file that is read all the time and some of the others: Linux
/// keeps more of what nobody uses. Once there is little free, it asks before
/// each piece. Returns the longest wait for a page.
fn take(goes_on: impl Fn() -> bool) -> Duration {
    let mut longest = Duration::ZERO;
    let bytes = (available() - meminfo("SReclaimable") / 4) as usize * 1024;
    let pages = (bytes - HOT) / PAGE;
    let memory = Region::anonymous(pages, MAP_PRIVATE);
    let unasked = (meminfo("MemFree") as usize * 1024).saturating_sub(KEPT);
    for page in 0..pages {
        if page * PAGE >= unasked && (page * PAGE).is_multiple_of(PIECE) && !goes_on() {
            return longest;
        }
        let began = Instant::now();
        memory.set(page, 1);
        longest = longest.max(began.elapsed());
    }
    longest
}

fn main() {
    let files = Many::make(DIR, FILES);
    let hot = format!("{DIR}/hot");
    let mut file = must(File::create_new(&hot), "create");
    must(file.write_all(&vec![7; HOT]), "write");
    forget();
    files.look_at_all();
    let file = must(File::open(&hot), "open");
    let disk = device::whole(device::of("/"));
    let (is_over, rounds) = (AtomicBool::new(false), AtomicUsize::new(0));
    let (longest, read) = thread::scope(|scope| {
        scope.spawn(|| {
            while !is_over.load(Ordering::Relaxed) {
                read_all(&file);
                rounds.fetch_add(1, Ordering::Relaxed);
            }
        });
        let wait_for = |more: usize| {
            let until = rounds.load(Ordering::Relaxed) + more;
            while rounds.load(Ordering::Relaxed) < until {
                thread::sleep(Duration::from_micros(100));
            }
        };
        wait_for(3);
        let before = device::counters(disk);
        let unused = meminfo("SReclaimable");
        let longest = take(|| {
            // The first round to end may have begun before.
            wait_for(2);
            meminfo("SReclaimable") > unused / 4
        });
        let read = device::counters(disk).read_sectors - before.read_sectors;
        is_over.store(true, Ordering::Relaxed);
        (longest, read as usize * 512)
    });
    println!(
        "{} kB read, and the longest wait took {longest:?}",
        read >> 10
    );
    if read > HOT / 2 {
        fail(format!(
            "{} kB of a file of {} that is in use were read again",
            read >> 10,
            HOT >> 10
        ));
    }
    files.remove();
    forget();
}
