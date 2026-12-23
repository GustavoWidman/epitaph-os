//! `read_ahead_kb` of the disk under the root: what sysfs and `BLKRASET`
//! take and give back, and that a read and a fault of a file, and reads of
//! the disk itself, bring in no more pages than it allows.

use std::ffi::{c_int, c_ulong};
use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::thread;
use std::time::Duration;

use cases::memory::{Region, MAP_SHARED, PROT_READ};
use cases::{fail, namespaces::with_sys};
use disk::written::{must, PAGE};
use disk::{device, random_byte, RANDOM_PATH};

const BLKFLSBUF: c_ulong = 0x1261;
const BLKRASET: c_ulong = 0x1262;
const BLKRAGET: c_ulong = 0x1263;
const EACCES: i32 = 13;
const EINVAL: i32 = 22;
/// The pages of the fixture that the test looks at.
const PAGES: usize = 512;

extern "C" {
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    fn seteuid(user: u32) -> c_int;
}

struct Disk {
    node: File,
    number: (u64, u64),
    queue: String,
    bdi: String,
}

impl Disk {
    fn set(&self, kb: &str) {
        must(fs::write(&self.queue, kb), &format!("writing {kb:?}"));
    }

    /// Checks that everything that says the window says `kb`.
    fn says(&self, kb: u64) {
        for path in [&self.queue, &self.bdi] {
            let text = must(fs::read_to_string(path), path);
            if text != format!("{kb}\n") {
                fail(format!("{path} holds {text:?}, not {kb}"));
            }
        }
        let mut sectors = 0u64;
        // SAFETY: the request writes a `long`.
        let result = unsafe { ioctl(self.node.as_raw_fd(), BLKRAGET, &mut sectors) };
        if (result, sectors) != (0, kb * 2) {
            fail(format!("BLKRAGET gives {result}, {sectors}, not {kb} KiB"));
        }
    }

    fn set_sectors(&self, sectors: c_ulong) -> c_int {
        // SAFETY: the request takes a number.
        unsafe { ioctl(self.node.as_raw_fd(), BLKRASET, sectors) }
    }

    /// The sectors read from the disk for `pages` reads of a page each from
    /// its start on, none of which it holds. Others may read meanwhile, so
    /// this is the least of a few tries.
    fn read_for(&self, pages: u64) -> u64 {
        let tries = (0..20).map(|_| {
            // SAFETY: the request takes no argument.
            if unsafe { ioctl(self.node.as_raw_fd(), BLKFLSBUF, 0) } != 0 {
                fail("BLKFLSBUF failed");
            }
            let path = format!("/dev/{}", device::name(self.number));
            let node = must(File::open(&path), &path);
            let before = device::counters(self.number).read_sectors;
            for page in 0..pages {
                let mut bytes = [0; PAGE];
                must(node.read_exact_at(&mut bytes, page * PAGE as u64), &path);
            }
            settle();
            device::counters(self.number).read_sectors - before
        });
        tries.min().unwrap_or_default()
    }
}

/// Long enough for a read that nobody waits for.
fn settle() {
    thread::sleep(Duration::from_millis(50));
}

fn main() {
    with_sys(|| {
        let number = device::whole(device::of("/"));
        let path = format!("/dev/{}", device::name(number));
        let sys = format!("/sys/dev/block/{}:{}", number.0, number.1);
        let disk = Disk {
            node: must(File::open(&path), &path),
            number,
            queue: format!("{sys}/queue/read_ahead_kb"),
            bdi: format!("{sys}/bdi/read_ahead_kb"),
        };
        let first = must(fs::read_to_string(&disk.queue), &disk.queue);
        takes(&disk);
        for (kb, most) in [("0", 1), ("64", 16)] {
            disk.set(kb);
            allows(&disk, most);
        }
        disk.set(&first);
    });
}

fn takes(disk: &Disk) {
    for (text, kb) in [
        ("0", 0),
        ("4\n", 4),
        ("7", 4),
        ("130", 128),
        ("8192\n", 8192),
    ] {
        disk.set(text);
        disk.says(kb);
    }
    for text in ["x", "-1", " 4", "4 4", "4294967296"] {
        match fs::write(&disk.queue, text) {
            Err(err) if err.raw_os_error() == Some(EINVAL) => {}
            other => fail(format!("writing {text:?} gives {other:?}, not EINVAL")),
        }
    }
    disk.says(8192);
    must(fs::write(&disk.bdi, "256\n"), "writing the bdi's");
    disk.says(256);
    if disk.set_sectors(1031) != 0 {
        fail("BLKRASET failed");
    }
    disk.says(512);
    // SAFETY: the process has one thread, and takes its user back.
    unsafe { seteuid(1000) };
    let result = disk.set_sectors(0);
    let errno = std::io::Error::last_os_error().raw_os_error();
    // SAFETY: as above.
    unsafe { seteuid(0) };
    if (result, errno) != (-1, Some(EACCES)) {
        fail(format!("BLKRASET as a user gives {result}, {errno:?}"));
    }
    disk.says(512);
}

/// Checks that one read or fault brings in the page asked for and, only if
/// the window has room for others, some of those: `most` pages in all.
fn allows(disk: &Disk, most: usize) {
    let check = |what: &str, got: usize| {
        let least = most.min(2);
        if !(least..=most).contains(&got) {
            fail(format!(
                "{what} brings in {got} pages, not {least} to {most}"
            ));
        }
    };
    let (file, region) = cold();
    let mut byte = [0];
    must(file.read_exact_at(&mut byte, 0), "reading the fixture");
    check("a read", resident(&region));
    drop(region);

    let (_file, region) = cold();
    // The last page of 16, so that what the fault maps around it reaches
    // pages after them, wherever the mapping starts.
    if region.get(111) != random_byte(111 * PAGE as u64) {
        fail("page 111 is not the fixture's");
    }
    check("a fault", resident(&region));

    let sectors = disk.read_for(2);
    let pages = sectors as usize / (PAGE / 512);
    if most == 1 && pages != 2 || most > 1 && pages <= 2 {
        fail(format!(
            "2 pages of the disk took {pages}, with {most} allowed"
        ));
    }
}

/// The fixture, opened anew, and a mapping of its first pages, none of which
/// is in memory.
fn cold() -> (File, Region) {
    must(
        fs::write("/proc/sys/vm/drop_caches", "3"),
        "dropping caches",
    );
    let file = must(File::open(RANDOM_PATH), "opening the fixture");
    let region = Region::map(PAGES, PROT_READ, MAP_SHARED, file.as_raw_fd())
        .unwrap_or_else(|errno| fail(format!("mmap failed with {errno}")));
    if resident(&region) != 0 {
        fail("drop_caches left pages of the fixture in memory");
    }
    (file, region)
}

fn resident(region: &Region) -> usize {
    settle();
    let pages = region.resident();
    let pages = pages.unwrap_or_else(|errno| fail(format!("mincore failed with {errno}")));
    pages.iter().filter(|&&page| page).count()
}
