//! Disks that the next kernel does not find as this one has them: a stick that
//! was put back and has another name, partitions whose numbers nobody would
//! give them again, a disk that the host made larger, a table that was changed
//! while its partition was in use, and a root that is to be mounted read-only.
//! All of them have the same names and numbers there, and the files that nobody
//! synced. A partition that nobody mounted is still protected, and a disk is
//! read as far ahead as somebody chose. What the next kernel could not go on
//! with, this one refuses.
//!
//! The kernel mounts the root itself and starts this program, with `again=<n>`
//! on the command line of the `n`th.

use std::fs::{self, File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::thread::sleep;
use std::time::{Duration, Instant};

use cases::fail;
use cases::kernel_log::KernelLog;
use cases::raw::{at, call, text, Sys, EBUSY, EIO, EROFS};
use disk::kexec::{self, CMD_KEXEC, KEEP_PROGRAMS};
use disk::written::{must, Rng};

/// The last kernel, which only looks.
const LAST: u32 = 4;
/// The build that has a record left without a program.
const KERNEL: &str = "/etc/kexec-other-kernel";
/// An empty filesystem, in the first 7 MiB of a disk or partition.
const EMPTY: &str = "/etc/kexec-filesystem";
/// The sizes of the disks, a line each: SCSI, NVMe, SATA and USB.
const DISKS: &str = "/etc/kexec-disks";
/// Where each kernel tells the next what it has.
const NOTES: &str = "/disks-again";
/// `KEXEC_FILE_NO_INITRAMFS`.
const NO_INITRAMFS: u64 = 4;

const MIB: u64 = 1 << 20;
const SECTORS: u64 = MIB / 512;

const FIFREEZE: u64 = 0xc004_5877;
const FITHAW: u64 = 0xc004_5878;
const BLKROSET: u64 = 0x125d;
const BLKROGET: u64 = 0x125e;
const BLKRRPART: u64 = 0x125f;
const BLKRASET: u64 = 0x1262;
const BLKRAGET: u64 = 0x1263;
const BLKPG: u64 = 0x1269;
const BLKPG_ADD: i32 = 1;
const BLKPG_DELETE: i32 = 2;
const MS_REMOUNT: u64 = 32;
/// A partition of the NVMe disk that nobody mounts.
const SPARE: u32 = 3;
/// How many sectors of the SCSI disk to read ahead.
const AHEAD: u64 = 48;

/// `struct blkpg_ioctl_arg` and `struct blkpg_partition`.
#[repr(C)]
struct Edit {
    op: i32,
    flags: i32,
    len: i32,
    data: u64,
}

#[repr(C)]
struct Extent {
    start: i64,
    len: i64,
    number: i32,
    names: [u8; 128],
}

fn main() {
    for (kind, place) in [
        ("devtmpfs", "/dev"),
        ("proc", "/proc"),
        ("sysfs", "/sys"),
        ("tmpfs", "/tmp"),
    ] {
        // Some are there.
        let _ = mount(kind, place, kind, 0);
    }
    match number() {
        1 => failed_to_start(start(2, "rw", 0)),
        2 => set_up(),
        number => look(number),
    }
}

fn say(line: &str) {
    println!("kexec: {line}");
}

fn mount(source: &str, place: &str, kind: &str, flags: u64) -> Result<(), i32> {
    let (source, place, kind) = (text(source), text(place), text(kind));
    let args = [at(&source), at(&place), at(&kind), flags, 0];
    call(Sys::mount, args).map(drop)
}

/// Makes `request` of the disk or directory at `path`.
fn control(path: &str, request: u64, arg: u64) -> Result<(), i32> {
    let file = must(File::open(path), path);
    call(Sys::ioctl, [file.as_raw_fd() as u64, request, arg]).map(drop)
}

/// Whether nobody may write to the disk or partition at `path`.
fn is_protected(path: &str) -> bool {
    let mut protected = 0i32;
    let asked = control(path, BLKROGET, &raw mut protected as u64);
    done(asked, "BLKROGET");
    protected != 0
}

fn protect(path: &str, protected: bool) {
    let protected = i32::from(protected);
    let set = control(path, BLKROSET, &raw const protected as u64);
    done(set, "BLKROSET");
}

fn done<T>(result: Result<T, i32>, what: &str) -> T {
    result.unwrap_or_else(|errno| fail(format!("{what}: errno {errno}")))
}

fn command_line() -> String {
    must(fs::read_to_string("/proc/cmdline"), "the command line")
}

fn number() -> u32 {
    let line = command_line();
    let mut options = line.split_whitespace();
    let number = options.find_map(|option| option.strip_prefix("again="));
    number.and_then(|number| number.parse().ok()).unwrap_or(1)
}

/// Starts the `number`th kernel, whose root is mounted as `mode` says. Returns
/// why it does not.
fn start(number: u32, mode: &str, flags: u64) -> i32 {
    let line = command_line();
    let is_ours = |option: &&str| {
        let is_mode = matches!(*option, "ro" | "rw");
        !is_mode && !option.starts_with("again=")
    };
    let options: Vec<&str> = line.split_whitespace().filter(is_ours).collect();
    let line = format!("{} {mode} again={number}", options.join(" "));
    let kernel = must(File::open(KERNEL), KERNEL);
    let flags = flags | NO_INITRAMFS;
    let loaded = kexec::load(&kernel, &kernel, &line, flags);
    must(loaded, "loading a kernel");
    let started = call(Sys::reboot, [0xfee1_dead, 672_274_793, CMD_KEXEC]);
    started.err().unwrap_or(0)
}

fn failed_to_start(errno: i32) -> ! {
    fail(format!("the next kernel does not start: errno {errno}"));
}

/// Fails unless the next kernel is not started for the reason `why`, which the
/// log has.
fn is_refused(why: &str) {
    let errno = start(3, "ro", KEEP_PROGRAMS);
    let said = KernelLog::whole().filter(|line| line.contains("cannot leave its files"));
    let last = said.last().unwrap_or_default();
    if ![EBUSY, EIO].contains(&errno) || !last.contains(why) {
        fail(format!("not refused as {why:?}: errno {errno}, {last}"));
    }
}

/// A filesystem on a disk, or on a partition of it.
struct Place {
    disk: String,
    /// 0 for the disk itself.
    partition: u32,
    /// How long that is once the next kernel looks.
    mib: u64,
    /// Which one it is, by which its files are told from those of the others.
    index: u64,
}

impl Place {
    fn device(&self) -> String {
        match self.partition {
            0 => self.disk.clone(),
            number if self.disk.starts_with("nvme") => format!("{}p{number}", self.disk),
            number => format!("{}{number}", self.disk),
        }
    }

    fn path(&self) -> String {
        format!("/dev/{}", self.device())
    }

    fn mounted_at(&self) -> String {
        format!("/tmp/{}", self.index)
    }

    fn mount(&self) {
        let place = self.mounted_at();
        must(fs::create_dir_all(&place), "a directory");
        done(mount(&self.path(), &place, "ext4", 0), &self.path());
    }

    fn make(&self) {
        put_filesystem(&self.path());
        self.mount();
        self.write(2);
    }

    /// What the `number`th kernel writes there. The filesystems have files of
    /// other lengths each, so that none is a copy of another.
    fn content(&self, number: u32) -> Vec<u8> {
        let seed = self.index << 8 | u64::from(number);
        Rng(seed).bytes(100_003 + 9000 * self.index as usize)
    }

    /// Leaves files that nobody syncs, one of which is open and has no name.
    fn write(&self, number: u32) {
        let path = format!("{}/{number}", self.mounted_at());
        must(fs::write(&path, self.content(number)), "writing a file");
        let deleted = format!("{path}-deleted");
        must(fs::write(&deleted, self.content(number)), "writing a file");
        let file = must(File::open(&deleted), "opening it");
        must(fs::remove_file(&deleted), "deleting it");
        std::mem::forget(file);
    }

    /// Fails unless the files of all kernels before `number` are there.
    fn read(&self, number: u32) {
        for before in 2..number {
            let path = format!("{}/{before}", self.mounted_at());
            if must(fs::read(&path), &path) != self.content(before) {
                fail(format!("{path} on {} has other bytes", self.device()));
            }
        }
    }

    /// Its line in the notes: the names and numbers that programs know, and
    /// where it is.
    fn note(&self) -> String {
        let number = |name: &str| read_sys(name, "dev");
        format!(
            "{} {} {} {} {} {}\n",
            self.disk,
            self.partition,
            self.mib,
            self.index,
            number(&self.disk),
            number(&self.device())
        )
    }

    /// The place in a line of the notes, which has to have the same numbers.
    fn noted(line: &str) -> Self {
        let words: Vec<&str> = line.split(' ').collect();
        let [disk, partition, mib, index, ..] = words[..] else {
            fail(format!("a bad note: {line}"));
        };
        let word = |word: &str| word.parse().expect("a number in a note");
        let place = Self {
            disk: disk.to_string(),
            partition: word(partition) as u32,
            mib: word(mib),
            index: word(index),
        };
        let note = place.note();
        if note.trim_end() != line {
            fail(format!("{line} is {note}"));
        }
        place
    }
}

fn read_sys(device: &str, name: &str) -> String {
    let path = format!("/sys/class/block/{device}/{name}");
    must(fs::read_to_string(&path), &path).trim().to_string()
}

/// The disks that are there, each with its size in sectors.
fn disks() -> Vec<(String, u64)> {
    let entries = must(fs::read_dir("/sys/block"), "listing the disks");
    let names = entries.flatten().map(|entry| entry.file_name());
    let names = names.filter_map(|name| name.into_string().ok());
    names
        .filter_map(|name| {
            // It may go meanwhile.
            let size = fs::read_to_string(format!("/sys/block/{name}/size")).ok()?;
            Some((name, size.trim().parse().ok()?))
        })
        .collect()
}

/// Waits until `look` finds something.
fn wait_for<T>(what: &str, look: impl Fn() -> Option<T>) -> T {
    let start = Instant::now();
    loop {
        if let Some(found) = look() {
            return found;
        }
        if start.elapsed() > Duration::from_secs(30) {
            fail(format!("{what} takes too long"));
        }
        sleep(Duration::from_millis(20));
    }
}

fn disk_of(sectors: u64) -> String {
    wait_for("a disk", || {
        let mut disks = disks().into_iter();
        disks.find_map(|(name, size)| (size == sectors).then_some(name))
    })
}

fn put_filesystem(path: &str) {
    const PIECE: usize = 64 << 10;
    let image = must(fs::read(EMPTY), EMPTY);
    let device = must(OpenOptions::new().write(true).open(path), path);
    for (index, piece) in image.chunks(PIECE).enumerate() {
        let written = device.write_all_at(piece, (index * PIECE) as u64);
        must(written, "writing a filesystem");
    }
    must(device.sync_all(), "syncing a disk");
}

/// Writes a DOS table with a partition for each `(start, length)` in MiB.
fn write_table(disk: &str, partitions: &[(u64, u64)]) {
    let mut sector = [0; 512];
    for ((start, len), entry) in partitions.iter().zip(sector[446..].chunks_mut(16)) {
        entry[4] = 0x83;
        entry[8..12].copy_from_slice(&((start * SECTORS) as u32).to_le_bytes());
        entry[12..].copy_from_slice(&((len * SECTORS) as u32).to_le_bytes());
    }
    sector[510..].copy_from_slice(&[0x55, 0xaa]);
    let path = format!("/dev/{disk}");
    let device = must(OpenOptions::new().write(true).open(&path), &path);
    must(device.write_all_at(&sector, 0), "writing a table");
    must(device.sync_all(), "syncing a disk");
}

fn edit_partition(disk: &str, op: i32, number: i32, (start, len): (u64, u64)) {
    let extent = Extent {
        start: (start * MIB) as i64,
        len: (len * MIB) as i64,
        number,
        names: [0; 128],
    };
    let edit = Edit {
        op,
        flags: 0,
        len: size_of::<Extent>() as i32,
        data: &raw const extent as u64,
    };
    let path = format!("/dev/{disk}");
    done(control(&path, BLKPG, &raw const edit as u64), "BLKPG");
}

/// Has the disks differ from what a kernel finds that starts anew.
fn set_up() -> ! {
    let sizes = must(fs::read_to_string(DISKS), DISKS);
    let sizes: Vec<u64> = sizes.lines().map(|line| line.parse().unwrap()).collect();
    let [scsi, nvme, sata, usb] = sizes[..] else {
        fail("there are other disks");
    };
    let stick = replaced_stick(usb);
    let [scsi, nvme, sata] = [scsi, nvme, sata].map(disk_of);

    // The first gets the number that the second had.
    let two = [(1, 7), (9, 7)];
    write_table(&nvme, &[two[0], two[1], (16, 1)]);
    done(control(&format!("/dev/{nvme}"), BLKRRPART, 0), "BLKRRPART");
    let before = read_sys(&format!("{nvme}p1"), "dev");
    for number in [1, 2] {
        edit_partition(&nvme, BLKPG_DELETE, number, (0, 0));
    }
    for number in [2, 1] {
        edit_partition(&nvme, BLKPG_ADD, number, two[number as usize - 1]);
    }
    if read_sys(&format!("{nvme}p2"), "dev") != before {
        fail("a partition does not get the lowest free number");
    }
    write_table(&sata, &[(1, 8)]);
    done(control(&format!("/dev/{sata}"), BLKRRPART, 0), "BLKRRPART");

    let place = |index, disk: &str, partition, mib| Place {
        disk: disk.into(),
        partition,
        mib,
        index,
    };
    let places = [
        place(0, &stick, 0, usb / SECTORS),
        place(1, &scsi, 0, 24),
        place(2, &nvme, 1, 7),
        place(3, &nvme, 2, 7),
        place(4, &sata, 1, 16),
    ];
    refuses_copy(&places[0], &places[1].path());
    for place in &places[1..] {
        place.make();
    }
    refuses_tables(&sata);

    // The filesystem on it goes on writing.
    protect(&format!("/dev/{sata}"), true);
    places[4].write(2);
    protect(&format!("/dev/{nvme}p{SPARE}"), true);
    done(
        control(&format!("/dev/{scsi}"), BLKRASET, AHEAD),
        "BLKRASET",
    );
    let notes: String = places.iter().map(Place::note).collect();
    must(fs::write(NOTES, notes), "writing notes");
    failed_to_start(start(3, "ro", KEEP_PROGRAMS))
}

/// Has the host take the stick of `sectors` away while a program has it open,
/// and put it back, for which it gets another name. Before that, the host makes
/// the SCSI disk larger, which no driver notices.
fn replaced_stick(sectors: u64) -> String {
    let before = disk_of(sectors);
    let held = must(File::open(format!("/dev/{before}")), "opening the stick");
    say("make the disk larger");
    say("take the stick");
    let is_there = || Path::new(&format!("/sys/block/{before}")).exists();
    wait_for("the stick to go", || (!is_there()).then_some(()));
    say("put the stick back");
    let stick = disk_of(sectors);
    if stick == before {
        fail("the stick has a name that is in use");
    }
    // Its name stays in use.
    std::mem::forget(held);
    stick
}

/// Another disk may have the same on it, by which nobody can tell where the
/// files are. A stick has no name that it always gets.
fn refuses_copy(stick: &Place, other: &str) {
    stick.make();
    let place = stick.mounted_at();
    done(control(&place, FIFREEZE, 0), "FIFREEZE");
    let mut image = vec![0; 7 * MIB as usize];
    let read = must(File::open(stick.path()), "the stick").read_exact_at(&mut image, 0);
    must(read, "reading the stick");
    let copy = must(OpenOptions::new().write(true).open(other), other);
    must(copy.write_all_at(&image, 0), "copying the stick");
    must(copy.sync_all(), "syncing a disk");
    is_refused("has the same on it");
    done(control(&place, FITHAW, 0), "FITHAW");
}

/// The table may be written while a partition is mounted, and only the next
/// kernel reads it. One with more room for the partition is fine.
fn refuses_tables(disk: &str) {
    for (table, why) in [
        (&[][..], "has no partition 1 any more"),
        (&[(2, 8)], "has partition 1 at sector 4096, not 2048"),
        (&[(1, 7)], "gives partition 1 7340032 bytes, not 8388608"),
    ] {
        write_table(disk, table);
        is_refused(why);
    }
    write_table(disk, &[(1, 16)]);
}

/// Looks whether the disks are what they were, and leaves them to the next
/// kernel.
fn look(number: u32) {
    let changed = fs::write("/disks-again-new", b"x");
    if changed.err().and_then(|err| err.raw_os_error()) != Some(EROFS) {
        fail("the root is not mounted read-only");
    }
    done(
        mount("none", "/", "none", MS_REMOUNT),
        "a remount of the root",
    );
    let notes = must(fs::read_to_string(NOTES), NOTES);
    let places: Vec<Place> = notes.lines().map(Place::noted).collect();
    let disk = format!("/dev/{}", places[4].disk);
    let protected = is_protected(&disk);
    if protected != (number == 3) {
        fail(format!("{disk} is read-only: {protected}"));
    }
    protect(&disk, false);
    let nvme = format!("/dev/{}", places[2].disk);
    let spare = format!("{nvme}p{SPARE}");
    if is_protected(&nvme) || !is_protected(&spare) {
        fail(format!("{spare} alone was read-only, and is not"));
    }
    let scsi = format!("/dev/{}", places[1].disk);
    let mut ahead = 0u64;
    let asked = control(&scsi, BLKRAGET, &raw mut ahead as u64);
    done(asked, "BLKRAGET");
    if ahead != AHEAD {
        fail(format!("{scsi} is read {ahead} sectors ahead"));
    }
    for place in &places {
        let sectors = read_sys(&place.device(), "size");
        if sectors != (place.mib * SECTORS).to_string() {
            fail(format!("{} has {sectors} sectors", place.device()));
        }
        place.mount();
        place.read(number);
        if number != LAST {
            place.write(number);
        }
    }
    say(&format!("the disks are the same under kernel {number}"));
    if number != LAST {
        failed_to_start(start(number + 1, "ro", KEEP_PROGRAMS));
    }
    for place in &places {
        let mounted = text(&place.mounted_at());
        done(call(Sys::umount2, [at(&mounted), 0]), "umount");
    }
    say(&format!("disks went on under {LAST} kernels"));
    loop {
        sleep(Duration::from_secs(1));
    }
}
