//! Has the disks that are made of others go on under one kernel after another.
//! The root is an encrypted volume, whose passphrase nobody has any more, and
//! programs work with files on a disk that is encrypted and made of parts of
//! two others. A file there, whose name is gone, is a disk with a filesystem as
//! well. Another one is suspended all the while. Two more are on files that only
//! mounts in no namespace show, and one of them has a filesystem that is mounted
//! in no namespace either. The last two are on files of an overlay, one that was
//! copied to its upper layer and has a filesystem, and one that is still in a
//! layer below.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::{self, sleep};
use std::time::{Duration, Instant};

use abi::device_mapper::{DmIoctl, DM_VERSION};
use abi::Pod;
use cases::fail;
use cases::identity::{expect, must};
use cases::kernel_log::KernelLog;
use cases::namespaces::pivot_root;
use cases::pty::{self, TIOCSCTTY};
use cases::raw::{call, Sys, EBUSY};
use disk::apart;
use disk::next::{self, say, Next, INIT};
use disk::random_byte;
use disk::stay::{self, compare, make, mount, names, unmount, Child};
use disk::stay::{BIND, NODEV, NOEXEC, NOSUID, RDONLY, REMOUNT};

/// How many kernels they go on under.
const KERNELS: u32 = 3;
/// The one that has no more memory to begin with than the last one counted.
const TIGHT: u32 = 3;
const TOOLS: &str = "/nix/profile/disk";
const OWN: &str = "/libexec/made_disks";
/// Has this program go on from the encrypted root.
const STAY: &str = "stay";
/// Where that is mounted before it is the root, and the other one after that.
const NEW: &str = "/new";
const OLD: &str = "/old";
const DATA: &str = "/data";
const LOOP: &str = "/loop";
const MEMORY: &str = "/memory";
/// The overlay, with layers on both of these, and what is on a file of it.
const LAYERS: &str = "/layers";
const COPIED: &str = "/copied";
const KEY: &str = "/key";
const MOVE: u64 = 1 << 13;
const O_DIRECT: i32 = if cfg!(target_arch = "aarch64") {
    0o200000
} else {
    0o40000
};
const SECTOR: u64 = 512;
/// The sectors of a MiB.
const MIB: u64 = 2048;
/// How much of a disk's start tells it from the others.
const START: usize = 4096;
/// Where the disk with the last parts has those of the suspended one, and how
/// long each is.
const PARTS: [u64; 2] = [2 * MIB, 4 * MIB];
const PART: u64 = 2 * MIB;
/// The loop disks on a file of the encrypted disk, on one in memory and on a
/// disk. The last one is none that each kernel makes.
const ON_DISK: &str = "/dev/loop3";
const IN_MEMORY: &str = "/dev/loop5";
const ON_DEVICE: &str = "/dev/loop21";
/// Those on files that a tree of mounts shows which is in no namespace. The last
/// kernel has the tree of the second one no more.
const IN_TREE: &str = "/dev/loop2";
const OUT_OF_TREE: &str = "/dev/loop4";
/// Those on files of the overlay.
const ON_COPY: &str = "/dev/loop1";
const ON_LAYER: &str = "/dev/loop7";
const LOOP_SET_FD: u64 = 0x4c00;
const LOOP_CLR_FD: u64 = 0x4c01;
/// One that nothing is on.
const FREE: &str = "/dev/loop0";
const O_EXCL: i32 = 0o200;
/// Where the one in memory starts in its file.
const OFFSET: u64 = 512;
/// One that each kernel makes and that is taken away.
const REMOVED: u64 = 6;
const LOOP_CTL_REMOVE: u64 = 0x4c81;
const LOOP_CTL_GET_FREE: u64 = 0x4c82;

fn main() -> ! {
    let own = std::env::args().next().unwrap_or_default();
    if own == INIT {
        fail("a kernel starts what its initramfs has");
    }
    match std::env::args().nth(1).as_deref() {
        Some(STAY) => goes_on(),
        _ => move_on(),
    }
}

/// Runs a tool, which has to work, and returns what it prints.
fn tool(name: &str, arguments: &[&str]) -> String {
    tool_with(name, arguments, "")
}

fn tool_with(name: &str, arguments: &[&str], input: &str) -> String {
    let mut command = Command::new(format!("{TOOLS}/{name}"));
    command.args(arguments).stdin(Stdio::piped());
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    // Nobody else makes the nodes of the disks.
    command.env("DM_DISABLE_UDEV", "1");
    let mut child = must(command.spawn(), name);
    let mut stdin = child.stdin.take().expect("it is a pipe");
    must(stdin.write_all(input.as_bytes()), name);
    drop(stdin);
    let done = must(child.wait_with_output(), name);
    let why = String::from_utf8_lossy(&done.stderr);
    let what = format!("{name} {arguments:?}: {why}");
    expect(done.status.success(), true, &what);
    String::from_utf8_lossy(&done.stdout).into_owned()
}

fn mapped(name: &str) -> String {
    format!("/dev/mapper/{name}")
}

fn bytes_from(start: u64, len: usize) -> Vec<u8> {
    (start..start + len as u64).map(random_byte).collect()
}

/// Has the encrypted disk be the root, with all but the installed files on it.
fn move_on() -> ! {
    let bare = NOSUID | NODEV | NOEXEC;
    ["/sys", "/run", NEW].into_iter().for_each(make);
    mount("devtmpfs", "/dev", "devtmpfs", NOSUID, "");
    mount("proc", "/proc", "proc", bare, "");
    mount("sysfs", "/sys", "sysfs", bare, "");
    encrypt(&stay::disk(0));
    mount(&mapped("root"), NEW, "ext4", 0, "");
    let within = |path: &str| format!("{NEW}{path}");
    for path in [
        OLD, DATA, LOOP, MEMORY, LAYERS, COPIED, "/etc", "/nix", "/dev", "/proc", "/sys", "/run",
    ] {
        make(&within(path));
    }
    make(&within("/libexec"));
    must(fs::copy(OWN, within(OWN)), OWN);
    for path in ["/etc", "/nix"] {
        mount(path, &within(path), "", BIND, "");
    }
    for path in ["/dev", "/proc", "/sys"] {
        mount(path, &within(path), "", MOVE, "");
    }
    must(pivot_root(NEW, &within(OLD)), "pivot_root");
    must(std::env::set_current_dir("/"), "/");
    let failed = Command::new(OWN).arg(STAY).exec();
    fail(format!("starting from the encrypted disk: {failed}"));
}

/// Makes `root` on `below`. Its key is one that `cryptsetup` gives the kernel
/// in a keyring.
fn encrypt(below: &str) {
    must(fs::write(KEY, "secret"), KEY);
    let quick = ["--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "1000"];
    let kind = ["--type", "luks2", "--luks2-keyslots-size", "1M"];
    let format = ["-q", "luksFormat", "--key-file", KEY];
    tool(
        "cryptsetup",
        &[&format[..], &quick, &kind, &[below]].concat(),
    );
    tool("cryptsetup", &["open", "--key-file", KEY, below, "root"]);
    must(fs::remove_file(KEY), KEY);
    tool("mkfs.ext4", &["-q", &mapped("root")]);
}

fn goes_on() -> ! {
    let own = must(fs::read(OWN), OWN);
    // Nobody unpacks it, and it would say so.
    let next = Next::on_disk_with(&own);
    must(pty::set(0, TIOCSCTTY, 0), "TIOCSCTTY");
    stay::begin();
    let disks = Disks::new();
    let children = children(&disks.second);
    is_refused_with_a_copy(&next, &disks, &children);
    is_refused_with_a_shared_claim();
    for number in 1..=KERNELS {
        let options = match number {
            TIGHT => "epitaph.handover=tight",
            _ => "",
        };
        next.load_with(number, options);
        let before = disks.describe();
        expect(next::reboot(), Ok(0), "starting the next kernel");
        next::look_at_count(number);
        compare(&before, &disks.describe());
        children.iter().for_each(Child::look);
        disks.look(number);
        say(&format!("made disks go on under kernel {number}"));
    }
    children.into_iter().for_each(Child::end);
    disks.end();
    for path in ["/", OLD] {
        mount("none", path, "", REMOUNT | RDONLY, "");
    }
    tool("e2fsck", &["-fn", &mapped("root")]);
    say(&format!("made disks went on under {KERNELS} kernels"));
    loop {
        thread::park();
    }
}

/// The disks below the others.
struct Disks {
    /// What the root is on.
    root: String,
    first: String,
    /// Whose only partition the second half of the pair is on.
    second: String,
    last: String,
    apart: Option<Apart>,
}

/// Two trees of mounts that are in no namespace.
struct Apart {
    /// Shows the file that a loop disk is on.
    below: OwnedFd,
    /// Has the filesystem on that disk.
    above: OwnedFd,
}

impl Apart {
    fn new() -> Self {
        let writable = |path: &str| {
            let file = OpenOptions::new().read(true).write(true).open(path);
            must(file, path)
        };
        let on_file = |tree: &OwnedFd, name: &str| {
            let file = writable(&apart::within(tree, "apart"));
            let disk = writable(name);
            let [disk_fd, file_fd] = [&disk, &file].map(|open| open.as_raw_fd() as u64);
            must(call(Sys::ioctl, [disk_fd, LOOP_SET_FD, file_fd]), name);
        };
        let image = format!("{DATA}/apart");
        let file = must(File::create(&image), &image);
        must(file.set_len(4 << 20), &image);
        let below = apart::copy(DATA, false);
        on_file(&below, IN_TREE);
        tool("mkfs.ext4", &["-q", IN_TREE]);
        let above = apart::made("ext4", &[("source", IN_TREE)]);
        must(fs::write(apart::within(&above, "lines"), ""), "a file");

        let image = format!("{MEMORY}/apart");
        must(fs::write(&image, bytes_from(0, START)), &image);
        on_file(&apart::copy(MEMORY, false), OUT_OF_TREE);
        Self { below, above }
    }

    fn look(&self, kernels: u32) {
        has_line_of_each(&apart::within(&self.above, "lines"), kernels);
        let path = apart::within(&self.below, "apart");
        let len = must(fs::metadata(&path), &path).len();
        expect(len, 4 << 20, "the file of a loop disk");
        let first = Ok(bytes_from(0, START));
        expect(
            read_at(OUT_OF_TREE, 0) == first,
            true,
            "one whose tree is gone",
        );
    }

    fn end(self) {
        drop(self.above);
        tool("e2fsck", &["-fn", IN_TREE]);
        for disk in [IN_TREE, OUT_OF_TREE] {
            tool("losetup", &["--detach", disk]);
        }
    }
}

/// Looks whether the file at `path` has a line of each kernel before this one,
/// and adds its own.
fn has_line_of_each(path: &str, kernels: u32) {
    let line = |at| format!("under kernel {at}\n");
    let lines: String = (0..kernels).map(line).collect();
    expect(must(fs::read_to_string(path), path), lines, "its lines");
    let file = OpenOptions::new().append(true).open(path);
    must(must(file, path).write_all(line(kernels).as_bytes()), path);
}

/// Two disks on files of an overlay, whose upper layer is on the encrypted disk
/// and whose lower ones are there and in memory.
fn layers() {
    for path in ["low", "up", "work"].map(|name| format!("{DATA}/{name}")) {
        make(&path);
    }
    let in_memory = format!("{MEMORY}/low");
    make(&in_memory);
    let image = format!("{DATA}/low/image");
    must(must(File::create(&image), &image).set_len(4 << 20), &image);
    let image = format!("{in_memory}/below");
    must(fs::write(&image, bytes_from(0, 1 << 20)), &image);
    let options = format!("lowerdir={DATA}/low:{in_memory},upperdir={DATA}/up,workdir={DATA}/work");
    mount("overlay", LAYERS, "overlay", 0, &options);
    // It is opened to be written, which copies it.
    tool("losetup", &[ON_COPY, &format!("{LAYERS}/image")]);
    tool("mkfs.ext4", &["-q", ON_COPY]);
    mount(ON_COPY, COPIED, "ext4", 0, "");
    let lines = format!("{COPIED}/lines");
    must(fs::write(&lines, ""), &lines);
    let below = format!("{LAYERS}/below");
    tool("losetup", &["--read-only", ON_LAYER, &below]);
}

fn end_layers() {
    must(unmount(COPIED, 0), COPIED);
    tool("e2fsck", &["-fn", ON_COPY]);
    for disk in [ON_COPY, ON_LAYER] {
        tool("losetup", &["--detach", disk]);
    }
    must(unmount(LAYERS, 0), LAYERS);
}

impl Disks {
    fn new() -> Self {
        let mut own = Self {
            root: stay::disk(0),
            first: stay::disk(1),
            second: stay::disk(2),
            last: stay::disk(3),
            apart: None,
        };
        own.pair();
        own.parts();
        own.loops();
        layers();
        own.apart = Some(Apart::new());
        own.look(0);
        own
    }

    fn part(&self) -> String {
        format!("{}1", self.second)
    }

    /// `data`, which is encrypted with a key that its table has, on `pair`,
    /// which is made of a part of a disk and one of a partition.
    fn pair(&self) {
        write_at(&self.first, 0, &bytes_from(0, START));
        tool_with("sfdisk", &["-q", &self.second], "1M,13M,L\n");
        let part = self.part();
        let start = Instant::now();
        while !Path::new(&part).exists() {
            if start.elapsed() > Duration::from_secs(10) {
                fail("the partition does not come");
            }
            sleep(Duration::from_millis(20));
        }
        let half = 8 * MIB;
        let table = format!(
            "0 {half} linear {} {MIB}\n{half} {half} linear {part} 0\n",
            self.first
        );
        create(&["pair", "-u", "TEST-pair"], &table);
        let key: String = bytes_from(START as u64, 64)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let pair = mapped("pair");
        let sectors = 2 * half;
        create(
            &["data"],
            &format!("0 {sectors} crypt aes-xts-plain64 {key} 0 {pair} 0 1 allow_discards\n"),
        );
        tool("mkfs.ext4", &["-q", &mapped("data")]);
        mount(&mapped("data"), DATA, "ext4", 0, "");
    }

    /// `patches`, which is made in four ways, and `resting`, which is suspended
    /// with another table to come.
    fn parts(&self) {
        write_at(&self.last, 0, &bytes_from(START as u64, START));
        for at in PARTS {
            write_at(&self.last, at, &bytes_from(at * SECTOR, START));
        }
        let last = &self.last;
        let patches = [
            format!("0 8 linear {last} {}", PARTS[0]),
            "8 8 zero".to_string(),
            "16 8 error".to_string(),
            format!("24 8 flakey {last} {} 3600 0", PARTS[1]),
        ];
        create(&["patches", "--readonly"], &patches.join("\n"));
        let [first, second] = PARTS.map(|at| format!("0 {PART} linear {last} {at}\n"));
        create(&["resting"], &first);
        tool_with("dmsetup", &["load", "resting"], &second);
        tool("dmsetup", &["suspend", "resting"]);
    }

    /// Three disks on files and on another disk, one of them below a mapped one.
    fn loops(&self) {
        let image = format!("{DATA}/image");
        let file = must(File::create(&image), &image);
        must(file.set_len(8 << 20), &image);
        drop(file);
        let table = "label: gpt\nstart=2048, size=10240, name=files\nstart=12288, size=2048\n";
        tool_with("sfdisk", &["-q", &image], table);
        tool("losetup", &["--partscan", ON_DISK, &image]);
        let part = format!("{ON_DISK}p1");
        tool("mkfs.ext4", &["-q", &part]);
        mount(&part, LOOP, "ext4", 0, "");
        must(fs::remove_file(&image), &image);

        mount("none", MEMORY, "tmpfs", 0, "");
        let image = format!("{MEMORY}/image");
        must(fs::write(&image, bytes_from(0, 1 << 20)), &image);
        let offset = OFFSET.to_string();
        tool("losetup", &["--offset", &offset, IN_MEMORY, &image]);
        create(&["above"], &format!("0 {} linear {IN_MEMORY} 0\n", MIB - 8));

        let (offset, len) = ((PARTS[0] * SECTOR).to_string(), START.to_string());
        let place = ["--offset", &offset, "--sizelimit", &len];
        let how = ["--read-only", "--sector-size", "4096"];
        tool(
            "losetup",
            &[&place[..], &how, &[ON_DEVICE, &self.last]].concat(),
        );
        tool("blockdev", &["--setra", "1024", ON_DEVICE]);

        let control = must(File::open("/dev/loop-control"), "loop-control");
        let ask = [control.as_raw_fd() as u64, LOOP_CTL_REMOVE, REMOVED];
        must(call(Sys::ioctl, ask), "taking a loop disk away");
    }

    /// What there is to say of all of them.
    fn describe(&self) -> Vec<(String, String)> {
        let mut all = Vec::new();
        for arguments in [
            &["table", "--showkeys"][..],
            &["table", "--showkeys", "--inactive"],
            &["info"],
            &["status"],
            &["deps"],
        ] {
            let said = tool("dmsetup", arguments);
            all.push((format!("dmsetup {arguments:?}"), sorted(&said)));
        }
        let columns = "NAME,SIZELIMIT,OFFSET,AUTOCLEAR,RO,BACK-FILE,BACK-INO,BACK-MAJ:MIN,\
                       MAJ:MIN,DIO,LOG-SEC";
        let said = tool("losetup", &["--list", "--raw", "--output", columns]);
        all.push(("losetup".into(), said));
        for path in ["/proc/partitions", "/proc/mounts"] {
            all.push((path.into(), must(fs::read_to_string(path), path)));
        }
        for name in names("/sys/block") {
            let name = name.to_string_lossy().into_owned();
            let directory = format!("/sys/block/{name}");
            for list in ["holders", "slaves"] {
                let path = format!("{directory}/{list}");
                all.push((path.clone(), format!("{:?}", names(&path))));
            }
            let own: &[&str] = match name.starts_with("dm-") {
                true => &["dm/name", "dm/uuid", "dm/suspended"],
                false if name.starts_with("loop") => &[],
                false => continue,
            };
            let of_any = [
                "dev",
                "size",
                "ro",
                "diskseq",
                "queue/read_ahead_kb",
                "queue/logical_block_size",
                "queue/discard_max_bytes",
            ];
            for file in of_any.iter().chain(own) {
                let path = format!("{directory}/{file}");
                all.push((path.clone(), must(fs::read_to_string(&path), &path)));
            }
        }
        all.push(("/dev/disk".into(), links().join("\n")));
        for name in names("/dev/mapper") {
            let path = Path::new("/dev/mapper").join(name);
            let device = must(fs::metadata(&path), "a disk").rdev();
            all.push((path.display().to_string(), format!("{device:x}")));
        }
        all
    }

    /// Reads what the disks have that no program works with.
    fn look(&self, kernels: u32) {
        self.apart.iter().for_each(|apart| apart.look(kernels));
        has_line_of_each(&format!("{COPIED}/lines"), kernels);
        let in_layer = Ok(bytes_from(0, START));
        expect(read_at(ON_LAYER, 0) == in_layer, true, "one in a layer");
        let patches = &mapped("patches");
        let [first, second] = PARTS.map(|at| bytes_from(at * SECTOR, START));
        expect(
            read_at(patches, 0).as_ref() == Ok(&first),
            true,
            "a linear part",
        );
        expect(read_at(ON_DEVICE, 0) == Ok(first), true, "a loop on a disk");
        let in_memory = Ok(bytes_from(OFFSET, START));
        expect(read_at(IN_MEMORY, 0) == in_memory, true, "a loop in memory");
        expect(
            read_at(&mapped("above"), 0) == in_memory,
            true,
            "one above it",
        );
        let zeros = Ok(vec![0; START]);
        expect(read_at(patches, 8) == zeros, true, "a part of zeros");
        const EIO: i32 = 5;
        expect(read_at(patches, 16).err(), Some(EIO), "a part of errors");
        expect(read_at(patches, 24) == Ok(second), true, "a flakey part");
    }

    /// The suspended disk goes on with its other table, and all of them end.
    fn end(mut self) {
        self.apart.take().into_iter().for_each(Apart::end);
        end_layers();
        let resting = &mapped("resting");
        tool("dmsetup", &["resume", "resting"]);
        let second = bytes_from(PARTS[1] * SECTOR, START);
        expect(read_at(resting, 0) == Ok(second), true, "the other table");
        must(unmount(LOOP, 0), "unmounting the loop disk");
        tool("e2fsck", &["-fn", &format!("{ON_DISK}p1")]);
        tool("dmsetup", &["remove", "above"]);
        for disk in [ON_DISK, IN_MEMORY, ON_DEVICE] {
            tool("losetup", &["--detach", disk]);
        }
        expect(tool("losetup", &["--list"]), String::new(), "loop disks");
        must(unmount(DATA, 0), "unmounting the encrypted disk");
        tool("e2fsck", &["-fn", &mapped("data")]);
        for name in ["resting", "patches", "data", "pair"] {
            tool("dmsetup", &["remove", name]);
        }
        // The kernel that made its links is gone.
        let part = self.part().replace("/dev", "");
        let leads_there = || links().iter().any(|link| link.ends_with(&part));
        expect(leads_there(), true, "a link to a partition");
        tool("partx", &["-d", &self.second]);
        expect(leads_there(), false, "a link to no partition");
    }
}

/// The names of filesystems and partitions, and what each leads to.
fn links() -> Vec<String> {
    let mut all = Vec::new();
    for kind in names("/dev/disk") {
        let directory = Path::new("/dev/disk").join(kind);
        for name in names(&directory.display().to_string()) {
            let path = directory.join(name);
            let to = must(fs::read_link(&path), "a link");
            all.push(format!("{} -> {}", path.display(), to.display()));
        }
    }
    all
}

fn create(arguments: &[&str], table: &str) {
    tool_with("dmsetup", &[&["create"], arguments].concat(), table);
}

/// `dmsetup` has the disks in the order in which they were made last.
fn sorted(text: &str) -> String {
    let mut parts: Vec<&str> = text.split("\n\n").collect();
    parts.sort_unstable();
    parts.join("\n\n")
}

fn write_at(path: &str, sector: u64, bytes: &[u8]) {
    let disk = must(OpenOptions::new().write(true).open(path), path);
    must(disk.write_all_at(bytes, sector * SECTOR), path);
    must(disk.sync_all(), path);
}

/// Reads from the disk itself.
fn read_at(path: &str, sector: u64) -> Result<Vec<u8>, i32> {
    #[repr(align(4096))]
    struct Aligned([u8; START]);
    let direct = OpenOptions::new()
        .read(true)
        .custom_flags(O_DIRECT)
        .open(path);
    let mut bytes = Box::new(Aligned([0; START]));
    let read = must(direct, path).read_exact_at(&mut bytes.0, sector * SECTOR);
    match read {
        Ok(()) => Ok(bytes.0.to_vec()),
        Err(err) => Err(err.raw_os_error().unwrap_or_default()),
    }
}

/// No kernel starts while it could not tell the encrypted disk from another.
fn is_refused_with_a_copy(next: &Next, disks: &Disks, children: &[Child]) {
    let start = must(read_at(&disks.root, 0), "the start of an encrypted volume");
    write_at(&disks.last, 0, &start);
    next.load(1);
    let before = disks.describe();
    expect(next::reboot(), Err(EBUSY), "a start with a copy of a disk");
    let name = |path: &str| path.trim_start_matches("/dev/").to_string();
    let pairs = [(&disks.root, &disks.last), (&disks.last, &disks.root)];
    let told = pairs.map(|(one, other)| {
        format!(
            "disks: {} starts with the same as {}, which is in use",
            name(one),
            name(other)
        )
    });
    let is_told = KernelLog::whole().any(|line| told.iter().any(|told| line.ends_with(told)));
    expect(is_told, true, "whether the log says why");
    write_at(&disks.last, 0, &bytes_from(START as u64, START));
    compare(&before, &disks.describe());
    children.iter().for_each(Child::look);
    say("no kernel starts with a copy of a disk");
}

/// No kernel starts while a program and a loop disk have one description of a
/// disk that keeps others out, as the next kernel would open it for each.
fn is_refused_with_a_shared_claim() {
    let alone = open_alone(&mapped("patches"));
    let alone = must(alone, "a disk that nobody has");
    let disk = must(File::open(FREE), FREE);
    let [on, own] = [&disk, &alone].map(|open| open.as_raw_fd() as u64);
    must(call(Sys::ioctl, [on, LOOP_SET_FD, own]), "LOOP_SET_FD");
    expect(next::reboot(), Err(EBUSY), "a start with a shared claim");
    must(call(Sys::ioctl, [on, LOOP_CLR_FD]), "LOOP_CLR_FD");
    say("no kernel starts with a claim that a loop disk shares");
}

/// Opens the disk at `path` to read, if nobody has it for itself.
fn open_alone(path: &str) -> Result<File, i32> {
    let mut options = OpenOptions::new();
    let open = options.read(true).custom_flags(O_EXCL).open(path);
    open.map_err(|why| why.raw_os_error().unwrap_or_default())
}

/// `second` is a disk that nothing is made of but its partition.
fn children(second: &str) -> Vec<Child> {
    vec![
        Child::new("that appends to the root", appends),
        Child::new("with a deleted file", has_deleted),
        Child::new("that never stops to write", || writes("/data/busy")),
        Child::new("that writes to a loop disk", || writes("/loop/busy")),
        Child::new("with the control devices", has_controls),
        Child::new("with disks open", || has_disks(second)),
    ]
}

/// Has the disk at `path` open, reads on in it from sector to sector and writes
/// to it before its first partition. Has another one for itself.
fn has_disks(path: &str) -> impl FnMut() + '_ {
    let options = OpenOptions::new().read(true).write(true).open(path);
    let mut disk = must(options, path);
    let above = mapped("above");
    let alone = must(open_alone(&above), &above);
    let mut looks = 0;
    move || {
        let at = must(disk.stream_position(), path);
        expect(at, looks * SECTOR, "where a program is in a disk");
        let [mut read, mut same] = [[0; SECTOR as usize]; 2];
        must(disk.read_exact(&mut read), path);
        must(disk.read_exact_at(&mut same, at), path);
        expect(read == same, true, "what it reads there");
        const BEFORE: u64 = MIB - 8;
        if looks != 0 {
            let last = Ok(bytes_from(looks, START));
            expect(read_at(path, BEFORE) == last, true, "what it wrote");
        }
        looks += 1;
        let bytes = bytes_from(looks, START);
        must(disk.write_all_at(&bytes, BEFORE * SECTOR), path);
        must(disk.sync_all(), path);
        let mut bytes = vec![0; START];
        must(alone.read_exact_at(&mut bytes, 0), &above);
        expect(bytes == bytes_from(OFFSET, START), true, "its own disk");
        expect(open_alone(&above).err(), Some(EBUSY), "who else has that");
    }
}

/// Has the devices open that make disks, and asks each for something.
fn has_controls() -> impl FnMut() {
    let control = |path: &str| must(File::open(path), path);
    let [loops, mapper] = ["/dev/loop-control", "/dev/mapper/control"].map(control);
    move || {
        let ask = [loops.as_raw_fd() as u64, LOOP_CTL_GET_FREE];
        must(call(Sys::ioctl, ask), "the number of a free loop disk");
        let mut header = DmIoctl::zeroed();
        header.version = [4, 0, 0];
        header.data_size = size_of::<DmIoctl>() as u32;
        let ask = [
            mapper.as_raw_fd() as u64,
            DM_VERSION.into(),
            &raw mut header as u64,
        ];
        must(call(Sys::ioctl, ask), "the version of the device mapper");
        expect(header.version[1] > 0, true, "whether it says which it is");
    }
}

/// Appends a line that nobody syncs, and reads it from another descriptor.
fn appends() -> impl FnMut() {
    const PATH: &str = "/lines";
    let options = OpenOptions::new().append(true).create(true).open(PATH);
    let mut file = must(options, PATH);
    let mut lines = 0;
    move || {
        lines += 1;
        must(writeln!(file, "line {lines}"), PATH);
        let mut text = String::new();
        let mut other = must(File::open(PATH), PATH);
        must(other.read_to_string(&mut text), PATH);
        let wanted: String = (1..=lines).map(|line| format!("line {line}\n")).collect();
        expect(text == wanted, true, "whether a file on the root is whole");
    }
}

/// Has a file on the disk that is made of two, with no name.
fn has_deleted() -> impl FnMut() {
    const PATH: &str = "/data/deleted";
    const LEN: usize = 2 << 20;
    let options = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(PATH);
    let mut file = must(options, PATH);
    let mut wanted = bytes_from(0, LEN);
    must(file.write_all(&wanted), PATH);
    must(fs::remove_file(PATH), PATH);
    let mut looks = 0;
    move || {
        let mut found = vec![0; LEN];
        must(file.seek(SeekFrom::Start(0)), "seeking");
        must(file.read_exact(&mut found), "reading a deleted file");
        expect(found == wanted, true, "whether a deleted file is whole");
        looks += 1;
        let at = looks * 100_000;
        let bytes = bytes_from(at as u64 + 7, 50_000);
        must(file.write_all_at(&bytes, at as u64), "changing it");
        wanted[at..][..bytes.len()].copy_from_slice(&bytes);
    }
}

/// Always has a write on its way to the disk with the file `path`.
fn writes(path: &'static str) -> impl FnMut() {
    const LEN: usize = 64 << 10;
    const PLACES: usize = 16;
    let options = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(path);
    let file = Arc::new(must(options, path));
    // How often each place was written.
    let turns = Arc::new(Mutex::new((0_usize, [None; PLACES])));
    let (writer, own) = (file.clone(), turns.clone());
    thread::spawn(move || loop {
        let mut turns = own.lock().expect("nobody fails with it");
        let (turn, at) = (turns.0, turns.0 % PLACES);
        let bytes = bytes_from(turn as u64, LEN);
        must(writer.write_all_at(&bytes, (at * LEN) as u64), path);
        must(writer.sync_data(), path);
        turns.0 += 1;
        turns.1[at] = Some(turn);
        drop(turns);
        thread::yield_now();
    });
    let mut last = 0;
    move || {
        let start = Instant::now();
        while turns.lock().expect("nobody fails with it").0 <= last {
            if start.elapsed() > Duration::from_secs(20) {
                fail("no write to the disk ends");
            }
            sleep(Duration::from_millis(1));
        }
        let turns = turns.lock().expect("nobody fails with it");
        for (at, turn) in turns.1.iter().enumerate() {
            let Some(turn) = turn else { continue };
            let mut found = vec![0; LEN];
            must(file.read_exact_at(&mut found, (at * LEN) as u64), path);
            let wanted = bytes_from(*turn as u64, LEN);
            expect(found == wanted, true, "whether what was written is there");
        }
        last = turns.0;
    }
}
