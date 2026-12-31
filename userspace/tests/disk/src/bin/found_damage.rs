//! An ext4 with an inode whose checksum is wrong. `e2fsck -p` passes over it
//! for as long as nobody has read the inode. Once the mounted filesystem has,
//! its superblock tells of that and `e2fsck -p` looks at all of it, also after
//! a power cut and where the filesystem was mounted read-only then. A handle
//! that somebody made up is no damage. With `errors=remount-ro` the damage
//! ends the changes.

use std::ffi::{c_int, c_ulong};
use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use cases::fail;
use cases::handles::Handle;
use cases::identity::{expect, must};
use cases::turns::is_epitaph;

const IMAGE: &str = "/found-damage.img";
const MADE: &str = "/found-damage.made";
const ROOT: &str = "/found-damage";
const BLOCK: u64 = 4096;
const EXT4_IOC_SHUTDOWN: c_ulong = 0x8004_587d;
const NOLOGFLUSH: u32 = 2;
const EROFS: i32 = 30;
const EBADMSG: i32 = 74;
const ESTALE: i32 = 116;
/// Where an inode has the time of its last change of data.
const MTIME_AT: u64 = 0x10;

extern "C" {
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    fn syncfs(fd: c_int) -> c_int;
}

/// Whether `tool` went well, and what it said.
fn ask(tool: &str, args: &[&str]) -> (bool, String) {
    let output = Command::new(format!("/nix/profile/disk/{tool}"))
        .args(args)
        .output();
    let output = must(output, tool);
    let said = [output.stdout, output.stderr].concat();
    let said = String::from_utf8_lossy(&said).into_owned();
    (output.status.success(), said)
}

fn run(tool: &str, args: &[&str]) -> String {
    match ask(tool, args) {
        (true, said) => said,
        (false, said) => fail(format!("{tool} {args:?}: {said}")),
    }
}

fn path(name: &str) -> String {
    format!("{ROOT}/{name}")
}

fn mount(options: &str) {
    run("mount", &["-t", "ext4", "-o", options, IMAGE, ROOT]);
}

fn unmount() {
    run("umount", &[ROOT]);
}

/// What the superblock says in `field`.
fn told(field: &str) -> Option<String> {
    let about = run("dumpe2fs", &["-h", IMAGE]);
    let mut fields = about.lines().filter_map(|line| line.split_once(':'));
    let found = fields.find(|(name, _)| *name == field);
    found.map(|(_, what)| what.trim().to_string())
}

/// Makes a filesystem in [`MADE`] whose file `damaged` has a wrong checksum.
/// Returns the inode of that file.
fn make() -> u64 {
    let image = must(File::create(IMAGE), "the image");
    must(image.set_len(32 << 20), "the image's size");
    drop(image);
    let features = ["-O", "metadata_csum", "-b", "4096"];
    run(
        "mkfs.ext4",
        &[&["-q", "-F"], &features[..], &[IMAGE]].concat(),
    );
    mount("loop");
    must(fs::write(path("damaged"), "kept"), "writing");
    let inode = must(fs::metadata(path("damaged")), "stat").ino();
    unmount();

    // "located at block 37, offset 0x0b00"
    let place = run("debugfs", &["-R", &format!("imap <{inode}>"), IMAGE]);
    let after = |what: &str| {
        let rest = place.split(what).nth(1).unwrap_or_default();
        let is_end = |c: char| !c.is_ascii_hexdigit();
        rest.split(is_end).next().unwrap_or_default().to_string()
    };
    let block = must(after("at block ").parse::<u64>(), "the inode's block");
    let offset = u64::from_str_radix(&after("offset 0x"), 16);
    let at = block * BLOCK + must(offset, "the inode's place") + MTIME_AT;
    let image = File::options().read(true).write(true).open(IMAGE);
    let image = must(image, "opening the image");
    let mut byte = [0];
    must(image.read_exact_at(&mut byte, at), "reading the inode");
    must(image.write_all_at(&[!byte[0]], at), "damaging the inode");
    drop(image);
    must(fs::rename(IMAGE, MADE), "rename");
    inode
}

/// Has the mounted filesystem run into the damage.
fn find() {
    let found = fs::metadata(path("damaged")).map(drop);
    let found = found.map_err(|err| err.raw_os_error());
    expect(found, Err(Some(EBADMSG)), "stat of a damaged inode");
}

/// Checks that the superblock tells of `inode`, and that `e2fsck` listens.
fn is_told(inode: u64, when: &str) {
    let state = told("Filesystem state");
    expect(state.as_deref(), Some("clean with errors"), when);
    let count = told("FS Error count").and_then(|count| count.parse::<u32>().ok());
    if count.is_none_or(|count| count == 0) {
        fail(format!("{when}: {count:?} errors are counted"));
    }
    for end in ["First", "Last"] {
        let field = |what: &str| told(&format!("{end} error {what}"));
        expect(field("inode #"), Some(inode.to_string()), when);
        expect(field("err").as_deref(), Some("EFSBADCRC"), when);
        expect(field("time").is_some(), true, when);
    }
    let (_, said) = ask("e2fsck", &["-p", IMAGE]);
    // After a replay of the journal it does not say that it was forced to look.
    let looks = ["check forced", "checksum does not match inode"];
    if !looks.iter().any(|look| said.contains(look)) {
        fail(format!("{when}: e2fsck passes over it: {said}"));
    }
    // It may leave what it finds to be asked about.
    ask("e2fsck", &["-fy", IMAGE]);
    expect(told("FS Error count"), None, "the count after e2fsck");
    mount("loop");
    let kept = must(
        fs::read_to_string(path("damaged")),
        "reading it after e2fsck",
    );
    expect(&*kept, "kept", "the file after e2fsck");
    unmount();
}

fn start(options: &str) {
    must(fs::copy(MADE, IMAGE), "copying the image");
    mount(options);
}

/// Waits until a commit of the filesystem `root` is on has what the superblock
/// tells.
fn commit(root: &File) {
    if !is_epitaph() {
        wait_for_count();
    }
    // SAFETY: the call takes a descriptor alone.
    let synced = unsafe { syncfs(root.as_raw_fd()) };
    expect(synced, 0, "syncfs");
}

/// Linux has a worker write to the superblock, and shows the count that this
/// has written.
fn wait_for_count() {
    must(fs::create_dir_all("/sys"), "mkdir /sys");
    run("mount", &["-t", "sysfs", "sysfs", "/sys"]);
    let is_written = || {
        let all = must(fs::read_dir("/sys/fs/ext4"), "/sys/fs/ext4");
        let counts = all.flatten().map(|one| one.path().join("errors_count"));
        let mut counts = counts.filter_map(|path| fs::read_to_string(path).ok());
        counts.any(|count| count.trim() != "0")
    };
    let since = Instant::now();
    while !is_written() {
        if since.elapsed() > Duration::from_secs(20) {
            fail("nothing is counted");
        }
        thread::sleep(Duration::from_millis(10));
    }
    run("umount", &["/sys"]);
}

fn main() {
    must(fs::create_dir(ROOT), "mkdir");
    let inode = make();
    must(fs::copy(MADE, IMAGE), "copying the image");
    let passed = run("e2fsck", &["-p", IMAGE]);
    expect(passed.contains("clean"), true, "nobody knows of the damage");

    start("loop");
    let root = must(File::open(ROOT), "opening the filesystem");
    let (mut handle, _) = must(Handle::of(ROOT, 0), "name_to_handle_at");
    let unused = inode as u32 + 100;
    handle.bytes[..4].copy_from_slice(&unused.to_ne_bytes());
    let opened = handle.open(&root).map(drop);
    expect(opened, Err(ESTALE), "a handle of an unused inode");
    drop(root);
    unmount();
    expect(
        told("FS Error count"),
        None,
        "the count after a wrong handle",
    );

    start("loop");
    find();
    unmount();
    is_told(inode, "after an unmount");

    start("loop");
    find();
    let root = must(File::open(ROOT), "opening the filesystem");
    commit(&root);
    // SAFETY: the request reads one `u32`.
    let is_down = unsafe { ioctl(root.as_raw_fd(), EXT4_IOC_SHUTDOWN, &NOLOGFLUSH) };
    expect(is_down, 0, "the shutdown");
    drop(root);
    unmount();
    mount("loop");
    unmount();
    is_told(inode, "after a power cut");

    // Nobody could write to a loop disk that such a mount makes.
    must(fs::copy(MADE, IMAGE), "copying the image");
    let disk = run("losetup", &["-f", "--show", IMAGE]);
    let disk = disk.trim();
    run("mount", &["-t", "ext4", "-o", "ro", disk, ROOT]);
    find();
    run("mount", &["-o", "remount,rw", ROOT]);
    unmount();
    run("losetup", &["-d", disk]);
    is_told(inode, "after a read-only mount");

    start("loop,errors=remount-ro");
    find();
    let made = fs::write(path("more"), "").map_err(|err| err.raw_os_error());
    expect(made, Err(Some(EROFS)), "a new file after the damage");
    let mounts = must(fs::read_to_string("/proc/self/mounts"), "the mounts");
    let mut mounts = mounts.lines().map(|line| line.split(' '));
    let options = mounts.find_map(|mut fields| {
        let is_here = fields.nth(1) == Some(ROOT);
        is_here.then(|| fields.nth(1).unwrap_or_default().to_string())
    });
    let options = options.unwrap_or_default();
    let has = |wanted: &str| options.split(',').any(|option| option == wanted);
    if !has("rw") || !has("emergency_ro") || !has("errors=remount-ro") {
        fail(format!("the options after the damage: {options}"));
    }
    unmount();
    is_told(inode, "after the changes ended");

    must(fs::remove_dir(ROOT), "rmdir");
    must(fs::remove_file(IMAGE), "remove");
    must(fs::remove_file(MADE), "remove");
}
