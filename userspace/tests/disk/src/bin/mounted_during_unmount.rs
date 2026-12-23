//! A mount of a disk whose filesystem is being unmounted waits until that is
//! over, and has everything that was written. The disk stands still meanwhile:
//! a suspended one of the device mapper. The wait ends when the disk refuses
//! what the unmount writes, and when the program is killed, which on Linux
//! ends only once the unmount does. Other disks can be mounted meanwhile. A
//! mount that is refused leaves nothing behind that keeps the disk in use.

use std::fs::{self, File};
use std::io::{Error, Write};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use cases::fail;
use cases::identity::expect;
use cases::namespaces::{mount, mount_at, umount};
use cases::turns::is_epitaph;

const IMAGE: &str = "/during-unmount.img";
const ROOT: &str = "/during-unmount";
const DISK: &str = "during-unmount";
const MAPPED: &str = "/dev/mapper/during-unmount";
const OTHER_IMAGE: &str = "/during-unmount-other.img";
const OTHER_ROOT: &str = "/during-unmount-other";
const SECTOR: usize = 512;
const SECTORS: u64 = 40 * 2048;
/// More than a program needs that does not wait.
const WAITS: Duration = Duration::from_secs(1);
const LIMIT: Duration = Duration::from_secs(5);
/// How often a mount may come before the unmount gives the filesystem up.
const TRIES: usize = 20;
const EBUSY: i32 = 16;
const O_EXCL: i32 = 0o200;

/// Fails once the disk goes on, as nothing on it ends before.
fn give_up(why: String) -> ! {
    let _ = output("dmsetup", &["resume", DISK], "");
    fail(why)
}

fn must<T, E: std::fmt::Display>(result: Result<T, E>, what: &str) -> T {
    result.unwrap_or_else(|err| give_up(format!("{what}: {err}")))
}

/// What `tool` prints for `args` and `input`.
fn output(tool: &str, args: &[&str], input: &str) -> Result<String, String> {
    let failed = |err: std::io::Error| format!("{tool} {args:?}: {err}");
    let mut child = Command::new(format!("/nix/profile/disk/{tool}"))
        .args(args)
        .env("DM_DISABLE_UDEV", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(failed)?;
    let mut stdin = child.stdin.take().expect("it is piped");
    stdin.write_all(input.as_bytes()).map_err(failed)?;
    drop(stdin);
    let output = child.wait_with_output().map_err(failed)?;
    match output.status.success() {
        true => Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned()),
        false => Err(format!("{tool} {args:?} failed")),
    }
}

fn run(tool: &str, args: &[&str]) -> String {
    must(output(tool, args, ""), "a tool")
}

fn suspend() {
    run("dmsetup", &["suspend", "--nolockfs", DISK]);
}

fn resume() {
    run("dmsetup", &["resume", DISK]);
}

/// Has the disk, which is suspended, be `target` from its next resume on.
fn load(target: &str) {
    let table = format!("0 {SECTORS} {target}\n");
    must(output("dmsetup", &["load", DISK], &table), "load");
}

/// This program again, for one call that may wait.
fn program(args: &[&str]) -> Child {
    let program = must(std::env::current_exe(), "the test's name");
    must(Command::new(program).args(args).spawn(), "spawn")
}

/// Waits for `child` until `limit` is over.
fn end_of(child: &mut Child, limit: Duration) -> Option<ExitStatus> {
    let start = Instant::now();
    loop {
        let ended = must(child.try_wait(), "wait for the program");
        if ended.is_some() || start.elapsed() > limit {
            return ended;
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn code_of(child: &mut Child, what: &str) -> Option<i32> {
    match end_of(child, LIMIT) {
        Some(status) => status.code(),
        None => give_up(format!("{what} does not end")),
    }
}

/// Looks in the list of mounts, as a `stat` of the root would keep the
/// filesystem in use for a moment and have an unmount refused.
fn is_mounted() -> bool {
    mount_at(ROOT).is_some()
}

fn make(kind: &str, image: &str) {
    let file = must(File::create(image), "make the image");
    must(file.set_len(SECTORS * SECTOR as u64), "size the image");
    match kind {
        "ext4" => drop(run("mkfs.ext4", &["-q", "-F", image])),
        _ => must(make_fat(&file), "write the FAT filesystem"),
    }
}

/// An empty FAT32 filesystem of `SECTORS`, with a cluster for each sector.
fn make_fat(image: &File) -> std::io::Result<()> {
    const RESERVED: u16 = 32;
    const FAT_SECTORS: u32 = 640;
    let mut start = [0; 2 * SECTOR];
    let mut put = |at: usize, bytes: &[u8]| start[at..at + bytes.len()].copy_from_slice(bytes);
    put(0, b"\xeb\x58\x90EPITAPH ");
    put(11, &(SECTOR as u16).to_le_bytes());
    put(13, &[1]);
    put(14, &RESERVED.to_le_bytes());
    put(16, &[2]);
    put(21, &[0xf8]);
    put(24, &63u16.to_le_bytes());
    put(26, &255u16.to_le_bytes());
    put(32, &(SECTORS as u32).to_le_bytes());
    put(36, &FAT_SECTORS.to_le_bytes());
    // The root directory, the sector of the free count and the copy of both
    // sectors.
    put(44, &2u32.to_le_bytes());
    put(48, &1u16.to_le_bytes());
    put(50, &6u16.to_le_bytes());
    put(64, &[0x80, 0, 0x29]);
    put(67, b"\x34\x12\x34\x12UNMOUNTED  FAT32   ");
    put(510, b"\x55\xaa");
    put(SECTOR, b"RRaA");
    put(SECTOR + 484, b"rrAa");
    put(SECTOR + 488, &[0xff; 8]);
    put(SECTOR + 510, b"\x55\xaa");
    for sector in [0, 6] {
        image.write_all_at(&start, sector * SECTOR as u64)?;
    }
    let mut entries = Vec::new();
    for entry in [0x0fff_fff8u32, 0x0fff_ffff, 0x0fff_ffff] {
        entries.extend(entry.to_le_bytes());
    }
    for fat in 0..2 {
        let at = u64::from(RESERVED) + fat * u64::from(FAT_SECTORS);
        image.write_all_at(&entries, at * SECTOR as u64)?;
    }
    Ok(())
}

fn contents(byte: u8) -> Vec<u8> {
    vec![byte; 1 << 20]
}

fn write(name: &str, byte: u8) {
    must(fs::write(format!("{ROOT}/{name}"), contents(byte)), name);
}

fn has(name: &str, byte: u8) {
    let read = must(fs::read(format!("{ROOT}/{name}")), name);
    if read != contents(byte) {
        give_up(format!("{name} differs after another mount"));
    }
}

fn mount_it(kind: &str) {
    expect(mount(MAPPED, ROOT, kind, 0), Ok(0), "a mount");
}

/// Waits until `unmounts` has the filesystem out of the tree. Says why if that
/// program ends without, or what it is doing if it takes too long.
fn leaves_the_tree(unmounts: &mut Child) {
    let start = Instant::now();
    while is_mounted() {
        let ended = must(unmounts.try_wait(), "wait for the unmount");
        // It may have unmounted and ended since the filesystem was seen.
        if let Some(status) = ended.filter(|_| is_mounted()) {
            let why = status.code().map(Error::from_raw_os_error);
            give_up(format!(
                "the unmount left the filesystem in the tree: {status}, {why:?}"
            ));
        }
        if start.elapsed() > LIMIT {
            let doing = doing(unmounts.id());
            give_up(format!(
                "the filesystem stays in the tree, and the unmount goes on: {doing}"
            ));
        }
        thread::sleep(Duration::from_millis(1));
    }
}

/// What the kernel says the program `pid` is doing.
fn doing(pid: u32) -> String {
    let each = ["stat", "wchan", "syscall", "stack"].map(|name| {
        let text = fs::read_to_string(format!("/proc/{pid}/{name}"));
        let text = text.unwrap_or_else(|err| err.to_string());
        format!("{name} {}", text.trim().replace('\n', ", "))
    });
    each.join("; ")
}

/// Stops the disk, has one program unmount it and one mount it again, and
/// returns both once the second has waited for a while.
fn mount_during_unmount(kind: &str) -> [Child; 2] {
    suspend();
    for _ in 0..TRIES {
        let mut unmounts = program(&["unmount"]);
        leaves_the_tree(&mut unmounts);
        let mut mounts = program(&["mount", kind]);
        let Some(status) = end_of(&mut mounts, WAITS) else {
            if let Some(status) = end_of(&mut unmounts, Duration::ZERO) {
                give_up(format!("the unmount did not wait for the disk: {status}"));
            }
            return [unmounts, mounts];
        };
        // Out of the tree, the filesystem still has its old mount for a
        // moment. Another one then keeps it, and nobody waits for the disk.
        let is_kept = status.success() && end_of(&mut unmounts, WAITS).is_some();
        if !is_kept {
            give_up(format!("the mount of {kind} did not wait: {status}"));
        }
    }
    give_up(format!("no mount of {kind} came during the unmount"))
}

fn waits(kind: &str, other: &str) {
    write("old", 1);
    let [mut unmounts, mut mounts] = mount_during_unmount(kind);
    let mut elsewhere = program(&["mount-other", kind, other]);
    expect(
        code_of(&mut elsewhere, "a mount of another disk"),
        Some(0),
        "a mount of another disk",
    );
    resume();
    expect(code_of(&mut unmounts, "the unmount"), Some(0), "umount");
    expect(code_of(&mut mounts, "the mount"), Some(0), "the mount");
    has("old", 1);
    write("new", 2);
    expect(umount(ROOT, 0), Ok(0), "umount");
    expect(umount(OTHER_ROOT, 0), Ok(0), "umount of the other disk");
    mount_it(kind);
    has("new", 2);
}

fn killed(kind: &str) {
    write("old", 3);
    let [mut unmounts, mut mounts] = mount_during_unmount(kind);
    must(mounts.kill(), "kill");
    if is_epitaph() && end_of(&mut mounts, LIMIT).is_none() {
        give_up("a killed mount waits on".into());
    }
    resume();
    expect(code_of(&mut unmounts, "the unmount"), Some(0), "umount");
    expect(code_of(&mut mounts, "the killed mount"), None, "its status");
    // On Linux the call goes through before the program ends.
    if !is_mounted() {
        mount_it(kind);
    }
    has("old", 3);
}

/// A mount on top of itself is refused, and the unmount after that is still
/// the last one.
fn refused(kind: &str) {
    let again = mount(MAPPED, ROOT, kind, 0);
    expect(again, Err(EBUSY), "a mount on top of itself");
    expect(umount(ROOT, 0), Ok(0), "umount");
    let mut options = File::options();
    let alone = options.read(true).custom_flags(O_EXCL).open(MAPPED);
    drop(must(alone, "open the unmounted disk alone"));
    mount_it(kind);
}

fn failed(kind: &str, device: &str) {
    write("lost", 4);
    let [mut unmounts, mut mounts] = mount_during_unmount(kind);
    load("error");
    resume();
    expect(code_of(&mut unmounts, "the unmount"), Some(0), "umount");
    let status = code_of(&mut mounts, "a mount after a failed unmount");
    if status == Some(EBUSY) {
        give_up("the disk is busy after a failed unmount".into());
    }
    if is_mounted() {
        expect(umount(ROOT, 0), Ok(0), "umount");
    }
    suspend();
    load(&format!("linear {device} 0"));
    resume();
    mount_it(kind);
    has("old", 3);
}

fn test(kind: &str) {
    make(kind, IMAGE);
    make(kind, OTHER_IMAGE);
    let device = run("losetup", &["-f", "--show", IMAGE]);
    let other = run("losetup", &["-f", "--show", OTHER_IMAGE]);
    let table = format!("0 {SECTORS} linear {device} 0\n");
    must(output("dmsetup", &["create", DISK], &table), "create");
    mount_it(kind);
    waits(kind, &other);
    killed(kind);
    refused(kind);
    expect(umount(ROOT, 0), Ok(0), "umount");
    if kind == "ext4" {
        run("e2fsck", &["-fn", MAPPED]);
    }
    mount_it(kind);
    failed(kind, &device);
    expect(umount(ROOT, 0), Ok(0), "umount");
    run("dmsetup", &["remove", DISK]);
    for (device, image) in [(device, IMAGE), (other, OTHER_IMAGE)] {
        run("losetup", &["-d", &device]);
        must(fs::remove_file(image), "remove the image");
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args[..] {
        [] => {
            for root in [ROOT, OTHER_ROOT] {
                must(fs::create_dir(root), "mkdir");
            }
            for kind in ["ext4", "vfat"] {
                test(kind);
            }
            for root in [ROOT, OTHER_ROOT] {
                must(fs::remove_dir(root), "rmdir");
            }
            return;
        }
        ["unmount"] => umount(ROOT, 0),
        ["mount", kind] => mount(MAPPED, ROOT, kind, 0),
        ["mount-other", kind, other] => mount(other, OTHER_ROOT, kind, 0),
        _ => fail(format!("arguments {args:?}")),
    };
    // The status is the error.
    std::process::exit(result.err().unwrap_or(0));
}
