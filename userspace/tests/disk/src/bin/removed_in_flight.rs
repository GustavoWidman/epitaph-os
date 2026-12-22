//! A program that removes a file whose data is on its way to the disk, and
//! needs its blocks for another, waits for that data. The wait ends when the
//! disk refuses the data, and when the program is killed. The disk stands still
//! meanwhile: a suspended one of the device mapper. On Linux it is the removal
//! that waits, also for a program that is killed.

use std::fs::{self, File};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use cases::fail;
use cases::identity::expect;
use cases::raw::{call, Sys};
use cases::turns::is_epitaph;

const IMAGE: &str = "/removed-in-flight.img";
const ROOT: &str = "/removed-in-flight";
const DISK: &str = "removed-in-flight";
const BLOCK: u64 = 4096;
const IMAGE_BYTES: u64 = 48 << 20;
/// More than half of what the filesystem has.
const LEN: usize = 28 << 20;
/// More than a program needs that does not wait.
const WAITS: Duration = Duration::from_secs(1);
const LIMIT: Duration = Duration::from_secs(5);
const SIGKILL: i32 = 9;

/// Fails once the disk goes on, as nothing on it ends before.
fn give_up(why: String) -> ! {
    let _ = dmsetup(&["resume", DISK], "");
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

fn dmsetup(args: &[&str], table: &str) -> Result<String, String> {
    output("dmsetup", args, table)
}

fn run(tool: &str, args: &[&str]) -> String {
    must(output(tool, args, ""), "a tool")
}

/// The runs of blocks that no file and no table of the filesystem has.
fn free_blocks() -> Vec<[u64; 2]> {
    let about = run("dumpe2fs", &[IMAGE]);
    let lists = about
        .lines()
        .filter_map(|line| line.strip_prefix("  Free blocks: "));
    let number = |text: &str| must(text.trim().parse::<u64>(), text);
    lists
        .flat_map(|list| list.split(',').filter(|run| !run.trim().is_empty()))
        .map(|run| {
            let (first, last) = run.split_once('-').unwrap_or((run, run));
            [number(first), number(last) + 1]
        })
        .collect()
}

/// A table that maps all of `device` but refuses the blocks of `refused`.
fn table(device: &str, refused: &[[u64; 2]]) -> String {
    let sectors = |block: u64| block * BLOCK / 512;
    let end = IMAGE_BYTES / BLOCK;
    let (mut text, mut at) = (String::new(), 0);
    let mut line = |first: u64, next: u64, target: &str| {
        if first < next {
            let len = sectors(next - first);
            text += &format!("{} {len} {target}\n", sectors(first));
        }
    };
    for &[first, next] in refused {
        line(at, first, &format!("linear {device} {}", sectors(at)));
        line(first, next, "error");
        at = next;
    }
    line(at, end, &format!("linear {device} {}", sectors(at)));
    text
}

fn write(name: &str, len: usize) -> std::io::Result<()> {
    File::create_new(format!("{ROOT}/{name}"))?.write_all(&vec![1; len])
}

/// How much data is on its way to a disk, in KiB.
fn on_its_way() -> u64 {
    let memory = must(fs::read_to_string("/proc/meminfo"), "meminfo");
    let line = memory
        .lines()
        .find_map(|line| line.strip_prefix("Writeback:"));
    let number = line.and_then(|line| line.split_whitespace().next()?.parse().ok());
    number.unwrap_or_else(|| give_up("meminfo has no Writeback".into()))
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

/// Stops the disk with a file on its way there, and has a program remove
/// `names`, that file among them, and write another. `then` gets the program
/// while it waits.
fn while_it_waits(names: &[&str], then: impl FnOnce(&mut Child)) {
    let root = must(File::open(ROOT), "open the root");
    let syncfs = || call(Sys::syncfs, [root.as_raw_fd() as u64]);
    must(write("first", LEN), "write the first file");
    must(dmsetup(&["suspend", "--nolockfs", DISK], ""), "suspend");
    thread::scope(|scope| {
        // It fails if the disk refuses the data.
        scope.spawn(syncfs);
        let start = Instant::now();
        while on_its_way() < 1024 {
            if start.elapsed() > LIMIT {
                give_up("nothing is on its way to the disk".into());
            }
            thread::sleep(Duration::from_millis(10));
        }
        let program = must(std::env::current_exe(), "the test's name");
        let mut child = must(Command::new(program).args(names).spawn(), "spawn");
        if let Some(status) = end_of(&mut child, WAITS) {
            give_up(format!("the program did not wait: {status}"));
        }
        then(&mut child);
    });
}

/// What the program does that waits.
fn replace(names: impl Iterator<Item = String>) {
    for name in names {
        if let Err(err) = fs::remove_file(format!("{ROOT}/{name}")) {
            fail(format!("remove the {name} file: {err}"));
        }
    }
    if let Err(err) = write("second", LEN) {
        fail(format!("write the second file: {err}"));
    }
}

fn refused(device: &str, free: &[[u64; 2]]) {
    while_it_waits(&["first"], |child| {
        must(dmsetup(&["load", DISK], &table(device, free)), "load");
        must(dmsetup(&["resume", DISK], ""), "resume");
        match end_of(child, LIMIT) {
            Some(status) => expect(status.code(), Some(0), "the program after a refusal"),
            None => give_up("the program waits for data that the disk refused".into()),
        }
    });
    let whole = table(device, &[]);
    must(dmsetup(&["suspend", "--nolockfs", DISK], ""), "suspend");
    must(dmsetup(&["load", DISK], &whole), "load");
    must(dmsetup(&["resume", DISK], ""), "resume");
    must(fs::remove_file(format!("{ROOT}/second")), "remove");
}

fn killed() {
    // One that the disk has. A commit, which the disk would keep from its end,
    // could free its blocks.
    must(write("small", 1), "write the small file");
    let root = must(File::open(ROOT), "open the root");
    let synced = call(Sys::syncfs, [root.as_raw_fd() as u64]);
    expect(synced, Ok(0), "syncfs");
    while_it_waits(&["small", "first"], |child| {
        must(child.kill(), "kill");
        let ended = end_of(child, if is_epitaph() { LIMIT } else { WAITS });
        if is_epitaph() && ended.is_none() {
            give_up("a killed program waits on".into());
        }
        must(dmsetup(&["resume", DISK], ""), "resume");
        let status = ended.or_else(|| end_of(child, LIMIT));
        let signal = status.and_then(|status| status.signal());
        expect(signal, Some(SIGKILL), "what ended the program");
    });
    for name in ["small", "first", "second"] {
        let path = format!("{ROOT}/{name}");
        if Path::new(&path).exists() {
            must(fs::remove_file(path), "remove");
        }
    }
}

fn main() {
    let mut names = std::env::args().skip(1).peekable();
    if names.peek().is_some() {
        return replace(names);
    }
    must(fs::create_dir(ROOT), "mkdir");
    must(
        File::create(IMAGE).and_then(|image| image.set_len(IMAGE_BYTES)),
        "make the image",
    );
    let options = ["-q", "-F", "-b", "4096", "-J", "size=4", IMAGE];
    run("mkfs.ext4", &options);
    let free = free_blocks();
    let device = run("losetup", &["-f", "--show", IMAGE]);
    must(dmsetup(&["create", DISK], &table(&device, &[])), "create");
    let mapped = format!("/dev/mapper/{DISK}");
    run("mount", &["-t", "ext4", &mapped, ROOT]);
    killed();
    // Last, as Linux may tell a later `syncfs` of the data that was lost.
    refused(&device, &free);
    run("umount", &[ROOT]);
    run("dmsetup", &["remove", DISK]);
    run("losetup", &["-d", &device]);
    run("e2fsck", &["-fn", IMAGE]);
    must(fs::remove_dir(ROOT), "rmdir");
    must(fs::remove_file(IMAGE), "remove the image");
}
