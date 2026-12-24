//! Once `umount` returned, its filesystem is whole on the disk and nobody has
//! the disk any more, also while others read the table of mounts: the journal
//! needs no recovery, and the disk opens with `O_EXCL`.

use std::fs::{self, File};
use std::io;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use cases::fail;
use cases::namespaces::{mount, umount};

const IMAGE: &str = "/umount-whole.img";
const ROOT: &str = "/umount-whole";
const READERS: usize = 3;
/// For how long, and how often at least, on a slow host.
const LASTS: Duration = Duration::from_secs(3);
const TIMES: usize = 20;
const O_EXCL: i32 = 0o200;
/// Where the superblock says what a reader has to know, and the bit for a
/// journal that needs recovery.
const INCOMPATIBLE: u64 = 1024 + 0x60;
const RECOVER: u32 = 4;

fn must<T>(result: io::Result<T>, what: &str) -> T {
    result.unwrap_or_else(|err| fail(format!("{what}: {err}")))
}

fn run(tool: &str, args: &[&str]) -> String {
    let output = Command::new(format!("/nix/profile/disk/{tool}"))
        .args(args)
        .output();
    let output = must(output, tool);
    if !output.status.success() {
        fail(format!("{tool} {args:?} failed"));
    }
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

fn once(disk: &str, time: usize) {
    if let Err(error) = mount(disk, ROOT, "ext4", 0) {
        fail(format!("mount {time}: error {error}"));
    }
    must(fs::write(format!("{ROOT}/file"), time.to_string()), "write");
    if let Err(error) = umount(ROOT, 0) {
        fail(format!("umount {time}: error {error}"));
    }
    let alone = File::options().read(true).custom_flags(O_EXCL).open(disk);
    let alone = must(
        alone,
        &format!("opening the disk alone after umount {time}"),
    );
    let mut features = [0; 4];
    must(alone.read_exact_at(&mut features, INCOMPATIBLE), "read");
    if u32::from_le_bytes(features) & RECOVER != 0 {
        fail(format!("the journal needs recovery after umount {time}"));
    }
}

fn main() {
    must(fs::create_dir(ROOT), "mkdir");
    let image = must(File::create(IMAGE), "the image");
    must(image.set_len(16 << 20), "the image's size");
    drop(image);
    run("mkfs.ext4", &["-q", "-F", IMAGE]);
    let disk = run("losetup", &["--find", "--show", IMAGE]);
    let over = AtomicBool::new(false);
    thread::scope(|scope| {
        for _ in 0..READERS {
            scope.spawn(|| {
                while !over.load(Ordering::Relaxed) {
                    must(fs::read("/proc/self/mountinfo"), "mountinfo");
                }
            });
        }
        let start = Instant::now();
        let mut time = 0;
        while time < TIMES || start.elapsed() < LASTS {
            once(&disk, time);
            time += 1;
        }
        eprintln!("{time} times in {:.1?}", start.elapsed());
        over.store(true, Ordering::Relaxed);
    });
    run("losetup", &["-d", &disk]);
    run("e2fsck", &["-fn", IMAGE]);
    must(fs::remove_file(IMAGE), "removing the image");
    must(fs::remove_dir(ROOT), "rmdir");
}
