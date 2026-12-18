//! Paths through as many symlinks as Linux follows, 40, with targets of a
//! page less the terminating zero, on ext4 and on tmpfs. In one chain each
//! link is a directory on the way through the target of the link before it,
//! so every link is followed while all those before it wait for theirs to
//! end. In the other each target ends in the next link. Both resolve by
//! `open`, by `openat2` under each `RESOLVE_*` rule that lets them, and by
//! io_uring in the submitting thread, in a worker and in the polling
//! thread of a ring. One link more fails with `ELOOP` every way.

use std::ffi::CString;
use std::fs::{self, File};
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::symlink;

use cases::identity::{expect, must};
use cases::raw::{at, call, text, Sys, CWD, ELOOP, ENOTDIR, EXDEV};
use cases::uring::{enter, setup, sq, sqe, Op, Params, Ring, Sqe};

/// `MAXSYMLINKS`
const LINKS: usize = 40;
/// The longest target: `PATH_MAX` less the terminating zero.
const LONGEST: usize = 4095;
const CONTENT: &str = "at the end of the links";

const NO_XDEV: u64 = 0x1;
const NO_MAGICLINKS: u64 = 0x2;
const NO_SYMLINKS: u64 = 0x4;
const BENEATH: u64 = 0x8;
const IN_ROOT: u64 = 0x10;

/// `tail` behind `./` until the target is [`LONGEST`] bytes.
fn padded(tail: &str) -> String {
    let room = LONGEST - tail.len();
    let mut target = "./".repeat(room / 2);
    target.push_str(&"/".repeat(room % 2));
    target.push_str(tail);
    assert_eq!(target.len(), LONGEST);
    target
}

/// Lays out in `base`: `dir/file`, the chain `way-0` to `way-39`, of which
/// each but the last leads through the next as a directory and the last to
/// `dir`, and the chain `end-0` to `end-39`, of which each ends in the next
/// and the last in `dir/file`. `way-over` and `end-over` add a 41st link.
fn lay_out(base: &str) {
    must(fs::create_dir(format!("{base}/dir")), "make the directory");
    must(
        fs::write(format!("{base}/dir/file"), CONTENT),
        "write the file",
    );
    let link = |target: String, name: String| {
        must(symlink(&target, format!("{base}/{name}")), "make a link");
        let read = must(fs::read_link(format!("{base}/{name}")), "read a link");
        expect(read.as_os_str().len(), LONGEST, "the length of a target");
    };
    for at in 0..LINKS {
        let (way, end) = match at + 1 {
            LINKS => ("dir".to_string(), "dir/file".to_string()),
            next => (format!("way-{next}/."), format!("end-{next}")),
        };
        link(padded(&way), format!("way-{at}"));
        link(padded(&end), format!("end-{at}"));
    }
    link(padded("way-0/."), "way-over".into());
    link(padded("end-0"), "end-over".into());
}

/// The paths through each chain: through 40 links, and through 41.
fn paths() -> [(&'static str, &'static str); 2] {
    [("way-0/file", "way-over/file"), ("end-0", "end-over")]
}

fn content(mut file: File, what: &str) {
    let mut found = String::new();
    must(file.read_to_string(&mut found), what);
    expect(found.as_str(), CONTENT, what);
}

/// Takes the descriptor a call or a completion gave, or fails.
fn opened(fd: i64, what: &str) -> File {
    if fd < 0 {
        cases::fail(format!("{what}: error {}", -fd));
    }
    // SAFETY: a new descriptor.
    unsafe { File::from_raw_fd(fd as i32) }
}

fn directly(base: &str) {
    for (deep, over) in paths() {
        let what = format!("open {base}/{deep}");
        content(must(File::open(format!("{base}/{deep}")), &what), &what);
        let error = File::open(format!("{base}/{over}")).map(drop);
        let error = error.map_err(|error| error.raw_os_error());
        expect(error, Err(Some(ELOOP)), &format!("open {base}/{over}"));
    }
}

fn openat2(dir: &File, path: &CString, resolve: u64) -> Result<u64, i32> {
    let how = [0u64, 0, resolve];
    let args = [dir.as_raw_fd() as u64, at(path), how.as_ptr() as u64, 24];
    call(Sys::openat2, args)
}

fn resolving(base: &str) {
    let dir = must(File::open(base), "open the base");
    for (deep, over) in paths() {
        let (deep, over) = (text(deep), text(over));
        for resolve in [0, NO_XDEV, NO_MAGICLINKS, BENEATH, IN_ROOT] {
            let what = format!("openat2 {base}/{deep:?} with resolve {resolve:#x}");
            let fd = openat2(&dir, &deep, resolve).map_or_else(|e| -i64::from(e), |fd| fd as i64);
            content(opened(fd, &what), &what);
            let what = format!("openat2 {base}/{over:?} with resolve {resolve:#x}");
            expect(openat2(&dir, &over, resolve), Err(ELOOP), &what);
        }
        let what = format!("openat2 {base}/{deep:?} with no symlinks");
        expect(openat2(&dir, &deep, NO_SYMLINKS), Err(ELOOP), &what);
    }
    // An absolute target in front of 39 more links: it starts again at the
    // root, which a walk beneath the base must not.
    let target = format!("{base}/way-1/.");
    must(symlink(target, format!("{base}/absolute")), "make a link");
    let what = format!("open {base}/absolute/file");
    let path = format!("{base}/absolute/file");
    content(must(File::open(&path), &what), &what);
    let what = "openat2 beneath through an absolute target";
    let outward = text("absolute/file");
    expect(openat2(&dir, &outward, BENEATH), Err(EXDEV), what);
    must(
        fs::remove_file(format!("{base}/absolute")),
        "remove the link",
    );
}

/// Opens each path by `op` on `ring` with `flags`, and `submit` gets the
/// entries to the kernel.
fn by_ring(base: &str, ring: &Ring, flags: u8, submit: impl Fn(&Ring)) {
    let how = [0u64, 0, BENEATH];
    let dir = must(File::open(base), "open the base");
    for (deep, over) in paths() {
        for op in [Op::OPENAT, Op::OPENAT2] {
            let path = |name: &str| text(&format!("{base}/{name}"));
            let (deep, over) = match op {
                Op::OPENAT => (path(deep), path(over)),
                _ => (text(deep), text(over)),
            };
            let open = |path: &CString| {
                let sqe = Sqe::new(op, 1).with(flags);
                match op {
                    Op::OPENAT => sqe.fd(CWD as i32).at(at(path), 0),
                    _ => Sqe {
                        len: 24,
                        off: how.as_ptr() as u64,
                        ..sqe.fd(dir.as_raw_fd()).at(at(path), 0)
                    },
                }
            };
            let what = format!("{op:?} of {deep:?} with flags {flags:#x}");
            ring.push(open(&deep));
            submit(ring);
            content(opened(i64::from(ring.wait().res), &what), &what);
            let what = format!("{op:?} of {over:?} with flags {flags:#x}");
            ring.push(open(&over));
            submit(ring);
            expect(ring.wait().res, -ELOOP, &what);
        }
    }
}

fn uring(base: &str) {
    let submit = |ring: &Ring| {
        must(ring.submit(), "submit");
    };
    let ring = Ring::new(4);
    // In the submitting thread where it can, and in a worker.
    by_ring(base, &ring, 0, submit);
    by_ring(base, &ring, sqe::ASYNC, submit);
    let params = Params {
        sq_thread_idle: 1000,
        ..Params::flags(setup::SQPOLL)
    };
    let polled = must(Ring::create(4, params), "a ring with a poller");
    let wake = |ring: &Ring| {
        if ring.flags() & sq::NEED_WAKEUP != 0 {
            must(ring.enter(0, 0, enter::SQ_WAKEUP), "wake the poller");
        }
    };
    by_ring(base, &polled, 0, wake);
    by_ring(base, &polled, sqe::ASYNC, wake);
}

/// A link on the way must lead to a directory, also when the names it
/// passed are known and its target ends in a file.
fn through_a_file(base: &str) {
    must(
        symlink("dir/file", format!("{base}/to-file")),
        "make a link",
    );
    must(fs::metadata(format!("{base}/dir/file")), "look up the file");
    for rest in ["/.", "/..", "/./", "/x"] {
        let what = format!("stat {base}/to-file{rest}");
        let error = fs::metadata(format!("{base}/to-file{rest}")).map(drop);
        let error = error.map_err(|error| error.raw_os_error());
        expect(error, Err(Some(ENOTDIR)), &what);
    }
}

fn every_way(base: &str) {
    lay_out(base);
    directly(base);
    resolving(base);
    uring(base);
    through_a_file(base);
}

fn main() {
    let ext4 = "/deep-links";
    must(fs::create_dir(ext4), "make the directory on ext4");
    every_way(ext4);
    must(fs::remove_dir_all(ext4), "remove the links on ext4");

    let tmpfs = "/deep-links-tmpfs";
    must(fs::create_dir(tmpfs), "make the mount point");
    let (none, place, kind) = (text("none"), text(tmpfs), text("tmpfs"));
    let args = [at(&none), at(&place), at(&kind), 0, 0];
    must(call(Sys::mount, args), "mount a tmpfs");
    every_way(tmpfs);
    must(call(Sys::umount2, [at(&place), 0]), "unmount the tmpfs");
    must(fs::remove_dir(tmpfs), "remove the mount point");
}
