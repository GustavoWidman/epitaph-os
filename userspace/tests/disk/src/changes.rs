//! Changes of files and names, with what the disk was asked for each of them.

use std::fs::{self, File};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{symlink, FileExt, OpenOptionsExt};
use std::os::unix::net::UnixListener;

use cases::fail;
use cases::identity::must;
use cases::raw::{at, call, text, Sys, CWD};
use cases::uring::{Op, Ring, Sqe};

use crate::device::{self, Counters};

/// Flushes that others may ask for during calls that need none.
const FEW: u64 = 4;
const S_IFIFO: u64 = 0o1_0000;
const O_TMPFILE: i32 = 0o2000_0000
    | if cfg!(target_arch = "aarch64") {
        0o4_0000
    } else {
        0o20_0000
    };
const AT_SYMLINK_FOLLOW: u64 = 0x400;
const AT_REMOVEDIR: u32 = 0x200;
/// `O_CREAT | O_RDWR`
const CREATE: u32 = 0o102;
/// `FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE`
const PUNCH: u32 = 3;

pub struct Changes {
    disk: (u64, u64),
    /// The writes and the flushes of each.
    asked: Vec<(String, u64, u64)>,
}

impl Changes {
    /// Watches `disk`, once what waits for it is there. Flushes count for a
    /// whole disk, not for a partition.
    pub fn of(disk: (u64, u64)) -> Changes {
        must(call(Sys::sync, []), "sync");
        Changes {
            disk,
            asked: Vec::new(),
        }
    }

    pub fn make<T>(&mut self, what: &str, change: impl FnOnce() -> io::Result<T>) -> T {
        let before = device::counters(self.disk);
        let made = must(change(), what);
        let Counters {
            writes, flushes, ..
        } = device::counters(self.disk);
        let asked = (writes - before.writes, flushes - before.flushes);
        self.asked.push((what.into(), asked.0, asked.1));
        made
    }

    fn call<const N: usize>(&mut self, what: &str, sys: Sys, args: [u64; N]) {
        self.make(what, || {
            call(sys, args).map_err(io::Error::from_raw_os_error)
        });
    }

    /// Changes names in `dir`, which every filesystem has.
    pub fn names(&mut self, dir: &str) {
        let created = format!("{dir}/created");
        let moved = format!("{dir}/moved");
        self.make("create", || File::create_new(&created));
        self.make("mkdir", || fs::create_dir(format!("{dir}/dir")));
        self.make("rename", || fs::rename(&created, &moved));
        self.make("unlink", || fs::remove_file(&moved));
        self.make("rmdir", || fs::remove_dir(format!("{dir}/dir")));
    }

    /// Changes names in `dir` along with some in `other`.
    pub fn links(&mut self, dir: &str, other: &str) {
        let file = format!("{other}/file");
        must(fs::write(&file, "contents"), "a file elsewhere");
        self.make("symlink", || symlink("to", format!("{dir}/symlink")));
        self.make("link", || fs::hard_link(&file, format!("{dir}/link")));
        let away = format!("{other}/away");
        self.make("rename out of it", || {
            fs::rename(format!("{dir}/link"), &away)
        });
        self.make("rename into it", || {
            fs::rename(&away, format!("{dir}/back"))
        });
    }

    /// Makes files in `dir` that are neither regular nor directories, and
    /// one that has no name before.
    pub fn special(&mut self, dir: &str) {
        let fifo = text(&format!("{dir}/fifo"));
        let make = [CWD, at(&fifo), S_IFIFO | 0o600, 0];
        self.call("mknodat", Sys::mknodat, make);
        self.make("bind", || UnixListener::bind(format!("{dir}/socket")));
        let unnamed = File::options()
            .write(true)
            .custom_flags(O_TMPFILE)
            .open(dir);
        let unnamed = must(unnamed, "O_TMPFILE");
        let from = text(&format!("/proc/self/fd/{}", unnamed.as_raw_fd()));
        let to = text(&format!("{dir}/named"));
        let link = [CWD, at(&from), CWD, at(&to), AT_SYMLINK_FOLLOW];
        self.call("a name for an unnamed file", Sys::linkat, link);
    }

    /// Changes names in `dir` by requests of a ring.
    pub fn names_by_ring(&mut self, dir: &str) {
        let ring = Ring::new(4);
        let path = |name: &str| text(&format!("{dir}/{name}"));
        let names = [
            "ring-file",
            "ring-dir",
            "ring-moved",
            "ring-link",
            "ring-symlink",
        ];
        let [file, sub, moved, link, symlink] = names.map(path);
        let on = |op: Op, path| Sqe::new(op, 1).fd(CWD as i32).at(at(path), 0);
        let to = |op: Op, from, to| Sqe {
            len: CWD as u32,
            off: at(to),
            ..on(op, from)
        };
        let open = Sqe {
            len: 0o600,
            ..on(Op::OPENAT, &file).op_flags(CREATE)
        };
        let fd = self.ask(&ring, "OPENAT", open);
        must(call(Sys::close, [fd as u64]), "close");
        let make = Sqe {
            len: 0o700,
            ..on(Op::MKDIRAT, &sub)
        };
        self.ask(&ring, "MKDIRAT", make);
        let point = Sqe {
            off: at(&symlink),
            ..on(Op::SYMLINKAT, &file)
        };
        self.ask(&ring, "SYMLINKAT", point);
        self.ask(&ring, "LINKAT", to(Op::LINKAT, &file, &link));
        self.ask(&ring, "RENAMEAT", to(Op::RENAMEAT, &file, &moved));
        self.ask(&ring, "UNLINKAT", on(Op::UNLINKAT, &link));
        let remove = on(Op::UNLINKAT, &sub).op_flags(AT_REMOVEDIR);
        self.ask(&ring, "UNLINKAT of a directory", remove);
    }

    /// Changes the empty file at `path` by requests of a ring.
    pub fn data_by_ring(&mut self, path: &str) {
        let ring = Ring::new(4);
        let options = File::options().read(true).write(true).open(path);
        let file = must(options, path);
        let on = |op: Op| Sqe::new(op, 1).on(&file);
        self.ask(&ring, "WRITE", on(Op::WRITE).from(&[1; 16_384]));
        let punch = Sqe {
            addr: 4096,
            len: PUNCH,
            ..on(Op::FALLOCATE).off(4096)
        };
        self.ask(&ring, "FALLOCATE", punch);
        self.ask(&ring, "FTRUNCATE", on(Op::FTRUNCATE).off(100));
        let name = text("user.ring");
        let set = on(Op::FSETXATTR).at(at(&name), 5);
        self.ask(&ring, "FSETXATTR", set.off(c"value".as_ptr() as u64));
        must(file.set_len(0), "ftruncate");
    }

    /// Has `ring` carry `request` out, which must succeed.
    fn ask(&mut self, ring: &Ring, what: &str, request: Sqe) -> i32 {
        self.make(what, || match ring.run(request) {
            error @ ..0 => Err(io::Error::from_raw_os_error(-error)),
            result => Ok(result),
        })
    }

    /// Changes the empty file at `path` in ways that every filesystem has.
    pub fn data(&mut self, path: &str) {
        let options = File::options().read(true).write(true).open(path);
        let file = must(options, path);
        let fd = file.as_raw_fd() as u64;
        self.make("write", || file.write_all_at(&[1; 20_000], 0));
        self.make("a write of a byte", || file.write_all_at(b"2", 20_000));
        let (from, to) = (0u64, 30_000u64);
        let (from, to) = (&raw const from as u64, &raw const to as u64);
        let copy = [fd, from, fd, to, 1, 0];
        self.call("copy_file_range", Sys::copy_file_range, copy);
        self.make("ftruncate", || file.set_len(16_384));
        self.make("open with O_TRUNC", || File::create(path));
    }

    /// Changes the blocks and the attributes of the empty file at `path`.
    pub fn shape(&mut self, path: &str) {
        let options = File::options().read(true).write(true).open(path);
        let file = must(options, path);
        let fd = file.as_raw_fd() as u64;
        must(file.write_all_at(&[1; 16_384], 0), "write");
        let punch = [fd, PUNCH.into(), 4096, 4096];
        self.call("a hole", Sys::fallocate, punch);
        let name = text("user.name");
        let name = name.as_ptr() as u64;
        let value = c"value".as_ptr() as u64;
        self.call("fsetxattr", Sys::fsetxattr, [fd, name, value, 5, 0]);
        self.call("fremovexattr", Sys::fremovexattr, [fd, name]);
    }

    /// Fails unless the disk was flushed for each change.
    pub fn each_flushed(&self, what: &str) {
        self.each(what, |_, flushes| flushes > 0, "flushed nothing");
    }

    /// Fails unless the disk was written for each change.
    pub fn each_written(&self, what: &str) {
        self.each(what, |writes, _| writes > 0, "wrote nothing");
    }

    fn each(&self, what: &str, is_good: impl Fn(u64, u64) -> bool, wrong: &str) {
        println!("{what}, writes and flushes: {:?}", self.asked);
        for (change, writes, flushes) in &self.asked {
            if !is_good(*writes, *flushes) {
                fail(format!("{what}: {change} {wrong}"));
            }
        }
    }

    /// Fails if the changes had the disk flushed.
    pub fn flushed_little(&self, what: &str) {
        println!("{what}, writes and flushes: {:?}", self.asked);
        let flushes: u64 = self.asked.iter().map(|asked| asked.2).sum();
        if flushes > FEW {
            fail(format!("{what}: {flushes} flushes"));
        }
    }
}
