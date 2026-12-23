//! What an append-only file has does not change: each way to write over it, cut
//! it or take a part out is refused, when it is opened, when it is mapped or by
//! the call. Tests on several filesystems share this.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use super::aio::{Context, Iocb, PWRITE, PWRITEV};
use super::identity::{expect, must};
use super::memory::{
    fault, Region, MAP_PRIVATE, MAP_SHARED, PAGE, PROT_NONE, PROT_READ, PROT_RW, SEGV_ACCERR,
};
use super::raw::{at, call, text, Sys, CWD, EACCES, EBADF, EINVAL, EOPNOTSUPP, EPERM};
use super::sys;
use super::uring::{Op, Ring, Sqe, Vector};

const FS_IOC_GETFLAGS: u64 = 0x8008_6601;
const FS_IOC_SETFLAGS: u64 = 0x4008_6602;
const FS_APPEND_FL: u32 = 0x20;

const F_SETFL: u64 = 4;
const O_WRONLY: u64 = 1;
const O_TRUNC: u64 = 0o1000;
const O_APPEND: u64 = 0o2000;

const RWF_APPEND: u32 = 0x10;
const RWF_NOAPPEND: u32 = 0x20;

const MAP_SHARED_VALIDATE: i32 = 3;
const MADV_REMOVE: i32 = 9;

const FALLOC_FL_KEEP_SIZE: u64 = 0x01;
const FALLOC_FL_PUNCH_HOLE: u64 = 0x02;
const FALLOC_FL_COLLAPSE_RANGE: u64 = 0x08;
const FALLOC_FL_ZERO_RANGE: u64 = 0x10;

/// The pages the file has when it becomes append-only.
const PAGES: usize = 4;
const LEN: usize = PAGES * PAGE;

/// The error of `result`.
fn error<T>(result: io::Result<T>) -> Option<i32> {
    result.err().and_then(|err| err.raw_os_error())
}

fn set_append_only(file: &File, on: bool) {
    let fd = file.as_raw_fd() as u64;
    let mut flags = 0u32;
    must(
        call(Sys::ioctl, [fd, FS_IOC_GETFLAGS, &raw mut flags as u64]),
        "FS_IOC_GETFLAGS",
    );
    flags = flags & !FS_APPEND_FL | if on { FS_APPEND_FL } else { 0 };
    must(
        call(Sys::ioctl, [fd, FS_IOC_SETFLAGS, &raw const flags as u64]),
        "FS_IOC_SETFLAGS",
    );
}

/// `pwritev2` of `bytes`.
fn write_with(file: &File, bytes: &[u8], offset: u64, flags: u32) -> Result<u64, i32> {
    let vector = [Vector::of(bytes)];
    let fd = file.as_raw_fd() as u64;
    let vector = vector.as_ptr() as u64;
    call(Sys::pwritev2, [fd, vector, 1, offset, 0, flags.into()])
}

/// Runs the test on a new file at `path`. `has_room` is whether its filesystem
/// can keep room past the end of a file.
pub fn test(path: &str, has_room: bool) {
    let _ = fs::remove_file(path);
    must(fs::write(path, [b'a'; LEN]), "writing the file");
    let mut both = OpenOptions::new();
    both.read(true).write(true);
    let early = must(both.open(path), "opening it before");
    let mapped = must(
        Region::map(PAGES, PROT_RW, MAP_SHARED, early.as_raw_fd()),
        "mapping it before",
    );
    set_append_only(&early, true);
    let log = must(both.clone().append(true).open(path), "opening it to append");

    let mut wanted = vec![b'a'; LEN];
    let mut appends = |what: &str, added: &[u8]| {
        wanted.extend_from_slice(added);
        let found = must(fs::read(path), "reading the file");
        expect(found.len(), wanted.len(), &format!("the size after {what}"));
        expect(found == wanted, true, &format!("the bytes after {what}"));
    };

    opens(path);
    appends("opening it", b"");
    cuts(path, &log, has_room);
    cuts(path, &early, has_room);
    appends("the calls that cut it", b"");
    expect(
        call(Sys::fcntl, [log.as_raw_fd() as u64, F_SETFL, 0]),
        Err(EPERM),
        "F_SETFL without O_APPEND",
    );

    must((&log).write_all(b"b"), "write");
    appends("write", b"b");
    let fd = log.as_raw_fd() as u64;
    let args = [fd, b"c".as_ptr() as u64, 1, 0];
    expect(call(Sys::pwrite64, args), Ok(1), "pwrite at the start");
    appends("pwrite", b"c");
    expect(write_with(&log, b"d", 0, 0), Ok(1), "pwritev2");
    expect(write_with(&log, b"e", 0, RWF_APPEND), Ok(1), "RWF_APPEND");
    appends("pwritev2", b"de");
    writes_over(&log);
    appends("RWF_NOAPPEND", b"");
    copies_over(path, &log);
    appends("copies to it", b"");

    maps(path, &log);
    maps(path, &early);
    // A mapping from before stays what it is, but takes nothing out.
    expect(
        mapped.advise(0..1, MADV_REMOVE),
        Err(EPERM),
        "MADV_REMOVE through a mapping from before",
    );
    appends("mapping it", b"");

    set_append_only(&early, false);
    expect(
        write_with(&log, b"A", 0, RWF_NOAPPEND),
        Ok(1),
        "RWF_NOAPPEND on a file that is not append-only",
    );
    expect(mapped.get(0), b'A', "what it wrote");
    must(mapped.advise(0..1, MADV_REMOVE), "MADV_REMOVE");
    expect(mapped.get(0), 0, "what MADV_REMOVE left");
    must(fs::remove_file(path), "removing the file");
}

/// It opens for writing only at its end, and to be read.
fn opens(path: &str) {
    let mut append = OpenOptions::new();
    append.append(true);
    let mut to_read = OpenOptions::new();
    to_read.read(true);
    expect(error(to_read.open(path)), None, "opening it to read");
    expect(error(append.open(path)), None, "opening it to append");
    let ways = [
        ("writing", OpenOptions::new().write(true).open(path)),
        ("O_TRUNC", File::create(path)),
    ];
    for (way, opened) in ways {
        expect(error(opened), Some(EPERM), way);
    }
    let name = text(path);
    for (mode, way) in [
        (O_WRONLY | O_APPEND | O_TRUNC, "O_APPEND | O_TRUNC"),
        (O_TRUNC, "O_TRUNC alone"),
    ] {
        let opened = call(Sys::openat, [CWD, at(&name), mode, 0]);
        expect(opened, Err(EPERM), way);
    }
}

/// No call through `file` makes it shorter or takes a part of it out.
fn cuts(path: &str, file: &File, has_room: bool) {
    let name = text(path);
    let ring = Ring::new(4);
    let fd = file.as_raw_fd() as u64;
    for size in [0, 1, 2 * LEN as u64] {
        let what = format!("to {size} bytes");
        let cut = call(Sys::truncate, [at(&name), size]);
        expect(cut, Err(EPERM), &format!("truncate {what}"));
        expect(error(file.set_len(size)), Some(EPERM), &what);
        let cut = ring.run(Sqe::new(Op::FTRUNCATE, 1).on(file).off(size));
        expect(cut, -EPERM, &format!("FTRUNCATE {what}"));
    }
    for mode in [
        FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE,
        FALLOC_FL_ZERO_RANGE,
        FALLOC_FL_ZERO_RANGE | FALLOC_FL_KEEP_SIZE,
        FALLOC_FL_COLLAPSE_RANGE,
    ] {
        let taken = call(Sys::fallocate, [fd, mode, 0, PAGE as u64]);
        expect(taken, Err(EPERM), &format!("fallocate {mode:#x}"));
        let request = Sqe {
            addr: PAGE as u64,
            ..Sqe::new(Op::FALLOCATE, 1)
        };
        let taken = ring.run(Sqe {
            len: mode as u32,
            ..request.on(file)
        });
        expect(taken, -EPERM, &format!("FALLOCATE {mode:#x}"));
    }
    let room = [fd, FALLOC_FL_KEEP_SIZE, 0, 2 * LEN as u64];
    let wanted = if has_room { Ok(0) } else { Err(EOPNOTSUPP) };
    expect(call(Sys::fallocate, room), wanted, "room past its end");
}

/// `RWF_NOAPPEND` does not lift `O_APPEND`, whichever call it comes with.
fn writes_over(log: &File) {
    expect(
        write_with(log, b"x", 0, RWF_NOAPPEND),
        Err(EPERM),
        "pwritev2 with RWF_NOAPPEND",
    );
    expect(
        write_with(log, b"x", u64::MAX, RWF_NOAPPEND),
        Err(EPERM),
        "the same at the file's position",
    );
    expect(
        write_with(log, b"x", 0, RWF_NOAPPEND | RWF_APPEND),
        Err(EINVAL),
        "both flags",
    );
    let mut room = [0u8];
    let vector = [Vector::of(&room)];
    let args = [
        log.as_raw_fd() as u64,
        vector.as_ptr() as u64,
        1,
        0,
        0,
        RWF_NOAPPEND.into(),
    ];
    expect(call(Sys::preadv2, args), Err(EPERM), "preadv2 with it");

    let context = Context::new(4);
    let vector = [Vector::of(b"x")];
    for (opcode, address, len) in [
        (PWRITE, b"x".as_ptr(), 1),
        (PWRITEV, vector.as_ptr().cast(), 1),
    ] {
        let request = Iocb {
            rw_flags: RWF_NOAPPEND,
            ..Iocb::new(opcode, log.as_raw_fd(), 1).with(address, len, 0)
        };
        let submitted = context.submit(&mut [request]);
        expect(submitted, Err(EPERM), &format!("AIO request {opcode}"));
    }
    must(context.destroy(), "io_destroy");

    let ring = Ring::new(4);
    let write = Sqe::new(Op::WRITE, 1).from(b"x");
    let writev = Sqe::new(Op::WRITEV, 1).at(vector.as_ptr() as u64, 1);
    let read = Sqe::new(Op::READ, 1).into(&mut room);
    for request in [write, writev, read] {
        let done = ring.run(request.on(log).op_flags(RWF_NOAPPEND));
        expect(done, -EPERM, &format!("operation {}", request.opcode));
    }
}

/// The calls that copy to a place in a file take none opened with `O_APPEND`.
fn copies_over(path: &str, log: &File) {
    let source = must(File::open(path), "opening it to read");
    let [from, to] = [&source, log].map(|file| file.as_raw_fd() as u64);
    let mut start = 0u64;
    let place = &raw mut start as u64;
    expect(
        call(Sys::copy_file_range, [from, 0, to, place, 1, 0]),
        Err(EBADF),
        "copy_file_range",
    );
    expect(
        call(Sys::sendfile, [to, from, 0, 1]),
        Err(EINVAL),
        "sendfile",
    );
    let (read, write) = sys::pipe_pair();
    // SAFETY: both are new descriptors.
    let (read, mut write) = unsafe { (OwnedFd::from_raw_fd(read), File::from_raw_fd(write)) };
    must(write.write_all(b"x"), "writing the pipe");
    expect(
        call(Sys::splice, [read.as_raw_fd() as u64, 0, to, place, 1, 0]),
        Err(EINVAL),
        "splice",
    );
}

/// It cannot be mapped to be written through `file`, which may write it, not
/// even once the mapping has another protection.
fn maps(path: &str, file: &File) {
    for sharing in [MAP_SHARED, MAP_SHARED_VALIDATE] {
        for protection in [PROT_RW, PROT_READ, PROT_NONE] {
            let mapped = Region::map(1, protection, sharing, file.as_raw_fd());
            let what = format!("a mapping {sharing} with protection {protection}");
            expect(mapped.err(), Some(EACCES), &what);
        }
    }
    let own = must(
        Region::map(1, PROT_RW, MAP_PRIVATE, file.as_raw_fd()),
        "a private mapping",
    );
    own.set(0, b'x');
    expect(own.get(0), b'x', "what a private mapping keeps to itself");

    let to_read = must(File::open(path), "opening it to read");
    let shared = must(
        Region::map(1, PROT_READ, MAP_SHARED, to_read.as_raw_fd()),
        "a shared mapping to read",
    );
    expect(shared.get(0), b'a', "what it reads");
    let protect = [shared.at as u64, PAGE as u64, PROT_RW as u64];
    expect(call(Sys::mprotect, protect), Err(EACCES), "mprotect");
    expect(
        shared.advise(0..1, MADV_REMOVE),
        Err(EACCES),
        "MADV_REMOVE through a mapping to read",
    );
    expect(
        fault(|| shared.set(0, b'x')).map(|(_, code)| code),
        Some(SEGV_ACCERR),
        "a store through it",
    );
}
