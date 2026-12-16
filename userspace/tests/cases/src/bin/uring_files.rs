//! Files through a ring: reads and writes of every kind, and the operations
//! that stand for a call on a file or a name.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::net::UnixStream;

use cases::ev;
use cases::identity::{become_user, expect, isolated, must};
use cases::memory::{Region, MAP_PRIVATE};
use cases::raw::{
    at, text, CWD, EACCES, EBADF, EEXIST, EFAULT, EINVAL, EISDIR, ENODATA, ENOENT, ESPIPE,
};
use cases::sys;
use cases::uring::{register, sqe, Op, Ring, Sqe, Vector, ALLOC};

/// `POLLIN` and `POLLOUT`
const IN: u32 = 0x1;
const OUT: u32 = 0x4;
/// Of `POLL_REMOVE`: it changes what a poll waits for.
const UPDATE_EVENTS: u32 = 1 << 1;
const RWF_APPEND: u32 = 0x10;
const RWF_NOWAIT: u32 = 0x8;
const EPIPE: i32 = 32;
const ENFILE: i32 = 23;
const HERE: u64 = u64::MAX;

fn file(name: &str, content: &[u8]) -> File {
    let mut options = OpenOptions::new();
    let options = options.read(true).write(true).create(true).truncate(true);
    let mut file = must(options.open(name), "open");
    must(file.write_all(content), "write");
    must(file.rewind(), "rewind");
    file
}

fn pipe() -> (File, File) {
    let (read, write) = sys::pipe_pair();
    // SAFETY: both are new descriptors.
    unsafe { (File::from_raw_fd(read), File::from_raw_fd(write)) }
}

fn content(name: &str) -> String {
    must(fs::read_to_string(name), "read a file")
}

fn transfers(ring: &Ring) {
    let mut f = file("transfers", b"0123456789");
    let mut buf = [0u8; 16];
    let read = |buf: &mut [u8]| Sqe::new(Op::READ, 1).on(&f).into(buf);
    expect(ring.run(read(&mut buf)), 10, "read from the start");
    expect(&buf[..10], b"0123456789", "what is read");
    expect(ring.run(read(&mut buf[..4]).off(8)), 2, "a short read");
    expect(&buf[..4], b"8923", "what is read");
    expect(ring.run(read(&mut buf).off(10)), 0, "the end");
    expect(ring.run(read(&mut buf).off(1 << 63)), -EINVAL, "no offset");
    expect(must(f.stream_position(), "lseek"), 0, "the position stays");

    let read = |buf: &mut [u8]| Sqe::new(Op::READ, 1).on(&f).into(buf).off(HERE);
    let (a, b) = buf.split_at_mut(3);
    expect(ring.run(read(a)), 3, "read at the position");
    expect(ring.run(read(&mut b[..3])), 3, "and on");
    expect(&buf[..6], b"012345", "what is read");
    expect(must(f.stream_position(), "lseek"), 6, "the position moves");

    let write = |data: &[u8]| Sqe::new(Op::WRITE, 1).on(&f).from(data);
    expect(ring.run(write(b"AB").off(2)), 2, "write at an offset");
    expect(ring.run(write(b"CD").off(HERE)), 2, "write at the position");
    expect(
        content("transfers"),
        "01AB45CD89".into(),
        "what was written",
    );
    let append = write(b"END").op_flags(RWF_APPEND);
    expect(ring.run(append), 3, "append");
    expect(content("transfers"), "01AB45CD89END".into(), "at the end");
    expect(ring.run(write(b"").off(0)), 0, "write nothing");
    let wrong = write(b"x").op_flags(1 << 20);
    expect(ring.run(wrong), -95, "unknown flags of a write");
    let nowhere = Sqe::new(Op::READ, 1).on(&f).at(16, 8);
    expect(ring.run(nowhere), -EFAULT, "read to nowhere");

    let (mut a, mut b) = ([0u8; 2], [0u8; 20]);
    let vectors = [Vector::of(&a), Vector::of(&b)];
    let vectors = vectors.as_ptr() as u64;
    let readv = Sqe::new(Op::READV, 1).on(&f).at(vectors, 2);
    expect(ring.run(readv), 13, "readv");
    // The kernel wrote to both.
    let (a, b) = (*std::hint::black_box(&mut a), *std::hint::black_box(&mut b));
    expect(&a, b"01", "the first buffer");
    expect(&b[..11], b"AB45CD89END", "the second");
    let parts = [Vector::of(b"xy"), Vector::of(b"z")];
    let writev = Sqe::new(Op::WRITEV, 1).on(&f).at(parts.as_ptr() as u64, 2);
    expect(ring.run(writev.off(1)), 3, "writev");
    expect(&content("transfers")[..5], "0xyz4", "what was written");
    let many = Sqe::new(Op::READV, 1).on(&f).at(vectors, 1025);
    expect(ring.run(many), -EINVAL, "too many buffers");

    let only = must(File::open("transfers"), "open");
    let write = Sqe::new(Op::WRITE, 1).on(&only).from(b"x");
    expect(ring.run(write), -EBADF, "write to a file open to read");
    let dir = must(File::open("."), "open a directory");
    let read = Sqe::new(Op::READ, 1).on(&dir).into(&mut buf);
    expect(ring.run(read), -EISDIR, "read a directory");
}

/// A request with `IOSQE_ASYNC` is done by a worker of the process.
fn by_workers(ring: &Ring) {
    let f = file("workers", &[7; 5000]);
    let mut buffers = vec![[0u8; 100]; 8];
    let reads: Vec<Sqe> = (0..)
        .zip(&mut buffers)
        .map(|(i, buf)| Sqe::new(Op::READ, i).on(&f).into(buf).off(i * 100))
        .map(|sqe| sqe.with(sqe::ASYNC))
        .collect();
    for _ in 0..20 {
        ring.start(&reads);
        let want: Vec<_> = (0..8).map(|i| (i, 100)).collect();
        expect(ring.results(8), want, "reads of workers");
    }
    expect(buffers, vec![[7; 100]; 8], "what they read");
    let nop = Sqe::nop(1).with(sqe::ASYNC);
    expect(ring.run(nop), 0, "a nop of a worker");
}

/// Pipes: a request waits until there is something to read.
fn pipes(ring: &Ring) {
    let (reader, mut writer) = pipe();
    let mut buf = [0u8; 8];
    let read = Sqe::new(Op::READ, 1).on(&reader).into(&mut buf).off(HERE);
    for flags in [0, sqe::ASYNC] {
        ring.start(&[read.with(flags)]);
        ring.expect_none("a read of an empty pipe");
        must(writer.write_all(b"hello"), "write");
        expect(ring.wait().res, 5, "once there is something");
        expect(&std::hint::black_box(&buf)[..5], b"hello", "what is read");
    }
    ring.start(&[read.off(0)]);
    must(writer.write_all(b"x"), "write");
    expect(ring.wait().res, 1, "an offset is no matter");
    let now = read.op_flags(RWF_NOWAIT);
    expect(ring.run(now), -11, "a read that is not to wait");
    ring.start(&[read]);
    drop(writer);
    expect(ring.wait().res, 0, "no writer is left");

    let (reader, writer) = pipe();
    let big = vec![1u8; 100_000];
    let write = Sqe::new(Op::WRITE, 2).on(&writer).from(&big).off(HERE);
    ring.start(&[write]);
    let mut rest = big.len();
    let mut sink = vec![0u8; 8192];
    while rest > 0 {
        let count = must((&reader).read(&mut sink), "read");
        rest -= count;
        if ring.ready() > 0 {
            break;
        }
    }
    let written = ring.wait().res;
    expect(written > 0, true, "a write into a full pipe");
    drop(reader);
    sys::set_handler(sys::SIGPIPE, sys::SIG_IGN, 0);
    expect(ring.run(write), -EPIPE, "nobody reads");
}

fn fixed_buffers(ring: &Ring) {
    let f = file("fixed", b"abcdefghij");
    let memory = Region::anonymous(4, MAP_PRIVATE);
    let start = memory.at as u64;
    let read = |index: u16, addr: u64, len: u32| Sqe {
        buf_index: index,
        ..Sqe::new(Op::READ_FIXED, 1).on(&f).at(addr, len)
    };
    expect(ring.run(read(0, start, 4)), -EFAULT, "none registered");
    let vectors = [
        Vector {
            base: start,
            len: 4096,
        },
        Vector {
            base: start + 4096,
            len: 100,
        },
    ];
    must(
        ring.register_all(register::BUFFERS, &vectors),
        "register buffers",
    );
    expect(ring.run(read(0, start + 10, 10)), 10, "into the first");
    // SAFETY: the memory is mapped, and the kernel is done with it.
    let got = unsafe { std::slice::from_raw_parts(memory.at.add(10), 10) };
    expect(got, b"abcdefghij", "what is read");
    expect(ring.run(read(1, start + 4096, 100)), 10, "into the second");
    for (index, addr, len, what) in [
        (0, start + 4090, 10, "past its end"),
        (1, start, 10, "outside"),
        (2, start, 10, "no such buffer"),
        (0, u64::MAX - 3, 10, "around the end"),
    ] {
        expect(ring.run(read(index, addr, len)), -EFAULT, what);
    }
    let write = Sqe {
        opcode: Op::WRITE_FIXED as u8,
        ..read(0, start + 12, 3)
    };
    expect(ring.run(write.off(1)), 3, "write from one");
    expect(content("fixed"), "acdeefghij".into(), "what is written");
    let parts = [
        Vector {
            base: start + 10,
            len: 1,
        },
        Vector {
            base: start + 19,
            len: 1,
        },
    ];
    let writev = Sqe::new(Op::WRITEV_FIXED, 1)
        .on(&f)
        .at(parts.as_ptr() as u64, 2)
        .off(3);
    expect(ring.run(writev), 2, "write parts of one");
    expect(content("fixed"), "acdajfghij".into(), "what is written");
    let readv = Sqe {
        opcode: Op::READV_FIXED as u8,
        ..writev.off(0)
    };
    expect(ring.run(readv), 2, "read parts of one");
    must(
        ring.register(register::UNREGISTER_BUFFERS, 0, 0),
        "unregister buffers",
    );
    expect(ring.run(read(0, start, 4)), -EFAULT, "none is left");
}

fn sizes_and_syncs(ring: &Ring) {
    let f = file("sizes", b"0123456789");
    let len = || must(f.metadata(), "fstat").len();
    let on = |op| Sqe::new(op, 1).on(&f);
    expect(ring.run(on(Op::FSYNC)), 0, "fsync");
    expect(ring.run(on(Op::FSYNC).op_flags(1)), 0, "fdatasync");
    expect(ring.run(on(Op::FSYNC).op_flags(2)), -EINVAL, "its flags");
    let range = on(Op::SYNC_FILE_RANGE).at(0, 10).op_flags(7);
    expect(ring.run(range), 0, "sync_file_range");
    let grow = Sqe {
        addr: 100,
        ..on(Op::FALLOCATE).off(0)
    };
    expect(ring.run(grow), 0, "fallocate");
    expect(len(), 100, "its size");
    expect(ring.run(on(Op::FTRUNCATE).off(5)), 0, "ftruncate");
    expect(len(), 5, "its size");
    let advice = on(Op::FADVISE).op_flags(3).at(0, 5);
    expect(ring.run(advice), 0, "fadvise");
    expect(ring.run(advice.op_flags(77)), -EINVAL, "no advice");

    let memory = Region::anonymous(2, MAP_PRIVATE);
    // SAFETY: the memory is mapped.
    unsafe { memory.at.write(9) };
    let forget = Sqe::new(Op::MADVISE, 1)
        .at(memory.at as u64, 4096)
        .op_flags(4);
    expect(ring.run(forget), 0, "madvise");
    // SAFETY: as above.
    expect(unsafe { memory.at.read_volatile() }, 0, "forgotten memory");
}

fn names(ring: &Ring) {
    let name =
        |op: Op, dir: u64, path: &std::ffi::CString| Sqe::new(op, 1).fd(dir as i32).at(at(path), 0);
    // `O_CREAT | O_RDWR`
    let new = text("names-new");
    let open = Sqe {
        len: 0o640,
        ..name(Op::OPENAT, CWD, &new).op_flags(0o102)
    };
    let fd = ring.run(open);
    expect(fd > 2, true, "openat");
    let write = Sqe::new(Op::WRITE, 1).fd(fd).from(b"made");
    expect(ring.run(write), 4, "write to it");
    let close = Sqe::new(Op::CLOSE, 1).fd(fd);
    expect(ring.run(close), 0, "close");
    expect(ring.run(close), -EBADF, "close it twice");
    let own = Sqe::new(Op::CLOSE, 1).on(ring);
    expect(ring.run(own), -EBADF, "close a ring");
    expect(content("names-new"), "made".into(), "the new file");
    let missing = text("names-missing");
    let open = name(Op::OPENAT, CWD, &missing);
    expect(ring.run(open), -ENOENT, "open what is not there");
    let how = [0u64, 0, 0x08];
    let open = Sqe {
        len: 24,
        off: how.as_ptr() as u64,
        ..name(Op::OPENAT2, CWD, &new)
    };
    let fd = ring.run(open);
    expect(fd > 2, true, "openat2 beneath a directory");
    expect(ring.run(Sqe::new(Op::CLOSE, 1).fd(fd)), 0, "close");
    expect(
        ring.run(Sqe { len: 8, ..open }),
        -EINVAL,
        "a small open_how",
    );

    let mut stat = [0u8; 256];
    let statx = Sqe {
        len: 0x7ff,
        off: stat.as_mut_ptr() as u64,
        ..name(Op::STATX, CWD, &new)
    };
    expect(ring.run(statx), 0, "statx");
    let size = u64::from_ne_bytes(std::hint::black_box(&stat)[40..48].try_into().unwrap());
    expect(size, 4, "its size");

    let dir = text("names-dir");
    let make = Sqe {
        len: 0o755,
        ..name(Op::MKDIRAT, CWD, &dir)
    };
    expect(ring.run(make), 0, "mkdirat");
    expect(ring.run(make), -EEXIST, "make it twice");
    let there = text("names-dir/moved");
    let rename = Sqe {
        len: CWD as u32,
        off: at(&there),
        ..name(Op::RENAMEAT, CWD, &new)
    };
    expect(ring.run(rename), 0, "renameat");
    expect(content("names-dir/moved"), "made".into(), "where it went");
    let link = text("names-link");
    let other = text("names-other");
    let symlink = Sqe {
        off: at(&link),
        ..name(Op::SYMLINKAT, CWD, &there)
    };
    expect(ring.run(symlink), 0, "symlinkat");
    expect(content("names-link"), "made".into(), "through the link");
    let hard = Sqe {
        len: CWD as u32,
        off: at(&other),
        ..name(Op::LINKAT, CWD, &there)
    };
    expect(ring.run(hard), 0, "linkat");
    for path in [&there, &link, &other] {
        expect(ring.run(name(Op::UNLINKAT, CWD, path)), 0, "unlinkat");
    }
    let unlink = name(Op::UNLINKAT, CWD, &dir);
    expect(ring.run(unlink), -EISDIR, "unlink a directory");
    expect(ring.run(unlink.op_flags(0x200)), 0, "with AT_REMOVEDIR");
    // A name is copied when the request is submitted.
    let brief = text("names-brief");
    let make = Sqe {
        len: 0o755,
        ..name(Op::MKDIRAT, CWD, &brief)
    };
    ring.start(&[make.with(sqe::ASYNC)]);
    drop(brief);
    expect(ring.wait().res, 0, "a name that is gone");
    must(fs::remove_dir("names-brief"), "remove the directory");
}

fn attributes(ring: &Ring) {
    let f = file("attributes", b"");
    let (path, key) = (text("attributes"), text("user.colour"));
    let mut value = *b"green";
    let on_file = |op, value: &[u8]| Sqe {
        off: value.as_ptr() as u64,
        ..Sqe::new(op, 1).on(&f).at(at(&key), value.len() as u32)
    };
    let on_path = |op, value: &[u8]| Sqe {
        addr3: at(&path),
        off: value.as_ptr() as u64,
        ..Sqe::new(op, 1).at(at(&key), value.len() as u32)
    };
    let missing = ring.run(on_file(Op::FGETXATTR, &value));
    expect(missing, -ENODATA, "no such attribute");
    expect(ring.run(on_file(Op::FSETXATTR, b"green")), 0, "fsetxattr");
    let got = ring.run(on_path(Op::GETXATTR, &mut value));
    expect(got, 5, "getxattr");
    expect(ring.run(on_path(Op::SETXATTR, b"red")), 0, "setxattr");
    expect(ring.run(on_file(Op::FGETXATTR, &mut value)), 3, "fgetxattr");
    expect(std::hint::black_box(&value), b"reden", "the value");
}

fn splices(ring: &Ring) {
    let f = file("splices", b"some content");
    let (mut reader, writer) = pipe();
    let splice = |from: i32, at: u64, to: &File, to_at: u64, len: u32| Sqe {
        file_index: from as u32,
        ..Sqe::new(Op::SPLICE, 1).on(to).at(at, len).off(to_at)
    };
    let source = f.as_raw_fd();
    let first = splice(source, 5, &writer, HERE, 7);
    expect(ring.run(first), 7, "from a file to a pipe");
    let (mut copy, other) = pipe();
    let tee = Sqe {
        file_index: reader.as_raw_fd() as u32,
        ..Sqe::new(Op::TEE, 1).on(&other).at(0, 100)
    };
    expect(ring.run(tee), 7, "tee");
    let mut buf = [0u8; 7];
    must(copy.read_exact(&mut buf), "read the copy");
    expect(&buf, b"content", "what tee copied");
    must(reader.read_exact(&mut buf), "read the pipe");
    expect(&buf, b"content", "what splice moved");
    let neither = splice(source, 0, &f, 0, 5);
    expect(ring.run(neither), -EINVAL, "between files");
    let at_offset = splice(source, 0, &writer, 3, 5);
    expect(ring.run(at_offset), -ESPIPE, "an offset of a pipe");
    let closed = splice(999, 0, &writer, HERE, 5);
    expect(ring.run(closed), -EBADF, "from nothing");
}

fn new_pipes(ring: &Ring) {
    let mut fds = [0i32; 2];
    let make = Sqe::new(Op::PIPE, 1).fd(0).at(fds.as_mut_ptr() as u64, 0);
    expect(ring.run(make), 0, "pipe");
    let [reader, writer] = std::hint::black_box(fds);
    // SAFETY: both are new descriptors.
    let (mut reader, mut writer) =
        unsafe { (File::from_raw_fd(reader), File::from_raw_fd(writer)) };
    must(writer.write_all(b"through"), "write");
    let mut buf = [0u8; 7];
    must(reader.read_exact(&mut buf), "read");
    expect(&buf, b"through", "what came out");
    let direct = make.file_index(ALLOC);
    expect(ring.run(direct), -ENFILE, "with no registered files");
}

fn epoll(ring: &Ring) {
    let (reader, mut writer) = pipe();
    // SAFETY: a new descriptor.
    let epoll = unsafe { File::from_raw_fd(ev::epoll_create1(0)) };
    let event = ev::EpollEvent {
        events: ev::EPOLLIN,
        data: 42,
    };
    let control = |op: u32| Sqe {
        off: reader.as_raw_fd() as u64,
        ..Sqe::new(Op::EPOLL_CTL, 1)
            .on(&epoll)
            .at(&raw const event as u64, op)
    };
    expect(ring.run(control(1)), 0, "add a pipe");
    expect(ring.run(control(1)), -EEXIST, "add it twice");
    let mut got = [event; 4];
    let wait = Sqe::new(Op::EPOLL_WAIT, 2)
        .on(&epoll)
        .at(got.as_mut_ptr() as u64, 4);
    ring.start(&[wait]);
    ring.expect_none("nothing has happened");
    must(writer.write_all(b"x"), "write");
    expect(ring.wait().res, 1, "an event");
    let seen = std::hint::black_box(got)[0];
    expect((seen.events, seen.data), (ev::EPOLLIN, 42), "which");
    expect(ring.run(control(2)), 0, "remove it");
}

/// A request acts with the credentials that a personality stands for.
fn personalities(ring: &Ring) {
    let f = file("personal", b"secret");
    let mode = std::os::unix::fs::PermissionsExt::from_mode(0o600);
    must(f.set_permissions(mode), "chmod");
    let root = must(ring.register(register::PERSONALITY, 0, 0), "a personality");
    isolated(|| {
        become_user(1000, 100, &[]);
        let path = text("personal");
        let open = Sqe::new(Op::OPENAT, 1).fd(CWD as i32).at(at(&path), 0);
        expect(ring.run(open), -EACCES, "as a user");
        let open = Sqe {
            personality: root as u16,
            ..open
        };
        expect(ring.run(open) > 2, true, "as root");
        let slow = open.with(sqe::ASYNC);
        expect(ring.run(slow) > 2, true, "as root in a worker");

        // One request has another go on, and with it what is linked to that
        // one. Each acts with its own credentials all the same.
        let (near, _far) = must(UnixStream::pair(), "socketpair");
        let poll = Sqe::new(Op::POLL_ADD, 2).on(&near).op_flags(IN);
        let change = Sqe {
            len: UPDATE_EVENTS,
            ..Sqe::new(Op::POLL_REMOVE, 3).at(2, 0).op_flags(OUT)
        };
        let as_root = |sqe| Sqe {
            personality: root as u16,
            ..sqe
        };
        let as_user = |sqe| Sqe {
            personality: 0,
            ..sqe
        };
        for (first, second, is_open) in [
            (as_root(poll), as_root(open), true),
            (as_root(poll), as_user(open), false),
            (as_user(poll), as_root(open), true),
            (as_user(poll), as_user(open), false),
        ] {
            ring.start(&[first.with(sqe::IO_LINK), second]);
            ring.expect_none("nothing to read");
            ring.start(&[as_root(change)]);
            let changed = ring.wait();
            expect((changed.user_data, changed.res), (3, 0), "the change");
            let polled = ring.wait();
            let want = (2, OUT as i32);
            expect((polled.user_data, polled.res), want, "then the poll");
            let opened = ring.wait().res;
            expect(opened > 2, is_open, "with its own credentials");
            expect(is_open || opened == -EACCES, true, "or not at all");
        }
    });
    let count = root as u32;
    let forget = ring.register(register::UNREGISTER_PERSONALITY, 0, count);
    expect(forget, Ok(0), "forget a personality");
}

fn main() {
    let dir = std::env::temp_dir().join("uring_files");
    let _ = fs::remove_dir_all(&dir);
    must(fs::create_dir_all(&dir), "mkdir");
    must(std::env::set_current_dir(&dir), "chdir");
    let ring = Ring::new(16);
    let ring = &ring;
    transfers(ring);
    by_workers(ring);
    pipes(ring);
    fixed_buffers(ring);
    sizes_and_syncs(ring);
    names(ring);
    attributes(ring);
    splices(ring);
    new_pipes(ring);
    epoll(ring);
    if !cases::shared_host() {
        personalities(ring);
    }
    let _ = fs::remove_dir_all(&dir);
}
