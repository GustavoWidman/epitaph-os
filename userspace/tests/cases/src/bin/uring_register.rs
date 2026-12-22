// standalone: Reads its own ELF headers.
//! `io_uring_register` and the requests that use what it keeps: files and
//! buffers in slots with tags that tell when the last use is over, what a
//! restricted ring may do, eventfds, rings by a number, and messages from one
//! ring to another.

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;

use cases::ev;
use cases::identity::{expect, must};
use cases::landlock::open_path;
use cases::memory::{Region, MAP_PRIVATE};
use cases::raw::{
    at, call, text, Sys, CWD, EACCES, EBADF, EBUSY, EFAULT, EINVAL, ENXIO, EOVERFLOW,
};
use cases::sys;
use cases::uring::{
    enter, enter_with, register, register_on, setup, sqe, Op, Resources, Ring, Sqe, Update, Vector,
    ALLOC,
};

const ENFILE: i32 = 23;
const EBADFD: i32 = 77;

/// `IORING_RSRC_REGISTER_SPARSE`
const SPARSE: u32 = 1;
/// `IORING_REGISTER_FILES_SKIP`
const SKIP: i32 = -2;

fn pipe() -> (File, File) {
    let (read, write) = sys::pipe_pair();
    // SAFETY: both are new descriptors.
    unsafe { (File::from_raw_fd(read), File::from_raw_fd(write)) }
}

fn eventfd() -> File {
    // SAFETY: it returns a new descriptor.
    unsafe { File::from(OwnedFd::from_raw_fd(ev::eventfd(0, ev::O_NONBLOCK))) }
}

/// An epoll that watches `file`.
fn told_by(file: &File) -> i32 {
    // SAFETY: a new descriptor, closed with the program.
    let epoll = unsafe { ev::epoll_create1(0) };
    ev::epoll_add(epoll, file.as_raw_fd(), ev::EPOLLIN, 0);
    epoll
}

/// What an eventfd was told since the last look.
fn count(mut eventfd: &File) -> u64 {
    let mut value = [0; 8];
    match eventfd.read_exact(&mut value) {
        Ok(()) => u64::from_ne_bytes(value),
        Err(_) => 0,
    }
}

/// `struct io_uring_rsrc_register` for `op`.
fn resources<T>(ring: &Ring, op: u32, values: &[T], tags: &[u64]) -> Result<u64, i32> {
    let about = Resources {
        nr: values.len() as u32,
        data: values.as_ptr() as u64,
        tags: tags.as_ptr() as u64,
        ..Resources::default()
    };
    let size = size_of::<Resources>() as u32;
    ring.register(op, &raw const about as u64, size)
}

fn sparse(ring: &Ring, op: u32, count: u32) -> Result<u64, i32> {
    let about = Resources {
        nr: count,
        flags: SPARSE,
        ..Resources::default()
    };
    let size = size_of::<Resources>() as u32;
    ring.register(op, &raw const about as u64, size)
}

fn update<T>(ring: &Ring, op: u32, at: u32, values: &[T], tags: &[u64]) -> Result<u64, i32> {
    let about = Update {
        offset: at,
        data: values.as_ptr() as u64,
        tags: if tags.is_empty() {
            0
        } else {
            tags.as_ptr() as u64
        },
        nr: values.len() as u32,
        ..Update::default()
    };
    let size = size_of::<Update>() as u32;
    ring.register(op, &raw const about as u64, size)
}

/// `struct io_uring_files_update`
#[repr(C)]
struct FilesUpdate {
    offset: u32,
    resv: u32,
    fds: u64,
}

fn update_files(ring: &Ring, at: u32, fds: &[i32]) -> Result<u64, i32> {
    let about = FilesUpdate {
        offset: at,
        resv: 0,
        fds: fds.as_ptr() as u64,
    };
    let address = &raw const about as u64;
    ring.register(register::FILES_UPDATE, address, fds.len() as u32)
}

fn files() {
    let ring = Ring::new(8);
    let (reader, writer) = pipe();
    let none = ring.register(register::UNREGISTER_FILES, 0, 0);
    expect(none, Err(ENXIO), "none are registered");
    let fds = [reader.as_raw_fd(), -1, writer.as_raw_fd()];
    expect(ring.register_all(register::FILES, &fds), Ok(0), "register");
    let again = ring.register_all(register::FILES, &fds);
    expect(again, Err(EBUSY), "register twice");
    let write = |slot: u32| Sqe::new(Op::WRITE, 1).slot(slot).from(b"slot");
    expect(ring.run(write(2)), 4, "write to a slot");
    expect(ring.run(write(1)), -EBADF, "an empty slot");
    expect(ring.run(write(3)), -EBADF, "beyond the slots");
    // The slots keep the files open.
    drop(writer);
    expect(ring.run(write(2)), 4, "a closed descriptor's file");
    let mut buf = [0u8; 8];
    let read = Sqe::new(Op::READ, 1).slot(0).into(&mut buf);
    expect(ring.run(read), 8, "read from a slot");

    let (other, mut feed) = pipe();
    let replaced = update_files(&ring, 0, &[other.as_raw_fd(), SKIP, -1]);
    expect(replaced, Ok(3), "update three slots");
    must(feed.write_all(b"new"), "write");
    expect(ring.run(read), 3, "from the new file");
    expect(ring.run(write(2)), -EBADF, "a slot made empty");
    expect(
        (&reader).read(&mut [0]).ok(),
        Some(0),
        "the old one is closed",
    );
    expect(update_files(&ring, 1, &[999]), Err(EBADF), "a bad one");
    let far = update_files(&ring, 3, &[-1]);
    expect(far, Err(EINVAL), "beyond the slots");
    // A request says it as well.
    let fds = [reader.as_raw_fd()];
    let by_request = Sqe::new(Op::FILES_UPDATE, 1)
        .at(fds.as_ptr() as u64, 1)
        .off(1);
    expect(ring.run(by_request), 1, "FILES_UPDATE");
    expect(ring.run(read.slot(1)), 0, "its file");

    expect(
        ring.register(register::UNREGISTER_FILES, 0, 0),
        Ok(0),
        "none",
    );
    let of_ring = ring.register_all(register::FILES, &[ring.as_raw_fd()]);
    expect(of_ring, Err(EBADF), "a ring in its own slot");
    let bad = ring.register_all(register::FILES, &[0, 999]);
    expect(bad, Err(EBADF), "a closed descriptor");
    expect(sparse(&ring, register::FILES2, 0), Err(EINVAL), "no slots");
}

/// A descriptor that only names a file is none to work with.
fn only_names() {
    let ring = Ring::new(8);
    let named = open_path("/tmp");
    let fds = [named.as_raw_fd()];
    let whole = ring.register_all(register::FILES, &fds);
    expect(whole, Err(EBADF), "register it");
    must(sparse(&ring, register::FILES2, 2), "make a table");
    expect(update_files(&ring, 0, &fds), Err(EBADF), "put it in a slot");
    let add = Sqe::new(Op::FILES_UPDATE, 1).at(fds.as_ptr() as u64, 1);
    expect(ring.run(add.off(u64::from(ALLOC))), -EBADF, "in any slot");
    // SAFETY: a new descriptor.
    let epoll = unsafe { File::from_raw_fd(ev::epoll_create1(0)) };
    let event = ev::EpollEvent {
        events: ev::EPOLLIN,
        data: 1,
    };
    let control = Sqe::new(Op::EPOLL_CTL, 1)
        .on(&epoll)
        .at(&raw const event as u64, 1)
        .off(named.as_raw_fd() as u64);
    expect(ring.run(control), -EBADF, "wait for it");
}

/// Slots the kernel fills, with a file or a pipe.
fn direct() {
    let ring = Ring::new(8);
    expect(sparse(&ring, register::FILES2, 4), Ok(0), "four slots");
    let path = text("/proc/self/exe");
    let open = Sqe::new(Op::OPENAT, 1).fd(CWD as i32).at(at(&path), 0);
    expect(ring.run(open.file_index(2)), 0, "open into slot 1");
    let mut buf = [0u8; 4];
    let read = |slot: u32, buf: &mut [u8]| Sqe::new(Op::READ, 1).slot(slot).into(buf);
    expect(ring.run(read(1, &mut buf)), 4, "read it");
    expect(&std::hint::black_box(&buf)[1..], b"ELF", "its text");
    expect(ring.run(open.file_index(ALLOC)), 2, "the next free slot");
    expect(ring.run(open.file_index(ALLOC)), 3, "and the next");
    expect(ring.run(open.file_index(ALLOC)), 0, "the last");
    expect(ring.run(open.file_index(9)), -EINVAL, "no such slot");
    // `O_CLOEXEC`
    let wrong = open.file_index(1).op_flags(0o2000000);
    expect(ring.run(wrong), -EINVAL, "close a slot on exec");

    let install = Sqe::new(Op::FIXED_FD_INSTALL, 1).slot(1);
    let fd = ring.run(install);
    expect(fd > 2, true, "a descriptor for a slot");
    // SAFETY: a new descriptor.
    let mut file = unsafe { File::from_raw_fd(fd) };
    expect(file.read(&mut buf).ok(), Some(4), "read it");
    // `F_GETFD`
    let flags = call(Sys::fcntl, [fd as u64, 1]);
    expect(flags, Ok(1), "it is closed on exec");
    let not_fixed = Sqe::new(Op::FIXED_FD_INSTALL, 1).on(&file);
    expect(ring.run(not_fixed), -EBADF, "a descriptor of no slot");

    let close = |slot: u32| Sqe::new(Op::CLOSE, 1).fd(0).file_index(slot + 1);
    expect(ring.run(close(1)), 0, "close a slot");
    expect(ring.run(close(1)), -EBADF, "close it twice");
    expect(ring.run(read(1, &mut buf)), -EBADF, "it is empty");

    let range = [1u32, 1, 0, 0];
    let set = ring.register(register::FILE_ALLOC_RANGE, range.as_ptr() as u64, 0);
    expect(set, Ok(0), "where to look for a free slot");
    expect(ring.run(open.file_index(ALLOC)), 1, "the only one");
    expect(ring.run(open.file_index(ALLOC)), -ENFILE, "none is left");
    let range = [u32::MAX, 2, 0, 0];
    let set = ring.register(register::FILE_ALLOC_RANGE, range.as_ptr() as u64, 0);
    expect(set, Err(EOVERFLOW), "a range around the end");

    let socket = Sqe::new(Op::SOCKET, 1).fd(2).off(1).file_index(4);
    expect(ring.run(socket), 0, "a socket in a slot");
    expect(ring.run(close(0)), 0, "close");
    expect(ring.run(close(1)), 0, "close");
    let range = [0u32, 4, 0, 0];
    let set = ring.register(register::FILE_ALLOC_RANGE, range.as_ptr() as u64, 0);
    expect(set, Ok(0), "all of them");
    let mut ends = [9i32; 2];
    let pipe = Sqe::new(Op::PIPE, 1)
        .fd(0)
        .at(ends.as_mut_ptr() as u64, 0)
        .file_index(ALLOC);
    expect(ring.run(pipe), 0, "a pipe in two slots");
    let [from, to] = std::hint::black_box(ends).map(|slot| slot as u32);
    let write = Sqe::new(Op::WRITE, 1).slot(to).from(b"pipe");
    expect(ring.run(write), 4, "write to it");
    expect(ring.run(read(from, &mut buf)), 4, "read from it");
}

/// A slot's tag is told once no request uses what was in it.
fn tags() {
    let ring = Ring::new(8);
    let (reader, mut writer) = pipe();
    let tagged = resources(
        &ring,
        register::FILES2,
        &[reader.as_raw_fd(), writer.as_raw_fd()],
        &[100, 0],
    );
    expect(tagged, Ok(0), "files with tags");
    let mut buf = [0u8; 4];
    let read = Sqe::new(Op::READ, 1).slot(0).into(&mut buf);
    ring.start(&[read]);
    let gone = update(&ring, register::FILES_UPDATE2, 0, &[-1], &[]);
    expect(gone, Ok(1), "empty a slot in use");
    ring.expect_none("a tag while the file is in use");
    must(writer.write_all(b"tag"), "write");
    expect(ring.results(2), vec![(1, 3), (100, 0)], "the tag");
    let new = [reader.as_raw_fd()];
    let set = update(&ring, register::FILES_UPDATE2, 0, &new, &[101]);
    expect(set, Ok(1), "another file and tag");
    expect(
        ring.register(register::UNREGISTER_FILES, 0, 0),
        Ok(0),
        "none",
    );
    expect(ring.results(1), vec![(101, 0)], "the tag of an idle file");
    ring.expect_none("the tag 0");

    let memory = Region::anonymous(1, MAP_PRIVATE);
    let vector = Vector {
        base: memory.at as u64,
        len: 4096,
    };
    let set = resources(&ring, register::BUFFERS2, &[vector], &[200]);
    expect(set, Ok(0), "a buffer with a tag");
    let read = Sqe::new(Op::READ_FIXED, 2)
        .on(&reader)
        .at(memory.at as u64, 4);
    ring.start(&[read]);
    let set = update(&ring, register::BUFFERS_UPDATE, 0, &[vector], &[201]);
    expect(set, Ok(1), "replace a buffer in use");
    ring.expect_none("its tag");
    must(writer.write_all(b"buff"), "write");
    expect(ring.results(2), vec![(2, 4), (200, 0)], "the tag");
    let gone = ring.register(register::UNREGISTER_BUFFERS, 0, 0);
    expect(gone, Ok(0), "unregister");
    expect(ring.results(1), vec![(201, 0)], "the new tag");

    let fds = [reader.as_raw_fd(), 999];
    let failed = resources(&ring, register::FILES2, &fds, &[300, 301]);
    expect(failed, Err(EBADF), "one of two is no file");
    ring.expect_none("the tag of a file that was never registered");
}

fn buffers() {
    let ring = Ring::new(8);
    let memory = Region::anonymous(2, MAP_PRIVATE);
    let base = memory.at as u64;
    let register = |vectors: &[Vector]| ring.register_all(register::BUFFERS, vectors);
    let one = |base: u64, len: u64| [Vector { base, len }];
    expect(
        register(&one(base, 0)),
        Err(EFAULT),
        "nothing at an address",
    );
    expect(register(&one(0, 10)), Err(EFAULT), "no address");
    expect(register(&one(16, 10)), Err(EFAULT), "nothing is there");
    let large = register(&one(base, 1 << 31));
    expect(large, Err(EFAULT), "more than 1 GiB");
    expect(register(&[]), Err(EINVAL), "no buffers");
    let empty = register(&[Vector { base: 0, len: 0 }]);
    expect(empty, Ok(0), "a slot for later");
    let (reader, mut writer) = pipe();
    must(writer.write_all(b"fixed"), "write");
    let read = Sqe::new(Op::READ_FIXED, 1).on(&reader).at(base, 8);
    expect(ring.run(read), -EFAULT, "the empty slot");
    let set = update(&ring, register::BUFFERS_UPDATE, 0, &one(base, 8192), &[]);
    expect(set, Ok(1), "fill it");
    expect(ring.run(read), 5, "the full slot");

    // Another ring takes them over: `struct io_uring_clone_buffers`.
    let other = Ring::new(8);
    let mut clone = [0u32; 8];
    clone[0] = ring.as_raw_fd() as u32;
    let address = clone.as_ptr() as u64;
    let cloned = other.register(register::CLONE_BUFFERS, address, 1);
    expect(cloned, Ok(0), "clone the buffers");
    must(writer.write_all(b"again"), "write");
    expect(other.run(read), 5, "a cloned buffer");
    let again = other.register(register::CLONE_BUFFERS, address, 1);
    expect(again, Err(EBUSY), "clone them twice");
}

fn eventfds() {
    let ring = Ring::new(8);
    let f = eventfd();
    let fd = [f.as_raw_fd()];
    expect(ring.register_all(register::EVENTFD, &fd), Ok(0), "eventfd");
    let again = ring.register_all(register::EVENTFD, &fd);
    expect(again, Err(EBUSY), "another one");
    ring.run(Sqe::nop(1));
    expect(count(&f) > 0, true, "a completion is told");
    // The program may ask for silence: `IORING_CQ_EVENTFD_DISABLED`.
    let flags = ring.word(ring.params.cq_off.flags);
    flags.store(1, std::sync::atomic::Ordering::SeqCst);
    ring.run(Sqe::nop(1));
    expect(count(&f), 0, "in silence");
    flags.store(0, std::sync::atomic::Ordering::SeqCst);
    let off = ring.register(register::UNREGISTER_EVENTFD, 0, 0);
    expect(off, Ok(0), "unregister the eventfd");
    ring.run(Sqe::nop(1));
    expect(count(&f), 0, "nobody is told");
    let off = ring.register(register::UNREGISTER_EVENTFD, 0, 0);
    expect(off, Err(ENXIO), "unregister it twice");

    let only_late = ring.register_all(register::EVENTFD_ASYNC, &fd);
    expect(only_late, Ok(0), "for what completes later");
    ring.run(Sqe::nop(1));
    expect(count(&f), 0, "a nop completes at once");
    let (reader, mut writer) = pipe();
    let mut buf = [0u8; 1];
    ring.start(&[Sqe::new(Op::READ, 1).on(&reader).into(&mut buf)]);
    must(writer.write_all(b"x"), "write");
    expect(ring.wait().res, 1, "a read that waited");
    expect(count(&f), 0, "nor is it told that");
    let file = must(File::open("/proc/self/exe"), "open a file");
    let read = Sqe::new(Op::READ, 1).on(&file).into(&mut buf);
    expect(ring.run(read.with(sqe::ASYNC)), 1, "a read by a worker");
    let mut told = ev::epoll_events(told_by(&f), 1000);
    expect(told.pop().is_some(), true, "what a worker did is told");
}

fn probe() {
    // `struct io_uring_probe` and 256 of its operations.
    let mut probe = vec![0u8; 16 + 256 * 8];
    let ring = Ring::new(1);
    let at = probe.as_mut_ptr() as u64;
    expect(ring.register(register::PROBE, at, 256), Ok(0), "probe");
    let probe = std::hint::black_box(&probe);
    let last = usize::from(probe[0]);
    expect(last >= Op::PIPE as usize, true, "the last operation");
    expect(usize::from(probe[1]), last + 1, "how many there are");
    for op in 0..=Op::PIPE as usize {
        // Nothing here is a device that takes commands or DMA.
        if op == Op::URING_CMD as usize || op == Op::RECV_ZC as usize {
            continue;
        }
        let entry = &probe[16 + op * 8..][..8];
        expect((entry[0], entry[2]), (op as u8, 1), "an operation");
    }
    let dirty = [1u8; 16 + 8];
    let used = ring.register(register::PROBE, dirty.as_ptr() as u64, 1);
    expect(used, Err(EINVAL), "a probe with something in it");
}

/// `struct io_uring_restriction`
#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct Limit {
    kind: u16,
    what: u8,
    resv: [u8; 13],
}

fn limit(kind: u16, what: u8) -> Limit {
    Limit {
        kind,
        what,
        resv: [0; 13],
    }
}

fn restrictions() {
    let limits = [
        limit(0, register::ENABLE_RINGS as u8),
        limit(0, register::PROBE as u8),
        limit(1, Op::NOP as u8),
        limit(1, Op::WRITE as u8),
        limit(2, sqe::ASYNC | sqe::IO_LINK),
        limit(3, sqe::ASYNC),
    ];
    let open = Ring::new(4);
    let late = open.register_all(register::RESTRICTIONS, &limits);
    expect(late, Err(EBADFD), "restrict a ring in use");
    let ring = Ring::with(4, setup::R_DISABLED);
    let wrong = ring.register_all(register::RESTRICTIONS, &[limit(9, 0)]);
    expect(wrong, Err(EINVAL), "no such restriction");
    let set = ring.register_all(register::RESTRICTIONS, &limits);
    expect(set, Ok(0), "restrict a ring");
    let twice = ring.register_all(register::RESTRICTIONS, &limits);
    expect(twice, Err(EBUSY), "restrict it twice");
    let enable = ring.register(register::ENABLE_RINGS, 0, 0);
    expect(enable, Ok(0), "enable it");
    let must_be = Sqe::nop(1).with(sqe::ASYNC);
    expect(ring.run(must_be), 0, "what is allowed");
    expect(ring.run(Sqe::nop(1)), -EACCES, "without a required flag");
    let more = must_be.with(sqe::IO_HARDLINK);
    expect(ring.run(more), -EACCES, "a flag that is not allowed");
    let read = Sqe::new(Op::READ, 1).fd(0).with(sqe::ASYNC);
    expect(ring.run(read), -EACCES, "another operation");
    let files = ring.register_all(register::FILES, &[-1i32]);
    expect(files, Err(EACCES), "another registration");
}

/// `struct io_uring_rsrc_update` for a ring's descriptor.
#[repr(C)]
struct RingSlot {
    offset: u32,
    resv: u32,
    data: u64,
}

fn rings() {
    let ring = Ring::new(4);
    let mut slot = RingSlot {
        offset: u32::MAX,
        resv: 0,
        data: ring.as_raw_fd() as u64,
    };
    let address = &raw mut slot as u64;
    let count = ring.register(register::RING_FDS, address, 1);
    expect(count, Ok(1), "register a ring");
    let index = std::hint::black_box(&slot).offset;
    expect(index < 16, true, "its number");
    ring.push(Sqe::nop(1));
    let flags = enter::REGISTERED_RING | enter::GETEVENTS;
    let entered = enter_with(index as i32, 1, 1, flags, [0, 0]);
    expect(entered, Ok(1), "enter it by its number");
    expect(ring.wait().user_data, 1, "a nop");
    let op = register::FILES | register::USE_REGISTERED_RING;
    let fds = [-1i32];
    let files = register_on(index as i32, op, fds.as_ptr() as u64, 1);
    expect(files, Ok(0), "register files by its number");
    let elsewhere = std::thread::scope(|scope| {
        let other = scope.spawn(|| enter_with(index as i32, 0, 0, flags, [0, 0]));
        other.join().unwrap_or(Ok(9))
    });
    expect(elsewhere.is_err(), true, "the number is the thread's");
    let slot = RingSlot {
        offset: index,
        resv: 0,
        data: 0,
    };
    let address = &raw const slot as u64;
    let off = ring.register(register::UNREGISTER_RING_FDS, address, 1);
    expect(off, Ok(1), "unregister it");
    let gone = enter_with(index as i32, 0, 0, flags, [0, 0]);
    expect(gone, Err(EBADF), "the number means nothing");
}

const PASS: u32 = 1 << 1;
const QUIET: u32 = 1 << 0;

fn messages() {
    for flags in [0, setup::SINGLE_ISSUER | setup::DEFER_TASKRUN] {
        let (from, to) = (Ring::with(4, flags), Ring::with(4, flags));
        let message = Sqe::new(Op::MSG_RING, 1).on(&to).off(0x77).at(0, 55);
        expect(from.run(message), 0, "a message");
        let got = to.wait();
        expect((got.user_data, got.res), (0x77, 55), "what it says");
        let flagged = Sqe {
            file_index: 1 << 3,
            ..message.op_flags(PASS)
        };
        expect(from.run(flagged), 0, "a message with flags");
        expect(to.wait().flags, 1 << 3, "its flags");
        let f = must(File::open("/proc/self/exe"), "open a file");
        let astray = from.run(message.on(&f));
        expect(astray, -EBADFD, "to a file");

        // A file from a slot of one to a slot of the other.
        let fds = [f.as_raw_fd()];
        must(from.register_all(register::FILES, &fds), "register");
        must(to.register_all(register::FILES, &[-1i32, -1]), "register");
        let pass = Sqe {
            addr: 1,
            addr3: 0,
            file_index: 2,
            len: 0,
            ..message
        };
        expect(from.run(pass), 0, "pass a file");
        expect(to.wait().user_data, 0x77, "it is told");
        let mut buf = [0u8; 4];
        let read = Sqe::new(Op::READ, 1).slot(1).into(&mut buf);
        expect(to.run(read), 4, "read it there");
        expect(from.run(pass.op_flags(QUIET)), 0, "pass it quietly");
        to.expect_none("a quiet message");
        let any = Sqe {
            file_index: ALLOC,
            ..pass
        };
        expect(from.run(any), 0, "into any slot");
        expect(to.wait().res, 0, "which one");
    }
    let to = Ring::new(4);
    let message = Sqe::new(Op::MSG_RING, 1).on(&to).off(3).at(0, 4);
    let sent = register_on(-1, register::SEND_MSG_RING, &raw const message as u64, 1);
    expect(sent, Ok(0), "a message from no ring");
    let got = to.wait();
    expect((got.user_data, got.res), (3, 4), "what it says");
}

fn workers() {
    let ring = Ring::new(4);
    let mut limits = [2u32, 3];
    let address = limits.as_mut_ptr() as u64;
    let set = ring.register(register::IOWQ_MAX_WORKERS, address, 2);
    expect(set, Ok(0), "limit the workers");
    let old = std::hint::black_box(limits);
    expect(old[0] > 0 && old[1] > 0, true, "the limits before");
    let mut limits = [0u32, 0];
    let address = limits.as_mut_ptr() as u64;
    must(
        ring.register(register::IOWQ_MAX_WORKERS, address, 2),
        "read the limits",
    );
    expect(std::hint::black_box(limits), [2, 3], "the limits");
    let nops: Vec<_> = (0..4).map(|i| Sqe::nop(i).with(sqe::ASYNC)).collect();
    ring.start(&nops);
    ring.results(4);
    let cpus = [1u64];
    let pinned = ring.register(register::IOWQ_AFF, cpus.as_ptr() as u64, 8);
    expect(pinned, Ok(0), "pin the workers");
    expect(ring.run(Sqe::nop(1).with(sqe::ASYNC)), 0, "a nop of one");
    let free = ring.register(register::UNREGISTER_IOWQ_AFF, 0, 0);
    expect(free, Ok(0), "let them go");
    let clock = [7u32, 0, 0, 0];
    let set = ring.register(register::CLOCK, clock.as_ptr() as u64, 0);
    expect(set, Ok(0), "the clock of waits");
    let clock = [0u32, 0, 0, 0];
    let set = ring.register(register::CLOCK, clock.as_ptr() as u64, 0);
    expect(set, Err(EINVAL), "a clock that jumps");
    expect(ring.register(99, 0, 0), Err(EINVAL), "no such call");
}

/// A socket in a slot stays open for its peer until the slot is empty.
fn sockets_in_slots() {
    let ring = Ring::new(4);
    let (mut near, far) = must(UnixStream::pair(), "socketpair");
    must(
        ring.register_all(register::FILES, &[far.as_raw_fd()]),
        "register a socket",
    );
    drop(far);
    let mut buf = [0u8; 4];
    let receive = Sqe::new(Op::RECV, 1).slot(0).into(&mut buf);
    ring.start(&[receive]);
    must(near.write_all(b"slot"), "write");
    expect(ring.wait().res, 4, "receive by a slot");
    drop(ring);
    expect(near.read(&mut [0]).ok(), Some(0), "closed with the ring");
}

fn main() {
    files();
    only_names();
    direct();
    tags();
    buffers();
    eventfds();
    probe();
    restrictions();
    rings();
    messages();
    workers();
    sockets_in_slots();
}
