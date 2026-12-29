//! Rings of provided buffers: which buffer a request takes and when, buffers
//! used a part at a time, reads that go on until told to stop, and bundles.

use std::fs::File;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicU16, Ordering};

use cases::identity::{expect, must};
use cases::memory::{Region, MAP_PRIVATE, PAGE};
use cases::raw::{EEXIST, EFAULT, EINVAL, ENOENT};
use cases::sys;
use cases::uring::{cqe, map, register, BufferRing, Op, Ring, Sqe, Vector};

const ENOBUFS: i32 = 105;
const EBADFD: i32 = 77;

/// `IOU_PBUF_RING_MMAP` and `IOU_PBUF_RING_INC`
const MMAP: u16 = 1;
const INCREMENTAL: u16 = 2;
const OFF_PBUF_RING: u64 = 0x8000_0000;

const MULTISHOT: u16 = 1 << 1;
const BUNDLE: u16 = 1 << 4;

const MSG_TRUNC: u32 = 0x20;

const SIZE: usize = 256;

/// A ring of eight buffers, their memory behind it.
struct Buffers<'a> {
    ring: &'a Ring,
    memory: Region,
    /// Where the entries are.
    entries: u64,
    group: u16,
    tail: u16,
    size: usize,
}

impl Buffers<'_> {
    fn new(ring: &Ring, group: u16, flags: u16, size: usize) -> Buffers<'_> {
        Self::leaving(ring, group, flags, size, 0)
    }

    /// Buffers of which a part is used only if it has `min_left` bytes.
    fn leaving(ring: &Ring, group: u16, flags: u16, size: usize, min_left: u32) -> Buffers<'_> {
        let memory = Region::anonymous(1 + (size * 8).div_ceil(PAGE), MAP_PRIVATE);
        let is_mapped = flags & MMAP != 0;
        let about = BufferRing {
            ring_addr: if is_mapped { 0 } else { memory.at as u64 },
            ring_entries: 8,
            bgid: group,
            flags,
            min_left,
            ..BufferRing::default()
        };
        let address = &raw const about as u64;
        must(
            ring.register(register::PBUF_RING, address, 1),
            "register a buffer ring",
        );
        let entries = match is_mapped {
            false => memory.at as u64,
            true => {
                let offset = OFF_PBUF_RING | u64::from(group) << 16;
                must(map(ring.as_raw_fd(), offset, PAGE), "map a buffer ring")
            }
        };
        Buffers {
            ring,
            memory,
            entries,
            group,
            tail: 0,
            size,
        }
    }

    fn buffer(&self, id: u16) -> &[u8] {
        // SAFETY: the buffer is in the memory, which the kernel is done with
        // when a test looks.
        unsafe {
            let at = self.memory.at.add(PAGE + usize::from(id) * self.size);
            std::slice::from_raw_parts(at, self.size)
        }
    }

    /// Adds these buffers and shows them all at once.
    fn add(&mut self, ids: &[u16]) {
        for &id in ids {
            self.fill(self.buffer(id).as_ptr() as u64, id);
        }
        self.show();
    }

    /// Adds a buffer that lies at `address`.
    fn add_at(&mut self, address: u64, id: u16) {
        self.fill(address, id);
        self.show();
    }

    fn fill(&mut self, address: u64, id: u16) {
        let entry = self.entries + u64::from(self.tail % 8) * 16;
        // SAFETY: the entry is in the ring, and not the kernel's yet. Its last
        // field is the tail, in the first entry.
        unsafe {
            (entry as *mut u64).write_volatile(address);
            ((entry + 8) as *mut u32).write_volatile(self.size as u32);
            ((entry + 12) as *mut u16).write_volatile(id);
        }
        self.tail = self.tail.wrapping_add(1);
    }

    fn show(&self) {
        // SAFETY: the tail is an aligned half word of the ring.
        let tail = unsafe { &*((self.entries + 14) as *const AtomicU16) };
        tail.store(self.tail, Ordering::Release);
    }

    /// `struct io_uring_buf_status`: which buffer is the next.
    fn head(&self) -> u32 {
        let mut status = [0u32; 10];
        status[0] = self.group.into();
        let address = status.as_mut_ptr() as u64;
        let status_of = self.ring.register(register::PBUF_STATUS, address, 1);
        must(status_of, "the status of a buffer ring");
        std::hint::black_box(status)[1]
    }

    fn forget(&self) -> Result<u64, i32> {
        let about = BufferRing {
            bgid: self.group,
            ..BufferRing::default()
        };
        let address = &raw const about as u64;
        self.ring
            .register(register::UNREGISTER_PBUF_RING, address, 1)
    }
}

fn pipe() -> (File, File) {
    let (read, write) = sys::pipe_pair();
    // SAFETY: both are new descriptors.
    unsafe { (File::from_raw_fd(read), File::from_raw_fd(write)) }
}

fn takes_in_order() {
    for flags in [0, MMAP] {
        let ring = Ring::new(8);
        let mut buffers = Buffers::new(&ring, 7, flags, SIZE);
        buffers.add(&[3, 1, 5]);
        let (reader, mut writer) = pipe();
        let mut ends = Vec::new();
        for text in ["first", "second", "third"] {
            must(writer.write_all(text.as_bytes()), "write");
            let read = Sqe::new(Op::READ, 1).on(&reader).at(0, 0).select(7);
            ring.start(&[read]);
            let cqe = ring.wait();
            expect(cqe.res as usize, text.len(), "its length");
            let id = cqe.buffer().unwrap_or(99);
            expect(&buffers.buffer(id)[..text.len()], text.as_bytes(), "text");
            ends.push(id);
        }
        expect(ends, vec![3, 1, 5], "buffers in the order of the ring");
        expect(buffers.head(), 3, "the head");
        must(writer.write_all(b"more"), "write");
        let read = Sqe::new(Op::READ, 1).on(&reader).select(7);
        ring.start(&[read]);
        expect(ring.wait().res, -ENOBUFS, "none is left");
        buffers.add(&[2]);
        ring.start(&[read]);
        let cqe = ring.wait();
        expect((cqe.res, cqe.buffer()), (4, Some(2)), "another one");
        // A shorter length than the buffer's.
        buffers.add(&[4]);
        must(writer.write_all(b"longer"), "write");
        ring.start(&[Sqe { len: 2, ..read }]);
        expect(ring.wait().res, 2, "no more than asked for");
        // One that waits takes its buffer once there is something.
        buffers.add(&[6]);
        let mut rest = [0; 4];
        must((&reader).read_exact(&mut rest), "read the rest");
        ring.start(&[read]);
        ring.expect_none("an empty pipe");
        expect(buffers.head(), 5, "no buffer is taken yet");
        must(writer.write_all(b"late"), "write");
        let cqe = ring.wait();
        expect((cqe.res, cqe.buffer()), (4, Some(6)), "then it is");
        // The end of a pipe.
        buffers.add(&[0]);
        drop(writer);
        ring.start(&[read]);
        let cqe = ring.wait();
        expect((cqe.res, cqe.buffer()), (0, Some(0)), "the end");
        expect(buffers.forget(), Ok(0), "unregister");
        expect(buffers.forget(), Err(ENOENT), "unregister twice");
        drop(buffers);
        let cqe = ring.complete(read);
        expect(cqe.res, -ENOBUFS, "no such group");
    }
}

fn until_told() {
    let ring = Ring::new(8);
    let mut buffers = Buffers::new(&ring, 1, 0, SIZE);
    buffers.add(&[0, 1, 2]);
    let (reader, mut writer) = pipe();
    let read = Sqe::new(Op::READ_MULTISHOT, 1).on(&reader).select(1);
    ring.start(&[read]);
    ring.expect_none("nothing to read");
    for id in 0..3u16 {
        must(writer.write_all(&[id as u8; 10]), "write");
        let cqe = ring.wait();
        let got = (cqe.res, cqe.buffer(), cqe.has_more());
        expect(got, (10, Some(id), true), "a part");
        expect(&buffers.buffer(id)[..10], &[id as u8; 10], "what it is");
    }
    ring.expect_none("nothing to put into another buffer");
    must(writer.write_all(b"x"), "write");
    let cqe = ring.wait();
    expect((cqe.res, cqe.flags), (-ENOBUFS, 0), "no buffer is left");
    buffers.add(&[4]);
    ring.start(&[read]);
    expect(ring.wait().res, 1, "what was left");
    drop(writer);
    let cqe = ring.wait();
    let got = (cqe.res, cqe.has_more());
    expect(got.1, false, "the last one");
    expect(got.0 == 0 || got.0 == -ENOBUFS, true, "the end");
    let f = must(File::open("/proc/self/exe"), "open a file");
    buffers.add(&[5]);
    ring.start(&[read.on(&f)]);
    expect(ring.wait().res, -EBADFD, "a file never waits");
    let wrong = Sqe::new(Op::READ_MULTISHOT, 1).on(&reader);
    ring.start(&[wrong]);
    expect(ring.wait().res, -EINVAL, "without buffers");
}

/// Buffers that are used a part at a time.
fn incremental() {
    let ring = Ring::new(8);
    let mut buffers = Buffers::new(&ring, 1, INCREMENTAL, SIZE);
    buffers.add(&[0, 1]);
    let (mut near, far) = must(UnixStream::pair(), "socketpair");
    let receive = Sqe::new(Op::RECV, 1).on(&far).ioprio(MULTISHOT).select(1);
    ring.start(&[receive]);
    for (part, at) in [(100usize, 0usize), (100, 100), (56, 200)] {
        let text: Vec<u8> = (0..part).map(|i| (at + i) as u8).collect();
        must(near.write_all(&text), "write");
        let cqe = ring.wait();
        let is_last = at + part == SIZE;
        let more = cqe.flags & cqe::BUF_MORE != 0;
        let got = (cqe.res as usize, cqe.buffer(), more);
        expect(got, (part, Some(0), !is_last), "a part of a buffer");
        expect(&buffers.buffer(0)[at..at + part], &text[..], "the part");
    }
    expect(buffers.head(), 1, "the head");
    must(near.write_all(b"next"), "write");
    let cqe = ring.wait();
    expect((cqe.res, cqe.buffer()), (4, Some(1)), "the next buffer");
}

/// A buffer beyond all memory is none, also for bytes that go nowhere.
fn out_of_reach() {
    let ring = Ring::new(8);
    let mut buffers = Buffers::new(&ring, 1, INCREMENTAL, SIZE);
    buffers.add_at(u64::MAX - 99, 0);
    let listener = must(TcpListener::bind("127.0.0.1:0"), "bind");
    let address = must(listener.local_addr(), "getsockname");
    let mut near = must(TcpStream::connect(address), "connect");
    let (far, _) = must(listener.accept(), "accept");
    must(near.write_all(&[1; SIZE]), "write");
    let drops = Sqe::new(Op::RECV, 1).on(&far).select(1).op_flags(MSG_TRUNC);
    expect(ring.run(drops), -ENOBUFS, "a buffer beyond all memory");
    let bundle = drops.ioprio(BUNDLE);
    expect(ring.run(bundle), -EFAULT, "a bundle beyond all memory");
    let mut buf = [0; SIZE];
    let rest = Sqe::new(Op::RECV, 1).on(&far).into(&mut buf);
    expect(ring.run(rest), SIZE as i32, "the bytes are still there");
}

/// A buffer with less left than the ring asks for is not used again.
fn leftovers() {
    let ring = Ring::new(8);
    let mut buffers = Buffers::leaving(&ring, 1, INCREMENTAL, SIZE, 100);
    buffers.add(&[0, 1]);
    let (mut near, far) = must(UnixStream::pair(), "socketpair");
    let receive = Sqe::new(Op::RECV, 1).on(&far).ioprio(MULTISHOT).select(1);
    ring.start(&[receive]);
    for (part, id, is_last) in [
        (100usize, 0u16, false),
        (56, 0, false),
        (1, 0, true),
        (9, 1, false),
    ] {
        must(near.write_all(&vec![b'a'; part]), "write");
        let cqe = ring.wait();
        let more = cqe.flags & cqe::BUF_MORE != 0;
        let got = (cqe.res as usize, cqe.buffer(), more);
        expect(got, (part, Some(id), !is_last), "a part that leaves enough");
    }
    expect(buffers.head(), 1, "the head");
}

fn bundles() {
    let ring = Ring::new(8);
    let mut buffers = Buffers::new(&ring, 1, 0, 16);
    buffers.add(&[0, 1, 2, 3, 4]);
    let (mut near, far) = must(UnixStream::pair(), "socketpair");
    must(near.write_all(&[b'a'; 48]), "write");
    let receive = Sqe::new(Op::RECV, 1).on(&far).ioprio(BUNDLE).select(1);
    ring.start(&[receive]);
    let cqe = ring.wait();
    expect((cqe.res, cqe.buffer()), (48, Some(0)), "over three buffers");
    expect(buffers.head(), 3, "three are taken");
    expect(buffers.buffer(2), &[b'a'; 16], "the last part");

    // And back: all buffers that are there in one send.
    let send = Sqe::new(Op::SEND, 2).on(&far).ioprio(BUNDLE).select(1);
    ring.start(&[send]);
    let cqe = ring.wait();
    expect((cqe.res, cqe.buffer()), (32, Some(3)), "a send of two");
    let mut back = [0u8; 32];
    must(near.read_exact(&mut back), "read it");
    expect(buffers.head(), 5, "all are taken");
}

/// A receive that repeats until it has had a number of bytes.
fn limited() {
    let ring = Ring::new(8);
    let mut buffers = Buffers::new(&ring, 1, 0, 64);
    buffers.add(&[0, 1, 2, 3, 4, 5]);
    let (mut near, far) = must(UnixStream::pair(), "socketpair");
    let receive = Sqe::new(Op::RECV, 1).on(&far).ioprio(MULTISHOT).select(1);

    ring.start(&[receive.file_index(100)]);
    for (part, has_more) in [(60, true), (30, true), (50, false)] {
        must(near.write_all(&vec![b'a'; part]), "write");
        let cqe = ring.wait();
        let got = (cqe.res as usize, cqe.has_more());
        expect(
            got,
            (part, has_more),
            "the last buffer is filled all the same",
        );
    }
    must(near.write_all(&[b'b'; 10]), "write");
    ring.expect_none("it is over");
    let mut rest = [0; 10];
    must(far.set_nonblocking(true), "set O_NONBLOCK");
    must(
        (&far).read_exact(&mut rest),
        "the bytes are left for others",
    );

    // A bundle takes no byte too many, in one part or in two.
    must(near.write_all(&[b'c'; 128]), "write");
    ring.start(&[receive.ioprio(MULTISHOT | BUNDLE).file_index(100)]);
    let mut got = 0;
    while got < 100 {
        let cqe = ring.wait();
        expect(cqe.res > 0, true, "a part of a bundle");
        got += cqe.res;
        expect(cqe.has_more(), got < 100, "more until the limit");
    }
    expect(got, 100, "a bundle up to the limit");
    let mut rest = [0; 28];
    must((&far).read_exact(&mut rest), "what is beyond the limit");

    let single = Sqe::new(Op::RECV, 1).on(&far).select(1);
    expect(
        ring.run(single.file_index(100)),
        -EINVAL,
        "one that does not repeat",
    );
}

fn mistakes() {
    let ring = Ring::new(8);
    let memory = Region::anonymous(1, MAP_PRIVATE);
    let good = BufferRing {
        ring_addr: memory.at as u64,
        ring_entries: 8,
        bgid: 1,
        ..BufferRing::default()
    };
    let register = |about: BufferRing| {
        let address = &raw const about as u64;
        ring.register(register::PBUF_RING, address, 1)
    };
    for (about, what) in [
        (
            BufferRing {
                ring_entries: 7,
                ..good
            },
            "no power of two",
        ),
        (
            BufferRing {
                ring_entries: 65536,
                ..good
            },
            "too many",
        ),
        (
            BufferRing {
                ring_addr: good.ring_addr + 64,
                ..good
            },
            "not at a page",
        ),
        (
            BufferRing {
                flags: 1 << 9,
                ..good
            },
            "its flags",
        ),
        (
            BufferRing {
                resv: [1, 0, 0, 0, 0],
                ..good
            },
            "a reserved field",
        ),
        (
            BufferRing {
                min_left: 1,
                ..good
            },
            "what has to be left of whole buffers",
        ),
    ] {
        expect(register(about), Err(EINVAL), what);
    }
    expect(register(good), Ok(0), "a good one");
    expect(register(good), Err(EEXIST), "the same group again");
    let provide = Sqe {
        buf_index: 1,
        ..Sqe::new(Op::PROVIDE_BUFFERS, 1)
            .fd(1)
            .at(memory.at as u64, 16)
    };
    ring.start(&[provide]);
    expect(ring.wait().res, -EINVAL, "provide to a ring");
    let mut status = [9u32, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let at = status.as_mut_ptr() as u64;
    let got = ring.register(register::PBUF_STATUS, at, 1);
    expect(got, Err(ENOENT), "the status of no group");
}

/// A buffer of a legacy group is gone once used, a vector takes its place in
/// `READV`.
fn vectors() {
    let ring = Ring::new(8);
    let mut memory = [0u8; 64];
    let provide = Sqe {
        buf_index: 2,
        ..Sqe::new(Op::PROVIDE_BUFFERS, 1)
            .fd(1)
            .at(memory.as_mut_ptr() as u64, 64)
            .off(11)
    };
    expect(ring.run(provide), 0, "provide a buffer");
    let (reader, mut writer) = pipe();
    must(writer.write_all(b"vector"), "write");
    let room = Vector { base: 0, len: 64 };
    let readv = Sqe::new(Op::READV, 1)
        .on(&reader)
        .at(&raw const room as u64, 1)
        .select(2);
    let cqe = ring.complete(readv);
    expect((cqe.res, cqe.buffer()), (6, Some(11)), "readv");
    expect(&std::hint::black_box(&memory)[..6], b"vector", "the text");
    for (fd, off, what) in [(0, 0, "none"), (70000, 0, "too many"), (2, 65535, "ids")] {
        let wrong = Sqe { fd, off, ..provide };
        expect(ring.run(wrong) < 0, true, what);
    }
}

/// A fork parts the memory of a ring as it does any other private memory. The
/// kernel goes on with the parent's, and the child has what was there before.
fn forked() {
    const JUNK: u8 = 0xAA;
    let ring = Ring::new(8);
    let mut buffers = Buffers::new(&ring, 1, 0, SIZE);
    buffers.add(&[0, 1]);
    let (reader, mut writer) = pipe();
    let (mut from_parent, mut to_child) = pipe();
    let (mut from_child, mut to_parent) = pipe();
    let child = sys::spawn(|| {
        let entry = buffers.entries as *const u64;
        // SAFETY: the first entry is in the memory of the ring.
        let address = unsafe { entry.read_volatile() };
        expect(
            address,
            buffers.buffer(0).as_ptr() as u64,
            "a child's entry",
        );
        // SAFETY: only the ring is in the page, which the child does not use.
        unsafe { buffers.memory.at.write_bytes(JUNK, PAGE) };
        must(to_parent.write_all(b"!"), "tell the parent");
        must(from_parent.read_exact(&mut [0]), "wait for the parent");
        // SAFETY: the page is mapped, and nobody else stores there.
        let page = unsafe { std::slice::from_raw_parts(buffers.memory.at, PAGE) };
        expect(
            page.iter().all(|&byte| byte == JUNK),
            true,
            "a child's page",
        );
        0
    });
    must(from_child.read_exact(&mut [0]), "wait for the child");
    for id in 0..3 {
        if id == 2 {
            buffers.add(&[id]);
        }
        must(writer.write_all(b"bytes"), "write");
        let read = Sqe::new(Op::READ, 1).on(&reader).at(0, 0).select(1);
        let done = ring.complete(read);
        expect(
            (done.res, done.buffer()),
            (5, Some(id)),
            "a read of the parent",
        );
        expect(&buffers.buffer(id)[..5], b"bytes", "what the parent read");
    }
    must(to_child.write_all(b"!"), "tell the child");
    expect(sys::exit_code(sys::wait(child)), Some(0), "the child");
}

fn main() {
    takes_in_order();
    until_told();
    incremental();
    leftovers();
    out_of_reach();
    bundles();
    limited();
    mistakes();
    vectors();
    forked();
}
