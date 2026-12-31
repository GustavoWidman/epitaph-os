//! `vmsplice` puts pages in a pipe and no copies: whoever reads the pipe gets
//! what the program has stored there by then. The pages stay for as long as the
//! pipe has them, and what another process stores in its copy of them after a
//! `fork` does not get there.

use std::fs::File;
use std::io::{pipe, PipeReader, PipeWriter, Read, Seek, Write};
use std::os::fd::AsRawFd;

use cases::identity::{expect, must};
use cases::memory::{self, vmsplice, Region, MAP_PRIVATE, MAP_SHARED, PAGE, PROT_RW};
use cases::raw::{call, Sys, EAGAIN};
use cases::supervise::{ready, POLLOUT};
use cases::sys;

const NONBLOCK: u64 = 2;
const GIFT: u64 = 8;
/// How many pieces of pages a new pipe takes.
const PIECES: usize = 16;

fn main() {
    changed();
    corrected();
    handed_on();
    unmapped();
    forked();
    shared();
    many();
}

fn new_pipe() -> (PipeReader, PipeWriter) {
    must(pipe(), "pipe")
}

fn private(pages: usize) -> Region {
    Region::anonymous(pages, MAP_PRIVATE)
}

/// The first byte of page `page`.
fn byte(region: &Region, page: usize) -> (u64, u64) {
    (region.page(page) as u64, 1)
}

/// Stores `value` in the first byte of the only page of `region`, and puts that
/// in `pipe`.
fn lend(region: &Region, value: u8, pipe: &PipeWriter) {
    region.set(0, value);
    expect(vmsplice(pipe, &[byte(region, 0)], 0), Ok(1), "vmsplice");
}

fn next<const N: usize>(mut pipe: &PipeReader) -> [u8; N] {
    let mut got = [0; N];
    must(pipe.read_exact(&mut got), "read");
    got
}

/// `splice` of up to `len` bytes, each file from its own position.
fn splice(from: &impl AsRawFd, to: &impl AsRawFd, len: usize) -> Result<u64, i32> {
    let [from, to] = [from.as_raw_fd() as u64, to.as_raw_fd() as u64];
    call(Sys::splice, [from, 0, to, 0, len as u64, 0])
}

/// Bytes that lie across pages and beside others, among some that were written.
fn changed() {
    let (reader, mut writer) = new_pipe();
    let pages = private(3);
    (0..3).for_each(|page| pages.set(page, b'a'));
    must(writer.write_all(b"<"), "write");
    let across = (pages.page(1) as u64 - 2, PAGE as u64 + 3);
    let parts = [byte(&pages, 0), across];
    let len = PAGE as u64 + 4;
    expect(vmsplice(&writer, &parts, GIFT), Ok(len), "two parts");
    must(writer.write_all(b">"), "write");
    (0..3).for_each(|page| pages.set(page, b'x'));
    expect(next(&reader), *b"<x", "the first part");
    expect(next(&reader), [0, 0, b'x', 0], "the second");
    pages.set(2, b'y');
    let rest: [u8; PAGE] = next(&reader);
    expect(&rest[PAGE - 3..], &[0, b'y', b'>'], "its end");
}

/// What a server of a FUSE filesystem does: it puts a header in a pipe and the
/// data of a file behind it, sees that the file has less than it said, and
/// corrects that before it sends all of it on.
fn corrected() {
    let (reader, writer) = new_pipe();
    let mut data = memory::file(0);
    must(data.write_all(b"short"), "write");
    must(data.rewind(), "seek");
    let header = private(1);
    lend(&header, 100, &writer);
    let sent = must(splice(&data, &writer, 99), "splice from a file");
    expect(sent, 5, "what the file has");
    header.set(0, 1 + sent as u8);
    let mut answer = memory::file(0);
    expect(splice(&reader, &answer, 6), Ok(6), "splice to a file");
    must(answer.rewind(), "seek");
    let mut got = Vec::new();
    must(answer.read_to_end(&mut got), "read");
    expect(got, b"\x06short".to_vec(), "the answer");
}

/// `tee` and `splice` pass the page to another pipe, and no copy.
fn handed_on() {
    let (first, into_first) = new_pipe();
    let (second, into_second) = new_pipe();
    let page = private(1);
    lend(&page, b'a', &into_first);
    let args = [first.as_raw_fd(), into_second.as_raw_fd(), 1, 0].map(|arg| arg as u64);
    expect(call(Sys::tee, args), Ok(1), "tee");
    page.set(0, b'b');
    expect(next(&second), *b"b", "after tee");
    expect(splice(&first, &into_second, 1), Ok(1), "splice to a pipe");
    page.set(0, b'c');
    expect(next(&second), *b"c", "after splice");
}

/// The page outlives its mapping and the process.
fn unmapped() {
    let (reader, writer) = new_pipe();
    let page = private(1);
    lend(&page, b'a', &writer);
    page.set(0, b'b');
    drop(page);
    // It may get memory that was given back.
    let others = private(64);
    (0..64).for_each(|page| others.set(page, b'z'));
    expect(next(&reader), *b"b", "a page that is not mapped any more");
    let child = sys::spawn(|| {
        lend(&private(1), b'c', &writer);
        0
    });
    expect(sys::exit_code(sys::wait(child)), Some(0), "the child");
    (0..64).for_each(|page| others.set(page, b'y'));
    expect(next(&reader), *b"c", "a page of a process that has ended");
}

/// After a `fork` each process stores in a copy, also once the other is gone.
fn forked() {
    let (reader, writer) = new_pipe();
    let page = private(1);
    lend(&page, b'a', &writer);
    let child = sys::spawn(|| {
        page.set(0, b'b');
        lend(&page, b'c', &writer);
        0
    });
    expect(sys::exit_code(sys::wait(child)), Some(0), "the child");
    expect(page.get(0), b'a', "what the parent has");
    page.set(0, b'd');
    expect(next(&reader), *b"ac", "what each put in the pipe");
    // It has the page alone, so its changes get there again.
    lend(&page, b'e', &writer);
    page.set(0, b'f');
    expect(next(&reader), *b"f", "a page after a fork");
}

/// Memory that processes share, and pages of a file.
fn shared() {
    let (reader, writer) = new_pipe();
    let page = Region::anonymous(1, MAP_SHARED);
    lend(&page, b'a', &writer);
    let child = sys::spawn(|| {
        page.set(0, b'b');
        0
    });
    expect(sys::exit_code(sys::wait(child)), Some(0), "the child");
    expect(next(&reader), *b"b", "shared memory");

    let file: File = memory::file(1);
    let mapped = must(
        Region::map(1, PROT_RW, MAP_SHARED, file.as_raw_fd()),
        "a mapping of a file",
    );
    lend(&mapped, b'a', &writer);
    must((&file).write_all(b"b"), "a write to the file");
    expect(next(&reader), *b"b", "a page of a file");
}

/// A pipe is full with as many pieces as it has pages, however short they are.
fn many() {
    let (reader, writer) = new_pipe();
    let pages = private(PIECES + 1);
    let parts: Vec<_> = (0..=PIECES).map(|page| byte(&pages, page)).collect();
    (0..=PIECES).for_each(|page| pages.set(page, page as u8));
    let taken = vmsplice(&writer, &parts, NONBLOCK);
    expect(taken, Ok(PIECES as u64), "one piece too many");
    let last = [parts[PIECES]];
    expect(
        vmsplice(&writer, &last, NONBLOCK),
        Err(EAGAIN),
        "a full pipe",
    );
    expect(ready(writer.as_raw_fd(), POLLOUT), 0, "poll of a full pipe");
    expect(next(&reader), [0], "the first piece");
    expect(vmsplice(&writer, &last, NONBLOCK), Ok(1), "room for one");
    let wanted: [u8; PIECES] = std::array::from_fn(|at| at as u8 + 1);
    expect(next(&reader), wanted, "the others");
    let bad = [parts[1], (8, 8)];
    expect(vmsplice(&writer, &bad, 0), Ok(1), "up to bad memory");
}
