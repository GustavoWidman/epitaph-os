//! What the text of a file counts for while it waits to be read.

use alloc::{vec, vec::Vec};

use abi::Errno;
use cred::Cred;
use handover::{
    parts::{Node, Place, Written},
    Bytes,
};

use super::{check, Test, TestResult};
use crate::{
    fs::text::{self, Reading, Text},
    kexec::memory::scarce,
    mm::PAGE_SIZE,
    process::TEXT_BYTES,
};

pub(super) const TESTS: &[Test] = &[
    ("counts_whole_blocks", counts_whole_blocks),
    ("goes_on_with_the_rest", goes_on_with_the_rest),
    ("goes_on_in_pieces", goes_on_in_pieces),
    ("stays_without_memory", stays_without_memory),
];

/// A text counts for the block that the heap gave for it, of a power of two
/// pages, and for nothing once it was read or its opening is gone.
fn counts_whole_blocks() -> TestResult {
    const USER: u32 = 4321;
    let user = Cred {
        uid: USER,
        ..Cred::root()
    };
    let write = || {
        let mut text = Vec::with_capacity(5 * PAGE_SIZE);
        text.resize(2 * PAGE_SIZE, b'x');
        Ok(text)
    };
    let held = || TEXT_BYTES.of(USER);
    let text = Text::new(&user);
    check(
        text.read_at(0, &mut [0], write) == Ok(1),
        "a byte was not read",
    )?;
    check(
        held() == 8 * PAGE_SIZE as u64,
        "a text did not count for its block",
    )?;
    let mut rest = vec![0; 2 * PAGE_SIZE];
    check(
        text.read_at(1, &mut rest, write) == Ok(2 * PAGE_SIZE - 1),
        "the rest was not read",
    )?;
    check(held() == 0, "a text that was read still counts")?;
    check(
        text.read_at(0, &mut [0], write) == Ok(1),
        "a byte was not read again",
    )?;
    drop(text);
    check(held() == 0, "a text that is gone still counts")
}

/// The opening of a file after another kernel, for a user who had `reading`
/// left.
fn arrived(user: &Cred, reading: Reading) -> Text {
    let left = Written {
        node: Node {
            place: Place { mount: 1, file: 1 },
            position: reading.end,
            listed: Bytes(Vec::new()),
            opener: 1,
            rights: 0,
            is_writer: false,
            created: false,
            is_unheard: false,
            is_from_below: false,
            errors: [0; 2],
        },
        net: 0,
        end: reading.end,
        is_over: reading.is_over,
        has_news: false,
        memory: None,
    };
    Text::arrived(user, &left, reading.unread)
}

fn left(reading: Result<Reading, Errno>) -> Result<Reading, &'static str> {
    reading.map_err(|_| "there is no memory for the rest")
}

/// Whoever is in the middle of a text gets the rest of that one under another
/// kernel, also if it has one more after that, and then the new one.
fn goes_on_with_the_rest() -> TestResult {
    const USER: u32 = 4322;
    let user = Cred {
        uid: USER,
        ..Cred::root()
    };
    let read = |text: &Text, offset, len, says: &[u8]| {
        let mut read = vec![0; len];
        let done = text.read_at(offset, &mut read, || Ok(says.to_vec()));
        read.truncate(done.unwrap_or(0));
        read
    };
    let (first, later) = (b"0123456789", b"anything else");
    let mut text = Text::new(&user);
    let reading = left(text.leave())?;
    let is_new = reading.end == 0 && !reading.is_over && reading.unread.is_empty();
    check(is_new, "a file that nobody has read has something left")?;
    text = arrived(&user, reading);
    check(read(&text, 0, 3, first) == b"012", "the start")?;
    for (offset, wanted) in [(3, b"34"), (5, b"56")] {
        let reading = left(text.leave())?;
        check(
            reading.unread == first[offset as usize..],
            "the rest is not left",
        )?;
        text = arrived(&user, reading);
        check(TEXT_BYTES.of(USER) != 0, "the rest counts for nobody")?;
        check(read(&text, offset, 2, later) == wanted, "another text")?;
    }
    check(read(&text, 7, 9, later) == b"789", "the end")?;
    check(TEXT_BYTES.of(USER) == 0, "a text that is over counts")?;
    text = arrived(&user, left(text.leave())?);
    check(read(&text, 10, 9, later).is_empty(), "more than the text")?;
    check(read(&text, 0, 8, later) == b"anything", "the next text")?;
    text = arrived(&user, left(text.leave())?);
    check(read(&text, 2, 3, first) == b"234", "a read elsewhere")
}

/// The same for a file that is written in pieces, of three bytes each here.
fn goes_on_in_pieces() -> TestResult {
    const PIECES: u64 = 5;
    let of = |name: u8| {
        move |from: text::Place| {
            let piece = vec![name, b'0' + from.at as u8, b' '];
            let next = text::Place::from(from.at + 1);
            Ok((from.at < PIECES).then_some((piece, next)))
        }
    };
    let read = |text: &Text, offset, len, name| {
        let mut read = vec![0; len];
        let done = text.read_pieces(offset, &mut read, of(name));
        read.truncate(done.unwrap_or(0));
        read
    };
    let user = Cred::root();
    let mut text = Text::new(&user);
    check(read(&text, 0, 4, b'a') == b"a0 a", "the start")?;
    check(text.is_in_pieces(), "nothing is left to write")?;
    let reading = left(text.leave_pieces(of(b'a')))?;
    check(reading.unread == b"1 a2 a3 a4 ", "the rest is not left")?;
    text = arrived(&user, reading);
    check(!text.is_in_pieces(), "something is left to write")?;
    check(read(&text, 4, 4, b'b') == b"1 a2", "another text")?;
    text = arrived(&user, left(text.leave_pieces(of(b'b')))?);
    check(read(&text, 8, 99, b'b') == b" a3 a4 ", "the end")?;
    check(read(&text, 15, 9, b'b').is_empty(), "more than the text")?;
    text = arrived(&user, left(text.leave_pieces(of(b'b')))?);
    check(read(&text, 15, 9, b'b').is_empty(), "more after the end")?;
    check(read(&text, 0, 3, b'b') == b"b0 ", "the next text")?;
    check(read(&text, 3, 3, b'b') == b"b1 ", "the text after it")?;
    // Just at the end of a piece, and of the last one.
    text = arrived(&user, left(text.leave_pieces(of(b'b')))?);
    check(
        read(&text, 6, 9, b'c') == b"b2 b3 b4 ",
        "the pieces after one",
    )?;
    text = arrived(&user, left(text.leave_pieces(of(b'b')))?);
    check(read(&text, 15, 9, b'c').is_empty(), "more than all pieces")
}

/// Whoever is in the middle of a file goes on with it if there is no memory to
/// write the rest for another kernel, wherever that runs out.
fn stays_without_memory() -> TestResult {
    const PIECES: u64 = 4;
    let piece = |from: text::Place| {
        let piece = vec![b'0' + from.at as u8; PAGE_SIZE];
        let next = text::Place::from(from.at + 1);
        Ok((from.at < PIECES).then_some((piece, next)))
    };
    let text = Text::new(&Cred::root());
    let mut first = [0; 10];
    check(
        text.read_pieces(0, &mut first, piece) == Ok(first.len()),
        "the start",
    )?;
    let mut refused = 0;
    let left = loop {
        scarce::after(refused);
        let left = text.leave_pieces(piece);
        scarce::after(usize::MAX);
        match left {
            Ok(left) => break left,
            Err(Errno::ENOMEM) => refused += 1,
            Err(_) => return Err("another error than ENOMEM"),
        }
        check(refused < 100, "it never has enough memory")?;
    };
    check(refused > 1, "memory was asked for too rarely")?;
    let mut rest = vec![0; PIECES as usize * PAGE_SIZE];
    let count = text.read_pieces(first.len() as u64, &mut rest, piece);
    rest.truncate(count.unwrap_or(0));
    check(rest == left.unread, "another rest than was left")?;
    check(
        rest.len() + first.len() == PIECES as usize * PAGE_SIZE,
        "a part is gone",
    )
}
