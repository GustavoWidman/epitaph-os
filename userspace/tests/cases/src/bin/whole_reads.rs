//! One call reads or writes as much as it is asked to, however much that is,
//! and reads through one description share the file among them.

use std::fs::{self, File, OpenOptions};
use std::io::{IoSlice, IoSliceMut, Read, Write};
use std::os::unix::fs::FileExt;

use cases::identity::expect;
use cases::{fail, sys};

const M: usize = 1 << 20;
const LENGTH: usize = 5 * M + 123;

fn main() {
    devices();
    files();
    pipes();
    shared();
}

fn open(path: &str) -> File {
    let opened = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path);
    opened.unwrap_or_else(|err| fail(format!("open {path}: {err}")))
}

fn got(result: std::io::Result<usize>) -> Result<usize, Option<i32>> {
    result.map_err(|err| err.raw_os_error())
}

fn devices() {
    let mut bytes = vec![1; LENGTH];
    expect(got(open("/dev/zero").read(&mut bytes)), Ok(LENGTH), "zero");
    expect(bytes.iter().all(|byte| *byte == 0), true, "zeroes");
    expect(
        got(open("/dev/urandom").read(&mut bytes)),
        Ok(LENGTH),
        "urandom",
    );
    let tail = &bytes[LENGTH - 64..];
    expect(tail.iter().any(|byte| *byte != 0), true, "random bytes");
}

/// A byte that tells its place in the file.
fn byte(at: usize) -> u8 {
    (at ^ at >> 8 ^ at >> 16) as u8
}

fn files() {
    const PATH: &str = "/tmp/whole";
    let data: Vec<u8> = (0..LENGTH).map(byte).collect();
    let mut file = open(PATH);
    expect(got(file.write(&data)), Ok(LENGTH), "write");
    expect(got(file.write_at(&data, 0)), Ok(LENGTH), "pwrite");
    let mut bytes = vec![0; LENGTH + M];
    expect(
        got(open(PATH).read(&mut bytes)),
        Ok(LENGTH),
        "read to the end",
    );
    expect(bytes[..LENGTH] == data, true, "what it read");
    expect(
        got(file.read_at(&mut bytes, 77)),
        Ok(LENGTH - 77),
        "pread to the end",
    );
    expect(bytes[..LENGTH - 77] == data[77..], true, "what pread read");
    expect(got(file.read_at(&mut bytes, LENGTH as u64)), Ok(0), "end");

    let (first, rest) = bytes.split_at_mut(M + 5);
    let (second, third) = rest.split_at_mut(7);
    let mut vectors = [first, &mut [], second, third].map(IoSliceMut::new);
    expect(
        got(open(PATH).read_vectored(&mut vectors)),
        Ok(LENGTH),
        "readv to the end",
    );
    expect(bytes[..LENGTH] == data, true, "what readv read");
    let vectors = [&data[..M + 9], &[], &data[M + 9..]].map(IoSlice::new);
    let mut file = open(PATH);
    expect(got(file.write_vectored(&vectors)), Ok(LENGTH), "writev");
    let _ = fs::remove_file(PATH);
}

/// What can wait for more gives what it has.
fn pipes() {
    let (mut reader, mut writer) =
        std::io::pipe().unwrap_or_else(|err| fail(format!("pipe: {err}")));
    expect(got(writer.write(b"some")), Ok(4), "write to a pipe");
    let mut bytes = vec![0; 3 * M];
    expect(got(reader.read(&mut bytes)), Ok(4), "read from a pipe");
}

/// Several processes read pages of one description until its end. Each page
/// goes to one of them.
fn shared() {
    const PATH: &str = "/tmp/shared-description";
    const PAGE: usize = 4096;
    const PAGES: usize = 4000;
    const READERS: usize = 4;
    let data: Vec<u8> = (0..PAGES)
        .flat_map(|page| {
            let mut bytes = [0; PAGE];
            bytes[..4].copy_from_slice(&(page as u32).to_le_bytes());
            bytes
        })
        .collect();
    if let Err(err) = fs::write(PATH, data) {
        fail(format!("write {PATH}: {err}"));
    }
    let mut file = open(PATH);
    let (mut pages, writer) = std::io::pipe().unwrap_or_else(|err| fail(format!("pipe: {err}")));
    let readers: Vec<_> = (0..READERS)
        .map(|_| {
            sys::spawn(|| {
                let mut page = [0; PAGE];
                loop {
                    match file.read(&mut page) {
                        Ok(0) => return 0,
                        Ok(PAGE) if (&writer).write_all(&page[..4]).is_ok() => {}
                        _ => return 1,
                    }
                }
            })
        })
        .collect();
    drop(writer);
    let mut read = Vec::new();
    if let Err(err) = pages.read_to_end(&mut read) {
        fail(format!("read what was read: {err}"));
    }
    for reader in readers {
        expect(sys::exit_code(sys::wait(reader)), Some(0), "a reader");
    }
    let mut times = [0; PAGES];
    for page in read.chunks_exact(4) {
        times[u32::from_le_bytes(page.try_into().expect("4 bytes")) as usize] += 1;
    }
    let wrong: Vec<_> = times
        .iter()
        .enumerate()
        .filter(|(_, times)| **times != 1)
        .take(5)
        .collect();
    expect(wrong.len(), 0, &format!("pages not read once: {wrong:?}"));
    let _ = fs::remove_file(PATH);
}
