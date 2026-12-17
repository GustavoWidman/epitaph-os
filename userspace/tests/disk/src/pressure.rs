//! Writes a file to the ext4 root larger than the memory left free, syncs
//! it and reads it back, so the page cache must write back and drop pages
//! to make room, then removes it. It first takes all but a little of the
//! free memory for itself, so the machine need not be small: the first
//! argument is the file's size in MiB, the second the MiB it leaves free.

use std::fs::{self, OpenOptions};
use std::os::unix::fs::FileExt;

use cases::fail;
use disk::written::{must, Rng};

const MIB: usize = 1 << 20;
const PAGE: usize = 4096;

/// The chunk at `index`: its own words, so a chunk read back from the
/// wrong place differs.
fn chunk(index: usize) -> Vec<u8> {
    Rng(0x7072_6573_7300 + index as u64).bytes(MIB)
}

/// `MemFree` of `/proc/meminfo`, in bytes.
fn free_memory() -> usize {
    let text = must(fs::read_to_string("/proc/meminfo"), "reading /proc/meminfo");
    text.lines()
        .find_map(|line| line.strip_prefix("MemFree:"))
        .and_then(|rest| rest.split_whitespace().next()?.parse::<usize>().ok())
        .map(|kib| kib * 1024)
        .unwrap_or_else(|| fail("/proc/meminfo has no MemFree"))
}

fn arg(n: usize) -> usize {
    std::env::args()
        .nth(n)
        .and_then(|value| value.parse().ok())
        .unwrap_or_else(|| fail("usage: pressure <file MiB> <free MiB>"))
}

fn main() {
    let path = std::env::args()
        .nth(3)
        .unwrap_or_else(|| "/pressure".into());
    let (mib, leave) = (arg(1), arg(2) * MIB);
    // Memory with no file behind it stays until the process exits. A
    // writer that truncates its file meanwhile frees its page cache, which
    // the next round takes as well.
    let mut held = Vec::new();
    for _ in 0..4 {
        if free_memory() <= 2 * leave {
            break;
        }
        let mut more = vec![0u8; free_memory().saturating_sub(leave)];
        for page in more.chunks_mut(PAGE) {
            page[0] = 1;
        }
        held.push(more);
    }
    if free_memory() > 2 * leave {
        fail(format!("{} bytes stayed free", free_memory()));
    }

    let file = must(
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path),
        "creating the file",
    );
    for index in 0..mib {
        must(
            file.write_all_at(&chunk(index), (index * MIB) as u64),
            &format!("writing MiB {index}"),
        );
    }
    must(file.sync_all(), "fsync");
    let mut buf = vec![0u8; MIB];
    for index in 0..mib {
        must(
            file.read_exact_at(&mut buf, (index * MIB) as u64),
            &format!("reading MiB {index}"),
        );
        if buf != chunk(index) {
            fail(format!("MiB {index} read back otherwise than written"));
        }
    }
    drop(file);
    must(fs::remove_file(path), "removing the file");
    drop(held);
}
