//! Timings of calls that copy to the program, by how much they copy and by
//! which of the two sides the CPU has in its caches. The file is on a tmpfs, so
//! that little but the copy counts. Each prints one line
//! `bench <name> <value> <unit>` to /dev/console. The numbers are not judged:
//! the test passes whenever it runs to the end.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::FileExt;
use std::os::unix::net::UnixStream;

use cases::bench::{self, least_micros_per};
use cases::identity::must;
use cases::memory::{Region, MAP_PRIVATE, PAGE};

const KIB: usize = 1 << 10;
const MIB: usize = 1 << 20;
const PATH: &str = "/tmp/read-bench";
const SMALL: &str = "/tmp/read-bench-small";
/// More than the caches of a CPU hold.
const LARGE: usize = 128 * MIB;

fn main() {
    let mut report = bench::report();
    must(fs::write(PATH, vec![b'x'; LARGE]), PATH);
    must(fs::write(SMALL, vec![b'x'; 16 * KIB]), SMALL);
    let file = must(File::open(PATH), PATH);
    let mut room = vec![0; MIB + 2 * PAGE];
    let start = room.as_ptr().align_offset(PAGE);

    // Into a buffer at the start of a page, into one 16 bytes behind it, as
    // `malloc` gives them, and into one that starts within a page.
    for (behind, place) in [(0, ""), (16, "_malloc"), (1024, "_within")] {
        for (len, name) in [
            (64, "64"),
            (512, "512"),
            (KIB, "1k"),
            (2 * KIB, "2k"),
            (4 * KIB, "4k"),
            (64 * KIB, "64k"),
            (MIB, "1m"),
        ] {
            let buf = &mut room[start + behind..][..len];
            let rounds = (256 * MIB / (len + 16 * KIB)) as u32;
            let each = least_micros_per(rounds, || must(file.read_exact_at(buf, 0), "read"));
            report(&format!("read_{name}{place}"), each * 1e3, "ns");
        }
    }
    let buf = &mut room[start..][..MIB];

    // A program that reads a small file looks at its size first, and reads
    // into new memory.
    let each = least_micros_per(5000, || drop(must(fs::read(SMALL), SMALL)));
    report("read_small_file", each * 1e3, "ns");

    // What the CPU has not seen for long: a file from start to end, twice.
    let reads = (LARGE / (64 * KIB)) as u32;
    let mut at = 0;
    let each = least_micros_per(2 * reads, || {
        must(file.read_exact_at(&mut buf[..64 * KIB], at), "read");
        at = (at + 64 * KIB as u64) % LARGE as u64;
    });
    report("read_64k_cold", each * 1e3, "ns");

    // Memory that the program has not touched yet.
    let each = least_micros_per(200, || {
        let fresh = Region::anonymous(MIB / PAGE, MAP_PRIVATE);
        // SAFETY: the region is as long, and nobody else uses it.
        let into = unsafe { std::slice::from_raw_parts_mut(fresh.page(0), MIB) };
        must(file.read_exact_at(into, 0), "read");
    });
    report("read_1m_new_memory", each * 1e3, "ns");

    let (from, to) = must(io::pipe(), "pipe");
    passes("pipe", from, to, buf, &mut report);
    let (from, to) = must(UnixStream::pair(), "socketpair");
    passes("unix_stream", from, to, buf, &mut report);
    for path in [PATH, SMALL] {
        must(fs::remove_file(path), path);
    }
}

/// Times a write of so many bytes and the read that takes them.
fn passes(
    name: &str,
    mut from: impl Read,
    mut to: impl Write,
    buf: &mut [u8],
    report: &mut impl FnMut(&str, f64, &str),
) {
    for (len, size) in [(64, "64"), (4 * KIB, "4k"), (64 * KIB, "64k")] {
        let buf = &mut buf[..len];
        let each = least_micros_per(10000, || {
            must(to.write_all(buf), name);
            must(from.read_exact(buf), name);
        });
        report(&format!("{name}_{size}"), each * 1e3, "ns");
    }
}
