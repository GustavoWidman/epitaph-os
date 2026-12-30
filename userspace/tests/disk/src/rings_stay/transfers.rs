//! Programs that read and write files on a disk through a ring, and never stop.

use std::fs::{self, File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use cases::identity::{expect, must};
use cases::raw::{call, Sys};
use cases::uring::{setup, sqe, Op, Ring, Sqe};
use disk::device::{Aligned, O_DIRECT};
use disk::next::say;
use disk::together::{Words, Worker};
use disk::{random_byte, RANDOM_BYTES, RANDOM_PATH};

const PIECE: usize = 64 << 10;
const AT_ONCE: usize = 8;
const DONTNEED: u64 = 4;
const PLACE: &str = "/rings";

pub struct Transfers {
    workers: Vec<Worker>,
    /// How often results came to a program that had not asked for them.
    unasked: &'static AtomicU64,
}

impl Transfers {
    pub fn new(words: &mut Words) -> Self {
        must(fs::create_dir_all(PLACE), PLACE);
        let unasked = words.take();
        let deferring = setup::SINGLE_ISSUER | setup::DEFER_TASKRUN;
        let mut workers = Vec::new();
        for (name, flags, of_file) in [
            ("read past the page cache", 0, O_DIRECT),
            ("read past the page cache and defer", deferring, O_DIRECT),
            ("read what is not in the page cache", 0, 0),
        ] {
            let mut reader = Reader::new(of_file);
            // The thread that makes a ring is the one that submits.
            let mut ring = None;
            workers.push(Worker::new(name, words, move || {
                let ring = ring.get_or_insert_with(|| Ring::with(16, flags));
                reader.start(ring);
                reader.look_at(ring.results(AT_ONCE));
            }));
        }
        let mut full = Full::new(unasked);
        workers.push(Worker::new("fill a ring", words, move || full.work()));
        for (name, flags) in [("write and sync", 0), ("have a worker write", sqe::ASYNC)] {
            let mut writer = Writer::new(&format!("{PLACE}/{flags}"), flags);
            workers.push(Worker::new(name, words, move || writer.work()));
        }
        Self { workers, unasked }
    }

    pub fn look(&mut self) {
        self.workers.iter_mut().for_each(Worker::look);
    }

    pub fn end(self) {
        self.workers.into_iter().for_each(Worker::end);
        let unasked = self.unasked.load(Ordering::Relaxed);
        say(&format!("{unasked} times results came unasked"));
        // If never, no kernel started amid transfers of a ring that defers.
        expect(unasked > 0, true, "whether results came unasked");
        must(fs::remove_dir_all(PLACE), PLACE);
    }
}

/// Reads that end together, each at a place of its own.
struct Reader {
    file: File,
    buffers: Vec<Aligned>,
    places: Vec<u64>,
    count: u64,
}

impl Reader {
    fn new(flags: i32) -> Self {
        let mut options = OpenOptions::new();
        let options = options.read(true).custom_flags(flags);
        Self {
            file: must(options.open(RANDOM_PATH), RANDOM_PATH),
            buffers: (0..AT_ONCE).map(|_| Aligned::new(PIECE)).collect(),
            places: vec![0; AT_ONCE],
            count: 0,
        }
    }

    fn start(&mut self, ring: &Ring) {
        let args = [self.file.as_raw_fd() as u64, 0, 0, DONTNEED];
        must(call(Sys::fadvise64, args), "fadvise64");
        for (at, buffer) in self.buffers.iter_mut().enumerate() {
            self.count += 1;
            let piece = self.count.wrapping_mul(0x9e37_79b9_7f4a_7c15);
            self.places[at] = piece % (RANDOM_BYTES / PIECE as u64) * PIECE as u64;
            buffer.fill(0);
            let read = Sqe::new(Op::READ, at as u64).on(&self.file);
            ring.push(read.into(buffer).off(self.places[at]));
        }
        must(ring.submit(), "submit reads");
    }

    fn look_at(&self, results: Vec<(u64, i32)>) {
        let wanted: Vec<_> = (0..AT_ONCE as u64).map(|at| (at, PIECE as i32)).collect();
        expect(results, wanted, "reads");
        for (buffer, &place) in self.buffers.iter().zip(&self.places) {
            // Each sector has bytes of its own.
            let mut some = (0..PIECE).step_by(509);
            let is_right = some.all(|at| buffer[at] == random_byte(place + at as u64));
            expect(is_right, true, "what a read brought");
        }
    }
}

/// A ring that defers, which has room for two results more as its reads begin.
struct Full {
    ring: Option<Ring>,
    reader: Reader,
    unasked: &'static AtomicU64,
}

impl Full {
    const FIRST: u64 = 14;

    fn new(unasked: &'static AtomicU64) -> Self {
        Self {
            ring: None,
            reader: Reader::new(O_DIRECT),
            unasked,
        }
    }

    fn work(&mut self) {
        let flags = setup::SINGLE_ISSUER | setup::DEFER_TASKRUN;
        let ring = self.ring.get_or_insert_with(|| Ring::with(8, flags));
        for entries in [0..7, 7..Self::FIRST] {
            let entries: Vec<_> = entries.map(|at| Sqe::nop(100 + at)).collect();
            ring.start(&entries);
        }
        self.reader.start(ring);
        // It asks for nothing meanwhile, so only a rest has results come.
        let start = Instant::now();
        while start.elapsed() < Duration::from_millis(10) {
            thread::yield_now();
        }
        if u64::from(ring.ready()) > Self::FIRST {
            self.unasked.fetch_add(1, Ordering::Relaxed);
        }
        let first: Vec<_> = ring.collect(Self::FIRST as usize);
        let first: Vec<_> = first.iter().map(|cqe| cqe.user_data).collect();
        let wanted: Vec<_> = (100..100 + Self::FIRST).collect();
        expect(first, wanted, "the first results of a full ring");
        self.reader.look_at(ring.results(AT_ONCE));
        expect(ring.peek(), None, "a result too many");
    }
}

/// Writes a file, syncs it and reads it again, by requests that are linked.
struct Writer {
    ring: Option<Ring>,
    file: File,
    flags: u8,
    round: u64,
    buffers: [Aligned; 2],
}

impl Writer {
    fn new(path: &str, flags: u8) -> Self {
        let mut options = OpenOptions::new();
        let options = options.read(true).write(true).create(true).truncate(true);
        Self {
            ring: None,
            file: must(options.open(path), path),
            flags,
            round: 0,
            buffers: [Aligned::new(PIECE), Aligned::new(PIECE)],
        }
    }

    fn work(&mut self) {
        let ring = self.ring.get_or_insert_with(|| Ring::new(8));
        self.round += 1;
        let [written, read] = &mut self.buffers;
        let (words, _) = written.as_chunks_mut();
        for (word, at) in words.iter_mut().zip(0u64..) {
            *word = (self.round << 32 | at).to_ne_bytes();
        }
        read.fill(0);
        let off = self.round % 16 * PIECE as u64;
        let entry = |op, data, flags| Sqe::new(op, data).on(&self.file).with(self.flags | flags);
        ring.start(&[
            entry(Op::WRITE, 1, sqe::IO_LINK).from(written).off(off),
            entry(Op::FSYNC, 2, sqe::IO_LINK),
            entry(Op::READ, 3, 0).into(read).off(off),
        ]);
        let results: Vec<_> = ring.collect(3);
        let results: Vec<_> = results.iter().map(cases::uring::brief).collect();
        let len = PIECE as i32;
        expect(results, vec![(1, len), (2, 0), (3, len)], "a write");
        expect(written[..] == read[..], true, "what was written");
    }
}
