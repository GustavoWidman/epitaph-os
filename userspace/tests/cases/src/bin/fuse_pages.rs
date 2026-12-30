//! The contents of files that a program serves: what the kernel keeps in
//! memory, when the server gets what changed, mappings, reads and writes that
//! go by the page cache, and errors.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::thread;
use std::time::{Duration, Instant};

use cases::fail;
use cases::identity::{expect, isolated};
use cases::ipc::until_asleep;
use cases::landlock::open_path;
use cases::memory::{Region, MAP_PRIVATE, MAP_SHARED, PAGE, PROT_READ, PROT_RW};
use cases::namespaces::{inside, must};
use cases::raw::*;
use cases::served::{honest, Answer, Call, Server, Setup, S_IFREG};
use cases::supervise::put_down;
use cases::sys;
use cases::turns::is_epitaph;
use fuse::proto::{flags, fopen, Opcode, ReadIn, WriteIn, WRITE_CACHE};

const HERE: &str = "/tmp/fuse_pages";
const O_DIRECT: i32 = if cfg!(target_arch = "x86_64") {
    0o40000
} else {
    0o200000
};
const MS_SYNC: u64 = 4;

fn error<T>(result: std::io::Result<T>) -> Option<i32> {
    result.err().and_then(|err| err.raw_os_error())
}

/// A server whose word on attributes holds, with a file of `data`.
fn server(flags: u64, open_flags: u32, data: &[u8]) -> Server {
    let setup = Setup {
        flags: Setup::default().flags | flags,
        open_flags,
        entry_valid: 1000,
        attr_valid: 1000,
        ..Setup::default()
    };
    let server = Server::start(HERE, setup, honest());
    server.tree().put("file", S_IFREG | 0o600, data);
    server
}

fn open(server: &Server) -> File {
    open_with(server, 0)
}

fn open_with(server: &Server, flags: i32) -> File {
    let mut options = OpenOptions::new();
    options.read(true).write(true).custom_flags(flags);
    must(options.open(server.at("file")), "open")
}

/// What the server has of the file.
fn held(server: &Server) -> Vec<u8> {
    server.tree().at("file").data.clone()
}

fn noise(len: usize) -> Vec<u8> {
    (0..len as u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect()
}

fn sizes(calls: &[Call]) -> Vec<(u64, u32)> {
    let size = |call: &Call| {
        let how: WriteIn = call.head();
        (how.offset, how.size)
    };
    calls.iter().map(size).collect()
}

fn msync(region: &Region) -> Result<u64, i32> {
    let len = (region.pages * PAGE) as u64;
    call(Sys::msync, [region.at as u64, len, MS_SYNC])
}

/// Pages stay as long as the file is open, and longer if the server says so.
fn kept() {
    let data = noise(1 << 20 | 123);
    let server = server(0, 0, &data);
    let mut file = open(&server);
    let mut got = Vec::new();
    must(file.read_to_end(&mut got), "a read of all");
    expect(got == data, true, "what was read");
    let count = server.count(Opcode::Read);
    expect(
        count < 64,
        true,
        &format!("a megabyte took {count} requests"),
    );
    let longest = |call: &Call| call.head::<ReadIn>().size;
    let longest = server.calls(Opcode::Read).iter().map(longest).max();
    expect(longest <= Some(128 << 10), true, "the longest read");

    server.forget_calls();
    let mut part = vec![0; 9000];
    must(file.read_exact_at(&mut part, 70_001), "another read");
    expect(part == data[70_001..][..9000], true, "what the kernel had");
    expect(
        server.count(Opcode::Read),
        0,
        "requests for what the kernel has",
    );

    // The next who opens it sees what the server has by then.
    server.tree().at("file").data[70_001] ^= 1;
    let again = open(&server);
    must(
        again.read_exact_at(&mut part, 70_001),
        "a read of the file as it is",
    );
    expect(part[0], data[70_001] ^ 1, "a byte that changed");
    drop((file, again));
    server.end();

    let server = self::server(0, fopen::KEEP_CACHE, &data);
    // A file that is only a name goes out of memory whenever the kernel likes.
    let named = open_path(&server.at("file"));
    for _ in 0..2 {
        expect(
            must(fs::read(server.at("file")), "read") == data,
            true,
            "the file",
        );
        server.tree().at("file").data[5] ^= 1;
    }
    drop(named);
    server.end();
}

/// Without a cache for writes the server has each before `write` returns, and
/// the kernel keeps what was written.
fn written_through() {
    let server = server(0, 0, b"");
    let mut file = open(&server);
    let data = noise(300_000);
    must(file.write_all(&data), "a write");
    expect(held(&server) == data, true, "what the server has");
    let writes = sizes(&server.calls(Opcode::Write));
    expect(
        writes.iter().all(|&(_, size)| size <= 128 << 10),
        true,
        "the size of writes",
    );
    expect(writes.len() < 10, true, &format!("the writes: {writes:?}"));
    let mut part = vec![0; 5000];
    must(file.read_exact_at(&mut part, 100_000), "a read");
    expect(part == data[100_000..][..5000], true, "what was written");
    expect(server.count(Opcode::Read), 0, "reads of what was written");
    expect(must(file.metadata(), "stat").len(), 300_000, "the size");

    must(file.write_all_at(b"abc", 300_010), "a write past the end");
    expect(
        held(&server)[299_999..].to_vec(),
        [&data[299_999..], &[0; 10], b"abc"].concat(),
        "a gap",
    );
    must(file.set_len(4097), "a cut");
    must(file.set_len(8192), "growing again");
    let mut end = vec![1; 4095];
    must(file.read_exact_at(&mut end, 4097), "a read");
    expect(
        end.iter().all(|&byte| byte == 0),
        true,
        "what follows a cut",
    );
    drop(file);
    server.end();
}

/// With one, writes wait in memory and reach the server together, no later
/// than `fsync` returns.
fn written_back() {
    let change = || {
        let mut want = noise(10_000);
        let server = server(flags::WRITEBACK_CACHE, 0, &noise(10_000));
        let mut file = open(&server);
        for i in 0..1000usize {
            let bytes = [i as u8; 7];
            must(file.write_all(&bytes), "a write");
            want[i * 7..][..7].copy_from_slice(&bytes);
        }
        (server, file, want)
    };
    let mut left = 5;
    let (server, file, writes) = loop {
        let (server, file, want) = change();
        let early = server.count(Opcode::Write);
        must(file.sync_all(), "fsync");
        expect(held(&server) == want, true, "what the server has");
        let writes = server.calls(Opcode::Write);
        // All mounts write what is old at the same time, and what another one
        // changed before may be so old just now. A rest of all programs has
        // the kernel write as well.
        if (early, sizes(&writes)) == (0, vec![(0, 8192)]) {
            break (server, file, writes);
        }
        left -= 1;
        if left == 0 {
            fail(format!(
                "{early} writes before fsync of {:?}",
                sizes(&writes)
            ));
        }
        drop(file);
        server.end();
    };
    let is_cache = |call: &Call| call.head::<WriteIn>().write_flags & WRITE_CACHE != 0;
    expect(
        writes.iter().all(is_cache),
        true,
        "writes from the cache say so",
    );
    expect(server.count(Opcode::Fsync), 1, "fsync at the server");

    // The end of the file is the kernel's, and so is the time, once the clock
    // that Linux takes it from has gone on.
    thread::sleep(Duration::from_millis(20));
    must(file.write_all_at(b"end", 20_000), "a write past the end");
    let stat = must(fs::metadata(server.at("file")), "stat");
    expect(stat.len(), 20_003, "the size before the server knows");
    drop(file);
    expect(held(&server).len(), 20_003, "the size after close");
    let known = server.tree().at("file").times[1];
    let stat = must(fs::metadata(server.at("file")), "stat");
    expect(
        known,
        (stat.mtime() as u64, stat.mtime_nsec() as u32),
        "the time of the change",
    );
    server.end();
}

/// A program that writes a page at a time, and more than a server may owe, costs
/// far fewer requests than pages. The last of them are not kept for longer than
/// any other change.
fn a_page_each() {
    const PAGES: usize = 1024;
    /// Five seconds, and plenty for the rest where a busy host has the machine.
    /// Nothing else sends the last of them.
    const AT_LAST: Duration = Duration::from_secs(20);
    let server = server(flags::WRITEBACK_CACHE, 0, b"");
    let mut file = open(&server);
    let want = noise(PAGES * PAGE);
    for page in want.chunks(PAGE) {
        must(file.write_all(page), "a write");
    }
    let written = Instant::now();
    // Linux keeps them for half a minute.
    if is_epitaph() {
        while held(&server) != want {
            expect(written.elapsed() < AT_LAST, true, "all of it in time");
            thread::sleep(Duration::from_millis(50));
        }
    }
    must(file.sync_all(), "fsync");
    expect(held(&server) == want, true, "what the server has");
    let writes = server.count(Opcode::Write);
    println!("{writes} requests for {PAGES} pages");
    expect(writes <= PAGES / 4, true, "few requests");
    drop(file);
    server.end();
}

/// Changes all over one file, and in many files, reach the server however many
/// they are.
fn scattered() {
    const PARTS: usize = 300;
    const FILES: usize = 150;
    let server = server(flags::WRITEBACK_CACHE, 0, b"");
    let part = |i: usize| [(i % 255) as u8 + 1; PAGE];
    let name = |i: usize| format!("file{i}");
    let file = open(&server);
    let mut want = vec![0; (2 * PARTS - 1) * PAGE];
    for i in 0..PARTS {
        let at = 2 * i * PAGE;
        must(file.write_all_at(&part(i), at as u64), "a write");
        want[at..][..PAGE].copy_from_slice(&part(i));
    }
    must(file.sync_all(), "fsync");
    expect(held(&server) == want, true, "every other page of a file");

    let write = |i| {
        server.tree().put(&name(i), S_IFREG | 0o600, b"");
        let path = server.at(&name(i));
        let mut file = must(OpenOptions::new().write(true).open(path), "open");
        must(file.write_all(&part(i)), "a write");
        file
    };
    let files: Vec<File> = (0..FILES).map(write).collect();
    must(
        call(Sys::syncfs, [file.as_raw_fd() as u64]),
        "syncfs of many files",
    );
    // Linux starts to write and does not wait for the server.
    let has_all = |i| server.tree().at(&name(i)).data == part(i);
    for _ in 0..1000 {
        if (0..FILES).all(has_all) {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    let missing = (0..FILES).filter(|&i| !has_all(i)).count();
    expect(missing, 0, "files that the server does not have");
    drop((file, files));
    server.end();
}

/// A file that the server refuses keeps no other from getting there.
fn refused() {
    const FILES: usize = 150;
    let server = server(flags::WRITEBACK_CACHE, 0, b"");
    let name = |i: usize| format!("file{i}");
    let put = |i| server.tree().put(&name(i), S_IFREG | 0o600, b"");
    let ids: Vec<u64> = (0..FILES).map(put).collect();
    // The kernel goes through the files in an order of its own, so there is a
    // refused one early and late.
    let is_refused = |i: usize| i.is_multiple_of(10);
    let refused = (0..FILES).filter(|&i| is_refused(i));
    let refused: Vec<u64> = refused.map(|i| ids[i]).collect();
    // From the start, as the kernel may write as soon as something changed.
    server.set_hook(Box::new(move |call, _| {
        let changes = call.is(Opcode::Write) || call.is(Opcode::Setattr);
        (changes && refused.contains(&call.header.nodeid)).then_some(Answer::Fail(ENOSPC))
    }));
    let write = |i| {
        let path = server.at(&name(i));
        let mut file = must(OpenOptions::new().write(true).open(path), "open");
        must(file.write_all(b"changed"), "a write");
        file
    };
    let files: Vec<File> = (0..FILES).map(write).collect();
    let syncfs = || call(Sys::syncfs, [files[0].as_raw_fd() as u64]);
    let first = syncfs();
    // Linux starts to write and does not wait for the server.
    let has = |i| server.tree().at(&name(i)).data == b"changed";
    let missing = || (0..FILES).filter(|&i| !is_refused(i) && !has(i)).count();
    for _ in 0..1000 {
        if is_epitaph() || missing() == 0 {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    expect(missing(), 0, "files that the server took and does not have");
    if is_epitaph() {
        expect(first, Err(ENOSPC), "syncfs says that some failed");
    }
    server.set_hook(honest());
    drop(files);
    server.end();
}

/// Mappings see what is written, and what is written to them reaches the
/// server.
fn mapped(flags: u64) {
    let data = noise(3 * PAGE + 100);
    let server = server(flags, 0, &data);
    let file = open(&server);
    let fd = file.as_raw_fd();
    let shared = must(Region::map(4, PROT_RW, MAP_SHARED, fd), "mmap");
    let private = must(Region::map(4, PROT_RW, MAP_PRIVATE, fd), "mmap");
    expect(shared.get(1), data[PAGE], "a mapped byte");
    must(file.write_all_at(b"x", PAGE as u64), "a write");
    expect(shared.get(1), b'x', "what was written");
    shared.set(2, b'y');
    let mut byte = [0];
    must(file.read_exact_at(&mut byte, 2 * PAGE as u64), "a read");
    expect(byte[0], b'y', "what was stored");
    private.set(0, b'z');
    must(file.read_exact_at(&mut byte, 0), "a read");
    expect(byte[0], data[0], "what a private mapping keeps to itself");
    must(msync(&shared), "msync");
    expect(held(&server)[2 * PAGE], b'y', "what the server has");
    expect(held(&server).len(), data.len(), "the size");

    // A store after it was written back is written back again, by another
    // process: Linux waits for the server where a mapping goes, and lets no
    // thread of that process change its memory meanwhile.
    isolated(|| shared.set(2, b'w'));
    drop((shared, private));
    drop(file);
    must(
        fs::File::open(server.at("file")).and_then(|file| file.sync_all()),
        "fsync",
    );
    expect(held(&server)[2 * PAGE], b'w', "a store before munmap");
    server.end();
}

/// A store through a mapping is a change at that time, also to a page that a
/// write changed before.
fn mapped_times() {
    let server = server(flags::WRITEBACK_CACHE, 0, &noise(PAGE));
    let file = open(&server);
    let region = Region::map(1, PROT_RW, MAP_SHARED, file.as_raw_fd());
    let region = must(region, "mmap");
    must(file.write_all_at(b"x", 0), "a write");
    expect(region.get(0), b'x', "what was written");
    let times = || {
        let stat = must(file.metadata(), "stat");
        let changed = (stat.ctime(), stat.ctime_nsec());
        [(stat.mtime(), stat.mtime_nsec()), changed]
    };
    let before = times();
    thread::sleep(Duration::from_millis(20));
    region.set(0, b'y');
    let after = times();
    let moved = (0..2).all(|i| after[i] > before[i]);
    expect(moved, true, "the times after a store to a changed page");
    // Nothing is left for `munmap` to write back, which on Linux waits for the
    // server and lets no thread of this process change its memory meanwhile.
    must(file.sync_all(), "fsync");
    drop((region, file));
    server.end();
}

/// Whoever has the file open has the same file: a word in it is one word for
/// all who map it, and what one cuts off is gone for the others.
fn mapped_twice() {
    const FUTEX_WAIT: u64 = 0;
    const FUTEX_WAKE: u64 = 1;
    let server = server(flags::WRITEBACK_CACHE, 0, &[0; 2 * PAGE]);
    let (one, other) = (open(&server), open(&server));
    let map = |file: &File| {
        let region = Region::map(2, PROT_RW, MAP_SHARED, file.as_raw_fd());
        must(region, "mmap")
    };
    let (here, there) = (map(&one), map(&other));
    let word = |region: &Region| region.page(1) as u64;
    let sleeper = sys::spawn(|| {
        let args = [word(&here), FUTEX_WAIT, 0, 0, 0, 0];
        must(call(Sys::futex, args), "a wait");
        0
    });
    until_asleep(sleeper);
    let args = [word(&there), FUTEX_WAKE, 1, 0, 0, 0];
    let woken = call(Sys::futex, args);
    if woken != Ok(1) {
        put_down(sleeper);
    }
    expect(woken, Ok(1), "a wake through the other opening");
    expect(sys::exit_code(sys::wait(sleeper)), Some(0), "the sleeper");

    there.set(1, 7);
    must(one.set_len(PAGE as u64), "a cut");
    must(one.set_len(2 * PAGE as u64), "growing again");
    expect(there.get(1), 0, "a page that was cut off");
    drop((here, there, one, other));
    server.end();
}

/// What a write takes from a mapping of the file that it goes to.
fn onto_itself(flags: u64) {
    let data = noise(4 * PAGE);
    let server = server(flags, 0, &data);
    let file = open(&server);
    let map = || {
        must(
            Region::map(4, PROT_READ, MAP_SHARED, file.as_raw_fd()),
            "mmap",
        )
    };
    let write = |from: u64, to: u64, len: usize| {
        must(fs::write("/proc/sys/vm/drop_caches", "3"), "drop_caches");
        // A mapping of its own, which has no page yet.
        let map = map();
        let args = [
            file.as_raw_fd() as u64,
            map.at as u64 + from,
            len as u64,
            to,
        ];
        let written = must(call(Sys::pwrite64, args), "a write from a mapping");
        // Before the mapping goes, see `mapped`.
        must(file.sync_all(), "fsync");
        written as usize
    };
    expect(write(0, 0, PAGE), PAGE, "a page onto itself");
    expect(
        write(PAGE as u64, 100, 2 * PAGE),
        2 * PAGE,
        "pages onto others",
    );
    let mut want = data.clone();
    want.copy_within(PAGE..3 * PAGE, 100);
    let read = || {
        let mut all = vec![0; 4 * PAGE];
        must(file.read_exact_at(&mut all, 0), "a read");
        all
    };
    // The source is changed under way where the two overlap, so what is there
    // depends on the size of the steps. The rest does not.
    expect(read()[..PAGE] == want[..PAGE], true, "the first page");
    expect(
        read()[3 * PAGE..] == want[3 * PAGE..],
        true,
        "the last page",
    );
    expect(held(&server) == read(), true, "what the server has");
    drop(file);
    server.end();
}

/// Reads and writes that go to the server as they are.
fn direct() {
    let data = noise(10_000);
    let server = server(0, fopen::DIRECT_IO, &data);
    let file = open(&server);
    let mut part = [0; 5];
    must(file.read_exact_at(&mut part, 4094), "a read");
    expect(part.to_vec(), data[4094..4099].to_vec(), "the bytes");
    let read: ReadIn = server.wait_for(Opcode::Read, 1).head();
    expect((read.offset, read.size), (4094, 5), "the request");
    must(file.write_all_at(b"12", 4097), "a write");
    expect(
        sizes(&server.calls(Opcode::Write)),
        vec![(4097, 2)],
        "the write",
    );
    let fd = file.as_raw_fd();
    let shared = Region::map(1, PROT_RW, MAP_SHARED, fd).err();
    expect(shared, Some(ENODEV), "a shared mapping");
    let private = must(
        Region::map(1, PROT_READ, MAP_PRIVATE, fd),
        "a private mapping",
    );
    expect(private.get(0), data[0], "a private mapping");
    drop((private, file));
    server.end();

    let server = self::server(flags::DIRECT_IO_ALLOW_MMAP, fopen::DIRECT_IO, &data);
    let file = open(&server);
    let shared = must(
        Region::map(1, PROT_RW, MAP_SHARED, file.as_raw_fd()),
        "mmap",
    );
    shared.set(0, 1);
    must(msync(&shared), "msync");
    expect(held(&server)[0], 1, "a store");
    drop((shared, file));
    server.end();

    // `O_DIRECT` goes by the pages that others have of the file.
    let server = self::server(0, 0, &data);
    let (cached, direct) = (open(&server), open_with(&server, O_DIRECT));
    must(cached.read_exact_at(&mut part, 0), "a read");
    let room = Region::anonymous(1, MAP_PRIVATE);
    room.set(0, 77);
    let args = [direct.as_raw_fd() as u64, room.at as u64, PAGE as u64, 0];
    must(call(Sys::pwrite64, args), "a direct write");
    expect(held(&server)[0], 77, "what the server has");
    must(cached.read_exact_at(&mut part, 0), "a read");
    expect(part[0], 77, "what others see");
    drop((cached, direct));
    server.end();
}

/// Servers that say less, or something else, than the kernel expects.
fn surprised() {
    // The file ends earlier than its size said.
    let server = server(0, 0, &noise(3 * PAGE));
    let file = open(&server);
    server.set_hook(Box::new(|call, tree| {
        call.is(Opcode::Read).then(|| {
            let how: ReadIn = call.head();
            let data = &tree.at("file").data[..5000];
            let rest = data.get(how.offset as usize..).unwrap_or_default();
            Answer::Ok(rest[..rest.len().min(how.size as usize)].to_vec())
        })
    }));
    let mut all = Vec::new();
    must((&file).read_to_end(&mut all), "a read");
    expect(
        all == noise(3 * PAGE)[..5000],
        true,
        "a file that ends early",
    );
    drop(file);
    server.end();

    // An error says what happened, and the next read tries again.
    let server = self::server(0, 0, &noise(PAGE));
    let file = open(&server);
    let fails = |op, error| -> cases::served::Hook {
        Box::new(move |call, _| call.is(op).then_some(Answer::Fail(error)))
    };
    server.set_hook(fails(Opcode::Read, EIO));
    let mut byte = [0];
    expect(
        error(file.read_at(&mut byte, 0)),
        Some(EIO),
        "a read that failed",
    );
    server.set_hook(honest());
    must(file.read_exact_at(&mut byte, 0), "the next read");
    server.set_hook(fails(Opcode::Write, ENOSPC));
    expect(
        error(file.write_at(b"x", 0)),
        Some(ENOSPC),
        "a write that failed",
    );
    drop(file);
    server.set_hook(honest());
    server.end();

    let server = self::server(flags::WRITEBACK_CACHE, 0, &noise(PAGE));
    let file = open(&server);
    server.set_hook(fails(Opcode::Write, ENOSPC));
    must(file.write_at(b"x", 0), "a write that waits");
    expect(
        error(file.sync_all()),
        Some(ENOSPC),
        "fsync says that it failed",
    );
    server.set_hook(honest());
    must(file.sync_all(), "fsync says so once");
    let syncfs = || call(Sys::syncfs, [file.as_raw_fd() as u64]);
    expect(syncfs(), Err(ENOSPC), "syncfs says so too");
    must(syncfs(), "syncfs says so once");
    drop(file);
    server.end();
}

fn main() {
    inside(0, || {
        kept();
        written_through();
        written_back();
        a_page_each();
        scattered();
        refused();
        mapped(0);
        mapped(flags::WRITEBACK_CACHE);
        mapped_times();
        mapped_twice();
        onto_itself(0);
        onto_itself(flags::WRITEBACK_CACHE);
        direct();
        surprised();
    });
}
