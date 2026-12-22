//! A server and its client in one memory group that is at its limit: what is
//! written is far more than fits, the server takes memory of its own for each
//! request, and all of it gets there. A server that is slow, or that never
//! answers, does not keep a group from being out of memory.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use cases::fail;
use cases::groups::{spawn_in, touch, Group};
use cases::identity::expect;
use cases::memory::{Region, MAP_SHARED, PAGE, PROT_RW};
use cases::namespaces::{inside, must, umount};
use cases::raw::{call, Sys};
use cases::served::{done, spawn, Answer, Hook, Setup, S_IFREG};
use cases::supervise::{put_down, shared, until};
use cases::sys;
use fuse::proto::{flags, Opcode, ReadIn, WriteIn, WriteOut};

const HERE: &str = "/tmp/fuse_memory";
const M: usize = 1 << 20;
const LIMIT: usize = 24 * M;
const SIZE: usize = 4 * LIMIT;

/// A process that uses more memory than its group may have is killed, however
/// long the server takes for the pages of files that wait for it, `each` for
/// one: those of somebody else, or some of the process itself.
fn slow_server(is_own: bool, each: Duration) {
    const PAGES: usize = 20;
    let asked = shared::<1>();
    let hook: Hook = Box::new(move |call, _| {
        if call.is(Opcode::Write) {
            asked[0].fetch_add(1, Ordering::Relaxed);
            std::thread::sleep(each);
        }
        None
    });
    let setup = Setup {
        flags: Setup::default().flags | flags::WRITEBACK_CACHE,
        max_write: PAGE as u32,
        ..Setup::default()
    };
    let fill = |tree: &mut cases::served::Tree| {
        tree.put("file", S_IFREG | 0o644, b"");
    };
    let server = spawn(HERE, setup, fill, hook);
    let change = || {
        let file = OpenOptions::new().write(true).open(format!("{HERE}/file"));
        let mut file = must(file, "open");
        must(file.write_all(&[1; PAGES * PAGE]), "a write");
        must(call(Sys::sync, []), "sync");
        until("a page on its way", || asked[0].load(Ordering::Relaxed) > 0);
        file
    };
    let group = Group::new("fuse_memory_slow", "+memory");
    group.set("memory.max", 8 * M);
    let file = (!is_own).then(&change);
    let ready = shared::<1>();
    let hog = spawn_in(&group, || {
        let _file = is_own.then(&change);
        ready[0].store(1, Ordering::Relaxed);
        touch(32 * M as u64);
        0
    });
    until("a changed file", || ready[0].load(Ordering::Relaxed) == 1);
    let start = Instant::now();
    while group.number("memory.events", "oom_kill ") == 0 {
        if start.elapsed() > Duration::from_secs(3) {
            fail(format!(
                "no kill for memory, with own pages: {is_own}, {each:?} for each"
            ));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    put_down(server);
    expect(
        sys::term_signal(sys::wait(hog)),
        Some(sys::SIGKILL),
        "the hog",
    );
    drop(file);
    must(umount(HERE, 0), "umount");
    must(fs::remove_dir(HERE), "rmdir");
}

fn main() {
    inside(0, || {
        const SLOW: Duration = Duration::from_millis(500);
        const NEVER: Duration = Duration::from_secs(3600);
        for (is_own, each) in [(false, SLOW), (true, SLOW), (false, NEVER), (true, NEVER)] {
            slow_server(is_own, each);
        }
        let group = Group::new("fuse_memory", "+memory");
        group.set("memory.max", LIMIT);
        let taken = shared::<1>();
        // It keeps nothing but the count, for what it keeps is in the group.
        let hook: Hook = Box::new(|call, _| {
            if call.is(Opcode::Write) {
                let how: WriteIn = call.head();
                taken[0].fetch_add(how.size.into(), Ordering::Relaxed);
                // Memory that it needs for a moment, as to compress it.
                drop(vec![1u8; 256 << 10]);
                return Some(done(&WriteOut {
                    size: how.size,
                    padding: 0,
                }));
            }
            call.is(Opcode::Read).then(|| {
                let how: ReadIn = call.head();
                Answer::Ok(vec![0; how.size as usize])
            })
        });
        let setup = Setup {
            flags: Setup::default().flags | flags::WRITEBACK_CACHE,
            entry_valid: 1000,
            attr_valid: 1000,
            ..Setup::default()
        };
        let fill = |tree: &mut cases::served::Tree| {
            tree.put("file", S_IFREG | 0o644, b"");
        };
        let server = spawn(HERE, setup, fill, hook);
        group.set("cgroup.procs", server);
        let client = spawn_in(&group, || {
            let path = format!("{HERE}/file");
            let mut file = must(
                OpenOptions::new().read(true).write(true).open(&path),
                "open",
            );
            let block = vec![1u8; M];
            for _ in 0..SIZE / M {
                must(file.write_all(&block), "a write");
            }
            // Pages that a mapping changed have to go the same way.
            let map = Region::map(SIZE / PAGE, PROT_RW, MAP_SHARED, file.as_raw_fd());
            let map = must(map, "mmap");
            (0..map.pages).for_each(|page| map.set(page, 2));
            must(file.sync_all(), "fsync");
            let mut all = must(File::open(&path), "open");
            let (mut room, mut sum) = (vec![0; M], 0);
            loop {
                match must(all.read(&mut room), "a read") {
                    0 => break,
                    len => sum += len,
                }
            }
            i32::from(sum != SIZE)
        });
        let status = sys::wait(client);
        let events = group.read("memory.events");
        expect(
            status,
            0,
            &format!("the client, with the events {events:?}"),
        );
        let got = taken[0].load(Ordering::Relaxed);
        expect(
            got >= 2 * SIZE as u64,
            true,
            &format!("{got} bytes at the server"),
        );
        must(umount(HERE, 0), "umount");
        sys::wait(server);
        must(fs::remove_dir(HERE), "rmdir");
    });
}
