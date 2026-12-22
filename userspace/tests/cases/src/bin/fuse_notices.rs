//! What a server tells the kernel without being asked, and the ways in which
//! it reads requests and writes answers.

use std::fs::{self, File};
use std::io::ErrorKind;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use cases::identity::expect;
use cases::namespaces::{inside, must};
use cases::raw::*;
use cases::served::{
    done, honest, open_device, reply, send, take, Answer, Hook, Server, Setup, S_IFREG,
};
use cases::supervise::poll;
use cases::sys;
use cases::watches::{Inotify, IN_DELETE_SELF, IN_IGNORED};
use fuse::proto::*;

const HERE: &str = "/tmp/fuse_notices";
const POLLIN: u32 = 1;
const CLONE: u64 = 0x8004_e500;

fn error<T>(result: std::io::Result<T>) -> Option<i32> {
    result.err().and_then(|err| err.raw_os_error())
}

/// A server whose word holds for long.
fn start() -> Server {
    let setup = Setup {
        entry_valid: 1000,
        attr_valid: 1000,
        flags: Setup::default().flags | flags::HAS_RESEND | flags::HAS_EXPIRE_ONLY,
        minor: MINOR,
        open_flags: fopen::KEEP_CACHE,
        ..Setup::default()
    };
    let server = Server::start(HERE, setup, honest());
    server.tree().put("file", S_IFREG | 0o644, b"text");
    server
}

fn about(head: &impl Wire, name: &str) -> Vec<u8> {
    [&head.to_bytes(), name.as_bytes(), &[0]].concat()
}

/// Names and contents that the server says are stale.
fn stale() {
    let server = start();
    let file = server.at("file");
    let node = server.tree().find("file");
    let read = || must(fs::read(&file), "a read");
    expect(read(), b"text".to_vec(), "the file");
    // As long as before: another size alone would tell the kernel.
    server.tree().at("file").data = b"else".to_vec();
    expect(read(), b"text".to_vec(), "what the kernel has");
    let all = InvalInode {
        ino: node,
        off: 0,
        len: 0,
    };
    must(server.notify(2, &all.to_bytes()), "a stale file");
    expect(read(), b"else".to_vec(), "what the server has");
    let unknown = InvalInode { ino: 999, ..all };
    expect(
        server.notify(2, &unknown.to_bytes()),
        Err(ENOENT),
        "a file that is not known",
    );

    for how in [0, EXPIRE_ONLY] {
        must(fs::metadata(&file), "stat");
        server.forget_calls();
        let name = InvalEntry {
            parent: ROOT,
            namelen: 4,
            flags: how,
        };
        must(server.notify(3, &about(&name, "file")), "a stale name");
        must(fs::metadata(&file), "stat");
        expect(
            server.count_of(Opcode::Lookup, "file"),
            1,
            "a look at a stale name",
        );
        let short = InvalEntry { namelen: 5, ..name };
        expect(
            server.notify(3, &about(&short, "file")),
            Err(EINVAL),
            "a name cut short",
        );
    }

    let watch = Inotify::open();
    watch.add(&file, IN_DELETE_SELF);
    server.tree().remove("file");
    let gone = Delete {
        parent: ROOT,
        child: node,
        namelen: 4,
        padding: 0,
    };
    must(
        server.notify(6, &about(&gone, "file")),
        "a file that is gone",
    );
    expect(error(fs::metadata(&file)), Some(ENOENT), "stat of it");
    let events: Vec<_> = watch.events().iter().map(|event| event.mask).collect();
    expect(events, vec![IN_DELETE_SELF, IN_IGNORED], "its watch");

    // All names at once.
    server.tree().put("other", S_IFREG | 0o644, b"");
    must(fs::metadata(server.at("other")), "stat");
    server.forget_calls();
    must(server.notify(8, &[]), "an epoch");
    must(fs::metadata(server.at("other")), "stat");
    expect(
        server.count_of(Opcode::Lookup, "other"),
        1,
        "a look at a name of another epoch",
    );
    drop(watch);
    server.end();
}

/// Contents that the server puts into the page cache, and reads from there.
fn stored() {
    let server = start();
    server.tree().at("file").data = vec![b'-'; 4096];
    let node = server.tree().find("file");
    let file = must(File::open(server.at("file")), "open");
    let mut text = [0; 4];
    let head = Store {
        nodeid: node,
        offset: 0,
        size: 4096,
        padding: 0,
    };
    let page = vec![b's'; 4096];
    must(
        server.notify(4, &[&head.to_bytes()[..], &page].concat()),
        "a store",
    );
    must(file.read_exact_at(&mut text, 1), "a read");
    expect(text, *b"ssss", "what was stored");
    expect(server.count(Opcode::Read), 0, "reads of what was stored");
    expect(must(file.metadata(), "stat").len(), 4096, "the size");
    let short = server.notify(4, &[&head.to_bytes()[..], &page[1..]].concat());
    expect(short, Err(EINVAL), "fewer bytes than it says");

    let wanted = Retrieve {
        unique: 77,
        nodeid: node,
        offset: 100,
        size: 50,
        padding: 0,
    };
    must(
        server.notify(5, &wanted.to_bytes()),
        "a question for the pages",
    );
    let got = server.wait_for(Opcode::NotifyReply, 1);
    expect(
        (got.header.unique, got.header.nodeid),
        (77, node),
        "which question",
    );
    let head: RetrieveIn = got.head();
    expect((head.offset, head.size), (100, 50), "which part");
    expect(
        got.body[RetrieveIn::SIZE..].to_vec(),
        vec![b's'; 50],
        "the bytes",
    );
    drop(file);
    server.end();
}

/// A server that lost the requests it had read gets them once more.
fn sent_again() {
    let server = start();
    server.set_hook(Box::new(|call, _| {
        let is_first = call.is(Opcode::Statfs) && call.header.unique & RESEND_BIT == 0;
        is_first.then_some(Answer::None)
    }));
    let client = thread::spawn(|| {
        let (path, mut stats) = (text(HERE), [0u64; 15]);
        call(Sys::statfs, [at(&path), stats.as_mut_ptr() as u64])
    });
    let first = server.wait_for(Opcode::Statfs, 1);
    must(server.notify(7, &[]), "a call for all requests");
    let second = server.wait_for(Opcode::Statfs, 2);
    let want = first.header.unique | RESEND_BIT;
    expect(second.header.unique, want, "the request that came again");
    expect(client.join().ok(), Some(Ok(0)), "statfs");
    server.end();
}

/// `poll` asks the server, which says later when something changed.
fn polled() {
    let server = start();
    let file = must(File::open(server.at("file")), "open");
    let (ready, handle) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
    let (now, last) = (ready.clone(), handle.clone());
    server.set_hook(Box::new(move |call, _| {
        call.is(Opcode::Poll).then(|| {
            let how: PollIn = call.head();
            if how.flags & POLL_SCHEDULE_NOTIFY != 0 {
                last.store(how.kh, Ordering::Relaxed);
            }
            done(&PollOut {
                revents: now.load(Ordering::Relaxed) as u32,
                padding: 0,
            })
        })
    }));
    let fd = file.as_raw_fd();
    expect(
        poll(fd, POLLIN, Duration::from_millis(20)),
        0,
        "a file that is not ready",
    );
    let device = server.device.clone();
    let later = thread::spawn(move || {
        thread::sleep(Duration::from_millis(50));
        ready.store(POLLIN.into(), Ordering::Relaxed);
        let kh = handle.load(Ordering::Relaxed);
        send(&device, 0, 1, &PollWakeup { kh }.to_bytes())
    });
    expect(
        poll(fd, POLLIN, Duration::from_secs(5)),
        POLLIN,
        "a file that got ready",
    );
    must(later.join().map_err(|_| "it panicked"), "the wakeup").ok();
    drop(file);
    server.end();

    let server = start();
    let file = must(File::open(server.at("file")), "open");
    for _ in 0..2 {
        let got = poll(file.as_raw_fd(), POLLIN, Duration::ZERO);
        expect(got, POLLIN, "a server that knows no poll");
    }
    expect(
        server.count(Opcode::Poll),
        1,
        "questions that it does not know",
    );
    drop(file);
    server.end();
}

/// Requests and answers through pipes, on a second descriptor, and in rooms
/// that are too small.
fn device() {
    let server = start();
    server.set_hook(silent());
    let small = call(
        Sys::read,
        [
            server.device.as_raw_fd() as u64,
            [0u8; 4096].as_mut_ptr() as u64,
            4096,
        ],
    );
    expect(
        small,
        Err(EINVAL),
        "a read of less than a server has to offer",
    );
    server.end();

    // A connection whose requests the test takes itself.
    let first = open_device();
    let second = open_device();
    must(fs::create_dir_all(HERE), HERE);
    must(
        cases::served::mount(&first, HERE, &Setup::default()),
        "a mount",
    );
    let mut room = vec![0; 1 << 18];
    let init = take(&first, &mut room).expect("an INIT");
    let answer = done(&InitOut {
        major: MAJOR,
        minor: MINOR,
        // A request with its header has to fit into a pipe.
        max_write: 1 << 15,
        ..InitOut::default()
    });
    must(
        reply(&first, init.header.unique, &answer),
        "an answer to INIT",
    );
    let connect = |from: &File, to: u32| {
        call(
            Sys::ioctl,
            [from.as_raw_fd() as u64, CLONE, &raw const to as u64],
        )
    };
    let null = must(File::open("/dev/null"), "/dev/null");
    expect(
        connect(&second, null.as_raw_fd() as u32),
        Err(EINVAL),
        "a clone of another file",
    );
    must(connect(&second, first.as_raw_fd() as u32), "a clone");
    expect(
        connect(&second, first.as_raw_fd() as u32),
        Err(EINVAL),
        "a second clone",
    );

    let ask = || {
        thread::spawn(|| {
            let (path, mut stats) = (text(HERE), [0u64; 15]);
            let result = call(Sys::statfs, [at(&path), stats.as_mut_ptr() as u64]);
            result.map(|_| stats[2])
        })
    };
    let stats = |blocks: u64| {
        done(&StatfsOut {
            blocks,
            ..StatfsOut::default()
        })
    };
    let client = ask();
    let request = take(&second, &mut room).expect("a request");
    let unique = request.header.unique;
    expect(
        reply(&first, unique, &stats(1)),
        Err(ENOENT),
        "an answer on another descriptor",
    );
    must(
        reply(&second, unique, &stats(2)),
        "an answer where the request was read",
    );
    expect(client.join().ok(), Some(Ok(2)), "statfs");

    let client = ask();
    let (out, into) = sys::pipe_pair();
    let splice = |from: u64, to: u64, len: usize| {
        call(Sys::splice, [from, 0, to, 0, len as u64, 0]).map(|len| len as usize)
    };
    let (device, out, into) = (first.as_raw_fd() as u64, out as u64, into as u64);
    let len = must(splice(device, into, 1 << 17), "splice from the device");
    let mut request = vec![0; len];
    must(
        call(Sys::read, [out, request.as_mut_ptr() as u64, len as u64]),
        "a read of the pipe",
    );
    let header = InHeader::read(&request).expect("a header");
    expect(
        (header.len as usize, header.opcode),
        (len, Opcode::Statfs as u32),
        "the request",
    );
    let body = StatfsOut {
        blocks: 3,
        ..StatfsOut::default()
    };
    let whole = OutHeader::SIZE + StatfsOut::SIZE;
    let head = OutHeader {
        len: whole as u32,
        error: 0,
        unique: header.unique,
    };
    must(
        sys::write_all(into as i32, &head.to_bytes()),
        "a header in the pipe",
    );
    must(
        sys::write_all(into as i32, &body.to_bytes()),
        "a body in the pipe",
    );
    expect(
        splice(out, device, whole),
        Ok(whole),
        "splice to the device",
    );
    expect(client.join().ok(), Some(Ok(3)), "statfs");

    // Without a request the device says so, and the mount going away ends it.
    let state = call(Sys::fcntl, [device, 4, 0o4000]);
    must(state, "O_NONBLOCK");
    let empty = std::io::Read::read(&mut &first, &mut room).map_err(|err| err.kind());
    expect(
        empty,
        Err(ErrorKind::WouldBlock),
        "a read without a request",
    );
    must(cases::namespaces::umount(HERE, 0), "umount");
    expect(
        take(&first, &mut room).is_none(),
        true,
        "a read after umount",
    );
}

fn silent() -> Hook {
    Box::new(|_, _| Some(Answer::None))
}

fn main() {
    inside(0, || {
        stale();
        stored();
        sent_again();
        polled();
        device();
    });
}
