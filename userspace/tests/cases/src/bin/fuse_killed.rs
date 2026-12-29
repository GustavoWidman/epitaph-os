//! Programs that wait for a server that does not answer can be killed, also
//! the server itself where it waits for itself, and `sync` does not wait for
//! any. Linux waits for an answer to what a server has read.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use cases::fail;
use cases::identity::expect;
use cases::memory::{Region, MAP_SHARED, PAGE, PROT_READ};
use cases::namespaces::{inside, mount, must, umount, MNT_DETACH};
use cases::raw::*;
use cases::served::Call as Request;
use cases::served::{connection, honest, send, spawn, Answer, Hook, Server, Setup, Tree, S_IFREG};
use cases::supervise::{end_with_parent, pause, put_down, shared, until};
use cases::sys;
use fuse::proto::{flags, Opcode, OutHeader, ReadIn, Wire, WriteIn};

const HERE: &str = "/tmp/fuse_killed";
const SIGTERM: i32 = 15;
const SIGSTOP: u64 = 19;
/// By when something that waits for no server is over.
const PATIENCE: Duration = Duration::from_secs(2);

fn on_time<T>(what: &str, work: impl FnOnce() -> T) -> T {
    let start = Instant::now();
    let done = work();
    let took = start.elapsed();
    if took > PATIENCE {
        fail(format!("{what} took {took:?}"));
    }
    done
}

fn kill(pid: sys::Pid, signal: u64) {
    must(call(Sys::kill, [pid as u64, signal]), "kill");
}

fn silent(op: Opcode) -> Hook {
    Box::new(move |call, _| call.is(op).then_some(Answer::None))
}

/// Answers a read with the bytes at the address `from`, which the kernel fetches itself.
fn deliver(device: &File, request: &Request, from: u64) {
    let size = request.head::<ReadIn>().size as usize;
    let header = OutHeader {
        len: (OutHeader::SIZE + size) as u32,
        error: 0,
        unique: request.header.unique,
    }
    .to_bytes();
    let parts = [
        [header.as_ptr() as u64, header.len() as u64],
        [from, size as u64],
    ];
    let args = [device.as_raw_fd() as u64, parts.as_ptr() as u64, 2];
    let _ = call(Sys::writev, args);
}

fn with_file(tree: &mut Tree) {
    tree.put("file", S_IFREG | 0o644, &vec![7; 8 * PAGE]);
}

/// Each kind of call that waits ends with a signal that ends the program.
fn callers(signal: i32) {
    type Work = fn(&str);
    let cases: [(Opcode, Work); 9] = [
        (Opcode::Lookup, |path| drop(fs::metadata(path))),
        (Opcode::Open, |path| drop(File::open(path))),
        (Opcode::Read, |path| drop(fs::read(path))),
        (Opcode::Write, |path| {
            let file = OpenOptions::new().write(true).open(path);
            let _ = file.and_then(|file| file.write_at(b"x", 1));
        }),
        (Opcode::Setattr, |path| {
            let file = OpenOptions::new().write(true).open(path);
            let _ = file.and_then(|file| file.set_len(10));
        }),
        (Opcode::Unlink, |path| drop(fs::remove_file(path))),
        (Opcode::Readdir, |_| {
            let _ = fs::read_dir(HERE).map(Iterator::count);
        }),
        (Opcode::Flush, |path| drop(File::open(path))),
        // A page that a mapping needs.
        (Opcode::Read, |path| {
            let Ok(file) = File::open(path) else { return };
            if let Ok(map) = Region::map(1, PROT_READ, MAP_SHARED, file.as_raw_fd()) {
                map.get(0);
            }
        }),
    ];
    for (op, work) in cases {
        let server = Server::start(HERE, Setup::default(), silent(op));
        with_file(&mut server.tree());
        let path = server.at("file");
        let client = sys::spawn(|| {
            work(&path);
            0
        });
        server.wait_for(op, 1);
        kill(client, signal as u64);
        let what = format!("{op:?} after signal {signal}");
        let status = on_time(&what, || sys::wait(client));
        expect(sys::term_signal(status), Some(signal), &what);
        // The answer comes when nobody waits for it, and the file goes on.
        server.set_hook(honest());
        for late in server.calls(op) {
            let _ = server.reply_after_all(&late);
        }
        if op != Opcode::Unlink {
            must(fs::metadata(&path), "stat after a killed call");
        }
        server.end();
    }
}

/// A write whose program was killed goes to the server before what others do
/// to the same bytes later.
fn in_order() {
    let server = Server::start(HERE, Setup::default(), silent(Opcode::Write));
    with_file(&mut server.tree());
    let path = server.at("file");
    let write = |bytes: &'static [u8]| {
        sys::spawn(|| {
            let file = must(OpenOptions::new().write(true).open(&path), "open");
            must(file.write_all_at(bytes, 0), "a write");
            0
        })
    };
    let first = write(b"first");
    let early = server.wait_for(Opcode::Write, 1);
    kill(first, 9);
    on_time("a killed write", || sys::wait(first));
    server.set_hook(honest());
    let second = write(b"later");
    std::thread::sleep(Duration::from_millis(50));
    expect(
        server.count(Opcode::Write),
        1,
        "writes while the first is with the server",
    );
    must(server.reply_after_all(&early), "an answer to the first");
    expect(sys::exit_code(sys::wait(second)), Some(0), "the second");
    expect(
        server.tree().at("file").data[..5].to_vec(),
        b"later".to_vec(),
        "what is there",
    );
    server.end();
}

/// A server that reads the page it is to deliver out of a mapping of the same
/// file waits for itself.
fn itself(page: usize) {
    let ready = shared::<2>();
    let program = sys::spawn(|| {
        end_with_parent();
        let server = Server::start(HERE, Setup::default(), honest());
        with_file(&mut server.tree());
        let file = must(File::open(server.at("file")), "open");
        let map = must(
            Region::map(8, PROT_READ, MAP_SHARED, file.as_raw_fd()),
            "mmap",
        );
        let (device, bytes) = (server.device.clone(), map.page(page) as u64);
        server.set_hook(Box::new(move |request, _| {
            if !request.is(Opcode::Read) {
                return None;
            }
            ready[1].store(1, Ordering::Relaxed);
            deliver(&device, request, bytes);
            Some(Answer::None)
        }));
        ready[0].store(1, Ordering::Relaxed);
        pause()
    });
    until("the server", || ready[0].load(Ordering::Relaxed) == 1);
    let client = sys::spawn(|| {
        let file = must(File::open(format!("{HERE}/file")), "open");
        let got = file.read_at(&mut [0; PAGE], 0);
        i32::from(got.is_ok())
    });
    until("a read", || ready[1].load(Ordering::Relaxed) == 1);
    std::thread::sleep(Duration::from_millis(50));
    on_time("the end of a server that waits for itself", || {
        put_down(program)
    });
    let status = on_time("the end of its client", || sys::wait(client));
    expect(sys::exit_code(status), Some(0), "a read without a server");
    must(umount(HERE, MNT_DETACH), "umount");
}

/// An answer whose bytes are in a file of another server, which stopped: who
/// waits for it can be cut off, and the pages it was for are not taken for
/// good.
fn stuck_answer() {
    let (other, control) = ("/tmp/fuse_killed_other", "/tmp/fuse_killed_control");
    must(fs::create_dir_all(control), control);
    must(mount("none", control, "fusectl", 0), "a mount of fusectl");
    let stopped = spawn(other, Setup::default(), with_file, honest());
    let source = must(File::open(format!("{other}/file")), "open");
    let map = Region::map(8, PROT_READ, MAP_SHARED, source.as_raw_fd());
    let map = must(map, "mmap");
    // The end of the client would close it too, and wait for the server.
    drop(source);
    kill(stopped, SIGSTOP);

    let mut server = Server::start(HERE, Setup::default(), honest());
    with_file(&mut server.tree());
    let file = must(File::open(server.at("file")), "open");
    let ours = connection(control, HERE);
    let (device, bytes) = (server.device.clone(), map.at as u64);
    server.set_hook(Box::new(move |request, _| {
        request.is(Opcode::Read).then(|| {
            deliver(&device, request, bytes);
            Answer::None
        })
    }));
    let client = sys::spawn(|| {
        let got = file.read_at(&mut [0; PAGE], 0);
        i32::from(got.is_ok())
    });
    server.wait_for(Opcode::Read, 1);
    std::thread::sleep(Duration::from_millis(50));
    must(fs::write(format!("{ours}/abort"), "1"), "abort");
    let status = on_time("the end of a read that was cut off", || sys::wait(client));
    expect(sys::exit_code(status), Some(0), "a read that was cut off");
    put_down(stopped);
    server.join();
    drop((file, map));
    must(umount(HERE, 0), "umount");
    must(umount(other, 0), "umount");
    must(umount(control, 0), "umount");
}

/// `sync` leaves what a stopped server has to take, and `fsync` waits for it
/// until it is killed.
fn synced() {
    let setup = Setup {
        flags: Setup::default().flags | flags::WRITEBACK_CACHE,
        ..Setup::default()
    };
    let server = spawn(HERE, setup, with_file, honest());
    let path = format!("{HERE}/file");
    let mut file = must(OpenOptions::new().write(true).open(&path), "open");
    must(file.write_all(&[1; 2 * PAGE]), "a write");
    kill(server, SIGSTOP);
    on_time("sync", || must(call(Sys::sync, []), "sync"));
    let waits = sys::spawn(|| i32::from(file.sync_all().is_err()));
    std::thread::sleep(Duration::from_millis(50));
    let ended = call(Sys::wait4, [waits as u64, 0, sys::WNOHANG as u64, 0]);
    expect(ended, Ok(0), "fsync waits");
    kill(waits, 9);
    on_time("a killed fsync", || sys::wait(waits));
    kill(server, 18);
    must(file.sync_all(), "fsync once the server goes on");
    let mut text = Vec::new();
    must(
        File::open(&path).and_then(|mut file| file.read_to_end(&mut text)),
        "a read",
    );
    expect(text[..PAGE].to_vec(), vec![1; PAGE], "what was written");
    drop(file);
    must(umount(HERE, 0), "umount");
    sys::wait(server);
}

/// A process whose files a silent server has ends without waiting for it.
fn closed() {
    let server = Server::start(HERE, Setup::default(), silent(Opcode::Flush));
    with_file(&mut server.tree());
    let ready = shared::<1>();
    let holder = sys::spawn(|| {
        let _file = must(File::open(server.at("file")), "open");
        ready[0].store(1, Ordering::Relaxed);
        pause()
    });
    until("an open file", || ready[0].load(Ordering::Relaxed) == 1);
    kill(holder, 9);
    on_time("the end of a process with a file", || sys::wait(holder));
    server.wait_for(Opcode::Flush, 1);
    server.wait_for(Opcode::Release, 1);
    must(
        send(
            &server.device,
            server.calls(Opcode::Flush)[0].header.unique,
            0,
            &[],
        ),
        "an answer",
    );
    let write = |call: &Request| call.head::<WriteIn>().size;
    expect(
        server.calls(Opcode::Write).iter().map(write).sum::<u32>(),
        0,
        "writes",
    );
    server.end();
}

fn main() {
    inside(0, || {
        callers(sys::SIGKILL);
        callers(SIGTERM);
        in_order();
        itself(5);
        itself(0);
        stuck_answer();
        synced();
        closed();
    });
}
