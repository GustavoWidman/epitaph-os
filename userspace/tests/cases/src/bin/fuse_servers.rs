//! Servers that answer wrongly, twice, late or not at all, die or are cut
//! off: what they are told, and what the programs that wait for them get.

use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::FileExt;
use std::thread;
use std::time::Duration;

use cases::identity::expect;
use cases::namespaces::{inside, mount, must, umount};
use cases::raw::*;
use cases::served::{
    connection, done, honest, send_bytes, spawn, Answer, Call, Hook, Server, Setup, S_IFDIR,
    S_IFREG,
};
use cases::supervise::{put_down, shared, until};
use cases::sys;
use fuse::proto::*;
use std::sync::atomic::Ordering;

const HERE: &str = "/tmp/fuse_servers";
const ECONNABORTED: i32 = 103;
const ENOTCONN: i32 = 107;

fn error<T>(result: std::io::Result<T>) -> Option<i32> {
    result.err().and_then(|err| err.raw_os_error())
}

fn start(hook: Hook) -> Server {
    let server = Server::start(HERE, Setup::default(), hook);
    server.tree().put("file", S_IFREG | 0o644, b"text");
    server.tree().put("dir", S_IFDIR | 0o755, b"");
    server
}

/// A hook that answers requests of one kind.
fn on(op: Opcode, mut answer: impl FnMut(&Call) -> Answer + Send + 'static) -> Hook {
    Box::new(move |call, _| call.is(op).then(|| answer(call)))
}

fn message(len: usize, error: i32, unique: u64, body: &[u8]) -> Vec<u8> {
    let header = OutHeader {
        len: len as u32,
        error,
        unique,
    };
    [&header.to_bytes(), body].concat()
}

/// Messages that are no answers leave the request as it is, and the one that
/// is ends it.
fn refused() {
    let server = start(on(Opcode::Statfs, |_| Answer::None));
    let path = text(HERE);
    let client = thread::spawn(move || {
        let mut stats = [0u64; 15];
        let result = call(Sys::statfs, [at(&path), stats.as_mut_ptr() as u64]);
        result.map(|_| stats[2])
    });
    let request = server.wait_for(Opcode::Statfs, 1);
    let unique = request.header.unique;
    let send = |bytes: &[u8]| send_bytes(&server.device, bytes);
    let good = StatfsOut {
        blocks: 77,
        ..StatfsOut::default()
    }
    .to_bytes();
    let whole = OutHeader::SIZE + good.len();
    expect(
        send(&message(16, 0, unique, &[])[..15]),
        Err(EINVAL),
        "half a header",
    );
    expect(
        send(&message(whole + 1, 0, unique, &good)),
        Err(EINVAL),
        "a length that is too long",
    );
    expect(
        send(&message(whole - 1, 0, unique, &good)),
        Err(EINVAL),
        "one that is too short",
    );
    expect(
        send(&message(16, 5, unique, &[])),
        Err(EINVAL),
        "an error above zero",
    );
    expect(
        send(&message(16, -512, unique, &[])),
        Err(EINVAL),
        "one that no call has",
    );
    expect(
        send(&message(16, 0, unique + 1000, &[])),
        Err(ENOENT),
        "another request",
    );
    expect(
        send(&message(16, 999, 0, &[])),
        Err(EINVAL),
        "a notification that is none",
    );
    expect(
        send(&message(whole, 0, unique, &good)),
        Ok(whole),
        "an answer",
    );
    expect(
        send(&message(whole, 0, unique, &good)),
        Err(ENOENT),
        "a second answer",
    );
    expect(client.join().ok(), Some(Ok(77)), "statfs");
    server.end();
}

/// Answers that are too long, too short or make no sense fail the call, and
/// the mount goes on.
fn nonsense() {
    let server = start(honest());
    let file = server.at("file");
    let stat = || error(fs::metadata(&file));
    let attr = {
        let tree = server.tree();
        tree.attributes(tree.find("file"))
    };
    let entry = move |attr: Attr| EntryOut {
        nodeid: 100,
        generation: 1,
        attr,
        ..EntryOut::default()
    };
    let lookup = |answer: Answer| {
        server.set_hook(on(Opcode::Lookup, move |_| answer.clone()));
        let got = stat();
        server.set_hook(honest());
        got
    };
    let good = entry(attr.attr).to_bytes();
    expect(
        lookup(Answer::Ok(good[..100].to_vec())),
        Some(EIO),
        "half an entry",
    );
    expect(
        lookup(Answer::Ok([&good[..], &[0]].concat())),
        Some(EIO),
        "more than one",
    );
    let typeless = Attr {
        mode: 0o644,
        ..attr.attr
    };
    expect(
        lookup(done(&entry(typeless))),
        Some(EIO),
        "a file of no type",
    );
    let huge = Attr {
        size: u64::MAX,
        ..attr.attr
    };
    expect(lookup(done(&entry(huge))), Some(EIO), "a size below zero");
    let root = EntryOut {
        nodeid: ROOT,
        generation: 0,
        ..entry(server.tree().attributes(ROOT).attr)
    };
    expect(lookup(done(&root)), Some(EIO), "the root again");
    expect(stat(), None, "the file after all that");

    // A directory that is in itself.
    let dir = server.tree().find("dir");
    let again = server.tree().entry(dir);
    must(fs::metadata(server.at("dir")), "stat");
    server.set_hook(Box::new(move |call, _| {
        (call.is(Opcode::Lookup) && call.header.nodeid == dir).then(|| done(&again))
    }));
    expect(
        error(fs::metadata(server.at("dir/dir"))),
        Some(ELOOP),
        "a loop",
    );
    server.set_hook(honest());

    for name in ["", "a/b"] {
        server.set_hook(on(Opcode::Readdir, move |_| {
            let mut out = Dirent {
                ino: 5,
                off: 1,
                namelen: name.len() as u32,
                kind: 8,
            }
            .to_bytes();
            out.extend(name.as_bytes());
            out.resize(out.len().next_multiple_of(8), 0);
            Answer::Ok(out)
        }));
        let entries = must(fs::read_dir(HERE), "opendir");
        let first = entries.map(error).next();
        expect(first, Some(Some(EIO)), &format!("an entry named {name:?}"));
    }
    server.set_hook(on(Opcode::Read, |call| {
        Answer::Ok(vec![1; call.head::<ReadIn>().size as usize + 1])
    }));
    expect(error(fs::read(&file)), Some(EIO), "more than was asked for");
    server.set_hook(on(Opcode::Write, |call| {
        done(&WriteOut {
            size: call.head::<WriteIn>().size + 1,
            padding: 0,
        })
    }));
    expect(
        error(fs::write(&file, "new")),
        Some(EIO),
        "more than was written",
    );
    server.set_hook(honest());

    // A file that turns into a directory while it is open is no longer used.
    let open = must(File::open(&file), "open");
    let turned = AttrOut {
        attr: Attr {
            mode: S_IFDIR | 0o755,
            ..attr.attr
        },
        ..attr
    };
    server.set_hook(on(Opcode::Getattr, move |_| done(&turned)));
    expect(error(open.metadata()), Some(EIO), "another type");
    server.set_hook(honest());
    expect(error(open.metadata()), Some(EIO), "a file that turned bad");
    drop(open);
    expect(stat(), None, "the file by its name");
    server.end();
}

/// A signal reaches the server, which then says how the call ends.
fn interrupted() {
    let server = start(on(Opcode::Statfs, |_| Answer::None));
    let ready = shared::<1>();
    extern "C" fn nothing(_: i32) {}
    let client = sys::spawn(|| {
        sys::set_handler(sys::SIGUSR1, nothing as *const () as usize, 0);
        ready[0].store(1, Ordering::Relaxed);
        let (path, mut stats) = (text(HERE), [0u64; 15]);
        let result = call(Sys::statfs, [at(&path), stats.as_mut_ptr() as u64]);
        i32::from(result != Err(EINTR))
    });
    let request = server.wait_for(Opcode::Statfs, 1);
    let kill = |signal| must(call(Sys::kill, [client as u64, signal as u64]), "kill");
    kill(sys::SIGUSR1);
    let interrupt = server.wait_for(Opcode::Interrupt, 1);
    let unique = interrupt.head::<InterruptIn>().unique;
    expect(unique, request.header.unique, "the request to interrupt");
    thread::sleep(Duration::from_millis(50));
    let ended = call(Sys::wait4, [client as u64, 0, sys::WNOHANG as u64, 0]);
    expect(ended, Ok(0), "a call ends when the server says so");
    must(server.reply(&request, &Answer::Fail(EINTR)), "an answer");
    expect(
        sys::exit_code(sys::wait(client)),
        Some(0),
        "the call was interrupted",
    );
    server.end();
}

/// Whether a read through the page cache failed as it does without a server.
/// Some versions of Linux have one error for all that goes wrong there.
fn is_cut_off(error: Option<i32>) -> bool {
    matches!(error, Some(ECONNABORTED | ENOTCONN | EIO))
}

/// Whoever waits for a server that dies, or will, is told.
fn dead() {
    let asked = shared::<2>();
    let setup = Setup::default();
    let hook: Hook = Box::new(move |call, _| {
        let is_it = call.is(Opcode::Read);
        is_it.then(|| {
            asked[0].fetch_add(1, Ordering::Relaxed);
            Answer::None
        })
    });
    let fill = |tree: &mut cases::served::Tree| {
        for name in ["a", "b", "c"] {
            tree.put(name, S_IFREG | 0o644, b"text");
        }
    };
    let server = spawn(HERE, setup, fill, hook);
    // Before anybody reads the file: Linux drops its pages as it is opened, and
    // waits for those that are being read.
    let open = must(File::open(format!("{HERE}/a")), "open");
    let clients = ["a", "b", "c"].map(|name| {
        sys::spawn(move || i32::from(!is_cut_off(error(fs::read(format!("{HERE}/{name}"))))))
    });
    until("three reads", || asked[0].load(Ordering::Relaxed) == 3);
    put_down(server);
    for client in clients {
        expect(
            sys::exit_code(sys::wait(client)),
            Some(0),
            "a read without a server",
        );
    }
    expect(
        error(fs::metadata(HERE)),
        Some(ENOTCONN),
        "stat without a server",
    );
    let got = error(open.read_at(&mut [0], 0));
    expect(is_cut_off(got), true, "a read without a server");
    drop(open);
    must(umount(HERE, 0), "umount");
}

/// `/sys/fs/fuse/connections` lists the connection, and cuts it off.
fn cut_off() {
    let control = "/tmp/fuse_control";
    must(fs::create_dir_all(control), control);
    must(mount("none", control, "fusectl", 0), "a mount of fusectl");
    let server = start(on(Opcode::Read, |_| Answer::None));
    let here = connection(control, HERE);
    let at = |name: &str| format!("{here}/{name}");
    let read = |name: &str| must(fs::read_to_string(at(name)), name);
    expect(read("waiting"), "0\n".into(), "requests without an answer");
    expect(
        read("max_background"),
        "12\n".into(),
        "requests in the background",
    );
    expect(read("congestion_threshold"), "9\n".into(), "the threshold");
    must(fs::write(at("max_background"), "20"), "max_background");
    expect(read("max_background"), "20\n".into(), "what was set");
    expect(
        error(fs::write(at("max_background"), "x")),
        Some(EINVAL),
        "no number",
    );

    let path = server.at("file");
    let client = thread::spawn(move || error(fs::read(path)));
    server.wait_for(Opcode::Read, 1);
    expect(read("waiting"), "1\n".into(), "requests without an answer");
    let mut abort = must(OpenOptions::new().write(true).open(at("abort")), "abort");
    must(
        std::io::Write::write_all(&mut abort, b"1"),
        "a write to abort",
    );
    drop(abort);
    let got = client.join().ok().flatten();
    expect(is_cut_off(got), true, "the read that was under way");
    expect(
        error(fs::metadata(server.at("file"))),
        Some(ENOTCONN),
        "stat after it",
    );
    server.end();
    expect(
        fs::metadata(&here).is_err(),
        true,
        "the connection is no longer listed",
    );
    must(umount(control, 0), "umount of fusectl");
}

fn main() {
    inside(0, || {
        refused();
        nonsense();
        interrupted();
        dead();
        cut_off();
    });
}
