//! What a program that was killed asked of a server comes before what others
//! write to the same bytes later, however late the server does it. On Linux
//! the program waits for the server first, and the others for the program.
//! A page that waits for such a change holds up nobody for longer than that.

use std::fs::{self, File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::sync::{Arc, Mutex};
use std::thread::sleep;
use std::time::Duration;

use cases::fail;
use cases::memory::{Region, MAP_SHARED, PAGE, PROT_RW};
use cases::namespaces::{inside, must};
use cases::raw::*;
use cases::served::{honest, Answer, Hook, Server, Setup, S_IFREG};
use cases::supervise::until;
use cases::sys;
use cases::turns::is_epitaph;
use fuse::proto::{flags, Opcode, WriteIn};

const HERE: &str = "/tmp/fuse_order";
const O_DIRECT: i32 = if cfg!(target_arch = "x86_64") {
    0o40000
} else {
    0o200000
};
const O_APPEND: i32 = 0o2000;
/// `FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE`
const PUNCH: u64 = 3;
/// How long the server holds the first answer back while the other writes.
const LATE: Duration = Duration::from_millis(100);

type Work = fn(&str);

/// What a program does that is killed, and who writes after it.
#[derive(Clone, Copy)]
struct Case {
    name: &'static str,
    work: Work,
    /// The last of what `work` asks the server for.
    op: Opcode,
    /// The flags that the other has the file open with.
    how: i32,
    /// Where its page is to be in the end.
    at: usize,
}

fn open_as(path: &str, how: i32) -> File {
    let mut options = OpenOptions::new();
    let options = options.read(true).write(true).custom_flags(how);
    must(options.open(path), "open")
}

fn open(path: &str) -> File {
    open_as(path, 0)
}

/// Whether `child` ends within a tenth of a second, which it may not on Linux.
fn ends_soon(child: sys::Pid) -> bool {
    for _ in 0..33 {
        let args = [child as u64, 0, sys::WNOHANG as u64, 0];
        if must(call(Sys::wait4, args), "wait4") != 0 {
            return true;
        }
        sleep(Duration::from_millis(3));
    }
    false
}

/// A hook that leaves every `op` without an answer.
fn hold(op: Opcode) -> Hook {
    Box::new(move |call, _| call.is(op).then_some(Answer::None))
}

/// The byte at `offset` of what is mapped.
fn at(map: &Region, offset: usize) -> u8 {
    assert!(offset < map.pages * PAGE);
    // SAFETY: it is mapped, as `map` is there.
    unsafe { map.at.add(offset).read_volatile() }
}

fn allocate(file: &File, mode: u64, offset: usize, len: usize) {
    let args = [file.as_raw_fd() as u64, mode, offset as u64, len as u64];
    let _ = call(Sys::fallocate, args);
}

/// Whether a write of a page after the `work` of `case` was killed is what
/// stays, with a server that does the last of what that asked for only then. Who
/// writes has the file open from before, as an open may wait for the server.
fn stays(case: Case, writeback: bool) -> Result<(), String> {
    let Case { op, work, how, .. } = case;
    let mut setup = Setup {
        may_be_cut_off: true,
        ..Setup::default()
    };
    if writeback {
        setup.flags |= flags::WRITEBACK_CACHE;
    }
    let server = Server::start(HERE, setup, honest());
    (server.tree()).put("file", S_IFREG | 0o644, &vec![7; 2 * PAGE]);
    let path = server.at("file");
    let file = open_as(&path, how);
    server.forget_calls();
    server.set_hook(hold(op));
    let first = sys::spawn(|| {
        work(&path);
        0
    });
    let held = server.wait_for(op, 1);
    // The hook has seen it, as the next one waits for its end.
    server.set_hook(honest());
    must(call(Sys::kill, [first as u64, 9]), "kill");
    let is_gone = ends_soon(first);

    let before = server.count(Opcode::Write);
    let second = sys::spawn(|| {
        must(file.write_all_at(&[b'L'; PAGE], 0), "the later write");
        must(file.sync_all(), "fsync");
        0
    });
    sleep(LATE);
    let early = server.count(Opcode::Write) - before;
    must(server.reply_after_all(&held), "the late answer");
    if !is_gone {
        sys::wait(first);
    }
    let status = sys::wait(second);
    drop(file);
    let seen = must(fs::read(&path), "read");
    let data = server.tree().at("file").data.clone();
    let page = data.get(case.at..case.at + PAGE);
    let (kept, is_same) = (page == Some(&[b'L'; PAGE]), seen == data);
    server.end();
    let mode = if writeback { "writeback" } else { "through" };
    // After an open with O_TRUNC Linux lets go of the file and then empties the
    // pages once more, without the server: a write in between is lost.
    let may_be_lost = op == Opcode::Open && !is_epitaph();
    match (early, kept, is_same, sys::exit_code(status)) {
        (0, true, true, Some(0)) => Ok(()),
        (0, _, _, Some(0)) if may_be_lost => Ok(()),
        _ => Err(format!(
            "{}, {mode}: {early} early, stays {kept}, {} bytes there and {} here, status {status}",
            case.name,
            data.len(),
            seen.len()
        )),
    }
}

/// A direct read of the first bytes of a page that changed through a mapping,
/// while the server has yet to change later bytes of the page. The page goes to
/// the server before the read, and may have to wait for that change: both have
/// to go on once the server did it. The page changes while a hole is on its way,
/// or while it is written back for the direct write that then is. Neither the
/// change of the page nor the hole is lost, though who asked for that `is_killed`
/// before the server did it.
fn read_goes_on(op: Opcode, is_killed: bool) {
    let setup = Setup {
        may_be_cut_off: true,
        ..Setup::default()
    };
    let server = Server::start(HERE, setup, honest());
    (server.tree()).put("file", S_IFREG | 0o644, &vec![7; 2 * PAGE]);
    let path = server.at("file");
    let (file, direct) = (open(&path), open_as(&path, O_DIRECT));
    let map = Region::map(2, PROT_RW, MAP_SHARED, file.as_raw_fd());
    let map = must(map, "mmap");
    map.set(0, b'1');
    if op == Opcode::Fallocate {
        must(file.sync_all(), "fsync");
    }
    let left = Arc::new(Mutex::new(Vec::new()));
    let leave = left.clone();
    let hold: Hook = Box::new(move |call, _| {
        let is_it = call.is(op);
        is_it.then(|| {
            leave.lock().unwrap().push(call.clone());
            Answer::None
        })
    });
    server.set_hook(hold);
    let changer = sys::spawn(|| {
        match op {
            Opcode::Fallocate => allocate(&file, PUNCH, 2000, 1000),
            _ => must(direct.write_all_at(&[b'D'; 1000], 2000), "a direct write"),
        }
        0
    });
    let next = || {
        until("a change", || !left.lock().unwrap().is_empty());
        left.lock().unwrap().remove(0)
    };
    let mut held = next();
    let store = || {
        map.set(0, b'M');
        0
    };
    let mut children = Vec::new();
    // Never this process: a page that is not in memory waits for the hole, and
    // so for the server, which is here.
    if op == Opcode::Fallocate {
        let storer = sys::spawn(store);
        if !ends_soon(storer) {
            children.push(storer);
        }
    }
    // The page goes to the server before the direct write, and changes again
    // each time that it is on its way.
    while op == Opcode::Write && held.head::<WriteIn>().size != 1000 {
        let storer = sys::spawn(store);
        // On Linux it waits for the end of the write back.
        if !ends_soon(storer) {
            children.push(storer);
        }
        must(server.reply_after_all(&held), "the page's answer");
        held = next();
    }
    server.set_hook(honest());
    // Linux may have written the page back beside the direct write.
    for call in left.lock().unwrap().drain(..) {
        must(server.reply_after_all(&call), "the page's answer");
    }
    if is_killed {
        must(call(Sys::kill, [changer as u64, 9]), "kill");
    }
    let is_gone = is_killed && ends_soon(changer);
    // Whoever still waits may store after the read.
    let is_stored = children.is_empty();
    let reader = sys::spawn(|| {
        let mut bytes = [0; 100];
        must(direct.read_exact_at(&mut bytes, 0), "a direct read");
        i32::from(is_stored && bytes[0] != b'M')
    });
    sleep(LATE);
    must(server.reply_after_all(&held), "the late answer");
    children.push(reader);
    match is_killed {
        true if is_gone => {}
        true => _ = sys::wait(changer),
        false => children.push(changer),
    }
    for child in children {
        let status = sys::wait(child);
        if sys::exit_code(status) != Some(0) {
            fail(format!("beside {op:?} a child ended with {status}"));
        }
    }
    must(file.sync_all(), "fsync");
    let seen = [map.get(0), at(&map, 2000)];
    drop(map);
    drop((file, direct));
    let data = server.tree().at("file").data.clone();
    server.end();
    let old = data[2000..3000].iter().filter(|&&byte| byte == 7).count();
    let zeros = data[2000..3000].iter().filter(|&&byte| byte == 0).count();
    let is_right = match op {
        Opcode::Fallocate => zeros == 1000 && seen == [b'M', 0],
        // Who wins there is open, on Linux as well.
        _ => zeros == 0,
    };
    if data[0] != b'M' || !is_right {
        fail(format!(
            "beside {op:?}, killed {is_killed}: the server has {} first, and {old} old bytes and {zeros} zeros of 1000, the pages have {seen:?}",
            data[0]
        ));
    }
}

fn write(path: &str) {
    let _ = open(path).write_at(&[b'F'; PAGE], 0);
}

fn write_direct(path: &str) {
    let _ = open_as(path, O_DIRECT).write_at(&[b'F'; PAGE], 0);
}

fn cut(path: &str) {
    let _ = open(path).set_len(0);
}

fn punch(path: &str) {
    allocate(&open(path), PUNCH, 0, PAGE);
}

fn lengthen(path: &str) {
    allocate(&open(path), 0, 2 * PAGE, PAGE);
}

fn empty(path: &str) {
    let _ = OpenOptions::new().write(true).truncate(true).open(path);
}

fn main() {
    let case = |name, op, work, how, at| Case {
        name,
        work,
        op,
        how,
        at,
    };
    let (append, direct) = (O_APPEND, O_APPEND | O_DIRECT);
    let cases = [
        case("write", Opcode::Write, write, 0, 0),
        case("direct write", Opcode::Write, write_direct, 0, 0),
        case("truncation", Opcode::Setattr, cut, 0, 0),
        case("cut, append", Opcode::Setattr, cut, append, 0),
        case("cut, direct append", Opcode::Setattr, cut, direct, 0),
        case("hole", Opcode::Fallocate, punch, 0, 0),
        case(
            "longer, append",
            Opcode::Fallocate,
            lengthen,
            append,
            3 * PAGE,
        ),
        case("open that empties", Opcode::Open, empty, 0, 0),
    ];
    let mut lost = Vec::new();
    inside(0, || {
        for writeback in [false, true] {
            for case in cases {
                // Nothing asks for the write there before a write back, and
                // only there does Linux let nobody write while it opens.
                let is_theirs = match case.name {
                    "write" => !writeback,
                    "open that empties" => writeback,
                    _ => true,
                };
                if !is_theirs {
                    continue;
                }
                lost.extend(stays(case, writeback).err());
            }
        }
        if !lost.is_empty() {
            fail(lost.join("; "));
        }
        // Several times, as the page and the hole race each other.
        for _ in 0..5 {
            read_goes_on(Opcode::Fallocate, false);
        }
        read_goes_on(Opcode::Fallocate, true);
        read_goes_on(Opcode::Write, false);
    });
}
