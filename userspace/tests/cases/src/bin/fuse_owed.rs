//! A thread whose group is past its limit, with nothing in it that could go,
//! does not ask a server and wait with the memory that it took. Its call fails,
//! and nothing that it wrote is lost or counts as failed. If all that is too
//! much is on its way to the server, the call waits for that and goes well.
//! A page fault that finds no memory happens again until there is some.

use std::fs::{self, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use cases::groups::{adjust, spawn_in, touch, Group};
use cases::memory::{check, Region, ENOMEM, PAGE};
use cases::namespaces::{inside, must};
use cases::raw::{call, Sys};
use cases::served::{honest, Hook, Server, Setup, S_IFREG};
use cases::supervise::{end_with_parent, shared, until};
use cases::sys;
use cases::turns::is_epitaph;
use fuse::proto::{flags, Opcode};

const HERE: &str = "/tmp/fuse_owed";
const O_SYNC: i32 = 0o4010000;
const PROT_READ: i32 = 1;
const MAP_SHARED: i32 = 1;
const BALLAST: u64 = 16 << 20;
const LIMIT: u64 = 8 << 20;
const PAGES: usize = 64;
const MUCH: usize = 1 << 20;
const ROOM: u64 = 128 << 10;
/// How many pages more a group may have in the end, one after the other.
const STEPS: u64 = 16;
const SLOW: Duration = Duration::from_millis(1500);

/// How far the two processes are.
const READY: u64 = 1;
const TIGHT: u64 = 2;
const WRITTEN: u64 = 3;
const LOOSE: u64 = 4;

fn reach(stage: &AtomicU64, value: u64) {
    stage.store(value, Ordering::SeqCst);
}

fn wait_for(stage: &AtomicU64, value: u64) {
    until(&format!("stage {value}"), || {
        stage.load(Ordering::SeqCst) >= value
    });
}

/// Has all of the program in memory, with room on its stack and in its heap.
/// It then takes no page of its own to tell that its group is full, which it
/// has to before the group gets more: a fault would wait for that.
fn stay_in_memory(stage: &AtomicU64) {
    const MCL_CURRENT: u64 = 1;
    std::hint::black_box([1u8; 64 << 10]);
    wait_for(stage, 0);
    must(call(Sys::mlockall, [MCL_CURRENT]), "mlockall");
}

/// Writes until there is no memory, and again once there is.
fn write(stage: &AtomicU64, result: &AtomicU64) -> i32 {
    end_with_parent();
    adjust(-1000);
    touch(BALLAST);
    let mut options = OpenOptions::new();
    options.read(true).write(true).custom_flags(O_SYNC);
    let file = must(options.open(format!("{HERE}/file")), "open");
    let block = vec![2u8; PAGES * PAGE];
    stay_in_memory(stage);
    reach(stage, READY);
    wait_for(stage, TIGHT);

    let written = file.write_at(&block, 0);
    let error = written
        .err()
        .map_or(0, |err| err.raw_os_error().unwrap_or(-1));
    result.store(error as u64, Ordering::SeqCst);
    reach(stage, WRITTEN);
    wait_for(stage, LOOSE);

    must(file.sync_all(), "a sync after there is memory again");
    check("a write", must(file.write_at(&[3], 0), "a write"), 1);
    must(file.sync_all(), "a sync of it");
    0
}

/// A server that takes longer for a write than a thread has to settle.
fn slow() -> Hook {
    Box::new(|call, _| {
        if call.is(Opcode::Write) {
            thread::sleep(SLOW);
        }
        None
    })
}

fn serve() -> Server {
    let setup = Setup {
        flags: Setup::default().flags | flags::WRITEBACK_CACHE,
        // All of it in one request.
        max_write: MUCH as u32,
        ..Setup::default()
    };
    let server = Server::start(HERE, setup, honest());
    server.tree().put("file", S_IFREG | 0o644, b"");
    server
        .tree()
        .put("other", S_IFREG | 0o644, &[7; PAGES * PAGE]);
    server
}

fn limited(name: &str) -> Group {
    let group = Group::new(name, "+memory");
    let _ = group.write("memory.swap.max", 0);
    group
}

fn used(group: &Group) -> u64 {
    let used = group.read("memory.current");
    must(used.trim().parse(), "memory.current")
}

/// Limits the group to a little more than it has.
fn limit(group: &Group) {
    group.set("memory.max", used(group) + ROOM);
}

/// The group gets less while a write waits for the server, and more than that
/// is in memory that stays.
fn is_short() {
    let [stage, result] = shared::<2>();
    let group = limited("fuse_owed");
    let server = serve();
    let writer = spawn_in(&group, || write(stage, result));
    wait_for(stage, READY);

    // Nobody in the group may be ended, so it stays past its limit.
    server.set_hook(slow());
    limit(&group);
    reach(stage, TIGHT);
    server.wait_for(Opcode::Write, 1);
    group.set("memory.max", LIMIT);
    wait_for(stage, WRITTEN);
    // Linux settles nothing before it asks again.
    if is_epitaph() {
        check("the write", result.load(Ordering::SeqCst), ENOMEM as u64);
    }
    server.set_hook(honest());
    thread::sleep(Duration::from_millis(500));
    group.set("memory.max", "max");
    reach(stage, LOOSE);

    check("the writer", sys::exit_code(sys::wait(writer)), Some(0));
    let shown = must(fs::read(server.at("file")), "a read");
    check("the first byte", shown.first(), Some(&3));
    check("the rest", shown[1..].iter().all(|&byte| byte == 2), true);
    let id = server.tree().find("file");
    check("what the server has", &server.tree().node(id).data, &shown);
    // The server hears of every end, and so of no file that stays open.
    server.wait_for(Opcode::Release, 1);
    server.end();
}

/// Writes more than the group has room for, and says how much went.
fn write_much(stage: &AtomicU64, written: &AtomicU64) -> i32 {
    end_with_parent();
    adjust(-1000);
    touch(LIMIT);
    let mut options = OpenOptions::new();
    options.write(true).custom_flags(O_SYNC);
    let file = must(options.open(format!("{HERE}/file")), "open");
    let block = vec![5u8; MUCH];
    reach(stage, READY);
    wait_for(stage, TIGHT);
    let len = must(file.write_at(&block, 0), "a write that has to wait");
    written.store(len as u64, Ordering::SeqCst);
    0
}

/// What the group has too much is on its way to the server.
fn comes_back() {
    let [stage, written] = shared::<2>();
    let group = limited("fuse_owed_slow");
    let server = serve();
    let writer = spawn_in(&group, || write_much(stage, written));
    wait_for(stage, READY);
    server.set_hook(slow());
    limit(&group);
    reach(stage, TIGHT);

    check("the writer", sys::exit_code(sys::wait(writer)), Some(0));
    let written = written.load(Ordering::SeqCst) as usize;
    let id = server.tree().find("file");
    let has = server.tree().node(id).data.clone();
    // Linux writes less than it was given once a group is full.
    check("a write of something", written > 0, true);
    check("what the server has", has, vec![5; written]);
    server.end();
}

/// Reads a page of a file that is mapped and not in memory.
fn read_mapped(stage: &AtomicU64) -> i32 {
    end_with_parent();
    adjust(-1000);
    touch(LIMIT);
    let file = must(fs::File::open(format!("{HERE}/other")), "open");
    let map = Region::map(PAGES, PROT_READ, MAP_SHARED, file.as_raw_fd());
    let map = map.unwrap_or_else(|err| cases::fail(format!("mmap: {err}")));
    reach(stage, READY);
    wait_for(stage, TIGHT);
    check("a page of a file", map.get(0), 7);
    0
}

/// The group is full, and then has room for one page after the other, so at
/// some time there is enough to begin a fault, and too little for the pages
/// that are read with the one it is for. That is no `SIGBUS`.
fn faults_again() {
    let [stage] = shared::<1>();
    let group = limited("fuse_owed_fault");
    let server = serve();
    let reader = spawn_in(&group, || read_mapped(stage));
    wait_for(stage, READY);
    let used = used(&group);
    group.set("memory.max", used);
    reach(stage, TIGHT);
    for pages in 0..STEPS {
        group.set("memory.max", used + pages * PAGE as u64);
        thread::sleep(Duration::from_millis(30));
    }
    group.set("memory.max", "max");
    check("the reader", sys::exit_code(sys::wait(reader)), Some(0));
    server.end();
}

fn main() {
    inside(0, || {
        is_short();
        comes_back();
        faults_again();
    });
}
