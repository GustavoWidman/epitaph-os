//! Tables in `/proc` that are longer than what a read takes at once: each
//! entry is there once, and one that goes while a program reads makes it miss
//! no other.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Read;
use std::net::UdpSocket;
use std::os::fd::AsRawFd;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};

use cases::identity::{expect, must};
use cases::namespaces::{inside, mount, umount, CLONE_NEWIPC, CLONE_NEWNET};
use cases::raw::{call, Sys};

const DIR: &str = "/tmp/long_tables";
/// How many objects there are of a kind, which take more than 32 KiB.
const COUNT: usize = 400;
/// Which of them goes once the first is read.
const GONE: usize = 1;
const IPC_RMID: u64 = 0;
const F_SETLK: u64 = 6;
const F_WRLCK: i16 = 1;

/// The table `path`, in reads of a few lines, with `after_first` done after
/// the first.
fn read(path: &str, after_first: impl FnOnce()) -> String {
    let mut file = must(File::open(path), path);
    let mut piece = [0; 1000];
    let len = must(file.read(&mut piece), path);
    after_first();
    let mut text = piece[..len].to_vec();
    loop {
        match must(file.read(&mut piece), path) {
            0 => break,
            len => text.extend_from_slice(&piece[..len]),
        }
    }
    must(String::from_utf8(text), path)
}

/// Fails unless `path` lists each of `wanted` once. `key` finds what an entry
/// is about, if it is one of the test's. The one that is `GONE` may be there
/// or not.
fn check<T: Ord + Copy + std::fmt::Debug>(
    path: &str,
    text: &str,
    wanted: &[T],
    key: impl Fn(&str) -> Option<T>,
) {
    let found: Vec<T> = text.lines().filter_map(key).collect();
    let each: BTreeSet<T> = found.iter().copied().collect();
    expect(each.len(), found.len(), &format!("entries of {path}"));
    let missing = wanted.iter().enumerate();
    let missing = missing.filter(|(at, it)| *at != GONE && !each.contains(it));
    let missing: Vec<_> = missing.map(|(_, it)| it).collect();
    expect(missing, Vec::new(), &format!("what {path} misses"));
}

fn field<T: std::str::FromStr>(line: &str, at: usize) -> Option<T> {
    line.split_whitespace().nth(at)?.parse().ok()
}

fn queues() {
    let path = "/proc/sysvipc/msg";
    let text = must(fs::read_to_string(path), path);
    expect(text.lines().count(), 1, "lines without a queue");
    let new = |_| must(call(Sys::msgget, [0, 0o600]), "msgget");
    let ids: Vec<u64> = (0..COUNT).map(new).collect();
    let text = read(path, || {
        must(call(Sys::msgctl, [ids[GONE], IPC_RMID, 0]), "IPC_RMID");
    });
    check(path, &text, &ids, |line| field(line, 1));
}

fn mounts() {
    must(fs::create_dir_all(DIR), "mkdir");
    must(mount("tmpfs", DIR, "tmpfs", 0), "tmpfs");
    let name = |number: usize| format!("{DIR}/{number:0100}");
    for number in 0..COUNT {
        must(fs::create_dir(name(number)), "mkdir");
        must(mount("tmpfs", &name(number), "tmpfs", 0), "tmpfs");
    }
    let wanted: Vec<usize> = (0..COUNT).collect();
    let number = |at: String| at.strip_prefix(DIR)?.strip_prefix('/')?.parse().ok();
    for (path, at) in [
        ("/proc/self/mountinfo", 4),
        ("/proc/self/mounts", 1),
        ("/proc/self/mountstats", 4),
    ] {
        let text = read(path, || {
            must(umount(&name(GONE), 0), "umount");
        });
        must(mount("tmpfs", &name(GONE), "tmpfs", 0), "tmpfs");
        check(path, &text, &wanted, |line| number(field(line, at)?));
    }
}

fn sockets() {
    let bind = |_| must(UdpSocket::bind("0.0.0.0:0"), "bind");
    let mut udp: Vec<_> = (0..COUNT).map(bind).collect();
    let port = |socket: &UdpSocket| must(socket.local_addr(), "local address").port();
    let ports: Vec<u16> = udp.iter().map(port).collect();
    let path = "/proc/self/net/udp";
    let text = must(fs::read_to_string(path), path);
    let key = |line: &str| {
        let local: String = field(line, 1)?;
        u16::from_str_radix(local.split_once(':')?.1, 16).ok()
    };
    check(path, &text, &ports, key);
    udp.clear();

    let bind = |number: usize| {
        let name = format!("{number:0100}");
        let address = must(SocketAddr::from_abstract_name(name), "an address");
        must(UnixDatagram::bind_addr(&address), "bind")
    };
    let _unix: Vec<_> = (0..COUNT).map(bind).collect();
    let path = "/proc/self/net/unix";
    let text = must(fs::read_to_string(path), path);
    let wanted: Vec<usize> = (0..COUNT).collect();
    check(path, &text, &wanted, |line| {
        field::<String>(line, 7)?.strip_prefix('@')?.parse().ok()
    });
}

#[repr(C)]
struct Flock {
    kind: i16,
    whence: i16,
    start: i64,
    len: i64,
    pid: i32,
}

/// Every other byte of a file, each with a lock of its own.
fn locks() {
    let file = must(File::create("/tmp/long_tables.locked"), "a file");
    let starts: Vec<i64> = (0..1000).map(|number| 2 * number).collect();
    for &start in &starts {
        let lock = Flock {
            kind: F_WRLCK,
            whence: 0,
            start,
            len: 1,
            pid: 0,
        };
        let args = [file.as_raw_fd() as u64, F_SETLK, &raw const lock as u64];
        must(call(Sys::fcntl, args), "F_SETLK");
    }
    let path = "/proc/locks";
    let text = must(fs::read_to_string(path), path);
    let me = std::process::id();
    check(path, &text, &starts, |line| {
        (field(line, 4) == Some(me)).then(|| field(line, 6))?
    });
    let number = |line: &str| line.split_once(':')?.0.parse::<u64>().ok();
    let numbers: Vec<u64> = text.lines().filter_map(number).collect();
    expect(numbers.is_sorted(), true, "the order of the locks");
    must(fs::remove_file("/tmp/long_tables.locked"), "remove");
}

fn main() {
    inside(CLONE_NEWIPC, queues);
    inside(0, mounts);
    inside(CLONE_NEWNET, sockets);
    locks();
    must(fs::remove_dir(DIR), "rmdir");
}
