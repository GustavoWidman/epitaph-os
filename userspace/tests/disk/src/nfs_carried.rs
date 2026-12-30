//! Has programs go on with files of an NFS server that only a program can
//! reach, as with a VPN. The server is Linux on a machine beside. A child has a
//! TUN device and is the way to it: what goes to [`CARRIED`] comes back from the
//! device for the server, and its answers come back from the server. If that
//! child rested with all others, a read or a write that is under way would never
//! end, and no kernel would start. Five start while a program reads without an
//! end, and five while one writes. Another program has a queue of a device as
//! well and writes to the server by the card all the while: it rests with those
//! that wait for the server. While the server says nothing, none starts.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use cases::fail;
use cases::identity::{expect, must};
use cases::networks::Machine;
use cases::nfs_beside::{
    numbers, serve, serves, try_mount_of, Beside, AT, CLIENT, SERVER, SLOW_PORT,
};
use cases::nfs_use::{same, soon};
use cases::raw::EIO;
use cases::tunnel::{Tunnel, IFF_NO_PI, IFF_TUN};
use disk::next::{self, say, Next};
use disk::stay::{self, make, mount, Child, NODEV, NOEXEC, NOSUID};

/// Under how many kernels somebody reads, and then somebody writes.
const EACH: u32 = 5;
/// How many milliseconds the server takes for an answer, so that one is on its
/// way at any time.
const SLOW: &str = "slow 20 20";
/// The device, with the address of this machine there, the one by which the
/// server is reached, and the one that the server hears of.
const DEVICE: &str = "carrier";
const OWN: &str = "10.8.0.1";
const CARRIED: &str = "10.8.0.2";
const OUTSIDE: &str = "10.8.0.3";
const NET: &str = "10.8.0.0/24";
/// Where the files are by the card.
const DIRECT: &str = "/tmp/direct";
const LINES: usize = 100_000;
const PIECE: usize = 64 << 10;
const O_DIRECT: i32 = if cfg!(target_arch = "x86_64") {
    0o40000
} else {
    0o200000
};

fn main() -> ! {
    let bare = NOSUID | NODEV | NOEXEC;
    mount("proc", "/proc", "proc", bare, "");
    mount("tmpfs", "/tmp", "tmpfs", NOSUID | NODEV, "");
    mount("devtmpfs", "/dev", "devtmpfs", NOSUID, "");
    if serves() {
        serve();
        fail("the server is over");
    }
    let next = Next::on_disk();
    stay::begin();
    let mut beside = Beside::find();
    knows_the_way(&mut beside);
    beside.order(&format!("numbers {LINES} read"));
    beside.order(SLOW);
    let carrier = Child::new("that carries packets", carries);
    let own = Machine::of(1);
    own.address(DEVICE, &format!("{OWN}/24"));
    own.raise(DEVICE);
    own.set("ipv4/ip_forward", 1);
    for (server, at) in [(CARRIED, AT), (SERVER, DIRECT)] {
        make(at);
        let options = format!("vers=4.2,port={SLOW_PORT}");
        must(try_mount_of((server, "/"), at, &options, 0), at);
    }
    let machine = Child::new("with a device and files there", is_machine);
    let mut number = 0;
    let mut start = |busy: &[&Child]| {
        number += 1;
        next.load(number);
        busy.iter().for_each(|child| child.look());
        expect(next::reboot(), Ok(0), "starting the next kernel");
        next::look_at_count(number);
        busy.iter().for_each(|child| child.look());
        say(&format!("the server is reached under kernel {number}"));
    };
    let reader = Child::new("that reads", reads);
    (0..EACH).for_each(|_| start(&[&carrier, &machine, &reader]));
    reader.end();
    let writer = Child::new("that writes", || writes(&format!("{AT}/written")));
    (0..EACH).for_each(|_| start(&[&carrier, &machine, &writer]));
    next.load(2 * EACH + 1);
    silent(&mut beside);
    writer.look();
    writer.end();
    machine.end();
    for (at, name) in [(AT, "written"), (DIRECT, "by_card")] {
        has_all(&mut beside, at, name);
    }
    carrier.end();
    say(&format!(
        "a program carried packets under {} kernels",
        2 * EACH
    ));
    loop {
        thread::park();
    }
}

/// Has the server's machine send what is for the device to this one.
fn knows_the_way(beside: &mut Beside) {
    beside.order(&format!("ip route add {NET} via {CLIENT}"));
}

/// Is the way between this machine and the server, for connections of TCP.
fn carries() -> impl FnMut() {
    let [own, carried, outside, server] = [OWN, CARRIED, OUTSIDE, SERVER].map(octets);
    let tunnel = Tunnel::new(DEVICE, IFF_TUN | IFF_NO_PI);
    let count = Arc::new(AtomicU64::new(0));
    let carried_by_now = count.clone();
    thread::spawn(move || loop {
        let mut packet = must(tunnel.read(), "a packet");
        let is_tcp = packet[0] >> 4 == 4 && packet[9] == 6;
        let (from, to) = match (&packet[12..16], &packet[16..20]) {
            (from, to) if is_tcp && from == own && to == carried => (outside, server),
            (from, to) if is_tcp && from == server && to == outside => (carried, own),
            _ => continue,
        };
        readdress(&mut packet, from, to);
        must(tunnel.write(&packet), "a packet");
        count.fetch_add(1, Ordering::Relaxed);
    });
    move || {
        let before = carried_by_now.load(Ordering::Relaxed);
        if before != 0 {
            soon("another packet", || {
                carried_by_now.load(Ordering::Relaxed) > before
            });
        }
    }
}

fn octets(address: &str) -> [u8; 4] {
    must(address.parse::<std::net::Ipv4Addr>(), address).octets()
}

/// Gives a packet of TCP other addresses, which both of its checksums have to
/// know of.
fn readdress(packet: &mut [u8], from: [u8; 4], to: [u8; 4]) {
    let header = usize::from(packet[0] & 15) * 4;
    let word = |bytes: &[u8]| u32::from(u16::from_be_bytes([bytes[0], bytes[1]]));
    let new = [from, to].concat();
    let old = packet[12..20].iter().map(|byte| !byte).collect::<Vec<_>>();
    let change: u32 = [old, new.clone()]
        .iter()
        .flat_map(|all| all.chunks(2).map(word))
        .sum();
    packet[12..20].copy_from_slice(&new);
    for at in [10, header + 16] {
        let mut sum = change + u32::from(!(word(&packet[at..]) as u16));
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        packet[at..at + 2].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    }
}

/// Never stops to read a file from the server, whose text has to be right.
fn reads() -> impl FnMut() {
    let path = format!("{AT}/read");
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(O_DIRECT)
        .open(&path);
    let file = must(file, &path);
    let text = numbers(LINES);
    let count = Arc::new(AtomicU64::new(0));
    let read = count.clone();
    thread::spawn(move || loop {
        let mut is = vec![0; PIECE];
        for (number, wanted) in text.chunks(PIECE).enumerate() {
            let is = &mut is[..wanted.len()];
            must(file.read_exact_at(is, (number * PIECE) as u64), "read");
            same("a file that is read all the while", is, wanted);
            count.fetch_add(1, Ordering::Release);
        }
    });
    goes_on("another piece", read)
}

/// Never stops to write lines to the end of the file at `path`.
fn writes(path: &str) -> impl FnMut() {
    let file = File::options().append(true).create(true).open(path);
    let mut file = must(file, path);
    let count = Arc::new(AtomicU64::new(0));
    let written = count.clone();
    thread::spawn(move || {
        for number in 1..=u64::MAX {
            must(file.write_all(format!("{number}\n").as_bytes()), "write");
            count.store(number, Ordering::Release);
            if number % 100 == 0 {
                must(file.sync_all(), "fsync");
            }
        }
    });
    goes_on("another line", written)
}

/// Is like a virtual machine whose disk is on the server: it has a queue of a
/// device, and what it writes goes to the server by the card.
fn is_machine() -> impl FnMut() {
    let tunnel = Tunnel::new("machine", IFF_TUN | IFF_NO_PI);
    let mut goes_on = writes(&format!("{DIRECT}/by_card"));
    move || {
        expect(tunnel.told().map(|told| told.0), Ok("machine".into()), "it");
        goes_on();
    }
}

fn goes_on(what: &'static str, count: Arc<AtomicU64>) -> impl FnMut() {
    move || {
        let last = count.load(Ordering::Acquire);
        soon(what, || count.load(Ordering::Acquire) > last);
    }
}

/// Has the server say nothing while writes are on their way to it, which keeps
/// the next kernel from starting.
fn silent(beside: &mut Beside) {
    beside.order("silent 5");
    thread::sleep(Duration::from_millis(600));
    expect(next::reboot(), Err(EIO), "a start without an answer");
    // Its card was down, which took the route away.
    knows_the_way(beside);
}

/// The server has every line of a file, whose writer has ended.
fn has_all(beside: &mut Beside, at: &str, name: &str) {
    let path = format!("{at}/{name}");
    must(must(File::open(&path), &path).sync_all(), "fsync");
    let text = must(fs::read(&path), &path);
    let count = text.iter().filter(|&&byte| byte == b'\n').count();
    beside.has_numbers(name, count);
    say(&format!("the server has all of {count} lines"));
}
