//! Has BPF maps and the programs of control groups go on under one kernel after
//! another: what they allow, what they count, and what the kernel tells of them.

use std::fs::File;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixDatagram;

use cases::groups::{spawn_in, Group};
use cases::identity::{expect, must};
use cases::ip_bpf::{instruction as i, *};
use cases::net::{set_int, SOL_SOCKET};
use cases::pty::{self, TIOCSCTTY};
use cases::raw::{ENOENT, EPERM};
use cases::supervise::close;
use disk::next::{self, say, Next};
use disk::stay::{self, compare, make, mount, Child, NODEV, NOEXEC, NOSUID, RDONLY, REMOUNT};

/// How many kernels they go on under.
const KERNELS: u32 = 6;

const FILTER: u32 = 1;
const PACKET: u32 = 8;
const SOCKET: u32 = 9;
const DEVICE: u32 = 15;
const ADDRESS: u32 = 18;

const CREATE: u32 = 2;
const DEVICES: u32 = 6;
const BIND4: u32 = 8;
/// All that a group may have a program for.
const HOOKS: [u32; 11] = [IN, OUT, DEVICES, 2, 34, 8, 9, 10, 11, 14, 15];

const LOOKUP: u64 = 1;
const UPDATE: u64 = 2;
const NEXT_KEY: u64 = 4;
const ATTACH: u64 = 8;
const DETACH: u64 = 9;
const NEXT_PROGRAM: u64 = 11;
const PROGRAM_BY_ID: u64 = 13;
const QUERY: u64 = 16;
const FREEZE: u64 = 22;
const LINK_CREATE: u64 = 28;

const HASH: u32 = 1;
const NOT_BY_PROGRAMS: u32 = 1 << 7;
const ALONE: u32 = 0;

fn main() -> ! {
    let next = Next::on_disk();
    must(pty::set(0, TIOCSCTTY, 0), "TIOCSCTTY");
    stay::begin();
    mount_all();
    let mut all = Scene::new();
    for number in 1..=KERNELS {
        all.change(number);
        next.load(number);
        let before = all.describe();
        expect(next::reboot(), Ok(0), "starting the next kernel");
        // Before anybody asks for the programs of a group.
        all.closed.look();
        next::look_at_count(number);
        compare(&before, &all.describe());
        all.look(number);
        say(&format!("the BPF programs go on under kernel {number}"));
    }
    all.end();
    mount("none", "/", "", REMOUNT | RDONLY, "");
    say(&format!("BPF programs went on under {KERNELS} kernels"));
    loop {
        std::thread::park();
    }
}

fn mount_all() {
    let bare = NOSUID | NODEV | NOEXEC;
    make("/sys");
    mount("devtmpfs", "/dev", "devtmpfs", NOSUID, "");
    mount("proc", "/proc", "proc", bare, "");
    mount("sysfs", "/sys", "sysfs", bare, "");
}

/// `r0 = value`
fn give(value: i32) -> [u8; 8] {
    i(0xb7, 0, 0, 0, value)
}

/// Counts in the only entry of `map` and allows what it is asked.
fn counting(map: i32) -> [[u8; 8]; 6] {
    [
        i(0x18, 2, 2, 0, map),
        [0; 8],
        i(0xb7, 3, 0, 0, 1),
        i(0xdb, 2, 3, 0, 0),
        give(1),
        EXIT,
    ]
}

/// Allows `/dev/null` and no other device.
fn only_null() -> [[u8; 8]; 7] {
    [
        i(0x61, 2, 1, 4, 0),
        i(0x61, 3, 1, 8, 0),
        give(0),
        i(0x55, 2, 0, 2, 1),
        i(0x55, 3, 0, 1, 3),
        give(1),
        EXIT,
    ]
}

/// Looks at what [`only_null`] does for the caller.
fn may_open_null() {
    let zero = error_of(File::open("/dev/zero"));
    expect(zero, EPERM, "a device that a program denies");
    must(File::open("/dev/null"), "a device that it allows");
}

fn attach(group: &Group, program: i32, hook: u32, sharing: u32) {
    let attached = change(ATTACH, &group.open(), program, hook, sharing);
    must(attached, "BPF_PROG_ATTACH");
}

/// Links `program` to `group` for the devices it may open.
fn link_to(group: &Group, program: i32) -> i32 {
    let dir = group.open();
    let mut a = [0; 36];
    a[..3].copy_from_slice(&[program as u32, dir.as_raw_fd() as u32, DEVICES]);
    must(bpf(LINK_CREATE, &mut a), "BPF_LINK_CREATE") as i32
}

fn value(map: i32, key: &[u32]) -> Result<u64, i32> {
    element(LOOKUP, map, key, 0, 0)
}

/// The error of `test`, or 0.
fn error_of<T>(test: std::io::Result<T>) -> i32 {
    test.err()
        .map_or(0, |error| error.raw_os_error().unwrap_or(-1))
}

/// The number of the program after `last`.
fn next_program(last: u32) -> Option<u32> {
    let mut a = [0; 36];
    a[0] = last;
    match bpf(NEXT_PROGRAM, &mut a) {
        Ok(_) => Some(a[1]),
        Err(why) => {
            expect(why, ENOENT, "BPF_PROG_GET_NEXT_ID");
            None
        }
    }
}

struct Maps {
    hash: i32,
    prefixes: i32,
    constant: i32,
    /// The runs of a program that sees sockets made.
    runs: i32,
}

/// The entries of `map`, whose keys have `N` words.
fn entries<const N: usize>(map: i32) -> Vec<([u32; N], u64)> {
    let mut all = Vec::new();
    let mut last: Option<[u32; N]> = None;
    loop {
        let mut key = [0u32; N];
        let mut a = [0; 36];
        a[0] = map as u32;
        if let Some(last) = &last {
            put(&mut a, 8, last.as_ptr() as u64);
        }
        put(&mut a, 16, key.as_mut_ptr() as u64);
        match bpf(NEXT_KEY, &mut a) {
            Ok(_) => all.push((key, must(value(map, &key), "an entry"))),
            Err(why) => {
                expect(why, ENOENT, "BPF_MAP_GET_NEXT_KEY");
                return all;
            }
        }
        last = Some(key);
    }
}

/// Sockets with a program that counts what comes and keeps some of it, and that
/// nobody else has.
struct Filtered {
    datagrams: [UdpSocket; 2],
    messages: [UnixDatagram; 2],
    counts: i32,
}

impl Filtered {
    /// `SO_ATTACH_BPF` and `SO_LOCK_FILTER`.
    const ATTACH: i32 = 50;
    const LOCK: i32 = 44;

    fn new() -> Self {
        let counts = must(map(ARRAY, 4, 1), "an array");
        let mut code = counting(counts);
        // The header of a datagram counts as well.
        code[4] = give(8 + 2);
        let program = must(load_for(FILTER, 0, &code), "a filter");
        let end = || must(UdpSocket::bind("127.0.0.1:0"), "a socket");
        let own = Self {
            datagrams: [end(), end()],
            messages: must(UnixDatagram::pair(), "a pair").into(),
            counts,
        };
        let to = must(own.datagrams[1].local_addr(), "an address");
        must(own.datagrams[0].connect(to), "a connection");
        for fd in [own.datagrams[1].as_raw_fd(), own.messages[1].as_raw_fd()] {
            must(
                set_int(&fd, SOL_SOCKET, Self::ATTACH, program),
                "SO_ATTACH_BPF",
            );
        }
        let locked = &own.messages[1];
        must(set_int(locked, SOL_SOCKET, Self::LOCK, 1), "SO_LOCK_FILTER");
        close(program);
        own
    }

    fn look(&self) {
        let before = must(value(self.counts, &[0]), "a count");
        let [sender, receiver] = &self.datagrams;
        let mut got = [0; 32];
        must(sender.send(b"a datagram"), "to send");
        let count = must(receiver.recv(&mut got), "a datagram");
        expect(&got[..count], b"a ", "what the program keeps of it");
        let [sender, receiver] = &self.messages;
        must(sender.send(b"a long message"), "to send");
        let count = must(receiver.recv(&mut got), "a message");
        expect(&got[..count], b"a long mes", "what the program keeps of it");
        let after = value(self.counts, &[0]);
        expect(after, Ok(before + 2), "what the program counted");
        let change = set_int(receiver, SOL_SOCKET, 27, 0);
        expect(error_of(change), EPERM, "to detach it");
    }
}

struct Scene {
    maps: Maps,
    groups: Vec<Group>,
    /// Those that only a descriptor has.
    held: Vec<i32>,
    filtered: Filtered,
    counts: [i32; 2],
    counted: [[u64; 2]; 2],
    closed: Child,
    connected: Child,
    stream: TcpStream,
    last_program: u32,
    last_map: u32,
    last_link: u32,
}

impl Scene {
    fn new() -> Self {
        let service = Group::new("web.service", "");
        let closed = Group::new("closed.service", "");
        let alone = Group::new("alone.slice", "");
        let below = alone.below("below");
        let maps = Maps {
            hash: must(map(HASH, 12, 3), "a hash map"),
            prefixes: must(map(TRIE, 8, 4), "a map of prefixes"),
            constant: must(map_with(ARRAY, 4, 2, NOT_BY_PROGRAMS), "a constant"),
            runs: must(map(ARRAY, 4, 1), "an array"),
        };
        for (key, value) in [([1, 0, 9], 11), ([2, 0, 9], 12)] {
            must(element(UPDATE, maps.hash, &key, value, 0), "an entry");
        }
        let network = u32::from_ne_bytes([10, 1, 2, 3]);
        for (key, value) in [([8, network], 8), ([24, network], 24), ([32, network], 32)] {
            must(element(UPDATE, maps.prefixes, &key, value, 0), "a prefix");
        }
        must(element(UPDATE, maps.constant, &[1], 77, 0), "a value");
        let mut a = [0; 36];
        a[0] = maps.constant as u32;
        must(bpf(FREEZE, &mut a), "BPF_MAP_FREEZE");

        // As systemd has them: only the groups keep the programs, and only those
        // keep the lists of addresses.
        let allow = localhost();
        let counts = [IN, OUT].map(|hook| {
            let counts = must(map(ARRAY, 4, 2), "an array");
            let program = must(
                load(&firewall(hook == IN, Some(allow), counts)),
                "a program",
            );
            attach(&service, program, hook, MULTI);
            close(program);
            counts
        });
        allow.into_iter().for_each(close);
        let deny = must(load_for(PACKET, 1, &[give(0), EXIT]), "a program");
        let run = must(load_for(SOCKET, CREATE, &counting(maps.runs)), "a program");
        let bind = must(load_for(ADDRESS, BIND4, &[give(0), EXIT]), "a program");
        let devices = must(load_for(DEVICE, 0, &only_null()), "a program");
        attach(&closed, deny, OUT, MULTI);
        attach(&service, run, CREATE, MULTI);
        for group in [&service, &closed] {
            attach(group, devices, DEVICES, OVERRIDE);
        }
        // Twice, so that the revision is not that of a new one.
        attach(&alone, bind, BIND4, ALONE);
        attach(&alone, bind, BIND4, ALONE);
        for (hook, program) in [(OUT, deny), (CREATE, run)] {
            attach(&below, program, hook, MULTI);
            must(change(DETACH, &below.open(), program, hook, 0), "detach");
        }
        for fd in [deny, run, devices, bind] {
            close(fd);
        }
        let filter = must(load_for(FILTER, 0, &[give(0), EXIT]), "a filter");

        let listener = must(TcpListener::bind("127.0.0.1:0"), "a listener");
        let address = must(listener.local_addr(), "an address");
        let connected = Child {
            name: "with a connection",
            pid: spawn_in(&service, || {
                let mut stream = must(TcpStream::connect(address), "a connection");
                stay::answer(move || {
                    let mut asked = [0; 4];
                    must(stream.read_exact(&mut asked), "what comes in");
                    must(stream.write_all(&asked), "an answer");
                    must(UdpSocket::bind("127.0.0.1:0"), "a new socket");
                    may_open_null();
                })
            }),
        };
        let (stream, _) = must(listener.accept(), "a connection");
        let closed_child = Child {
            name: "that may send nothing",
            pid: spawn_in(&closed, || {
                stay::answer(|| {
                    may_open_null();
                    let socket = must(UdpSocket::bind("127.0.0.1:0"), "a socket");
                    let to = must(socket.local_addr(), "an address");
                    expect(error_of(socket.send_to(b"x", to)), EPERM, "a packet");
                })
            }),
        }
        .ready();
        let mut scene = Self {
            maps,
            groups: vec![service, closed, below, alone],
            held: vec![filter],
            filtered: Filtered::new(),
            counts,
            counted: [[0; 2]; 2],
            closed: closed_child,
            connected,
            stream,
            last_program: 0,
            last_map: 0,
            last_link: 0,
        };
        scene.look(0);
        scene
    }

    /// What changes before a kernel ends, for the next one to know.
    fn change(&mut self, number: u32) {
        let key = [3, number - 1, 9];
        // One goes and one comes, as there is room for one more.
        if number > 1 {
            must(
                element(3, self.maps.hash, &[3, number - 2, 9], 0, 0),
                "to delete",
            );
        }
        let value = u64::from(number) << 40;
        must(element(UPDATE, self.maps.hash, &key, value, 0), "an entry");
        // Those that come and go take a number with them.
        let program = must(load_for(DEVICE, 0, &only_null()), "a program");
        let map = must(map(HASH, 4, 1), "a map");
        let link = link_to(&self.groups[2], program);
        (self.last_program, self.last_map) = (info(program)[1], info(map)[1]);
        self.last_link = info(link)[1];
        [link, program, map].into_iter().for_each(close);
    }

    /// What the kernel says of all of them.
    fn describe(&self) -> Vec<(String, String)> {
        let Maps {
            hash,
            prefixes,
            constant,
            runs,
        } = self.maps;
        let mut all = Vec::new();
        let [first, second] = self.counts;
        let of_descriptors = [hash, prefixes, constant, runs, first, second];
        for fd in of_descriptors.into_iter().chain(self.held.iter().copied()) {
            let path = format!("/proc/self/fdinfo/{fd}");
            all.push((path.clone(), must(std::fs::read_to_string(&path), &path)));
            all.push((format!("descriptor {fd}"), format!("{:?}", info(fd))));
        }
        let mut last = 0;
        while let Some(number) = next_program(last) {
            let mut a = [0; 36];
            a[0] = number;
            let fd = must(bpf(PROGRAM_BY_ID, &mut a), "BPF_PROG_GET_FD_BY_ID") as i32;
            let about = format!("{:?} {:x?}", info(fd), instructions::<2>(fd));
            all.push((format!("program {number}"), about));
            close(fd);
            last = number;
        }
        for (at, group) in self.groups.iter().enumerate() {
            let dir = group.open();
            for hook in HOOKS {
                let mut ids = [0u32; 8];
                let mut a = [0; 36];
                a[..2].copy_from_slice(&[dir.as_raw_fd() as u32, hook]);
                put(&mut a, 16, ids.as_mut_ptr() as u64);
                a[6] = ids.len() as u32;
                must(bpf(QUERY, &mut a), "BPF_PROG_QUERY");
                let about = format!("flags {} revision {} {ids:?}", a[3], a[14]);
                all.push((format!("hook {hook} of group {at}"), about));
            }
        }
        all.push(("the hash map".into(), format!("{:?}", entries::<3>(hash))));
        let of_prefixes = format!("{:?}", entries::<2>(prefixes));
        all.push(("the prefixes".into(), of_prefixes));
        all.push((
            "the constant".into(),
            format!("{:?}", entries::<1>(constant)),
        ));
        all.push(("the runs".into(), format!("{:?}", entries::<1>(runs))));
        all
    }

    fn look(&mut self, number: u32) {
        let near = u32::from_ne_bytes([10, 1, 2, 9]);
        let found = value(self.maps.prefixes, &[32, near]);
        expect(found, Ok(24), "the longest prefix");
        let write = element(UPDATE, self.maps.constant, &[0], 1, 0);
        expect(write, Err(EPERM), "to write to a map that is frozen");

        let ran = must(value(self.maps.runs, &[0]), "the runs");
        must(self.stream.write_all(b"ping"), "to send");
        self.connected.look();
        let mut answer = [0; 4];
        must(self.stream.read_exact(&mut answer), "an answer");
        expect(&answer, b"ping", "the answer");
        // One for each socket, and the first look comes after the connection.
        let runs = must(value(self.maps.runs, &[0]), "the runs");
        expect(runs, ran + 1, "the runs of a program");
        let counted = self.counts.map(counters);
        for (now, then) in counted.iter().zip(&self.counted) {
            let grows = now[0] > then[0] && now[1] >= then[1] + 44;
            expect(grows, true, "the packets that a program counted");
            let is_same_connection = now[0] < then[0] + 20;
            expect(is_same_connection, true, "and no more");
        }
        self.counted = counted;
        self.closed.look();
        self.filtered.look();

        let bind = must(load_for(ADDRESS, BIND4, &[give(1), EXIT]), "a program");
        let [.., below, _alone] = &self.groups[..] else {
            unreachable!("there are four");
        };
        let more = change(ATTACH, &below.open(), bind, BIND4, ALONE);
        expect(more, Err(EPERM), "below one that is alone");
        let new_map = must(map(HASH, 4, 1), "a map");
        let devices = must(load_for(DEVICE, 0, &only_null()), "a program");
        let link = link_to(below, devices);
        if number > 0 {
            let is_new = info(bind)[1] > self.last_program;
            expect(is_new, true, "the number of a new program");
            let is_new = info(new_map)[1] > self.last_map;
            expect(is_new, true, "the number of a new map");
            let is_new = info(link)[1] > self.last_link;
            expect(is_new, true, "the number of a new link");
        }
        [link, devices, bind, new_map].into_iter().for_each(close);
    }

    fn end(self) {
        // Whoever closes first has the connection for a minute more, and with it
        // the programs of its group.
        drop(self.stream);
        self.closed.end();
        self.connected.end();
        self.groups.iter().for_each(Group::remove);
        self.held.into_iter().for_each(close);
        drop(self.filtered);
        cases::supervise::until("the last program to go", || next_program(0).is_none());
    }
}
