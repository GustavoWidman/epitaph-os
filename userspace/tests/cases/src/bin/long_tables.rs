//! Tables in `/proc` that are longer than what a read takes at once: each
//! entry is there once, and one that goes while a program reads makes it miss
//! no other.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Read;
use std::net::{Ipv4Addr, Ipv6Addr, UdpSocket};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};

use cases::identity::{expect, must};
use cases::namespaces::{inside, mount, umount, CLONE_NEWIPC, CLONE_NEWNET};
use cases::net::{self, set_opt, AF_INET, AF_PACKET, SOCK_DGRAM};
use cases::netlink;
use cases::networks::Machine;
use cases::nftables::{count, in_state, Batch, ACCEPT, INPUT};
use cases::raw::{call, Sys};
use cases::turns::is_epitaph;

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

/// The address that a table shows as the word it is in memory.
fn word(digits: &str) -> Option<Ipv4Addr> {
    let word = u32::from_str_radix(digits, 16).ok()?;
    Some(word.to_ne_bytes().into())
}

fn routes() {
    let machine = Machine::new();
    expect(machine.add("dummy", "lan", &[], &[]), 0, "an interface");
    machine.raise("lan");
    machine.address("lan", "10.0.0.1/24");
    machine.address("lan", "fd00::1/64");
    let to = |number: usize| Ipv4Addr::from(0x0a01_0000 + number as u32);
    let to6 = |number: usize| Ipv6Addr::from((0xfd01 << 112) + number as u128);
    let (v4, v6): (Vec<_>, Vec<_>) = (0..COUNT).map(|at| (to(at), to6(at))).unzip();
    for (v4, v6) in v4.iter().zip(&v6) {
        machine.route(&v4.to_string(), "10.0.0.2");
        machine.route(&v6.to_string(), "fd00::2");
    }
    machine.on(|| {
        let path = "/proc/self/net/fib_trie";
        let text = must(fs::read_to_string(path), path);
        let main = text.split("Local:").next().unwrap_or_default();
        check(path, main, &v4, |line| {
            line.trim().strip_prefix("|-- ")?.parse().ok()
        });
        let path = "/proc/self/net/route";
        let text = read(path, || {
            expect(machine.forget(&v4[GONE].to_string()), 0, "no route");
        });
        check(path, &text, &v4, |line| word(&field::<String>(line, 1)?));
        let path = "/proc/self/net/ipv6_route";
        let text = read(path, || {
            // Linux counts the routes it passed over once the table changed,
            // and leaves out one more when one of them is gone.
            if is_epitaph() {
                expect(machine.forget(&v6[GONE].to_string()), 0, "no route");
            }
        });
        check(path, &text, &v6, |line| {
            let digits = field::<String>(line, 0)?;
            let to = Ipv6Addr::from(u128::from_str_radix(&digits, 16).ok()?);
            v6.contains(&to).then_some(to)
        });
    });
}

fn interfaces() {
    let machine = Machine::new();
    let names: Vec<usize> = (0..COUNT).collect();
    let name = |number: usize| format!("lan{number}");
    for &number in &names {
        expect(machine.add("dummy", &name(number), &[], &[]), 0, "one more");
    }
    let path = "/proc/self/net/dev";
    let gone = || expect(machine.remove(&name(GONE)), 0, "one less");
    let text = machine.on(|| read(path, gone));
    check(path, &text, &names, |line| {
        let name = field::<String>(line, 0)?;
        name.strip_prefix("lan")?.strip_suffix(':')?.parse().ok()
    });
}

fn addresses_and_groups() {
    let machine = Machine::new();
    expect(machine.add("dummy", "lan", &[], &[]), 0, "an interface");
    machine.raise("lan");
    machine.address("lan", "10.0.0.1/24");
    // Their lines are shorter than those of others.
    let of = |number: usize| Ipv6Addr::from((0xfd00 << 112) + number as u128);
    let addresses: Vec<Ipv6Addr> = (1..=2 * COUNT).map(of).collect();
    for address in &addresses {
        machine.address("lan", &format!("{address}/64"));
    }
    let of = |number: usize| Ipv4Addr::from(0xe101_0000 + number as u32);
    let groups: Vec<Ipv4Addr> = (0..3 * COUNT).map(of).collect();
    machine.on(|| {
        let path = "/proc/self/net/if_inet6";
        let text = must(fs::read_to_string(path), path);
        check(path, &text, &addresses, |line| {
            let digits = field::<String>(line, 0)?;
            let address = Ipv6Addr::from(u128::from_str_radix(&digits, 16).ok()?);
            addresses.contains(&address).then_some(address)
        });
        // A socket may be in no more than twenty.
        let join = |groups: &[Ipv4Addr]| {
            let socket = must(UdpSocket::bind("0.0.0.0:0"), "bind");
            for group in groups {
                let joined = socket.join_multicast_v4(group, &Ipv4Addr::new(10, 0, 0, 1));
                must(joined, "joining a group");
            }
            socket
        };
        let _sockets: Vec<UdpSocket> = groups.chunks(20).map(join).collect();
        let path = "/proc/self/net/igmp";
        let text = must(fs::read_to_string(path), path);
        check(path, &text, &groups, |line| {
            let group = word(&field::<String>(line.strip_prefix("\t\t\t\t")?, 0)?)?;
            groups.contains(&group).then_some(group)
        });
    });
}

/// The IPv6 groups of an interface, one for each of its addresses, and the
/// neighbors that it has.
fn groups_and_neighbors() {
    const NUD_PERMANENT: u16 = 0x80;
    const NDA_DST: u16 = 1;
    const NDA_LLADDR: u16 = 2;
    let (machine, other) = (Machine::new(), Machine::new());
    machine.join("lan", &other, "lan");
    let numbers: Vec<u32> = (1..=2 * COUNT as u32).collect();
    let near = |number: u32| Ipv4Addr::from(0x0a00_0000 + number);
    let neighbor = |kind: u16, number: u32| {
        let mut body = vec![AF_INET as u8, 0, 0, 0];
        body.extend(machine.index("lan").to_ne_bytes());
        body.extend(NUD_PERMANENT.to_ne_bytes());
        body.extend([0, 0]);
        let (to, mac) = (near(number).octets(), [2, 0, 0, 0, 0, 1]);
        let more = [(NDA_DST, &to[..]), (NDA_LLADDR, &mac[..])];
        machine.ask(kind, netlink::NLM_F_CREATE, &body, &more)
    };
    for &number in &numbers {
        let address = Ipv6Addr::from((0xfd00 << 112) + u128::from(number));
        machine.address("lan", &format!("{address}/64"));
        expect(neighbor(netlink::RTM_NEWNEIGH, number), 0, "a neighbor");
    }
    machine.in_groups_of("lan", numbers.len());
    // The interface has groups with other numbers as well.
    let last = |digits: String, prefix: &str| {
        let number = u32::from_str_radix(digits.strip_prefix(prefix)?, 16).ok()?;
        numbers.contains(&number).then_some(number)
    };
    machine.on(|| {
        let path = "/proc/self/net/igmp6";
        let text = must(fs::read_to_string(path), path);
        check(path, &text, &numbers, |line| {
            // The loopback interface has an address as well.
            let is_lan = field::<String>(line, 1)? == "lan";
            let digits = field(line, 2).filter(|_| is_lan)?;
            last(digits, "ff0200000000000000000001ff")
        });
        let path = "/proc/self/net/dev_mcast";
        let text = must(fs::read_to_string(path), path);
        check(path, &text, &numbers, |line| {
            last(field(line, 4)?, "3333ff")
        });
        let path = "/proc/self/net/arp";
        let text = read(path, || {
            // Linux counts those before it.
            if is_epitaph() {
                let gone = neighbor(netlink::RTM_NEWNEIGH + 1, numbers[GONE]);
                expect(gone, 0, "no neighbor");
            }
        });
        let near: Vec<Ipv4Addr> = numbers.iter().map(|&number| near(number)).collect();
        check(path, &text, &near, |line| field(line, 0));
    });
}

/// Groups with sources that a socket does not want to hear.
fn sources() {
    const IP_BLOCK_SOURCE: i32 = 38;
    let machine = Machine::new();
    machine.on(|| {
        let own = Ipv4Addr::LOCALHOST;
        let names = (0..100).flat_map(|group| (1..=10).map(move |source| (group, source)));
        let names: Vec<(u32, u32)> = names.collect();
        let group = |number: u32| Ipv4Addr::from(0xe101_0000 + number);
        let block = |names: &[(u32, u32)]| {
            let socket = must(UdpSocket::bind("0.0.0.0:0"), "bind");
            for &(at, source) in names {
                if source == 1 {
                    must(socket.join_multicast_v4(&group(at), &own), "a group");
                }
                let source = Ipv4Addr::from(0x0a00_0000 + source);
                let request = [group(at), own, source].map(|address| address.octets());
                must(set_opt(&socket, 0, IP_BLOCK_SOURCE, &request), "a source");
            }
            socket
        };
        // A socket may be in no more than twenty groups.
        let _sockets: Vec<UdpSocket> = names.chunks(200).map(block).collect();
        let path = "/proc/self/net/mcfilter";
        let text = must(fs::read_to_string(path), path);
        let number = |line: &str, at, base| {
            let digits = field::<String>(line, at)?;
            let word = u32::from_str_radix(digits.strip_prefix("0x")?, 16).ok()?;
            word.checked_sub(base)
        };
        check(path, &text, &names, |line| {
            Some((number(line, 2, 0xe101_0000)?, number(line, 3, 0x0a00_0000)?))
        });
    });
}

fn netlink_and_packet_sockets() {
    let machine = Machine::new();
    let packet = || must(net::socket(AF_PACKET, SOCK_DGRAM), "a packet socket");
    let tables: [(_, _, &dyn Fn() -> OwnedFd); 2] = [
        ("/proc/self/net/netlink", 9, &|| netlink::open(0)),
        ("/proc/self/net/packet", 8, &packet),
    ];
    for (path, at, open) in tables {
        machine.on(|| {
            let open = |_| File::from(open());
            let mut sockets: Vec<File> = (0..2 * COUNT).map(open).collect();
            let inode = |socket: &File| must(socket.metadata(), "fstat").ino();
            let inodes: Vec<u64> = sockets.iter().map(inode).collect();
            let text = read(path, || {
                // Linux counts those before it.
                if is_epitaph() {
                    drop(sockets.remove(GONE));
                }
            });
            check(path, &text, &inodes, |line| field(line, at));
        });
    }
}

fn connections() {
    let machine = Machine::new();
    let table = Batch::new().table().counter("known");
    let tracked = [in_state(!0), count("known")];
    let table = table.base("in", ("filter", INPUT, 0), ACCEPT);
    table.rule("in", &tracked).load(&machine);
    let ports: Vec<u16> = (0..COUNT as u16).map(|number| 20000 + number).collect();
    machine.on(|| {
        let socket = must(UdpSocket::bind("127.0.0.1:0"), "bind");
        for &port in &ports {
            must(socket.send_to(b"?", ("127.0.0.1", port)), "a datagram");
        }
        let path = "/proc/self/net/nf_conntrack";
        let text = must(fs::read_to_string(path), path);
        check(path, &text, &ports, |line| {
            let port = line.split_once(" dport=")?.1;
            port.split(' ').next()?.parse().ok()
        });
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
    routes();
    interfaces();
    addresses_and_groups();
    groups_and_neighbors();
    sources();
    netlink_and_packet_sockets();
    connections();
    locks();
    must(fs::remove_dir(DIR), "rmdir");
}
