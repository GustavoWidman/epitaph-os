//! The options of `ip_tables` and `ip6_tables` on sockets, by which
//! `iptables-legacy` reads and changes its tables: what they need, what they
//! say and which errors they give. Kernels that have the tables of nftables
//! alone do not know them.

use std::ffi::c_void;
use std::fs;
use std::net::UdpSocket;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;

use cases::identity::{all_caps, cap, capset, expect, must};
use cases::net::{raw, socket, socket_of, AF_INET, AF_INET6, SOCK_DGRAM, SOCK_RAW};
use cases::networks::Machine;
use cases::raw::{EAGAIN, EFAULT, EINVAL, ENOENT, EPERM};
use cases::skip;
use cases::sys::errno;
use cases::turns::is_epitaph;

const EPROTONOSUPPORT: i32 = 93;
const EOPNOTSUPP: i32 = 95;
const NET_ADMIN: u32 = 12;
const RAW: i32 = 255;

const INFO: i32 = 64;
const ENTRIES: i32 = 65;
const REPLACE: i32 = 64;
const ADD_COUNTERS: i32 = 65;
/// How long `struct ipt_entry` and that of IPv6 are, whose counters come last.
const ENTRY: usize = 112;
const ENTRY6: usize = 168;
/// The verdict of an entry, behind the head of its target.
const VERDICT: usize = 32;

/// One of the two families of tables, with a socket for it.
struct Tables {
    socket: OwnedFd,
    level: i32,
    v6: bool,
}

impl Tables {
    fn new(v6: bool) -> Tables {
        let (family, level) = if v6 { (AF_INET6, 41) } else { (AF_INET, 0) };
        Tables {
            socket: must(socket_of(family, SOCK_RAW, RAW), "a raw socket"),
            level,
            v6,
        }
    }

    /// Asks with `value`, where the answer goes too. Says how long that is.
    fn get(&self, name: i32, value: &mut [u8]) -> Result<u32, i32> {
        let mut length = value.len() as u32;
        // SAFETY: the kernel writes to `length` bytes of `value` at most.
        let result = unsafe {
            let value = value.as_mut_ptr().cast();
            raw::getsockopt(
                self.socket.as_raw_fd(),
                self.level,
                name,
                value,
                &mut length,
            )
        };
        match result {
            0 => Ok(length),
            _ => Err(errno()),
        }
    }

    fn set(&self, name: i32, value: &[u8]) -> i32 {
        let (at, length) = (value.as_ptr().cast::<c_void>(), value.len() as u32);
        // SAFETY: the kernel reads `length` bytes, and writes where `value` says,
        // to counters that the caller has.
        let result =
            unsafe { raw::setsockopt(self.socket.as_raw_fd(), self.level, name, at, length) };
        match result {
            0 => 0,
            _ => errno(),
        }
    }

    fn info(&self, table: &str) -> Result<Vec<u8>, i32> {
        let mut info = named(table, 84);
        self.get(INFO, &mut info).map(|_| info)
    }

    /// The entries of a table, as `struct ipt_get_entries` has them.
    fn entries(&self, table: &str) -> Vec<u8> {
        let info = must(self.info(table).map_err(|errno| errno.to_string()), "info");
        let size = u32_at(&info, 80);
        let mut asked = named(table, 40 + size as usize);
        asked[32..36].copy_from_slice(&size.to_ne_bytes());
        let length = asked.len() as u32;
        expect(self.get(ENTRIES, &mut asked), Ok(length), "the entries");
        asked.split_off(40)
    }

    /// `struct ipt_replace` with `entries` for a table as it is, whose counters
    /// go to `old`.
    fn replacement(&self, table: &str, entries: &[u8], old: &mut [[u64; 2]]) -> Vec<u8> {
        let info = must(self.info(table).map_err(|errno| errno.to_string()), "info");
        let mut option = named(table, 96);
        option[32..36].copy_from_slice(&info[32..36]);
        option[36..44].copy_from_slice(&info[76..84]);
        option[44..84].copy_from_slice(&info[36..76]);
        option[84..88].copy_from_slice(&(old.len() as u32).to_ne_bytes());
        option[88..96].copy_from_slice(&(old.as_mut_ptr() as u64).to_ne_bytes());
        option.extend(entries);
        option
    }

    /// `struct xt_get_revision`
    fn revision(&self, target: bool, name: &str, revision: u8) -> i32 {
        let mut asked = named(name, 30);
        asked[29] = revision;
        let option = if self.v6 { 68 } else { 66 } + i32::from(target);
        self.get(option, &mut asked).err().unwrap_or(0)
    }

    fn entry(&self) -> usize {
        if self.v6 {
            ENTRY6
        } else {
            ENTRY
        }
    }
}

fn named(name: &str, length: usize) -> Vec<u8> {
    let mut bytes = name.as_bytes().to_vec();
    bytes.resize(length, 0);
    bytes
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes(bytes[at..at + 4].try_into().expect("four bytes"))
}

/// The tables that `/proc/net` has for a family.
fn names(v6: bool) -> String {
    let path = format!("/proc/net/ip{}_tables_names", if v6 { "6" } else { "" });
    must(fs::read_to_string(&path), &path)
}

fn reads_and_changes(v6: bool) {
    let tables = Tables::new(v6);
    expect(names(v6).as_str(), "", "a new network has no table");
    let hooks = [
        ("raw", 0b1001),
        ("mangle", 0b1_1111),
        ("nat", 0b1_1011),
        ("filter", 0b1110),
        ("security", 0b1110),
    ];
    for (table, bits) in hooks {
        let info = must(tables.info(table).map_err(|errno| errno.to_string()), table);
        expect(&info[..32], &named(table, 32)[..], "its name");
        expect(u32_at(&info, 32), bits, "its hooks");
        let count = u32::count_ones(bits) + 1;
        expect(u32_at(&info, 76), count, "its entries");
        expect(
            tables.entries(table).len(),
            u32_at(&info, 80) as usize,
            table,
        );
    }
    let newest_first = "security\nfilter\nnat\nmangle\nraw\n";
    expect(names(v6).as_str(), newest_first, "the tables");

    // What is too short, too long or about no table.
    for (name, length, error) in [
        (INFO, 83, EINVAL),
        (INFO, 85, EINVAL),
        (ENTRIES, 39, EINVAL),
        (ENTRIES, 41, EINVAL),
        (ENTRIES, 40, EAGAIN),
    ] {
        let got = tables.get(name, &mut named("filter", length));
        expect(
            got,
            Err(error),
            &format!("option {name} with {length} bytes"),
        );
    }
    expect(tables.info("broute"), Err(ENOENT), "an unknown table");

    for (target, name, revision, error) in [
        (false, "conntrack", 3, 0),
        (false, "conntrack", 9, EPROTONOSUPPORT),
        (false, "nobody", 0, ENOENT),
        (true, "REJECT", 0, 0),
        (true, "MARK", 2, 0),
        (true, "conntrack", 3, ENOENT),
    ] {
        let what = format!("revision {revision} of {name}");
        expect(tables.revision(target, name, revision), error, &what);
    }

    // The first entry of a new table is the policy for input.
    let mut entries = tables.entries("filter");
    let verdict = tables.entry() + VERDICT;
    let accept = u32_at(&entries, verdict);
    expect(accept as i32, -2, "a new table accepts");
    let talk = || {
        let address = if v6 { "[::1]:0" } else { "127.0.0.1:0" };
        let socket = must(UdpSocket::bind(address), "bind");
        let to = must(socket.local_addr(), "a name");
        must(socket.set_nonblocking(true), "O_NONBLOCK");
        must(socket.send_to(b"hello", to), "send");
        socket.recv(&mut [0; 8]).is_ok()
    };
    expect(talk(), true, "a datagram gets through");
    entries[verdict..verdict + 4].copy_from_slice(&(-1_i32).to_ne_bytes());
    let mut old = [[0; 2]; 4];
    let option = tables.replacement("filter", &entries, &mut old);
    expect(tables.set(REPLACE, &option), 0, "another policy");
    let bytes = if v6 { 53 } else { 33 };
    let counted = [[1, bytes], [0, 0], [1, bytes], [0, 0]];
    expect(old, counted, "the counters of the old table");
    expect(talk(), false, "a datagram is dropped");
    let counters = tables.entry() - 16;
    let packets = |entries: &[u8]| u32_at(entries, counters);
    let now = tables.entries("filter");
    expect(packets(&now), 1, "the policy counts");

    // The program has read some counters from before, and adds them.
    let mut addition = named("filter", 40);
    addition[32..36].copy_from_slice(&4_u32.to_ne_bytes());
    for number in [10_u64, 1000, 0, 0, 0, 0, 0, 0] {
        addition.extend(number.to_ne_bytes());
    }
    expect(tables.set(ADD_COUNTERS, &addition), 0, "counters");
    expect(packets(&tables.entries("filter")), 11, "their sum");
    let less = &addition[..addition.len() - 8];
    expect(tables.set(ADD_COUNTERS, less), EINVAL, "too few counters");
    addition[32..36].copy_from_slice(&3_u32.to_ne_bytes());
    addition.truncate(40 + 3 * 16);
    let few = tables.set(ADD_COUNTERS, &addition);
    expect(few, EINVAL, "counters of another table");

    // What is refused changes nothing.
    let refused = |what: &str, error: i32, change: &dyn Fn(&mut Vec<u8>)| {
        let mut old = [[7; 2]; 4];
        let mut option = tables.replacement("filter", &entries, &mut old);
        change(&mut option);
        expect(tables.set(REPLACE, &option), error, what);
        expect(old, [[7; 2]; 4], "nobody gets counters");
    };
    let put = |option: &mut Vec<u8>, at: usize, value: u32| {
        option[at..at + 4].copy_from_slice(&value.to_ne_bytes());
    };
    refused("a short option", EINVAL, &|option| option.truncate(95));
    refused("a cut table", EINVAL, &|option| option.truncate(200));
    refused("an unknown table", ENOENT, &|option| option[0] = b'x');
    refused("no counters", EINVAL, &|option| put(option, 84, 0));
    refused("another count", EAGAIN, &|option| put(option, 84, 3));
    refused("another hook", EINVAL, &|option| put(option, 32, 0b1111));
    refused("a policy that jumps", EINVAL, &|option| {
        put(option, 96 + verdict, 0)
    });
    expect(packets(&tables.entries("filter")), 11, "the table stays");

    // The table is there, whether there is room for the old counters or not.
    entries[verdict..verdict + 4].copy_from_slice(&accept.to_ne_bytes());
    let mut option = tables.replacement("filter", &entries, &mut old);
    option[88..96].copy_from_slice(&8_u64.to_ne_bytes());
    expect(tables.set(REPLACE, &option), 0, "counters go nowhere");
    expect(talk(), true, "a datagram gets through again");
    let mut nowhere = 84;
    // SAFETY: the kernel finds nothing at the address and writes nothing.
    let result = unsafe {
        let socket = tables.socket.as_raw_fd();
        raw::getsockopt(socket, tables.level, INFO, 8 as *mut c_void, &mut nowhere)
    };
    expect((result, errno()), (-1, EFAULT), "a name from nowhere");
}

fn main() {
    if !is_epitaph() {
        skip("the tests' Linux has no ip_tables");
    }
    let one = Machine::new();
    one.on(|| {
        reads_and_changes(false);
        expect(names(true).as_str(), "", "those of IPv6 are others");
        reads_and_changes(true);
        for name in ["names", "matches", "targets"] {
            for family in ["ip", "ip6"] {
                let path = format!("/proc/net/{family}_tables_{name}");
                let mode = must(fs::metadata(&path), &path).permissions().mode();
                expect(mode & 0o777, 0o440, &path);
            }
        }
        let read = |path: &str| must(fs::read_to_string(path), path);
        let has = |path: &str, name: &str| read(path).lines().any(|line| line == name);
        let (matches, targets) = ("/proc/net/ip_tables_matches", "/proc/net/ip_tables_targets");
        expect(has(matches, "conntrack"), true, "a match");
        expect(has(targets, "ERROR"), true, "a target");
        expect(has(matches, "icmp6"), false, "a match of IPv6");
    });
    let other = Machine::new();
    other.on(|| {
        expect(names(false).as_str(), "", "another network has none");
        // Any socket of the family has the options, but no other level does.
        let tables = Tables::new(false);
        let mut datagrams = Tables::new(true);
        datagrams.socket = must(socket(AF_INET6, SOCK_DGRAM), "a socket");
        datagrams.level = 0;
        expect(
            datagrams.info("filter").is_ok(),
            true,
            "IPv4 by a socket of IPv6",
        );
        let mut six = Tables::new(false);
        six.level = 41;
        expect(six.info("filter"), Err(EOPNOTSUPP), "IPv6 by one of IPv4");

        let kept = all_caps() & !cap(NET_ADMIN);
        must(
            capset(kept, all_caps(), 0).map_err(|errno| errno.to_string()),
            "capset",
        );
        expect(tables.info("filter"), Err(EPERM), "reading without a right");
        expect(
            tables.revision(true, "MARK", 2),
            EPERM,
            "asking without a right",
        );
        expect(tables.set(REPLACE, &[]), EPERM, "changing without a right");
    });
}
