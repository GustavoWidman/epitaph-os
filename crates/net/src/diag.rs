//! The messages of `NETLINK_SOCK_DIAG`, by which `ss` lists sockets, and the
//! programs it sends along to choose among them.

use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::{
    ip,
    netlink::{Body, Room},
};

/// `SOCK_DIAG_BY_FAMILY`, the type of every answer too, and `SOCK_DESTROY`.
pub const BY_FAMILY: u16 = 20;
pub const DESTROY: u16 = 21;

/// A cookie that names no socket in particular.
pub const ANY_COOKIE: u64 = u64::MAX;

const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;

/// `INET_DIAG_*`, the attributes of an internet socket. A request asks for
/// the first ones with a bit each.
pub mod inet {
    pub const BYTECODE: u16 = 1;

    pub const MEMORY: u16 = 1;
    pub const INFO: u16 = 2;
    pub const CONGESTION: u16 = 4;
    pub const TOS: u16 = 5;
    pub const TCLASS: u16 = 6;
    pub const SOCKET_MEMORY: u16 = 7;
    pub const SHUTDOWN: u16 = 8;
    pub const V6ONLY: u16 = 11;
    pub const MARK: u16 = 15;
    pub const SOCKOPT: u16 = 22;
}

/// `UNIX_DIAG_*`, and the `UDIAG_SHOW_*` bits that ask for them.
pub mod unix {
    pub const NAME: u16 = 0;
    pub const VFS: u16 = 1;
    pub const PEER: u16 = 2;
    pub const PENDING: u16 = 3;
    pub const QUEUES: u16 = 4;
    pub const MEMORY: u16 = 5;
    pub const SHUTDOWN: u16 = 6;
    pub const UID: u16 = 7;

    pub const SHOW_NAME: u32 = 1;
    pub const SHOW_VFS: u32 = 1 << 1;
    pub const SHOW_PEER: u32 = 1 << 2;
    pub const SHOW_PENDING: u32 = 1 << 3;
    pub const SHOW_QUEUES: u32 = 1 << 4;
    pub const SHOW_MEMORY: u32 = 1 << 5;
    pub const SHOW_UID: u32 = 1 << 6;
}

/// `NETLINK_DIAG_*` and `NDIAG_SHOW_*`.
pub mod netlink {
    pub const MEMORY: u16 = 0;
    pub const GROUPS: u16 = 1;

    pub const SHOW_MEMORY: u32 = 1;
    pub const SHOW_GROUPS: u32 = 1 << 1;

    /// The protocol that stands for all.
    pub const EVERY_PROTOCOL: u8 = 255;
}

/// `PACKET_DIAG_*` and `PACKET_SHOW_*`.
pub mod packet {
    pub const INFO: u16 = 0;
    pub const RECEIVE_RING: u16 = 2;
    pub const UID: u16 = 5;
    pub const MEMORY: u16 = 6;

    pub const SHOW_INFO: u32 = 1;
    pub const SHOW_RINGS: u32 = 1 << 2;
    pub const SHOW_MEMORY: u32 = 1 << 4;
}

fn word(bytes: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes(bytes[at..at + 4].try_into().expect("4 bytes"))
}

fn address(v6: bool, bytes: &[u8]) -> IpAddr {
    if v6 {
        let octets: [u8; 16] = bytes[..16].try_into().expect("16 bytes");
        ip::unmap(Ipv6Addr::from(octets).into())
    } else {
        let octets: [u8; 4] = bytes[..4].try_into().expect("4 bytes");
        Ipv4Addr::from(octets).into()
    }
}

/// `struct inet_diag_sockid`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SocketId {
    pub local: SocketAddr,
    pub remote: SocketAddr,
    /// The interface it is bound to, or zero.
    pub index: u32,
    pub cookie: u64,
}

impl SocketId {
    const LEN: usize = 48;

    fn parse(v6: bool, bytes: &[u8]) -> SocketId {
        let port = |at: usize| u16::from_be_bytes([bytes[at], bytes[at + 1]]);
        SocketId {
            local: SocketAddr::new(address(v6, &bytes[4..]), port(0)),
            remote: SocketAddr::new(address(v6, &bytes[20..]), port(2)),
            index: word(bytes, 36),
            cookie: u64::from(word(bytes, 40)) | u64::from(word(bytes, 44)) << 32,
        }
    }

    fn emit(&self, v6: bool, out: &mut Room) {
        out.extend(self.local.port().to_be_bytes());
        out.extend(self.remote.port().to_be_bytes());
        for end in [self.local, self.remote] {
            out.extend(octets(v6, end.ip()));
        }
        out.extend(self.index.to_ne_bytes());
        out.extend((self.cookie as u32).to_ne_bytes());
        out.extend(((self.cookie >> 32) as u32).to_ne_bytes());
    }
}

/// The address of a socket of IPv6 if `v6`, which has IPv4 ones mapped, or
/// of IPv4.
fn octets(v6: bool, address: IpAddr) -> [u8; 16] {
    let mut octets = [0; 16];
    match address {
        IpAddr::V4(v4) if !v6 => octets[..4].copy_from_slice(&v4.octets()),
        address => octets = ip::map(address).octets(),
    }
    octets
}

/// `struct inet_diag_req_v2`, what sockets a program wants to know of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InetRequest {
    pub family: u8,
    pub protocol: u8,
    /// A bit for each attribute wanted, the lowest for the first.
    pub extensions: u8,
    /// A bit for each TCP state wanted, by its number.
    pub states: u32,
    /// The one socket wanted, if it is no list.
    pub id: SocketId,
}

impl InetRequest {
    pub fn wants(&self, attribute: u16) -> bool {
        (1..=8).contains(&attribute) && self.extensions & 1 << (attribute - 1) != 0
    }
}

impl Body for InetRequest {
    const LEN: usize = 8 + SocketId::LEN;

    fn parse(bytes: &[u8]) -> InetRequest {
        InetRequest {
            family: bytes[0],
            protocol: bytes[1],
            extensions: bytes[2],
            states: word(bytes, 4),
            id: SocketId::parse(bytes[0] == AF_INET6, &bytes[8..]),
        }
    }

    fn emit(&self, out: &mut Room) {
        out.extend([self.family, self.protocol, self.extensions, 0]);
        out.extend(self.states.to_ne_bytes());
        self.id.emit(self.family == AF_INET6, out);
    }
}

/// `struct inet_diag_msg`, an internet socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InetBody {
    pub family: u8,
    pub state: u8,
    /// Which timer runs, as Linux numbers them, what it tried already and
    /// the milliseconds left.
    pub timer: u8,
    pub tries: u8,
    pub expires: u32,
    pub id: SocketId,
    pub receive_queue: u32,
    pub send_queue: u32,
    pub uid: u32,
    pub inode: u32,
}

impl Body for InetBody {
    const LEN: usize = 24 + SocketId::LEN;

    fn parse(bytes: &[u8]) -> InetBody {
        InetBody {
            family: bytes[0],
            state: bytes[1],
            timer: bytes[2],
            tries: bytes[3],
            id: SocketId::parse(bytes[0] == AF_INET6, &bytes[4..]),
            expires: word(bytes, 52),
            receive_queue: word(bytes, 56),
            send_queue: word(bytes, 60),
            uid: word(bytes, 64),
            inode: word(bytes, 68),
        }
    }

    fn emit(&self, out: &mut Room) {
        out.extend([self.family, self.state, self.timer, self.tries]);
        self.id.emit(self.family == AF_INET6, out);
        for word in [
            self.expires,
            self.receive_queue,
            self.send_queue,
            self.uid,
            self.inode,
        ] {
            out.extend(word.to_ne_bytes());
        }
    }
}

/// `struct unix_diag_req`, `netlink_diag_req` and `packet_diag_req`, which
/// are alike but for the states only the first has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalRequest {
    pub family: u8,
    pub protocol: u8,
    pub states: u32,
    pub inode: u32,
    pub show: u32,
    pub cookie: u64,
}

impl LocalRequest {
    /// Reads a request with states or without; `None` for a short one.
    pub fn read(bytes: &[u8], states: bool) -> Option<LocalRequest> {
        let at = if states { 8 } else { 4 };
        let bytes = bytes.get(..at + 16)?;
        Some(LocalRequest {
            family: bytes[0],
            protocol: bytes[1],
            states: if states { word(bytes, 4) } else { u32::MAX },
            inode: word(bytes, at),
            show: word(bytes, at + 4),
            cookie: u64::from(word(bytes, at + 8)) | u64::from(word(bytes, at + 12)) << 32,
        })
    }
}

/// The bodies of their answers, in bytes as they are.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LocalBody(pub Vec<u8>);

impl LocalBody {
    /// Four bytes whose meaning the family gives, the words after them, and
    /// the cookie.
    pub fn new(first: [u8; 4], words: &[u32], cookie: u64) -> LocalBody {
        let mut bytes = first.to_vec();
        let cookie = [cookie as u32, (cookie >> 32) as u32];
        bytes.extend(words.iter().chain(&cookie).flat_map(|w| w.to_ne_bytes()));
        LocalBody(bytes)
    }
}

impl Body for LocalBody {
    const LEN: usize = 16;

    fn parse(bytes: &[u8]) -> LocalBody {
        LocalBody(bytes.to_vec())
    }

    fn emit(&self, out: &mut Room) {
        out.extend_from_slice(&self.0);
    }
}

/// What a [`Filter`] looks at of a socket.
#[derive(Clone, Copy, Debug)]
pub struct Seen {
    pub v6: bool,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub index: u32,
    pub mark: u32,
    /// The kernel chose the port.
    pub automatic: bool,
}

/// The operations of a filter, `INET_DIAG_BC_*`.
mod op {
    pub const NOP: u8 = 0;
    pub const JUMP: u8 = 1;
    pub const SOURCE_AT_LEAST: u8 = 2;
    pub const SOURCE_AT_MOST: u8 = 3;
    pub const DESTINATION_AT_LEAST: u8 = 4;
    pub const DESTINATION_AT_MOST: u8 = 5;
    pub const AUTOMATIC: u8 = 6;
    pub const SOURCE: u8 = 7;
    pub const DESTINATION: u8 = 8;
    pub const DEVICE: u8 = 9;
    pub const MARK: u8 = 10;
    pub const SOURCE_PORT: u8 = 11;
    pub const DESTINATION_PORT: u8 = 12;
}

/// The size of an operation without its operands: the code, the bytes to
/// go on by if it holds, and those if not.
const OP: usize = 4;

/// A program that chooses sockets: each operation goes on to a later one,
/// and what comes to its end exactly is chosen.
#[derive(Clone, Debug)]
pub struct Filter(Vec<u8>);

impl Filter {
    /// The program in `bytes`, unless an operation is unknown, lacks its
    /// operands or does not go on.
    pub fn parse(bytes: Vec<u8>) -> Option<Filter> {
        let mut at = 0;
        while at < bytes.len() {
            let rest = &bytes[at..];
            let (&code, yes, no) = (rest.first()?, *rest.get(1)?, rest.get(2..4)?);
            let no = usize::from(u16::from_ne_bytes([no[0], no[1]]));
            let least = match code {
                op::NOP | op::JUMP | op::AUTOMATIC => OP,
                op::SOURCE_AT_LEAST
                | op::SOURCE_AT_MOST
                | op::DESTINATION_AT_LEAST
                | op::DESTINATION_AT_MOST
                | op::SOURCE_PORT
                | op::DESTINATION_PORT
                | op::DEVICE => OP + 4,
                op::MARK => OP + 8,
                op::SOURCE | op::DESTINATION => {
                    let bits = match rest.get(OP)? {
                        0 => 0,
                        &AF_INET => 32,
                        &AF_INET6 => 128,
                        _ => return None,
                    };
                    let prefix = *rest.get(OP + 1)?;
                    if prefix > bits {
                        return None;
                    }
                    OP + 8 + usize::from(bits) / 8
                }
                _ => return None,
            };
            let goes_on = |by: usize| by >= least && by <= rest.len() + OP && by.is_multiple_of(OP);
            let yes = usize::from(yes);
            if rest.len() < least || !goes_on(yes) || (code != op::NOP && !goes_on(no)) {
                return None;
            }
            at += yes;
        }
        Some(Filter(bytes))
    }

    /// Whether the program chooses `socket`.
    pub fn keeps(&self, socket: &Seen) -> bool {
        let program = &self.0;
        let mut at = 0;
        while at < program.len() {
            let Some(next) = step(&program[at..], socket) else {
                return false;
            };
            at += next;
        }
        at == program.len()
    }
}

/// Runs the operation at the front of `program`: the bytes to go on by, or
/// `None` for one that is broken.
fn step(program: &[u8], socket: &Seen) -> Option<usize> {
    let half = |at: usize| {
        Some(u16::from_ne_bytes(
            program.get(at..at + 2)?.try_into().ok()?,
        ))
    };
    let number = |at: usize| {
        Some(u32::from_ne_bytes(
            program.get(at..at + 4)?.try_into().ok()?,
        ))
    };
    // A port is where the next operation's second jump would be.
    let port = || half(OP + 2);
    let holds = match *program.first()? {
        op::NOP => true,
        op::JUMP => false,
        op::SOURCE_AT_LEAST => socket.local.port() >= port()?,
        op::SOURCE_AT_MOST => socket.local.port() <= port()?,
        op::SOURCE_PORT => socket.local.port() == port()?,
        op::DESTINATION_AT_LEAST => socket.remote.port() >= port()?,
        op::DESTINATION_AT_MOST => socket.remote.port() <= port()?,
        op::DESTINATION_PORT => socket.remote.port() == port()?,
        op::AUTOMATIC => socket.automatic,
        op::DEVICE => number(OP)? == socket.index,
        op::MARK => socket.mark & number(OP + 4)? == number(OP)?,
        code @ (op::SOURCE | op::DESTINATION) => {
            let end = if code == op::SOURCE {
                socket.local
            } else {
                socket.remote
            };
            host_matches(program.get(OP..)?, socket.v6, end)?
        }
        _ => return None,
    };
    let by = if holds {
        usize::from(*program.get(1)?)
    } else {
        usize::from(half(2)?)
    };
    (by >= OP).then_some(by)
}

/// Whether `end` of a socket, of IPv6 if `v6`, is what the `struct
/// inet_diag_hostcond` in `condition` says.
fn host_matches(condition: &[u8], v6: bool, end: SocketAddr) -> Option<bool> {
    let (family, prefix) = (*condition.first()?, usize::from(*condition.get(1)?));
    let port = i32::from_ne_bytes(condition.get(4..8)?.try_into().ok()?);
    if port != -1 && port != i32::from(end.port()) {
        return Some(false);
    }
    let mut address = &octets(v6, end.ip())[..];
    match family {
        AF_INET if v6 => {
            // An IPv4 address that an IPv6 socket has.
            if !end.is_ipv4() {
                return Some(false);
            }
            address = &address[12..];
        }
        AF_INET6 if !v6 => return Some(false),
        _ => {}
    }
    let wanted = condition.get(8..)?;
    let (whole, bits) = (prefix / 8, prefix % 8);
    if wanted.get(..whole)? != address.get(..whole)? {
        return Some(false);
    }
    if bits == 0 {
        return Some(true);
    }
    let mask = 0xffu8 << (8 - bits);
    Some((wanted.get(whole)? ^ address.get(whole)?) & mask == 0)
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;
    use crate::netlink::{Header, Writer, HEADER};

    fn socket(local: &str, remote: &str) -> Seen {
        let (local, remote): (SocketAddr, SocketAddr) =
            (local.parse().unwrap(), remote.parse().unwrap());
        Seen {
            v6: local.is_ipv6(),
            local,
            remote,
            index: 3,
            mark: 0x12,
            automatic: false,
        }
    }

    fn operation(code: u8, yes: u8, no: u16, operands: &[u8]) -> Vec<u8> {
        let mut bytes = vec![code, yes];
        bytes.extend(no.to_ne_bytes());
        bytes.extend_from_slice(operands);
        bytes
    }

    /// The port operand, a third operation's second jump.
    fn port(port: u16) -> Vec<u8> {
        [[0, 0], port.to_ne_bytes()].concat()
    }

    fn host(family: u8, prefix: u8, port: i32, address: &[u8]) -> Vec<u8> {
        let mut bytes = vec![family, prefix, 0, 0];
        bytes.extend(port.to_ne_bytes());
        bytes.extend_from_slice(address);
        bytes
    }

    fn keeps(program: &[u8], socket: &Seen) -> bool {
        Filter::parse(program.to_vec())
            .expect("a program")
            .keeps(socket)
    }

    #[test]
    fn ports_are_compared() {
        let ssh = socket("10.0.0.1:22", "10.0.0.2:40000");
        // What fails goes on past the end.
        let one = |code, number| operation(code, 8, 12, &port(number));
        for (code, number, kept) in [
            (op::SOURCE_PORT, 22, true),
            (op::SOURCE_PORT, 23, false),
            (op::SOURCE_AT_LEAST, 23, false),
            (op::SOURCE_AT_MOST, 23, true),
            (op::DESTINATION_PORT, 40_000, true),
            (op::DESTINATION_AT_LEAST, 1024, true),
            (op::DESTINATION_AT_MOST, 1024, false),
        ] {
            assert_eq!(keeps(&one(code, number), &ssh), kept, "{code} {number}");
        }
    }

    #[test]
    fn either_of_two_holds_by_a_jump() {
        // `sport = 22 or sport = 80`: the first, if it holds, jumps over the
        // second.
        let mut program = operation(op::SOURCE_PORT, 8, 12, &port(22));
        program.extend(operation(op::JUMP, 4, 12, &[]));
        program.extend(operation(op::SOURCE_PORT, 8, 12, &port(80)));
        for (local, kept) in [
            ("1.1.1.1:22", true),
            ("1.1.1.1:80", true),
            ("1.1.1.1:443", false),
        ] {
            assert_eq!(
                keeps(&program, &socket(local, "2.2.2.2:9")),
                kept,
                "{local}"
            );
        }
    }

    #[test]
    fn hosts_are_compared_by_prefix() {
        let one = |operands: &[u8]| {
            let length = OP + operands.len();
            operation(op::SOURCE, length as u8, length as u16 + 4, operands)
        };
        let net = one(&host(AF_INET, 20, -1, &[10, 1, 16, 0]));
        assert!(keeps(&net, &socket("10.1.31.9:5", "2.2.2.2:9")));
        assert!(!keeps(&net, &socket("10.1.32.9:5", "2.2.2.2:9")));
        let mut mapped = socket("10.1.31.9:5", "2.2.2.2:9");
        mapped.v6 = true;
        assert!(keeps(&net, &mapped));
        assert!(!keeps(&net, &socket("[fe80::1]:5", "[::1]:9")));
        let wrong_port = one(&host(AF_INET, 20, 6, &[10, 1, 16, 0]));
        assert!(!keeps(&wrong_port, &socket("10.1.31.9:5", "2.2.2.2:9")));
        let any = one(&host(0, 0, 5, &[]));
        assert!(keeps(&any, &socket("[fe80::1]:5", "[::1]:9")));
    }

    #[test]
    fn marks_and_devices_are_compared() {
        let seen = socket("10.0.0.1:22", "10.0.0.2:40000");
        let words = |words: &[u32]| -> Vec<u8> {
            words.iter().flat_map(|word| word.to_ne_bytes()).collect()
        };
        assert!(keeps(&operation(op::DEVICE, 8, 12, &words(&[3])), &seen));
        assert!(!keeps(&operation(op::DEVICE, 8, 12, &words(&[4])), &seen));
        assert!(keeps(
            &operation(op::MARK, 12, 16, &words(&[2, 0xf])),
            &seen
        ));
        assert!(!keeps(
            &operation(op::MARK, 12, 16, &words(&[2, 0xff])),
            &seen
        ));
    }

    #[test]
    fn broken_programs_are_refused() {
        for program in [
            vec![op::NOP],
            operation(op::NOP, 0, 0, &[]),
            operation(op::NOP, 3, 0, &[]),
            operation(op::NOP, 12, 0, &[]),
            operation(op::JUMP, 4, 0, &[]),
            operation(op::JUMP, 4, 2, &[]),
            operation(op::SOURCE_PORT, 4, 8, &[]),
            operation(op::SOURCE, 12, 12, &host(7, 0, 0, &[])),
            operation(op::SOURCE, 12, 12, &host(AF_INET, 33, 0, &[])),
            operation(op::SOURCE, 16, 16, &host(AF_INET6, 8, 0, &[1, 2, 3, 4])),
            operation(99, 4, 4, &[]),
        ] {
            assert!(Filter::parse(program.clone()).is_none(), "{program:?}");
        }
        assert!(Filter::parse(Vec::new()).is_some());
    }

    /// Whatever a program is, running it ends.
    #[test]
    fn any_program_ends() {
        let mut seed = 0x1234_5678_9abc_def0u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed as u8
        };
        let seen = socket("10.0.0.1:22", "10.0.0.2:40000");
        let mut parsed = 0;
        for _ in 0..200_000 {
            let length = usize::from(next() % 8) * 4;
            let program: Vec<u8> = (0..length)
                .map(|at| match at % 4 {
                    0 => next() % 14,
                    1 => next() % 8 * 4,
                    2 => next() % 8 * 4,
                    _ => 0,
                })
                .collect();
            if let Some(filter) = Filter::parse(program) {
                parsed += 1;
                filter.keeps(&seen);
            }
        }
        assert!(parsed > 1000);
    }

    #[test]
    fn sockets_are_written_as_they_are_read() {
        for (family, local, remote) in [
            (AF_INET, "10.0.0.1:22", "10.0.0.2:40000"),
            (AF_INET6, "[fe80::1]:22", "[fe80::2]:40000"),
            (AF_INET6, "10.0.0.1:22", "10.0.0.2:40000"),
        ] {
            let body = InetBody {
                family,
                state: 1,
                timer: 2,
                tries: 3,
                expires: 4,
                id: SocketId {
                    local: local.parse().unwrap(),
                    remote: remote.parse().unwrap(),
                    index: 5,
                    cookie: 0x0123_4567_89ab_cdef,
                },
                receive_queue: 6,
                send_queue: 7,
                uid: 8,
                inode: 9,
            };
            let mut writer = Writer::new(usize::MAX);
            writer.message(Header::default(), &body, |_| ());
            let bytes = writer.into_bytes();
            assert_eq!(bytes.len(), HEADER + InetBody::LEN);
            assert_eq!(InetBody::parse(&bytes[HEADER..]), body);
        }
    }
}
