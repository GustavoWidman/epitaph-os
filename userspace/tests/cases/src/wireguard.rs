//! WireGuard interfaces, set up and read with the `wireguard` family of
//! generic netlink as `wg` does it, and pairs of machines with a tunnel
//! between them.

use std::cell::Cell;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::OwnedFd;
use std::time::Duration;

use super::fail;
use super::identity::expect;
use super::netlink::{self, *};
use super::networks::*;

pub const NETLINK_GENERIC: i32 = 16;
pub const EPERM: i32 = 1;
pub const EINVAL: i32 = 22;
pub const EBADR: i32 = 53;
pub const EOPNOTSUPP: i32 = 95;
pub const EPFNOSUPPORT: i32 = 96;
pub const EADDRINUSE: i32 = 98;

const CONTROLLER: u16 = 0x10;
const NLA_F_NESTED: u16 = 0x8000;

pub const GET_DEVICE: u8 = 0;
pub const SET_DEVICE: u8 = 1;

/// `WGDEVICE_A_*`.
pub mod device {
    pub const IFINDEX: u16 = 1;
    pub const IFNAME: u16 = 2;
    pub const PRIVATE_KEY: u16 = 3;
    pub const PUBLIC_KEY: u16 = 4;
    pub const FLAGS: u16 = 5;
    pub const LISTEN_PORT: u16 = 6;
    pub const FWMARK: u16 = 7;
    pub const PEERS: u16 = 0x8000 | 8;
    /// `WGDEVICE_F_REPLACE_PEERS`.
    pub const REPLACE_PEERS: u32 = 1;
}

/// `WGPEER_A_*`.
pub mod peer {
    pub const PUBLIC_KEY: u16 = 1;
    pub const PRESHARED_KEY: u16 = 2;
    pub const FLAGS: u16 = 3;
    pub const ENDPOINT: u16 = 4;
    pub const KEEPALIVE_INTERVAL: u16 = 5;
    pub const LAST_HANDSHAKE: u16 = 6;
    pub const RX_BYTES: u16 = 7;
    pub const TX_BYTES: u16 = 8;
    pub const ALLOWED: u16 = 0x8000 | 9;
    pub const PROTOCOL_VERSION: u16 = 10;
    /// `WGPEER_F_*`.
    pub const REMOVE_ME: u32 = 1;
    pub const REPLACE_ALLOWED: u32 = 2;
    pub const UPDATE_ONLY: u32 = 4;
}

/// `WGALLOWEDIP_A_*`.
pub mod allowed {
    pub const FAMILY: u16 = 1;
    pub const ADDRESS: u16 = 2;
    pub const MASK: u16 = 3;
    pub const FLAGS: u16 = 4;
    /// `WGALLOWEDIP_F_REMOVE_ME`.
    pub const REMOVE_ME: u32 = 1;
}

pub type Key = [u8; 32];

/// The head of a generic netlink message.
fn generic(command: u8) -> [u8; 4] {
    [command, 1, 0, 0]
}

/// Attributes that each hold others, one after another.
pub fn list(items: &[Vec<u8>]) -> Vec<u8> {
    let items: Vec<_> = items.iter().map(|item| (NLA_F_NESTED, &item[..])).collect();
    nest(&items)
}

/// The attributes of an allowed IP written as `10.0.0.0/8`.
pub fn allow(text: &str) -> Vec<u8> {
    let (address, mask) = prefix(text);
    let (family, octets) = octets(address);
    nest(&[
        (allowed::FAMILY, &u16::from(family).to_ne_bytes()),
        (allowed::ADDRESS, &octets),
        (allowed::MASK, &[mask]),
    ])
}

/// Several of them, as a peer has them.
pub fn allow_all(texts: &[&str]) -> Vec<u8> {
    list(&texts.iter().map(|text| allow(text)).collect::<Vec<_>>())
}

/// `struct sockaddr_in` or `sockaddr_in6` of `text`.
pub fn endpoint(text: &str) -> Vec<u8> {
    let address: SocketAddr = text.parse().unwrap();
    let (family, octets) = octets(address.ip());
    let mut bytes = u16::from(family).to_ne_bytes().to_vec();
    bytes.extend(address.port().to_be_bytes());
    match address {
        SocketAddr::V4(_) => {
            bytes.extend(octets);
            bytes.extend([0; 8]);
        }
        SocketAddr::V6(v6) => {
            bytes.extend(v6.flowinfo().to_be_bytes());
            bytes.extend(octets);
            bytes.extend(v6.scope_id().to_ne_bytes());
        }
    }
    bytes
}

fn read_endpoint(bytes: &[u8]) -> SocketAddr {
    let port = u16::from_be_bytes([bytes[2], bytes[3]]);
    match bytes.len() {
        16 => {
            let octets: [u8; 4] = bytes[4..8].try_into().unwrap();
            (octets, port).into()
        }
        28 => {
            let octets: [u8; 16] = bytes[8..24].try_into().unwrap();
            (octets, port).into()
        }
        length => fail(format!("an endpoint of {length} bytes")),
    }
}

/// What a dump says of an interface.
#[derive(Debug, Default, PartialEq)]
pub struct Shown {
    pub port: u16,
    pub mark: u32,
    pub private: Option<Key>,
    pub public: Option<Key>,
    pub peers: Vec<ShownPeer>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ShownPeer {
    pub key: Key,
    pub preshared: Key,
    pub endpoint: Option<SocketAddr>,
    pub interval: u16,
    /// In seconds since 1970, zero if there was none.
    pub last_handshake: u64,
    pub received: u64,
    pub sent: u64,
    pub allowed: Vec<String>,
}

fn attributes(bytes: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let message = Message {
        kind: 0,
        flags: 0,
        seq: 0,
        body: bytes.to_vec(),
    };
    message.attrs(0)
}

fn word(bytes: &[u8]) -> u64 {
    let mut whole = [0; 8];
    whole[..bytes.len()].copy_from_slice(bytes);
    u64::from_le_bytes(whole)
}

fn key(bytes: &[u8]) -> Key {
    match bytes.try_into() {
        Ok(key) => key,
        Err(_) => fail(format!("a key of {} bytes", bytes.len())),
    }
}

fn read_allowed(bytes: &[u8]) -> String {
    let attributes = attributes(bytes);
    let kinds: Vec<_> = attributes.iter().map(|(kind, _)| *kind).collect();
    expect(
        kinds,
        vec![allowed::MASK, allowed::FAMILY, allowed::ADDRESS],
        "the attributes of an allowed IP",
    );
    let octets = &attributes[2].1;
    let address: IpAddr = match octets.len() {
        4 => <[u8; 4]>::try_from(&octets[..]).unwrap().into(),
        _ => <[u8; 16]>::try_from(&octets[..]).unwrap().into(),
    };
    format!("{address}/{}", attributes[0].1[0])
}

fn read_peer(bytes: &[u8]) -> ShownPeer {
    let mut shown = ShownPeer::default();
    for (kind, value) in attributes(bytes) {
        match kind {
            peer::PUBLIC_KEY => shown.key = key(&value),
            peer::PRESHARED_KEY => shown.preshared = key(&value),
            peer::ENDPOINT => shown.endpoint = Some(read_endpoint(&value)),
            peer::KEEPALIVE_INTERVAL => shown.interval = word(&value) as u16,
            peer::LAST_HANDSHAKE => shown.last_handshake = word(&value[..8]),
            peer::RX_BYTES => shown.received = word(&value),
            peer::TX_BYTES => shown.sent = word(&value),
            peer::PROTOCOL_VERSION => expect(word(&value), 1, "the version of the protocol"),
            kind if kind | NLA_F_NESTED == peer::ALLOWED => {
                let items = attributes(&value);
                shown.allowed = items.iter().map(|(_, item)| read_allowed(item)).collect();
            }
            kind => fail(format!("attribute {kind} of a peer")),
        }
    }
    shown
}

/// Generic netlink on one machine.
pub struct Control {
    fd: OwnedFd,
    family: u16,
    seq: Cell<u32>,
}

impl Control {
    pub fn new(machine: &Machine) -> Control {
        let fd = machine.on(|| netlink::open_of(NETLINK_GENERIC, 0));
        let mut control = Control {
            fd,
            family: CONTROLLER,
            seq: Cell::new(1),
        };
        let told = control.family();
        control.family = word(&told.attr(4, 1).unwrap()) as u16;
        control
    }

    fn next(&self) -> u32 {
        self.seq.set(self.seq.get() + 1);
        self.seq.get()
    }

    /// What the controller tells of the family.
    pub fn family(&self) -> Message {
        let request = Request::new(CONTROLLER, 0, self.next(), &[3, 2, 0, 0]);
        request.attr(2, b"wireguard\0").send(&self.fd);
        let messages = receive(&self.fd);
        match &messages[..] {
            [message] if message.kind == CONTROLLER => message.clone(),
            _ => fail("there is no family called wireguard"),
        }
    }

    /// Sends `command` with `attributes` and returns the error.
    pub fn ask(&self, command: u8, flags: u16, attributes: &[(u16, &[u8])]) -> i32 {
        let seq = self.next();
        let request = Request::new(self.family, NLM_F_ACK | flags, seq, &generic(command));
        netlink::ask(&self.fd, with(request, attributes), self.family, seq)
    }

    /// Sends a change that fails, and returns the answer, which quotes it.
    pub fn quoted(&self, attributes: &[(u16, &[u8])]) -> Vec<u8> {
        let request = Request::new(self.family, NLM_F_ACK, self.next(), &generic(SET_DEVICE));
        with(request, attributes).send(&self.fd);
        match &receive(&self.fd)[..] {
            [answer] if answer.error().0 != 0 => answer.body.clone(),
            _ => fail("a change that should fail"),
        }
    }

    /// Changes interface `name` and returns the error.
    pub fn try_set(&self, name: &str, attributes: &[(u16, &[u8])]) -> i32 {
        let name = [name.as_bytes(), &[0]].concat();
        let mut all = vec![(device::IFNAME, &name[..])];
        all.extend(attributes);
        self.ask(SET_DEVICE, 0, &all)
    }

    pub fn set(&self, name: &str, attributes: &[(u16, &[u8])]) {
        expect(self.try_set(name, attributes), 0, "a change");
    }

    /// Changes the peer `key` of interface `name`, or adds it, and returns
    /// the error.
    pub fn try_peer(&self, name: &str, key: &Key, attributes: &[(u16, &[u8])]) -> i32 {
        let mut all = vec![(peer::PUBLIC_KEY, &key[..])];
        all.extend(attributes);
        self.try_set(name, &[(device::PEERS, &list(&[nest(&all)]))])
    }

    pub fn peer(&self, name: &str, key: &Key, attributes: &[(u16, &[u8])]) {
        expect(self.try_peer(name, key, attributes), 0, "a peer");
    }

    pub fn remove_peer(&self, name: &str, key: &Key) {
        self.peer(name, key, &[(peer::FLAGS, &peer::REMOVE_ME.to_ne_bytes())]);
    }

    fn dump_of(&self, name: &str) -> (Request, u32) {
        let seq = self.next();
        let name = [name.as_bytes(), &[0]].concat();
        let request = Request::new(self.family, NLM_F_DUMP, seq, &generic(GET_DEVICE));
        (request.attr(device::IFNAME, &name), seq)
    }

    /// Asks what interface `name` is like and leaves the answer, which has its
    /// keys, unread.
    pub fn leave_unread(&self, name: &str) {
        self.dump_of(name).0.send(&self.fd);
    }

    /// The messages that a dump of interface `name` consists of.
    pub fn messages(&self, name: &str) -> Vec<Message> {
        let (request, seq) = self.dump_of(name);
        dump(&self.fd, request, self.family, seq)
    }

    /// The same, with something that happens after the first of them came.
    pub fn messages_around(&self, name: &str, change: impl FnOnce()) -> Vec<Message> {
        let (request, _) = self.dump_of(name);
        request.send(&self.fd);
        let mut messages = receive(&self.fd);
        change();
        while messages.last().is_none_or(|last| last.kind != NLMSG_DONE) {
            messages.extend(receive(&self.fd));
        }
        messages
    }

    /// What interface `name` is like, put together as `wg` does it.
    pub fn get(&self, name: &str) -> Shown {
        let mut shown = Shown::default();
        for message in self.messages(name) {
            for (kind, value) in message.attrs(4) {
                match kind {
                    device::LISTEN_PORT => shown.port = word(&value) as u16,
                    device::FWMARK => shown.mark = word(&value) as u32,
                    device::IFINDEX => {}
                    device::IFNAME => {
                        expect(&value[..value.len() - 1], name.as_bytes(), "a name");
                    }
                    device::PRIVATE_KEY => shown.private = Some(key(&value)),
                    device::PUBLIC_KEY => shown.public = Some(key(&value)),
                    kind if kind | NLA_F_NESTED == device::PEERS => {
                        for (_, value) in attributes(&value) {
                            let read = read_peer(&value);
                            match shown.peers.last_mut() {
                                Some(last) if last.key == read.key => {
                                    last.allowed.extend(read.allowed);
                                }
                                _ => shown.peers.push(read),
                            }
                        }
                    }
                    kind => fail(format!("attribute {kind} of an interface")),
                }
            }
        }
        shown
    }
}

/// A machine with the WireGuard interface `wg0`.
pub struct End {
    pub machine: Machine,
    pub control: Control,
    /// Its public key.
    pub key: Key,
}

/// The port that every end listens on.
pub const PORT: u16 = 51820;

impl End {
    /// Gives `machine` the interface with the private key `secret` and
    /// `addresses`.
    pub fn new(machine: Machine, secret: Key, addresses: &[&str]) -> End {
        let control = Control::new(&machine);
        let mut end = End {
            machine,
            control,
            key: [0; 32],
        };
        end.begin(secret, addresses);
        end
    }

    /// Makes the interface.
    pub fn begin(&mut self, secret: Key, addresses: &[&str]) {
        expect(
            self.machine.add("wireguard", "wg0", &[], &[]),
            0,
            "a WireGuard interface",
        );
        let port = PORT.to_ne_bytes();
        let settings = [
            (device::PRIVATE_KEY, &secret[..]),
            (device::LISTEN_PORT, &port[..]),
        ];
        self.control.set("wg0", &settings);
        self.key = self.control.get("wg0").public.unwrap();
        self.machine.raise("wg0");
        for address in addresses {
            self.machine.address("wg0", address);
        }
    }

    /// Makes `other` a peer that is at `at`, if that is known, and has
    /// `allowed`.
    pub fn befriend(&self, other: &Key, at: Option<&str>, allowed: &[&str]) {
        let allowed = allow_all(allowed);
        let at = at.map(endpoint);
        let mut attributes = vec![(peer::ALLOWED, &allowed[..])];
        attributes.extend(at.as_ref().map(|at| (peer::ENDPOINT, &at[..])));
        self.control.peer("wg0", other, &attributes);
    }

    /// The only peer.
    pub fn only_peer(&self) -> ShownPeer {
        let peers = self.control.get("wg0").peers;
        match &peers[..] {
            [peer] => peer.clone(),
            peers => fail(format!("{} peers instead of one", peers.len())),
        }
    }

    /// Checks that a datagram gets to `address` of `other` in time.
    pub fn reaches(&self, other: &End, address: &str) {
        let came = self
            .machine
            .reaches(&other.machine, address, Duration::from_secs(8));
        expect(came, true, &format!("a datagram to {address}"));
    }
}

/// Two machines on a wire, `10.7.0.1` and `10.7.0.2` with `fd07::1` and
/// `fd07::2`, that have `10.8.0.1` and `10.8.0.2`, `fd08::1` and `fd08::2` in
/// a tunnel. The first knows where the second is, by its IPv6 address if
/// `v6`.
pub fn pair(v6: bool) -> (End, End) {
    let (near, far) = (Machine::new(), Machine::new());
    near.join("wire", &far, "wire");
    for (machine, n) in [(&near, 1), (&far, 2)] {
        machine.address("wire", &format!("10.7.0.{n}/24"));
        machine.address("wire", &format!("fd07::{n}/64"));
    }
    let near = End::new(near, [1; 32], &["10.8.0.1/24", "fd08::1/64"]);
    let far = End::new(far, [2; 32], &["10.8.0.2/24", "fd08::2/64"]);
    let at = if v6 {
        "[fd07::2]:51820"
    } else {
        "10.7.0.2:51820"
    };
    near.befriend(&far.key, Some(at), &["10.8.0.2/32", "fd08::2/128"]);
    far.befriend(&near.key, None, &["10.8.0.1/32", "fd08::1/128"]);
    (near, far)
}
