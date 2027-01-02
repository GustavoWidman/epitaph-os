//! A machine around the filter, messages to it and packets through it.
#![allow(dead_code)]

use std::{
    cell::{Cell, RefCell},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::Duration,
};

use abi::Errno;
use filter::{
    conntrack::{record as connections, settings::Setting, Space},
    context::{Context, Device, Hook, Host, Id, Lookup, Meta, Origin, Query, Route, Socket},
    hooks::Outcome,
    record::{self, Unfit},
    ruleset::{self, Ack, Limits, Ruleset},
    set::Leaving,
    wire::{Answer, Asker, Generic, Put},
};
use net::{
    bytes::{Bytes, Packet},
    ip::{self, Datagram},
    netlink::{flags, messages, AttributeWriter, Header, Writer},
    Instant,
};

pub const ASKER: Asker = Asker {
    port: 7,
    pid: 7,
    name: *b"test\0\0\0\0\0\0\0\0\0\0\0\0",
};

pub const LIMITS: Limits = Limits {
    memory: 16 << 20,
    steps: 1 << 20,
};

thread_local! {
    /// How many requests for memory go well before there is none any more.
    pub static UNTIL_REFUSED: Cell<Option<usize>> = const { Cell::new(None) };
    /// What to do when the filter looks for memory.
    pub static ON_LOOK: Cell<Option<fn()>> = const { Cell::new(None) };
}

/// Whether there is nothing for this request, of those that the thread makes.
pub fn is_refused() -> bool {
    let left = UNTIL_REFUSED.get();
    UNTIL_REFUSED.set(left.map(|left| left.saturating_sub(1)));
    left == Some(0)
}

/// An interface.
pub struct Link(pub u32, pub &'static str);

impl Device for Link {
    fn index(&self) -> u32 {
        self.0
    }

    fn name(&self) -> [u8; 16] {
        padded(self.1)
    }

    fn kind(&self) -> u16 {
        const ETHERNET: u16 = 1;
        const LOOPBACK: u16 = 772;
        if self.1 == "lo" {
            LOOPBACK
        } else {
            ETHERNET
        }
    }
}

pub fn padded(name: &str) -> [u8; 16] {
    let mut bytes = [0; 16];
    bytes[..name.len()].copy_from_slice(name.as_bytes());
    bytes
}

/// The inside, where 10.0.0.0/24 is.
pub static INSIDE: Link = Link(2, "in0");
/// The outside, with everything else.
pub static OUTSIDE: Link = Link(3, "out0");

/// A router with 10.0.0.1 on the inside and 192.0.2.1 on the outside, and
/// the same with IPv6.
pub struct Machine {
    pub ipsets: filter::ipset::Sets,
    pub recent: filter::recent::Lists,
    pub most_connections: Cell<usize>,
    pub now: Cell<Duration>,
    random: Cell<u32>,
    pub lines: RefCell<Vec<String>>,
    /// NFLOG group and optional rule copy limit in bytes.
    pub copies: RefCell<Vec<(u16, Option<u32>)>>,
    /// The sockets that a packet comes from and is for.
    pub sender: Cell<Option<Socket>>,
    pub receiver: Cell<Option<Socket>>,
    /// The 1000 users and groups from this one on are those that rules know,
    /// by numbers from zero.
    pub first_id: Cell<Option<u32>>,
    /// Who loads rules is in another user namespace than the network.
    pub is_abroad: Cell<bool>,
    /// How many steps who loads rules may take before it has to end.
    pub steps: Cell<usize>,
    /// How many bytes there are for something in one go.
    pub room: Cell<usize>,
    /// There was no memory for something.
    pub is_short: Cell<bool>,
    /// How often packets had something begin that times out.
    pub sweeps: Cell<usize>,
}

pub const ROUTER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
pub const ROUTER6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 1);

impl Machine {
    pub fn new() -> Machine {
        Machine {
            ipsets: Default::default(),
            recent: Default::default(),
            most_connections: Cell::new(usize::MAX),
            now: Cell::new(Duration::from_secs(100)),
            random: Cell::new(1),
            lines: RefCell::default(),
            copies: RefCell::default(),
            sender: Cell::default(),
            receiver: Cell::default(),
            first_id: Cell::default(),
            is_abroad: Cell::default(),
            steps: Cell::new(usize::MAX),
            room: Cell::new(usize::MAX),
            is_short: Cell::default(),
            sweeps: Cell::default(),
        }
    }

    pub fn wait(&self, time: Duration) {
        self.now.set(self.now.get() + time);
    }
}

fn is_inside(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => address.octets()[..3] == [10, 0, 0],
        IpAddr::V6(address) => address.segments()[0] == 0xfd00,
    }
}

impl Host for Machine {
    fn named(&self, id: Id) -> Option<u32> {
        match self.first_id.get() {
            None => Some(id.number()),
            Some(first) => (id.number() < 1000).then(|| first + id.number()),
        }
        .filter(|&number| number != u32::MAX)
    }

    fn shown(&self, id: Id) -> u32 {
        const NOBODY: u32 = 65534;
        let inside = id.number().checked_sub(self.first_id.get().unwrap_or(0));
        inside
            .filter(|&number| self.first_id.get().is_none() || number < 1000)
            .unwrap_or(NOBODY)
    }

    fn is_home(&self) -> bool {
        !self.is_abroad.get()
    }

    fn ipsets(&self) -> Option<&filter::ipset::Sets> {
        Some(&self.ipsets)
    }

    fn breathe(&self) -> Result<(), abi::Errno> {
        let left = self.steps.get().checked_sub(1).ok_or(abi::Errno::EINTR)?;
        self.steps.set(left);
        Ok(())
    }

    fn room(&self, bytes: usize) -> Result<(), abi::Errno> {
        if bytes <= self.room.get() && !is_refused() {
            if let Some(look) = ON_LOOK.get() {
                look();
            }
            return Ok(());
        }
        self.lacks_room();
        Err(abi::Errno::ENOMEM)
    }

    fn lacks_room(&self) {
        self.is_short.set(true);
    }

    fn must_sweep(&self) {
        self.sweeps.set(self.sweeps.get() + 1);
    }

    fn recent(&self) -> Option<&filter::recent::Lists> {
        Some(&self.recent)
    }

    fn most_connections(&self) -> usize {
        self.most_connections.get()
    }

    fn now(&self) -> Instant {
        Instant(self.now.get().as_nanos() as u64)
    }

    fn clock(&self) -> u64 {
        1_700_000_000_000_000_000 + self.now.get().as_nanos() as u64
    }

    fn random(&self) -> u32 {
        let next = self
            .random
            .get()
            .wrapping_mul(1_664_525)
            .wrapping_add(1_013_904_223);
        self.random.set(next);
        next
    }

    fn cpu(&self) -> u32 {
        0
    }

    fn route(&self, query: &Query) -> Option<Route> {
        let device = if is_inside(query.dst) {
            &INSIDE
        } else {
            &OUTSIDE
        };
        if query.oif != 0 && query.oif != device.0 {
            return None;
        }
        Some(Route {
            kind: self.address_kind(query.dst, None),
            oif: device.0,
            mtu: 1500,
        })
    }

    /// One side is a network of its own and the other has a default route.
    fn lookup(&self, query: &Query, device: u32) -> Option<Lookup> {
        let routes = [(&INSIDE, 24), (&OUTSIDE, 0)];
        let (link, length) = routes.into_iter().find(|&(link, length)| {
            (query.oif == 0 || query.oif == link.0) && (length == 0 || is_inside(query.dst))
        })?;
        Some(Lookup {
            kind: self.address_kind(query.dst, None),
            oif: link.0,
            passes: link.0 == device,
            length,
        })
    }

    fn address_kind(&self, address: IpAddr, _: Option<u32>) -> u8 {
        const UNICAST: u8 = 1;
        const LOCAL: u8 = 2;
        let own = [
            IpAddr::from([10, 0, 0, 1]),
            ROUTER.into(),
            ROUTER6.into(),
            IpAddr::from([127, 0, 0, 1]),
        ];
        if own.contains(&address) {
            LOCAL
        } else {
            UNICAST
        }
    }

    fn source(&self, _: u32, dst: IpAddr) -> Option<IpAddr> {
        Some(if dst.is_ipv4() {
            ROUTER.into()
        } else {
            ROUTER6.into()
        })
    }

    fn device_name(&self, device: u32) -> [u8; 16] {
        match device {
            1 => padded("lo"),
            2 => INSIDE.name(),
            3 => OUTSIDE.name(),
            _ => [0; 16],
        }
    }

    fn sender(&self) -> Option<Socket> {
        self.sender.get()
    }

    fn socket(&self, _: &Datagram, _: u32) -> Option<Socket> {
        self.receiver.get()
    }

    fn nflog(&self, _: &Context, group: u16, _: &[u8], length: Option<u32>) {
        self.copies.borrow_mut().push((group, length));
    }

    fn log(&self, _: u8, line: &[u8]) {
        self.lines
            .borrow_mut()
            .push(String::from_utf8_lossy(line).into_owned());
    }
}

/// A network namespace of the machine.
pub struct World {
    /// The user, group and supplementary groups of the socket that packets
    /// come from.
    pub owner: Option<(u32, u32, Vec<u32>)>,
    /// Packets without an owner come from a socket of the kernel.
    pub kernel: bool,
    pub machine: Machine,
    pub space: Space,
    pub ruleset: Ruleset,
    pub limits: Limits,
}

impl World {
    pub fn new() -> World {
        let machine = Machine::new();
        let space = Space::default();
        space.open(&machine);
        World {
            owner: None,
            kernel: false,
            machine,
            space,
            ruleset: Ruleset::new(),
            limits: LIMITS,
        }
    }

    /// Runs a batch, and returns what it says of each message.
    pub fn run(&mut self, batch: &[u8]) -> Vec<Ack> {
        let (_, leaving, acks) = self.begin(batch);
        leaving.leave();
        self.go_on().expect("no kernel can go on with it");
        acks
    }

    /// The pieces of a record of the filter, which another kernel can go on
    /// with.
    pub fn record(&self) -> Result<Vec<Vec<u8>>, Unfit> {
        Ok(self.record_and_need()?.0)
    }

    /// The same, with how much memory that one takes for it.
    pub fn record_and_need(&self) -> Result<(Vec<Vec<u8>>, usize), Unfit> {
        let mut pieces = Vec::new();
        let (sets, lists) = (&self.machine.ipsets, &self.machine.recent);
        // Another one, as the time and the numbers of this one stay as they are.
        let host = Machine::new();
        let need = record::write(&self.ruleset, sets, lists, &host, &mut |piece| {
            pieces.push(piece);
            Ok(())
        })?;
        record::write_legacy(&self.ruleset, &host, &mut |piece| {
            pieces.push(piece);
            Ok(())
        })?;
        record::check(&pieces, &host, self.limits)?;
        Ok((pieces, need))
    }

    /// Goes on with what `pieces` say, as the next kernel does.
    pub fn resume(&mut self, pieces: &[Vec<u8>]) -> Result<(), Unfit> {
        let (sets, lists) = Default::default();
        let pieces = pieces.iter().map(Vec::as_slice);
        self.ruleset = record::read(pieces, &sets, &lists, &Machine::new(), self.limits)?;
        self.machine.ipsets = sets;
        self.machine.recent = lists;
        Ok(())
    }

    /// The pieces of a record of the connections.
    pub fn record_connections(&self) -> Vec<Vec<u8>> {
        self.connections_and_need().0
    }

    /// The same, with how much memory the next kernel takes for them.
    pub fn connections_and_need(&self) -> (Vec<Vec<u8>>, usize) {
        let mut pieces = Vec::new();
        let mut room = |bytes| Ok(Vec::with_capacity(bytes));
        let result = connections::write(&self.space, &self.ruleset, &mut room, &mut |piece| {
            pieces.push(piece);
            Ok(())
        });
        let need = result.expect("a record of connections");
        (pieces, need)
    }

    /// Goes on with those as well, after the filter of the same record.
    pub fn resume_connections(&mut self, pieces: &[Vec<u8>]) -> Result<(), Unfit> {
        let before = std::mem::take(&mut self.space);
        for (_, setting, _) in Setting::ALL {
            // Another record has them.
            let value = before.settings.get(setting);
            self.space.settings.set(setting, value);
        }
        let pieces = pieces.iter().map(Vec::as_slice);
        connections::read(pieces, &self.space, &self.ruleset)
    }

    /// Has the next kernel go on with the filter and the connections.
    pub fn go_on(&mut self) -> Result<(), Unfit> {
        let (pieces, connections) = (self.record()?, self.record_connections());
        self.resume(&pieces)?;
        self.resume_connections(&connections)?;
        assert!(self.record_connections() == connections, "others go on");
        Ok(())
    }

    /// Runs a batch up to where packets may still go through the ruleset
    /// before it, which comes with what goes after them.
    pub fn begin(&mut self, batch: &[u8]) -> (Ruleset, Leaving, Vec<Ack>) {
        let old = self.ruleset.clone();
        let outcome = ruleset::run_batch(&old, batch, &ASKER, &self.machine, self.limits, true);
        if let Some(ruleset) = outcome.ruleset {
            self.ruleset = ruleset;
        }
        (old, outcome.leaving, outcome.acks.into_iter().collect())
    }

    /// Runs a batch that has to work.
    pub fn load(&mut self, batch: &[u8]) {
        let refused: Vec<Ack> = self
            .run(batch)
            .into_iter()
            .filter(|ack| ack.error.is_some())
            .collect();
        assert_eq!(refused, [], "a message was refused");
    }

    /// The messages that answer the first one in `request`.
    pub fn ask(&self, request: &[u8]) -> Result<Vec<u8>, Errno> {
        let message = messages(request).next().expect("a request");
        match ruleset::request(&self.ruleset, &ASKER, &message) {
            Ok(Answer::Done) => Ok(Vec::new()),
            Ok(Answer::Reply(reply)) => Ok(reply),
            Ok(Answer::Dump(header, mut fill)) => {
                let header = Header {
                    flags: header.flags | flags::MULTI,
                    ..header
                };
                // A message at a time, as each is longer than a byte.
                let mut answer = Vec::new();
                loop {
                    let mut part = Writer::new(1);
                    let is_over = fill(&self.ruleset, &mut part, header)?;
                    answer.extend(part.into_bytes());
                    if is_over {
                        break Ok(answer);
                    }
                }
            }
            Err(refused) => Err(refused.errno),
        }
    }

    /// Takes a packet through one hook.
    pub fn hook(
        &self,
        hook: Hook,
        datagram: &mut Datagram,
        meta: &mut Meta,
        iif: Option<&Link>,
        oif: Option<&Link>,
    ) -> Outcome {
        self.in_hook(hook, datagram, meta, (iif, oif), |context| {
            self.ruleset.hooks.run(context)
        })
    }

    /// Does something with a packet that is in a hook.
    pub fn in_hook<T>(
        &self,
        hook: Hook,
        datagram: &mut Datagram,
        meta: &mut Meta,
        (iif, oif): (Option<&Link>, Option<&Link>),
        work: impl FnOnce(&mut Context) -> T,
    ) -> T {
        let ethertype = match datagram.src.is_ipv4() {
            true => 0x800,
            false => 0x86dd,
        };
        let mut context = Context {
            hook,
            ethertype,
            datagram,
            ethernet: None,
            bridge: None,
            packet_type: None,
            iif: iif.map(|link| link as &dyn Device),
            oif: oif.map(|link| link as &dyn Device),
            meta,
            origin: match &self.owner {
                &Some((user, group, _)) => Origin::Program { user, group },
                None if self.kernel => Origin::Kernel,
                None => Origin::Nobody,
            },
            groups: self.owner.as_ref().map_or(&[], |(_, _, groups)| groups),
            host: &self.machine,
            space: &self.space,
            nfproto: 0,
            reject: None,
        };
        work(&mut context)
    }

    /// Takes a packet from one interface to another.
    pub fn forward(&self, datagram: &mut Datagram, from: &Link, to: &Link) -> Outcome {
        let mut meta = Meta::default();
        for (hook, iif, oif) in [
            (Hook::Prerouting, Some(from), None),
            (Hook::Forward, Some(from), Some(to)),
            (Hook::Postrouting, None, Some(to)),
        ] {
            match self.hook(hook, datagram, &mut meta, iif, oif) {
                Outcome::Accept | Outcome::Reroute => {}
                outcome => return outcome,
            }
        }
        Outcome::Accept
    }
}

/// Reads a packet as the kernel does.
pub fn datagram(bytes: Vec<u8>) -> Datagram {
    ip::parse(Packet::from_wire(Bytes::from_vec(bytes))).expect("a packet")
}

const SUBSYSTEM: u16 = 10 << 8;

pub mod hook {
    pub const PREROUTING: u32 = 0;
    pub const INPUT: u32 = 1;
    pub const FORWARD: u32 = 2;
    pub const OUTPUT: u32 = 3;
    pub const POSTROUTING: u32 = 4;
}

pub const DROP: i32 = 0;
pub const ACCEPT: i32 = 1;
pub const CONTINUE: i32 = -1;
pub const JUMP: i32 = -3;
pub const GOTO: i32 = -4;
pub const RETURN: i32 = -5;

/// The bytes of attributes.
pub fn attributes(fill: impl FnOnce(&mut AttributeWriter)) -> Vec<u8> {
    let mut writer = Writer::new(usize::MAX);
    let header = Header::default();
    writer.message(header, &Generic::default(), fill);
    writer.into_bytes()[20..].to_vec()
}

/// A batch of messages.
pub struct Batch {
    family: u8,
    /// The name of the one table.
    name: &'static str,
    writer: Writer,
    seq: u32,
}

impl Batch {
    pub fn new(family: u8) -> Batch {
        Batch::named(family, "t")
    }

    /// A batch about a table of this name, which some extensions ask for.
    pub fn named(family: u8, name: &'static str) -> Batch {
        let mut batch = Batch {
            family,
            name,
            writer: Writer::new(usize::MAX),
            seq: 0,
        };
        batch.edge(16);
        batch
    }

    fn header(&mut self, kind: u16, flags: u16) -> Header {
        self.seq += 1;
        Header {
            kind,
            flags: flags | flags::REQUEST,
            seq: self.seq,
            port: 0,
        }
    }

    fn edge(&mut self, kind: u16) {
        let header = self.header(kind, 0);
        let body = Generic {
            resource: 10,
            ..Generic::default()
        };
        self.writer.message(header, &body, |_| {});
    }

    /// A message of `nf_tables`.
    pub fn message(
        &mut self,
        kind: u16,
        flags: u16,
        fill: impl FnOnce(&mut AttributeWriter),
    ) -> &mut Batch {
        let header = self.header(SUBSYSTEM | kind, flags);
        let body = Generic {
            family: self.family,
            ..Generic::default()
        };
        self.writer.message(header, &body, fill);
        self
    }

    pub fn table(&mut self) -> &mut Batch {
        let name = self.name;
        self.message(0, flags::CREATE, |out| out.string(1, name.as_bytes()))
    }

    pub fn chain(&mut self, name: &str) -> &mut Batch {
        let table = self.name;
        self.message(3, flags::CREATE, |out| {
            out.string(1, table.as_bytes());
            out.string(3, name.as_bytes());
        })
    }

    /// A chain in a hook, with a policy.
    pub fn base(
        &mut self,
        name: &str,
        kind: &str,
        (hook, priority): (u32, i32),
        policy: i32,
    ) -> &mut Batch {
        let table = self.name;
        self.message(3, flags::CREATE, |out| {
            out.string(1, table.as_bytes());
            out.string(3, name.as_bytes());
            out.nested(4, |out| {
                out.be32(1, hook);
                out.be32(2, priority as u32);
            });
            out.be32(5, policy as u32);
            out.string(7, kind.as_bytes());
        })
    }

    pub fn rule(&mut self, chain: &str, expressions: &[Vec<u8>]) -> &mut Batch {
        self.rule_of(chain, None, expressions)
    }

    /// A rule that names the protocol of its packets, as `-p` does.
    pub fn rule_for(&mut self, chain: &str, protocol: u16, expressions: &[Vec<u8>]) -> &mut Batch {
        self.rule_of(chain, Some(protocol), expressions)
    }

    fn rule_of(
        &mut self,
        chain: &str,
        protocol: Option<u16>,
        expressions: &[Vec<u8>],
    ) -> &mut Batch {
        let table = self.name;
        self.message(6, flags::CREATE | flags::APPEND, |out| {
            out.string(1, table.as_bytes());
            out.string(2, chain.as_bytes());
            if let Some(protocol) = protocol {
                out.nested(5, |out| {
                    out.be32(1, protocol.into());
                    out.be32(2, 0);
                });
            }
            out.nested(4, |out| {
                for expression in expressions {
                    out.bytes(1, expression);
                }
            });
        })
    }

    pub fn end(&mut self) -> Vec<u8> {
        self.edge(17);
        std::mem::replace(&mut self.writer, Writer::new(usize::MAX)).into_bytes()
    }
}

pub fn expression(name: &str, fill: impl FnOnce(&mut AttributeWriter)) -> Vec<u8> {
    attributes(|out| {
        out.string(1, name.as_bytes());
        out.nested(2, fill);
    })
}

/// Loads bytes of the packet to register 1: of the link layer, the network
/// header or the transport header.
pub fn payload(base: u32, offset: u32, length: u32) -> Vec<u8> {
    expression("payload", |out| {
        out.be32(1, 1);
        out.be32(2, base);
        out.be32(3, offset);
        out.be32(4, length);
    })
}

pub fn meta(key: u32) -> Vec<u8> {
    expression("meta", |out| {
        out.be32(1, 1);
        out.be32(2, key);
    })
}

pub fn equals(value: &[u8]) -> Vec<u8> {
    expression("cmp", |out| {
        out.be32(1, 1);
        out.be32(2, 0);
        out.nested(3, |out| out.bytes(1, value));
    })
}

pub fn load(register: u32, value: &[u8]) -> Vec<u8> {
    expression("immediate", |out| {
        out.be32(1, register);
        out.nested(2, |out| out.bytes(1, value));
    })
}

pub fn verdict(code: i32, chain: Option<&str>) -> Vec<u8> {
    expression("immediate", |out| {
        out.be32(1, 0);
        out.nested(2, |out| {
            out.nested(2, |out| {
                out.be32(1, code as u32);
                if let Some(chain) = chain {
                    out.string(2, chain.as_bytes());
                }
            });
        });
    })
}

/// A match or target of iptables.
pub fn extension(expression: &str, name: &str, revision: u32, info: &[u8]) -> Vec<u8> {
    self::expression(expression, |out| {
        out.string(1, name.as_bytes());
        out.be32(2, revision);
        out.bytes(3, info);
    })
}

/// Is for a port, for a rule with nothing before.
pub fn to_port(port: u16) -> Vec<Vec<u8>> {
    vec![payload(2, 2, 2), equals(&port.to_be_bytes())]
}

/// One's complement sum of 16-bit words, folded.
pub fn sum(bytes: &[u8]) -> u16 {
    let mut sum: u32 = bytes
        .chunks(2)
        .map(|pair| u32::from(pair[0]) << 8 | u32::from(*pair.get(1).unwrap_or(&0)))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

/// An IP packet with a header of `protocol` and more in `upper`, whose
/// checksum belongs at `checksum`.
pub fn packet(src: IpAddr, dst: IpAddr, protocol: u8, upper: &[u8], checksum: usize) -> Vec<u8> {
    let mut upper = upper.to_vec();
    let mut pseudo = Vec::new();
    let mut bytes = Vec::new();
    match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            bytes.extend([0x45, 0]);
            bytes.extend((20 + upper.len() as u16).to_be_bytes());
            bytes.extend([0, 1, 0x40, 0, 64, protocol, 0, 0]);
            bytes.extend(src.octets());
            bytes.extend(dst.octets());
            let header = !sum(&bytes);
            bytes[10..12].copy_from_slice(&header.to_be_bytes());
            if protocol != 1 {
                pseudo.extend(&bytes[12..20]);
            }
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            bytes.extend([0x60, 0, 0, 0]);
            bytes.extend((upper.len() as u16).to_be_bytes());
            bytes.extend([protocol, 64]);
            bytes.extend(src.octets());
            bytes.extend(dst.octets());
            pseudo.extend(&bytes[8..40]);
        }
        _ => panic!("one family"),
    }
    if !pseudo.is_empty() {
        pseudo.extend([0, protocol]);
        pseudo.extend((upper.len() as u16).to_be_bytes());
    }
    pseudo.extend(&upper);
    let value = !sum(&pseudo);
    upper[checksum..checksum + 2].copy_from_slice(&value.to_be_bytes());
    bytes.extend(upper);
    bytes
}

pub fn udp(src: (IpAddr, u16), dst: (IpAddr, u16), data: &[u8]) -> Vec<u8> {
    let mut upper = Vec::new();
    upper.extend(src.1.to_be_bytes());
    upper.extend(dst.1.to_be_bytes());
    upper.extend((8 + data.len() as u16).to_be_bytes());
    upper.extend([0, 0]);
    upper.extend(data);
    packet(src.0, dst.0, 17, &upper, 6)
}

pub const SYN: u8 = 2;
pub const RST: u8 = 4;
pub const ACK: u8 = 16;

pub fn tcp(src: (IpAddr, u16), dst: (IpAddr, u16), flags: u8, seq: u32, ack: u32) -> Vec<u8> {
    let mut upper = Vec::new();
    upper.extend(src.1.to_be_bytes());
    upper.extend(dst.1.to_be_bytes());
    upper.extend(seq.to_be_bytes());
    upper.extend(ack.to_be_bytes());
    upper.extend([0x50, flags, 0x40, 0, 0, 0, 0, 0]);
    packet(src.0, dst.0, 6, &upper, 16)
}

/// The bytes of a packet, whose checksums have to be good.
pub fn checked(datagram: &Datagram) -> Vec<u8> {
    let bytes = datagram.packet.to_wire();
    let mut again = self::datagram(bytes.clone());
    assert!(again.verify(), "a bad checksum: {bytes:02x?}");
    bytes
}

/// The ends of a packet with ports.
pub fn ends(datagram: &Datagram) -> ((IpAddr, u16), (IpAddr, u16)) {
    checked(datagram);
    let upper = datagram.upper_front();
    let port = |at: usize| u16::from_be_bytes([upper[at], upper[at + 1]]);
    ((datagram.src, port(0)), (datagram.dst, port(2)))
}

/// A router that masquerades what leaves by the outside.
pub fn masquerading(family: u8) -> World {
    const OIFNAME: u32 = 7;
    let mut world = World::new();
    world.load(
        &Batch::new(family)
            .table()
            .base("post", "nat", (hook::POSTROUTING, 100), ACCEPT)
            .rule(
                "post",
                &[
                    meta(OIFNAME),
                    equals(&padded("out0")),
                    expression("masq", |_| {}),
                ],
            )
            .end(),
    );
    world
}

pub fn ipset(cmd: u8, proto: u8, name: &[u8], fill: impl FnOnce(&mut AttributeWriter)) -> Vec<u8> {
    let mut writer = Writer::new(usize::MAX);
    let header = Header {
        kind: filter::wire::message_type(filter::ipset::SUBSYSTEM, cmd),
        flags: flags::REQUEST | flags::EXCL,
        seq: 17,
        port: ASKER.port,
    };
    writer.message(header, &Generic::default(), |o| {
        o.u8(1, proto);
        if !name.is_empty() {
            o.string(2, name);
        }
        fill(o);
    });
    writer.into_bytes()
}

pub fn ipset_addr(o: &mut AttributeWriter, kind: u16, ip: u32) {
    o.nested(kind | 0x8000, |d| d.be32(0x4001, ip));
}

impl World {
    pub fn ipset(&self, request: &[u8]) -> filter::ipset::Reply {
        let message = messages(request).next().expect("ipset message");
        self.machine
            .ipsets
            .request(ASKER.port, &message, &self.machine, self.limits)
    }
}
