//! Messages to nftables: batches of changes, the expressions rules are made
//! of, and counters that say which packets came by.

use std::os::fd::OwnedFd;

use crate::fail;
use crate::namespaces::must;
use crate::net::{send_to_raw, AF_NETLINK};
use crate::netlink::{self, Message, Request, SockaddrNl, NLMSG_ERROR, NLM_F_ACK, NLM_F_CREATE};
use crate::networks::{nest, with, Machine};

pub const NETLINK_NETFILTER: i32 = 12;
pub const SUBSYSTEM: u16 = 10 << 8;
const BEGIN: u16 = 16;
const END: u16 = 17;
const NFTA_GENERATION: u16 = 1;

pub const NEW_TABLE: u16 = 0;
pub const DEL_TABLE: u16 = 2;
pub const NEW_CHAIN: u16 = 3;
pub const DEL_CHAIN: u16 = 5;
pub const NEW_RULE: u16 = 6;
pub const DEL_RULE: u16 = 8;
pub const NEW_SET: u16 = 9;
pub const DEL_SET: u16 = 11;
pub const NEW_ELEMENT: u16 = 12;
pub const GET_GENERATION: u16 = 16;
pub const NEW_OBJECT: u16 = 18;
pub const GET_OBJECT: u16 = 19;
const NLM_F_APPEND: u16 = 0x800;

pub const INET: u8 = 1;
pub const ARP: u8 = 3;
pub const NETDEV: u8 = 5;
pub const BRIDGE: u8 = 7;
/// `nf_inet_hooks`
pub const PREROUTING: u32 = 0;
pub const INPUT: u32 = 1;
pub const FORWARD: u32 = 2;
pub const OUTPUT: u32 = 3;
pub const POSTROUTING: u32 = 4;
/// `nf_dev_hooks`
pub const INGRESS: u32 = 0;
pub const EGRESS: u32 = 1;
/// `NF_IP_PRI_NAT_DST` and `NF_IP_PRI_NAT_SRC`
pub const DESTINATION: i32 = -100;
pub const SOURCE: i32 = 100;

pub const DROP: i32 = 0;
pub const ACCEPT: i32 = 1;
pub const JUMP: i32 = -3;

/// The table of a batch that names no other.
const TABLE: &str = "tests";

fn text(name: &str) -> Vec<u8> {
    [name.as_bytes(), b"\0"].concat()
}

/// A netlink socket of nftables on `machine`.
pub fn open(machine: &Machine) -> OwnedFd {
    machine.on(|| netlink::open_of(NETLINK_NETFILTER, 0))
}

/// Changes to the table of the tests, in the family `inet`, that happen
/// together or not at all.
pub struct Batch {
    messages: Vec<Request>,
    generation: Option<u32>,
    family: u8,
    table: Vec<u8>,
}

impl Default for Batch {
    fn default() -> Batch {
        Batch::new()
    }
}

impl Batch {
    pub fn new() -> Batch {
        Batch {
            messages: Vec::new(),
            generation: None,
            family: INET,
            table: text(TABLE),
        }
    }

    /// Changes to the table of that name in another family.
    pub fn of_family(family: u8) -> Batch {
        Batch::named(family, TABLE)
    }

    /// Changes to the table `name` of a family, which some extensions of
    /// iptables ask for.
    pub fn named(family: u8, name: &str) -> Batch {
        Batch {
            family,
            table: text(name),
            ..Batch::new()
        }
    }

    /// Only if the ruleset is still that of `generation`.
    pub fn of(mut self, generation: u32) -> Batch {
        self.generation = Some(generation);
        self
    }

    pub fn message(mut self, kind: u16, flags: u16, attributes: &[(u16, &[u8])]) -> Batch {
        let seq = self.messages.len() as u32 + 1;
        let request = Request::new(
            SUBSYSTEM | kind,
            NLM_F_ACK | flags,
            seq,
            &[self.family, 0, 0, 0],
        );
        self.messages.push(with(request, attributes));
        self
    }

    pub fn table(self) -> Batch {
        let name = self.table.clone();
        self.message(NEW_TABLE, NLM_F_CREATE, &[(1, &name)])
    }

    /// Takes the table away, which must be there.
    pub fn forget(self) -> Batch {
        let name = self.table.clone();
        self.message(DEL_TABLE, 0, &[(1, &name)])
    }

    /// A chain that others jump to.
    pub fn chain(self, name: &str) -> Batch {
        let table = self.table.clone();
        let attributes = [(1, &table[..]), (3, &text(name)[..])];
        self.message(NEW_CHAIN, NLM_F_CREATE, &attributes)
    }

    /// A chain of packets in a hook: its type, hook and priority, and what
    /// becomes of those no rule decides about.
    pub fn base(self, name: &str, hook: (&str, u32, i32), policy: i32) -> Batch {
        self.base_with(name, hook, &[], policy)
    }

    /// The same of `NETDEV` for the frames of one interface.
    pub fn base_on(self, name: &str, hook: u32, interface: &str) -> Batch {
        let more = [(3, &text(interface)[..])];
        self.base_with(name, ("filter", hook, 0), &more, ACCEPT)
    }

    fn base_with(
        self,
        name: &str,
        (kind, hook, priority): (&str, u32, i32),
        more: &[(u16, &[u8])],
        policy: i32,
    ) -> Batch {
        let table = self.table.clone();
        let (hook, priority) = (hook.to_be_bytes(), priority.to_be_bytes());
        let hook = nest(&[&[(1, &hook[..]), (2, &priority)], more].concat());
        let attributes = [
            (1, &table[..]),
            (3, &text(name)[..]),
            (4, &hook),
            (5, &policy.to_be_bytes()),
            (7, &text(kind)),
        ];
        self.message(NEW_CHAIN, NLM_F_CREATE, &attributes)
    }

    /// One more rule at the end of `chain`.
    pub fn rule(self, chain: &str, expressions: &[Vec<Vec<u8>>]) -> Batch {
        self.rule_with(chain, expressions, &[])
    }

    /// The same for packets of `protocol`, as the matches of iptables that
    /// read its header want to be told.
    pub fn rule_for(self, chain: &str, protocol: u8, expressions: &[Vec<Vec<u8>>]) -> Batch {
        let compat = nest(&[(1, &be(protocol.into())), (2, &be(0))]);
        self.rule_with(chain, expressions, &[(5, &compat)])
    }

    fn rule_with(self, chain: &str, expressions: &[Vec<Vec<u8>>], more: &[(u16, &[u8])]) -> Batch {
        let list: Vec<(u16, &[u8])> = expressions
            .iter()
            .flatten()
            .map(|one| (1, &one[..]))
            .collect();
        let table = self.table.clone();
        let (chain, list) = (text(chain), nest(&list));
        let attributes = [&[(1, &table[..]), (2, &chain), (4, &list)], more].concat();
        self.message(NEW_RULE, NLM_F_CREATE | NLM_F_APPEND, &attributes)
    }

    /// Takes `chain` away, which must have no rules.
    pub fn forget_chain(self, chain: &str) -> Batch {
        let table = self.table.clone();
        self.message(DEL_CHAIN, 0, &[(1, &table), (3, &text(chain))])
    }

    /// Takes the rules of `chain` away.
    pub fn flush(self, chain: &str) -> Batch {
        let table = self.table.clone();
        self.message(DEL_RULE, 0, &[(1, &table), (2, &text(chain))])
    }

    /// A counter that rules name.
    pub fn counter(self, name: &str) -> Batch {
        let table = self.table.clone();
        let zero = nest(&[(1, &[0; 8]), (2, &[0; 8])]);
        let attributes = [
            (1, &table[..]),
            (2, &text(name)[..]),
            (3, &1u32.to_be_bytes()),
            (4, &zero),
        ];
        self.message(NEW_OBJECT, NLM_F_CREATE, &attributes)
    }

    /// A set of numbers.
    pub fn set(self, name: &str) -> Batch {
        let table = self.table.clone();
        let attributes = [
            (1, &table[..]),
            (2, &text(name)[..]),
            (4, &be(0)),
            (5, &be(4)),
            (10, &be(1)),
        ];
        self.message(NEW_SET, NLM_F_CREATE, &attributes)
    }

    /// More numbers in the set `name`.
    pub fn numbers(self, name: &str, numbers: impl Iterator<Item = u32>) -> Batch {
        let table = self.table.clone();
        let element = |number| nest(&[(1, &nest(&[(1, &be(number))]))]);
        let elements: Vec<Vec<u8>> = numbers.map(element).collect();
        let elements: Vec<(u16, &[u8])> = elements.iter().map(|one| (1, &one[..])).collect();
        let attributes = [
            (1, &table[..]),
            (2, &text(name)[..]),
            (3, &nest(&elements)[..]),
        ];
        self.message(NEW_ELEMENT, NLM_F_CREATE, &attributes)
    }

    /// Takes the set `name` away.
    pub fn forget_set(self, name: &str) -> Batch {
        let table = self.table.clone();
        self.message(DEL_SET, 0, &[(1, &table), (2, &text(name))])
    }

    /// Sends it through `socket`, and returns the error of each message, or
    /// alone that of the batch as a whole.
    pub fn send(self, socket: &OwnedFd) -> Vec<i32> {
        let edge = |kind| Request::new(kind, 0, 0, &[0, 0, 0, 10]);
        let begin = match self.generation {
            Some(generation) => edge(BEGIN).attr(NFTA_GENERATION, &generation.to_be_bytes()),
            None => edge(BEGIN),
        };
        let mut bytes = Vec::new();
        let count = self.messages.len();
        for Request(mut message) in [vec![begin], self.messages, vec![edge(END)]]
            .into_iter()
            .flatten()
        {
            let length = message.len() as u32;
            message[..4].copy_from_slice(&length.to_ne_bytes());
            bytes.extend(message);
        }
        let to = SockaddrNl {
            family: AF_NETLINK as u16,
            ..Default::default()
        };
        must(send_to_raw(socket, &bytes, &to), "a batch");
        let mut errors = vec![0; count];
        let mut heard = 0;
        while heard < count {
            for answer in netlink::receive(socket) {
                if answer.kind != NLMSG_ERROR {
                    fail(format!("a message of type {} answers a batch", answer.kind));
                }
                let (error, _) = answer.error();
                match answer.seq {
                    0 => return vec![-error],
                    seq => errors[seq as usize - 1] = -error,
                }
                heard += 1;
            }
        }
        errors
    }

    /// Sends it to `machine`, which has to take all of it.
    pub fn load(self, machine: &Machine) {
        let errors = self.send(&open(machine));
        if errors.iter().any(|&error| error != 0) {
            fail(format!("the errors of a batch: {errors:?}"));
        }
    }
}

/// What `machine` says about `request`.
fn get(machine: &Machine, family: u8, kind: u16, attributes: &[(u16, &[u8])]) -> Message {
    let socket = open(machine);
    with(
        Request::new(SUBSYSTEM | kind, 0, 5, &[family, 0, 0, 0]),
        attributes,
    )
    .send(&socket);
    let mut answers = netlink::receive(&socket);
    match answers.pop() {
        Some(answer) if answer.kind != NLMSG_ERROR => answer,
        answer => fail(format!(
            "nothing but {:?} answers a request of type {kind}",
            answer.map(|answer| answer.error().0)
        )),
    }
}

/// How often the ruleset of `machine` changed.
pub fn generation(machine: &Machine) -> u32 {
    let answer = get(machine, INET, GET_GENERATION, &[]);
    let value = answer.attr(4, 1).expect("a generation");
    u32::from_be_bytes(value.try_into().unwrap())
}

/// How many packets came by the counter `name` of `machine`.
pub fn packets(machine: &Machine, name: &str) -> u64 {
    packets_of_family(INET, machine, name)
}

/// The same for the table of another family.
pub fn packets_of_family(family: u8, machine: &Machine, name: &str) -> u64 {
    packets_in((family, TABLE), machine, name)
}

/// The same for the table of that name of a family.
pub fn packets_in((family, table): (u8, &str), machine: &Machine, name: &str) -> u64 {
    let attributes = [
        (1, &text(table)[..]),
        (2, &text(name)),
        (3, &1u32.to_be_bytes()),
    ];
    let answer = get(machine, family, GET_OBJECT, &attributes);
    // The data is laid out as the attributes of a message without a body.
    let data = Message {
        body: answer.attr(4, 4).expect("data"),
        ..answer
    };
    let packets = data.attr(0, 2).expect("packets");
    u64::from_be_bytes(packets.try_into().unwrap())
}

/// An expression by its name, with what it is told.
fn expression(name: &str, data: &[(u16, &[u8])]) -> Vec<u8> {
    nest(&[(1, &text(name)), (2, &nest(data))])
}

fn be(value: u32) -> [u8; 4] {
    value.to_be_bytes()
}

/// The register most expressions here leave a value in.
const REGISTER: [u8; 4] = [0, 0, 0, 1];
/// `NFT_REG_2`
const SECOND: [u8; 4] = [0, 0, 0, 2];

/// What iptables calls `name`, a match or a target, with its struct.
pub fn extension(kind: &str, name: &str, revision: u32, info: &[u8]) -> Vec<Vec<u8>> {
    let data = [(1, &text(name)[..]), (2, &be(revision)), (3, info)];
    vec![expression(kind, &data)]
}

/// Goes on if the register holds `value`.
fn equals(value: &[u8]) -> Vec<u8> {
    let data = nest(&[(1, value)]);
    expression("cmp", &[(1, &REGISTER), (2, &be(0)), (3, &data)])
}

fn is_meta(key: u32, value: &[u8]) -> Vec<Vec<u8>> {
    let load = expression("meta", &[(1, &REGISTER), (2, &be(key))]);
    vec![load, equals(value)]
}

/// Goes on for packets of the protocol `protocol`.
pub fn protocol(protocol: u8) -> Vec<Vec<u8>> {
    is_meta(16, &[protocol])
}

/// Goes on for packets that leave by the interface `name`.
pub fn out_by(name: &str) -> Vec<Vec<u8>> {
    let mut padded = [0; 16];
    padded[..name.len()].copy_from_slice(name.as_bytes());
    is_meta(7, &padded)
}

/// Goes on for packets of a socket whose file `user` opened.
pub fn by_user(user: u32) -> Vec<Vec<u8>> {
    is_meta(10, &user.to_ne_bytes())
}

/// Goes on for packets of a socket whose file `group` opened.
pub fn by_group(group: u32) -> Vec<Vec<u8>> {
    is_meta(11, &group.to_ne_bytes())
}

/// Goes on for packets of `protocol` from `port`.
pub fn from_port(from: u8, port: u16) -> Vec<Vec<u8>> {
    let port = [upper(0, 2), equals(&port.to_be_bytes())];
    [protocol(from), port.to_vec()].concat()
}

/// Goes on for segments with one of `flags`.
pub fn with_flags(flags: u8) -> Vec<Vec<u8>> {
    [vec![upper(13, 1)], any_of(&[flags])].concat()
}

/// Goes on for packets marked `mark`.
pub fn marked(mark: u32) -> Vec<Vec<u8>> {
    is_meta(3, &mark.to_ne_bytes())
}

/// Goes on for packets of the priority `priority`.
pub fn prior(priority: u32) -> Vec<Vec<u8>> {
    is_meta(2, &priority.to_ne_bytes())
}

/// Marks a packet.
pub fn mark(mark: u32) -> Vec<Vec<u8>> {
    let set = expression("meta", &[(2, &be(3)), (3, &REGISTER)]);
    vec![load(REGISTER, &mark.to_ne_bytes()), set]
}

/// Goes on for packets of `protocol` to `port`.
pub fn to_port(to: u8, port: u16) -> Vec<Vec<u8>> {
    let port = [upper(2, 2), equals(&port.to_be_bytes())];
    [protocol(to), port.to_vec()].concat()
}

/// Goes on for packets whose connection is in one of `states`, the bits of
/// `NF_CT_STATE_BIT`.
pub fn in_state(states: u32) -> Vec<Vec<u8>> {
    let load = expression("ct", &[(1, &REGISTER), (2, &be(0))]);
    [vec![load], any_of(&states.to_ne_bytes())].concat()
}

/// Goes on for packets that came by the interface which a route back to their
/// source leads out of.
pub fn comes_back() -> Vec<Vec<u8>> {
    const OIF: u32 = 1;
    const OF_SOURCE_BY_IIF: u32 = 1 | 8;
    let load = [(1, &REGISTER), (2, &be(OIF)), (3, &be(OF_SOURCE_BY_IIF))];
    let load = load.map(|(kind, value)| (kind, &value[..]));
    let zero = nest(&[(1, &[0; 4])]);
    let some = expression("cmp", &[(1, &REGISTER), (2, &be(1)), (3, &zero)]);
    vec![expression("fib", &load), some]
}

/// Leaves `length` bytes of the transport header in the register.
fn upper(offset: u32, length: u32) -> Vec<u8> {
    let load = [(1, 1), (2, 2), (3, offset), (4, length)].map(|(kind, value)| (kind, be(value)));
    expression(
        "payload",
        &load.each_ref().map(|(kind, value)| (*kind, &value[..])),
    )
}

/// Goes on if the register has one of the bits of `mask`.
fn any_of(mask: &[u8]) -> Vec<Vec<u8>> {
    let length = be(mask.len() as u32);
    let (mask, zero) = (nest(&[(1, mask)]), nest(&[(1, &vec![0; mask.len()])]));
    let bits = [
        (1, &REGISTER[..]),
        (2, &REGISTER),
        (3, &length),
        (4, &mask),
        (5, &zero),
    ];
    let some = expression("cmp", &[(1, &REGISTER), (2, &be(1)), (3, &zero)]);
    vec![expression("bitwise", &bits), some]
}

fn load(register: [u8; 4], value: &[u8]) -> Vec<u8> {
    let data = nest(&[(1, value)]);
    expression("immediate", &[(1, &register), (2, &data)])
}

/// Keeps a packet from being of any connection.
pub fn untracked() -> Vec<Vec<u8>> {
    vec![expression("notrack", &[])]
}

/// Counts a packet with the counter `name`.
pub fn count(name: &str) -> Vec<Vec<u8>> {
    vec![expression("objref", &[(1, &be(1)), (2, &text(name))])]
}

/// Ends with `code`, which may lead to a chain.
pub fn verdict(code: i32, chain: &str) -> Vec<Vec<u8>> {
    let code = code.to_be_bytes();
    let chain = text(chain);
    let verdict = match chain.len() {
        1 => nest(&[(1, &code)]),
        _ => nest(&[(1, &code), (2, &chain)]),
    };
    let data = nest(&[(2, &verdict)]);
    vec![expression("immediate", &[(1, &be(0)), (2, &data)])]
}

/// Flags of [`queue`]: packets go on when nobody listens, and the CPU chooses.
pub const BYPASS: u16 = 1;
pub const FANOUT: u16 = 2;

/// Leaves a packet to whoever listens at one of `count` queues from `first`
/// on.
pub fn queue(first: u16, count: u16, flags: u16) -> Vec<Vec<u8>> {
    let data =
        [(1, first), (2, count), (3, flags)].map(|(kind, value)| (kind, value.to_be_bytes()));
    let data = data.each_ref().map(|(kind, value)| (*kind, &value[..]));
    vec![expression("queue", &data)]
}

/// Refuses a packet with the answer of a closed port.
pub fn reject() -> Vec<Vec<u8>> {
    const ICMPX: u32 = 2;
    const PORT: u8 = 1;
    vec![expression("reject", &[(1, &be(ICMPX)), (2, &[PORT])])]
}

/// Gives a packet the address of the interface it leaves by.
pub fn masquerade() -> Vec<Vec<u8>> {
    vec![expression("masq", &[])]
}

/// Leads a packet to `port` of this machine.
pub fn redirect(port: u16) -> Vec<Vec<u8>> {
    let to = expression("redir", &[(1, &REGISTER)]);
    vec![load(REGISTER, &port.to_be_bytes()), to]
}

/// Leads a packet to `port` at an address of IPv4.
pub fn lead_to(address: [u8; 4], port: u16) -> Vec<Vec<u8>> {
    const DNAT: u32 = 1;
    const IPV4: u32 = 2;
    let to = [
        (1, &be(DNAT)[..]),
        (2, &be(IPV4)),
        (3, &REGISTER),
        (5, &SECOND),
    ];
    vec![
        load(REGISTER, &address),
        load(SECOND, &port.to_be_bytes()),
        expression("nat", &to),
    ]
}

/// The most jumps there may be on the way of a packet.
const JUMPS: usize = 15;

/// Rules of `family` that lead from each of `hooks` through [`JUMPS`] chains
/// to one with a counter, that goes by the state of a connection and by a
/// match of iptables where `family` has those.
pub fn deep_rules(family: u8, hooks: &[u32]) -> Batch {
    let each = [1u32, 0, 0, 0, 0, 0].map(u32::to_ne_bytes).concat();
    let mut batch = Batch::of_family(family).table().counter("last");
    for number in (1..=JUMPS).rev() {
        let name = format!("chain{number}");
        batch = batch.chain(&name);
        if number < JUMPS {
            let next = format!("chain{}", number + 1);
            batch = batch.rule(&name, &[verdict(JUMP, &next)]);
            continue;
        }
        if family == INET {
            batch = batch.rule(&name, &[in_state(!0), count("last")]);
        }
        if family != ARP {
            let each = extension("match", "statistic", 0, &each);
            batch = batch.rule(&name, &[each]);
        }
        batch = batch.rule(&name, &[count("last")]);
    }
    for hook in hooks {
        let name = format!("base{hook}");
        batch = batch
            .base(&name, ("filter", *hook, 0), ACCEPT)
            .rule(&name, &[verdict(JUMP, "chain1")]);
    }
    batch
}
