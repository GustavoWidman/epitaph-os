//! The connections that a packet filter looks after: some that nobody uses,
//! which programs add as `conntrack -I` does, and what the kernel says of all,
//! as `conntrack -L -o id` has it.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, OwnedFd};
use std::time::{Duration, Instant};

use cases::fail;
use cases::identity::expect;
use cases::net::{recv, MSG_DONTWAIT};
use cases::netlink::{self, dump, parse, Message, Request};
use cases::netlink::{NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP, NLM_F_EXCL};
use cases::networks::{eventually, nest, with};
use cases::nftables::NETLINK_NETFILTER;
use cases::supervise;

/// The messages about connections: a new one or one that is there, a request
/// for them, and one that is gone.
const NEW: u16 = 1 << 8;
const GET: u16 = NEW | 1;
const GONE: u16 = NEW | 2;
/// `NFNLGRP_CONNTRACK_DESTROY`, as the bit of an address.
const TOLD_OF_ENDS: u32 = 1 << 2;

/// `CTA_*`
const ORIGINAL: u16 = 1;
const REPLY: u16 = 2;
const STATUS: u16 = 3;
const STATE: u16 = 4;
const TIMEOUT: u16 = 7;
const MARK: u16 = 8;
const PACKETS_THERE: u16 = 9;
const PACKETS_BACK: u16 = 10;
const ID: u16 = 12;
const ZONE: u16 = 18;
const NESTED: u16 = 0x8000;

const OF_IPV4: [u8; 4] = [2, 0, 0, 0];
const UDP: u8 = 17;
/// Between two machines that there are not.
const OWN: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);
const PEER: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 77);
/// Nothing of it times out while a test runs.
const LONG: Duration = Duration::from_secs(36_000);

type Attributes = Vec<(u16, Vec<u8>)>;

/// The addresses and ports of the connection with this number.
fn tuple(number: u32, is_reply: bool) -> Vec<u8> {
    let own = (OWN, 1000 + (number % 50_000) as u16);
    let peer = (PEER, 1 + (number / 50_000) as u16);
    let (from, to) = if is_reply { (peer, own) } else { (own, peer) };
    let addresses = nest(&[(1, &from.0.octets()), (2, &to.0.octets())]);
    let ports = nest(&[
        (1, &[UDP]),
        (2, &from.1.to_be_bytes()),
        (3, &to.1.to_be_bytes()),
    ]);
    nest(&[(1 | NESTED, &addresses), (2 | NESTED, &ports)])
}

fn open(groups: u32) -> OwnedFd {
    netlink::open_of(NETLINK_NETFILTER, groups)
}

/// Adds the connections with these `numbers`, some of them with a mark or in a
/// zone.
pub fn add(numbers: impl IntoIterator<Item = u32>) {
    add_for(numbers, LONG);
}

fn add_for(numbers: impl IntoIterator<Item = u32>, time: Duration) {
    let socket = open(0);
    for number in numbers {
        let (original, reply) = (tuple(number, false), tuple(number, true));
        let timeout = (time.as_secs() as u32).to_be_bytes();
        let flags = NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
        let mut request = Request::new(NEW, flags, 1, &OF_IPV4)
            .attr(ORIGINAL | NESTED, &original)
            .attr(REPLY | NESTED, &reply)
            .attr(TIMEOUT, &timeout)
            .attr(MARK, &(number % 3).to_be_bytes());
        if number % 5 == 1 {
            request = request.attr(ZONE, &7_u16.to_be_bytes());
        }
        let code = netlink::ask(&socket, request, NEW, 1);
        expect(code, 0, "one more connection");
    }
}

/// What the kernel says of its connections by their numbers.
pub struct Listing {
    /// The numbers of those that [`add`] made, as they are listed.
    order: Vec<u32>,
    all: BTreeMap<u32, Attributes>,
    /// When it was asked, and when it had answered.
    taken: [Instant; 2],
}

fn number(value: &[u8]) -> u32 {
    let bytes = value.try_into();
    bytes.map_or_else(
        |_| fail(format!("{value:?} is no number")),
        u32::from_be_bytes,
    )
}

fn attribute(all: &Attributes, wanted: u16) -> Option<&[u8]> {
    let mut found = all.iter().filter(|(kind, _)| *kind == wanted);
    found.next().map(|(_, value)| &value[..])
}

/// The port of the other end, as whoever began the connection has it.
fn port(message: &Message) -> u16 {
    let inside = |body: Vec<u8>, kind| {
        let (flags, seq) = (0, 0);
        let nested = Message {
            kind,
            flags,
            seq,
            body,
        };
        nested.attr(0, kind).unwrap_or_default()
    };
    let original = message.attr(4, ORIGINAL).unwrap_or_default();
    let port = inside(inside(original, 2), 3);
    port.try_into().map_or(0, u16::from_be_bytes)
}

/// What the kernel says of TCP, but for whether a byte is on its way that the
/// other end has not acknowledged, `IP_CT_TCP_FLAG_DATA_UNACKNOWLEDGED`.
fn at_rest(state: &[u8]) -> Vec<u8> {
    const UNACKNOWLEDGED: u8 = 0x10;
    /// Where the flags of both ends are, after the state and the two scales.
    const FLAGS: [usize; 2] = [32, 40];
    let mut state = state.to_vec();
    for at in FLAGS {
        if let Some(flags) = state.get_mut(at) {
            *flags &= !UNACKNOWLEDGED;
        }
    }
    state
}

impl Listing {
    /// Of those that [`add`] made, and of those to `ports`.
    pub fn take(ports: &[u16]) -> Self {
        let from = Instant::now();
        let request = Request::new(GET, NLM_F_DUMP, 1, &[0; 4]);
        let (mut order, mut all) = (Vec::new(), BTreeMap::new());
        for message in dump(&open(0), request, NEW, 1) {
            let attributes = message.attrs(4);
            let id = number(attribute(&attributes, ID).unwrap_or_default());
            let original = attribute(&attributes, ORIGINAL).unwrap_or_default();
            let is_added = original.windows(4).any(|bytes| bytes == PEER.octets());
            if is_added {
                order.push(id);
            } else if !ports.contains(&port(&message)) {
                continue;
            }
            if all.insert(id, attributes).is_some() {
                fail(format!("two connections have the number {id}"));
            }
        }
        let taken = [from, Instant::now()];
        Self { order, all, taken }
    }

    pub fn count(&self) -> usize {
        self.all.len()
    }

    /// Those that [`add`] did not make.
    fn used(&self) -> impl Iterator<Item = (&u32, &Attributes)> {
        self.all.iter().filter(|(id, _)| !self.order.contains(id))
    }

    /// Over how many both ends have said something, `IPS_ASSURED`.
    pub fn assured(&self) -> usize {
        const ASSURED: u32 = 1 << 2;
        let is_assured = |(_, attributes): &(&u32, &Attributes)| {
            attribute(attributes, STATUS).is_some_and(|status| number(status) & ASSURED != 0)
        };
        self.used().filter(is_assured).count()
    }

    /// Whether packets came over each connection that is used since `before`.
    pub fn went_on_since(&self, before: &Self) -> bool {
        let packets = |all: &Attributes| attribute(all, PACKETS_THERE).map(<[u8]>::to_vec);
        self.used().all(|(id, now)| {
            let had = before.all.get(id);
            had.is_some_and(|before| packets(before) < packets(now))
        })
    }

    /// What is known of each connection that is used, and which had no packets
    /// since `before`.
    pub fn state(&self, before: &Self) -> String {
        let mut all = String::new();
        for (id, now) in self.used() {
            let had = before.all.get(id);
            let count = |all: &Attributes, kind| {
                let counters = attribute(all, kind).unwrap_or_default();
                let first = counters.get(4..12).and_then(|bytes| bytes.try_into().ok());
                first.map(u64::from_be_bytes)
            };
            let counts = [PACKETS_THERE, PACKETS_BACK].map(|kind| {
                let before = had.and_then(|had| count(had, kind));
                format!("{before:?} to {:?}", count(now, kind))
            });
            let of = |kind| attribute(now, kind).unwrap_or_default();
            all += &format!(
                "\nthe filter's {id:x}: packets {counts:?}, between {:x?} and {:x?}, state {:x?}, \
                 status {:x?}, timeout {:x?}",
                of(ORIGINAL),
                of(REPLY),
                of(STATE),
                of(STATUS),
                of(TIMEOUT)
            );
        }
        all
    }

    /// Fails unless `after` has the same connections, where only counters went
    /// on and as much time is gone as went by.
    pub fn compare(&self, after: &Self) {
        expect(
            after.count(),
            self.count(),
            "how many connections there are",
        );
        expect(after.order == self.order, true, "whether their order stays");
        let least = after.taken[0].duration_since(self.taken[1]).as_secs();
        let most = after.taken[1].duration_since(self.taken[0]).as_secs() + 1;
        let added: BTreeSet<_> = self.order.iter().collect();
        for (id, before) in &self.all {
            let Some(now) = after.all.get(id) else {
                fail(format!("the connection with the number {id} is gone"));
            };
            let is_same = before.len() == now.len();
            let is_added = added.contains(id);
            let mut pairs = before.iter().zip(now);
            let is_same = is_same
                && pairs.all(|((kind, before), (other, now))| {
                    let has_time = || {
                        let gone = number(before).saturating_sub(number(now));
                        !is_added || (least.saturating_sub(1)..=most).contains(&gone.into())
                    };
                    kind == other
                        && match *kind {
                            TIMEOUT => has_time(),
                            STATE if !is_added => at_rest(before) == at_rest(now),
                            PACKETS_THERE | PACKETS_BACK if !is_added => before <= now,
                            _ => before == now,
                        }
                });
            if !is_same {
                fail(format!("a connection is {now:?} and not {before:?}"));
            }
        }
    }
}

/// A connection that is soon over, and somebody who wants to hear of that.
pub struct Brief {
    number: u32,
    listener: OwnedFd,
    end: Instant,
}

impl Brief {
    pub fn new(number: u32) -> Self {
        const TIME: Duration = Duration::from_secs(1);
        let listener = open(TOLD_OF_ENDS);
        add_for([number], TIME);
        Self {
            number,
            listener,
            end: Instant::now() + TIME,
        }
    }

    /// It is over soon after its time at the latest, and the listener is told
    /// once. Whoever looks for it may find that it is gone a moment before the
    /// listener is told, as the kernel tells what it took away after that.
    pub fn end(self) {
        const LATEST: Duration = Duration::from_millis(1100);
        let latest = self.end + LATEST;
        let own = tuple(self.number, false);
        let is_gone = || {
            let get = Request::new(GET, NLM_F_ACK, 1, &OF_IPV4);
            let get = with(get, &[(ORIGINAL | NESTED, &own)]);
            const ENOENT: i32 = 2;
            let code = netlink::ask(&open(0), get, GET, 1);
            expect(code.abs(), ENOENT, "looking for a connection that is over");
        };
        let (mut bytes, mut told) = (vec![0; 65536], 0);
        let mut read = || {
            while let Ok(length) = recv(&self.listener, &mut bytes, MSG_DONTWAIT) {
                let messages = parse(&bytes[..length]);
                let is_it = |message: &&Message| {
                    message.kind == GONE && message.attr(4, ORIGINAL).as_ref() == Some(&own)
                };
                told += messages.iter().filter(is_it).count();
            }
            told
        };
        while read() == 0 && Instant::now() < latest {
            let left = latest.saturating_duration_since(Instant::now());
            supervise::poll(self.listener.as_raw_fd(), supervise::POLLIN, left);
        }
        is_gone();
        eventually("the listener is told of the end", || read() > 0);
        // A request has the kernel tell what it has not told yet.
        is_gone();
        let told = read();
        expect(told, 1, "how often the end of a connection is told");
    }
}
