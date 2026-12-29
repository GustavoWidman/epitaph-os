//! Networks of machines, each a network namespace, joined by pairs of
//! `veth` interfaces and set up through netlink.

use std::collections::BTreeSet;
use std::ffi::c_void;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{Duration, Instant};

use crate::fail;
use crate::identity::expect;
use crate::namespaces::{must, unshare, CLONE_NEWNET};
use crate::net::{
    self, if_index, Addr, Iovec, MsgHdr, AF_INET, AF_INET6, AF_UNSPEC, IFF_RUNNING, IFF_UP,
};
use crate::netlink::{self, *};
use crate::raw::{call, Sys};

const IFA_FLAGS: u16 = 8;
/// An address that is usable at once.
const IFA_F_NODAD: u32 = 0x2;
/// An address that may be another machine's as well.
const IFA_F_TENTATIVE: u32 = 0x40;
pub const IFLA_LINK: u16 = 5;
pub const IFLA_MASTER: u16 = 10;
pub const IFLA_LINKINFO: u16 = 18;
pub const IFLA_NET_NS_FD: u16 = 28;
pub const INFO_KIND: u16 = 1;
pub const INFO_DATA: u16 = 2;
pub const INFO_SLAVE_DATA: u16 = 5;
const RTM_DELLINK: u16 = 17;
const RTM_NEWQDISC: u16 = 36;
pub const TCA_KIND: u16 = 1;
pub const TCA_OPTIONS: u16 = 2;
/// The class of all that an interface sends.
pub const TC_H_ROOT: u32 = u32::MAX;
pub const VETH_PEER: u16 = 1;
pub const RT_SCOPE_NOWHERE: u8 = 255;
/// When a datagram that did not come is sent again. Linux routes to an
/// address a little after the call that adds it.
const RESEND: Duration = Duration::from_millis(100);
pub const RTA_GATEWAY: u16 = 5;
pub const RTA_PRIORITY: u16 = 6;
/// How many seconds an IPv6 route lasts.
pub const RTA_EXPIRES: u16 = 23;

/// What adds something that must not be there.
pub const CREATE: u16 = NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;

/// Attributes one after another, as a nested one holds them.
pub fn nest(attributes: &[(u16, &[u8])]) -> Vec<u8> {
    let request = Request::new(0, 0, 0, &[]);
    with(request, attributes).0[16..].to_vec()
}

/// `request` with `attributes`.
pub fn with(request: Request, attributes: &[(u16, &[u8])]) -> Request {
    attributes
        .iter()
        .fold(request, |request, (kind, value)| request.attr(*kind, value))
}

/// The bytes of an address, and its family.
pub fn octets(address: IpAddr) -> (u8, Vec<u8>) {
    match address {
        IpAddr::V4(v4) => (AF_INET as u8, v4.octets().to_vec()),
        IpAddr::V6(v6) => (AF_INET6 as u8, v6.octets().to_vec()),
    }
}

/// The options of a `tbf` that lets `rate` bytes a second through and `burst` at
/// once, while up to `limit` bytes wait.
pub fn bucket(rate: u32, limit: u32, burst: u32) -> Vec<u8> {
    const TCA_TBF_PARMS: u16 = 1;
    const TCA_TBF_BURST: u16 = 6;
    // `struct tc_tbf_qopt`: two `struct tc_ratespec` of 12 bytes, whose last
    // word is the rate, then the limit, the burst in ticks and the MTU.
    let words = [0, 0, rate, 0, 0, 0, limit, 0, 0];
    let parameters: Vec<u8> = words.iter().flat_map(|word| word.to_ne_bytes()).collect();
    nest(&[
        (TCA_TBF_PARMS, &parameters),
        (TCA_TBF_BURST, &burst.to_ne_bytes()),
    ])
}

fn parse(text: &str) -> IpAddr {
    let address = text.parse();
    address.unwrap_or_else(|_| fail(format!("{text:?} is no address")))
}

/// The address and the length of `text`, as `10.0.0.1/24` or `default`
/// write it.
pub fn prefix(text: &str) -> (IpAddr, u8) {
    let text = match text {
        "default" => "0.0.0.0/0",
        "default6" => "::/0",
        text => text,
    };
    match text.split_once('/') {
        Some((address, length)) => (parse(address), length.parse().unwrap()),
        None => {
            let address = parse(text);
            (address, if address.is_ipv4() { 32 } else { 128 })
        }
    }
}

/// `struct ifinfomsg` of interface `index`, 0 for none, with those of its
/// flags in `mask` set to `flags`.
pub fn link_body(index: i32, flags: u32, mask: u32) -> [u8; 16] {
    let mut fixed = ifinfomsg(AF_UNSPEC as u8);
    fixed[4..8].copy_from_slice(&index.to_ne_bytes());
    fixed[8..12].copy_from_slice(&flags.to_ne_bytes());
    fixed[12..].copy_from_slice(&mask.to_ne_bytes());
    fixed
}

/// What a queueing discipline counts.
pub struct QueueCounts {
    /// Of what it let through.
    pub bytes: u64,
    pub packets: u32,
    /// The bytes that wait in it.
    pub backlog: u32,
    pub drops: u32,
}

impl QueueCounts {
    /// Those in what the kernel says of `queue`.
    pub fn of(queue: &Message) -> QueueCounts {
        const TCA_STATS2: u16 = 7;
        const TCA_STATS_BASIC: u16 = 1;
        const TCA_STATS_QUEUE: u16 = 3;
        let statistics = Message {
            kind: 0,
            flags: 0,
            seq: 0,
            body: queue.attr(20, TCA_STATS2).expect("statistics"),
        };
        let basic = statistics.attr(0, TCA_STATS_BASIC).expect("counters");
        let queue = statistics.attr(0, TCA_STATS_QUEUE).expect("a backlog");
        let word = |of: &[u8], at: usize| u32::from_ne_bytes(of[at..at + 4].try_into().unwrap());
        QueueCounts {
            bytes: u64::from(word(&basic, 0)) | u64::from(word(&basic, 4)) << 32,
            packets: word(&basic, 8),
            backlog: word(&queue, 4),
            drops: word(&queue, 8),
        }
    }
}

/// A machine with its own interfaces, addresses, routes and settings.
pub struct Machine {
    namespace: File,
    /// A netlink socket in it.
    pub netlink: OwnedFd,
}

impl Default for Machine {
    fn default() -> Machine {
        Machine::new()
    }
}

/// Only the first thread of a test makes machines and goes onto them.
impl Machine {
    /// A machine with nothing but `lo`, which is up.
    pub fn new() -> Machine {
        let before = Machine::entered();
        must(unshare(CLONE_NEWNET), "unshare");
        let machine = Machine {
            namespace: Machine::entered(),
            netlink: netlink::open(0),
        };
        machine.raise("lo");
        // Nobody else has the addresses: do not spend seconds on asking.
        for setting in ["accept_dad", "dad_transmits"] {
            must(
                fs::write(format!("/proc/sys/net/ipv6/conf/default/{setting}"), "0"),
                setting,
            );
        }
        must(machine.leave(&before), "setns");
        machine
    }

    /// The machine that the process `pid` is on.
    pub fn of(pid: i32) -> Machine {
        let before = Machine::entered();
        let path = format!("/proc/{pid}/ns/net");
        let namespace = must(File::open(&path), &path);
        must(
            call(Sys::setns, [namespace.as_raw_fd() as u64, CLONE_NEWNET]),
            "setns",
        );
        let machine = Machine {
            namespace,
            netlink: netlink::open(0),
        };
        must(machine.leave(&before), "setns");
        machine
    }

    fn entered() -> File {
        let path = "/proc/self/ns/net";
        must(File::open(path), path)
    }

    fn leave(&self, to: &File) -> Result<u64, i32> {
        call(Sys::setns, [to.as_raw_fd() as u64, CLONE_NEWNET])
    }

    /// Runs `body` on the machine. The sockets it opens stay there.
    pub fn on<T>(&self, body: impl FnOnce() -> T) -> T {
        let before = Machine::entered();
        must(self.leave(&self.namespace), "setns");
        let result = body();
        must(self.leave(&before), "setns");
        result
    }

    pub fn fd(&self) -> u32 {
        self.namespace.as_raw_fd() as u32
    }

    pub fn index(&self, name: &str) -> i32 {
        self.on(|| if_index(name))
    }

    /// Asks for what `kind` does to `fixed` and `attributes`, and returns the
    /// error.
    pub fn ask(&self, kind: u16, flags: u16, fixed: &[u8], attributes: &[(u16, &[u8])]) -> i32 {
        let request = with(Request::new(kind, flags | NLM_F_ACK, 9, fixed), attributes);
        ask(&self.netlink, request, kind, 9)
    }

    /// Has [`Machine::refusal`] tell why.
    pub fn explain(&self) {
        const SOL_NETLINK: i32 = 270;
        const NETLINK_EXT_ACK: i32 = 11;
        let set = net::set_int(&self.netlink, SOL_NETLINK, NETLINK_EXT_ACK, 1);
        must(set, "NETLINK_EXT_ACK");
    }

    /// The errno and the words that a request is refused with.
    pub fn refusal(
        &self,
        kind: u16,
        flags: u16,
        fixed: &[u8],
        attributes: &[(u16, &[u8])],
    ) -> (i32, String) {
        const NLMSGERR_ATTR_MSG: u16 = 1;
        const NLM_F_CAPPED: u16 = 0x100;
        let request = with(Request::new(kind, flags, 7, fixed), attributes);
        if flags & NLM_F_DUMP == NLM_F_DUMP {
            return netlink::refused_dump(&self.netlink, request);
        }
        request.send(&self.netlink);
        let answers = netlink::receive(&self.netlink);
        let (code, _) = answers[0].error();
        let asked = u32::from_ne_bytes(answers[0].body[4..8].try_into().unwrap()) as usize;
        let at = 4 + if answers[0].flags & NLM_F_CAPPED != 0 {
            16
        } else {
            asked.next_multiple_of(4)
        };
        let text = answers[0].attr(at, NLMSGERR_ATTR_MSG).unwrap_or_default();
        let text = String::from_utf8_lossy(&text);
        (-code, text.trim_end_matches('\0').to_string())
    }

    pub fn raise(&self, name: &str) {
        let body = link_body(self.index(name), IFF_UP, IFF_UP);
        expect(self.ask(RTM_NEWLINK, 0, &body, &[]), 0, "an interface up");
    }

    pub fn lower(&self, name: &str) {
        let body = link_body(self.index(name), 0, IFF_UP);
        expect(self.ask(RTM_NEWLINK, 0, &body, &[]), 0, "an interface down");
    }

    /// Joins interface `name` here with `other_name` on `other`, both new and
    /// up.
    pub fn join(&self, name: &str, other: &Machine, other_name: &str) {
        let there = other.fd().to_ne_bytes();
        let end = [
            (IFLA_IFNAME, other_name.as_bytes()),
            (IFLA_NET_NS_FD, &there),
        ];
        // Linux takes up to a second to notice that a link came up unless the
        // indexes of its ends differ.
        static NEXT: AtomicI32 = AtomicI32::new(100);
        let index = NEXT.fetch_add(2, Ordering::Relaxed);
        let end = [&link_body(index + 1, 0, 0)[..], &nest(&end)].concat();
        let data = nest(&[(VETH_PEER, &end)]);
        let info = nest(&[(INFO_KIND, b"veth"), (INFO_DATA, &data)]);
        let attributes = [(IFLA_IFNAME, name.as_bytes()), (IFLA_LINKINFO, &info)];
        let code = self.ask(RTM_NEWLINK, CREATE, &link_body(index, 0, 0), &attributes);
        expect(code, 0, "a pair of interfaces");
        self.raise(name);
        other.raise(other_name);
        eventually("a link", || self.runs(name) && other.runs(other_name));
    }

    /// Whether interface `name` is up and its link is.
    pub fn runs(&self, name: &str) -> bool {
        self.flags(name) & IFF_RUNNING != 0
    }

    /// Asks for an interface of `kind`, with what is particular to the kind in
    /// `data`.
    pub fn add(&self, kind: &str, name: &str, data: &[(u16, &[u8])], more: &[(u16, &[u8])]) -> i32 {
        let data = nest(data);
        let info = nest(&[(INFO_KIND, kind.as_bytes()), (INFO_DATA, &data)]);
        let mut attributes = vec![(IFLA_IFNAME, name.as_bytes()), (IFLA_LINKINFO, &info)];
        attributes.extend(more);
        self.ask(RTM_NEWLINK, CREATE, &link_body(0, 0, 0), &attributes)
    }

    /// Deletes interface `name`.
    pub fn remove(&self, name: &str) -> i32 {
        self.ask(RTM_DELLINK, 0, &link_body(self.index(name), 0, 0), &[])
    }

    /// Asks for other attributes of interface `name`.
    pub fn change(&self, name: &str, attributes: &[(u16, &[u8])]) -> i32 {
        self.ask(
            RTM_NEWLINK,
            0,
            &link_body(self.index(name), 0, 0),
            attributes,
        )
    }

    /// Asks for interface `name` as a port of the bridge `master`, or of none
    /// if that is empty.
    pub fn enslave(&self, name: &str, master: &str) -> i32 {
        let master = match master {
            "" => 0,
            master => self.index(master),
        };
        self.change(name, &[(IFLA_MASTER, &master.to_ne_bytes())])
    }

    /// Queues what interface `name` sends in a discipline of `kind`, as
    /// `tc qdisc replace dev name root kind` does.
    pub fn queue(&self, name: &str, kind: &str) {
        self.queue_with(name, kind, &[]);
    }

    /// The same with the `options` of the discipline.
    pub fn queue_with(&self, name: &str, kind: &str, options: &[(u16, &[u8])]) {
        self.queue_at(name, (TC_H_ROOT, 0), kind, &nest(options));
    }

    /// Queues what interface `name` sends in a class of another discipline, or
    /// for [`TC_H_ROOT`] all of it. The new one gets `handle`, or any for 0, and
    /// `options` as this `kind` has them.
    pub fn queue_at(&self, name: &str, (class, handle): (u32, u32), kind: &str, options: &[u8]) {
        let index = self.index(name) as u32;
        let words = [AF_UNSPEC as u32, index, handle, class, 0];
        let body: Vec<u8> = words.iter().flat_map(|word| word.to_ne_bytes()).collect();
        let kind = [kind.as_bytes(), &[0]].concat();
        let flags = NLM_F_CREATE | NLM_F_REPLACE;
        let mut attributes: Vec<(u16, &[u8])> = vec![(TCA_KIND, &kind)];
        if !options.is_empty() {
            attributes.push((TCA_OPTIONS, options));
        }
        let code = self.ask(RTM_NEWQDISC, flags, &body, &attributes);
        expect(code, 0, "a queueing discipline");
    }

    /// Takes the queueing discipline of interface `name` away, as
    /// `tc qdisc del dev name root` does.
    pub fn drop_queue(&self, name: &str) {
        const RTM_DELQDISC: u16 = 37;
        let index = self.index(name) as u32;
        let words = [AF_UNSPEC as u32, index, 0, TC_H_ROOT, 0];
        let body: Vec<u8> = words.iter().flat_map(|word| word.to_ne_bytes()).collect();
        let code = self.ask(RTM_DELQDISC, 0, &body, &[]);
        expect(code, 0, "no queueing discipline");
    }

    /// Has interface `name` send `rate` bytes a second, with up to `limit`
    /// bytes that wait for it.
    pub fn slow_down(&self, name: &str, rate: u32, limit: u32) {
        self.queue_at(name, (TC_H_ROOT, 0), "tbf", &bucket(rate, limit, 10_000));
    }

    /// What is said of each queueing discipline of interface `name`.
    pub fn queues(&self, name: &str) -> Vec<Message> {
        const RTM_GETQDISC: u16 = 38;
        let index = self.index(name).to_ne_bytes();
        let request = Request::new(RTM_GETQDISC, NLM_F_DUMP, 35, &[0; 20]);
        let mut queues = dump(&self.netlink, request, RTM_NEWQDISC, 35);
        queues.retain(|queue| queue.body[4..8] == index);
        queues
    }

    /// The kinds of the queueing disciplines of interface `name`.
    pub fn kinds_of_queues(&self, name: &str) -> Vec<String> {
        let kind = |queue: &Message| {
            let kind = queue.attr(20, TCA_KIND).expect("a kind");
            String::from_utf8_lossy(&kind[..kind.len() - 1]).into()
        };
        self.queues(name).iter().map(kind).collect()
    }

    /// The bytes that wait to leave interface `name`, and how many packets
    /// its queueing discipline dropped.
    pub fn backlog(&self, name: &str) -> (u32, u32) {
        let queues = self.queues(name);
        let is_root = |queue: &&Message| queue.body[12..16] == TC_H_ROOT.to_ne_bytes();
        let root = queues.iter().find(is_root).expect("a queueing discipline");
        let counts = QueueCounts::of(root);
        (counts.backlog, counts.drops)
    }

    /// The names of the interfaces, in the order they are listed.
    pub fn names(&self) -> Vec<String> {
        let request = Request::new(RTM_GETLINK, NLM_F_DUMP, 8, &link_body(0, 0, 0));
        let links = dump(&self.netlink, request, RTM_NEWLINK, 8);
        let name = |link: &Message| {
            let name = link.attr(16, IFLA_IFNAME).expect("a name");
            String::from_utf8_lossy(&name[..name.len() - 1]).into()
        };
        links.iter().map(name).collect()
    }

    /// What is said of interface `name`.
    pub fn link(&self, name: &str) -> Message {
        link_of(&self.netlink, self.index(name), 8)
    }

    /// The flags of interface `name`.
    pub fn flags(&self, name: &str) -> u32 {
        u32::from_ne_bytes(self.link(name).body[8..12].try_into().unwrap())
    }

    /// Whether a datagram from here to `address` comes to `other` within
    /// `wait`.
    pub fn reaches(&self, other: &Machine, address: &str, wait: Duration) -> bool {
        let address = parse(address);
        let any = match address {
            IpAddr::V4(_) => "0.0.0.0:0",
            IpAddr::V6(_) => "[::]:0",
        };
        let bind = || must(UdpSocket::bind(any), "a datagram socket");
        let (there, here) = (other.on(bind), self.on(bind));
        let port = must(there.local_addr(), "an address").port();
        let until = Instant::now() + wait;
        let mut bytes = [0; 16];
        loop {
            if here.send_to(b"here", (address, port)).is_err() {
                return false;
            }
            let left = until.saturating_duration_since(Instant::now());
            let patience = left.clamp(Duration::from_millis(1), RESEND);
            must(there.set_read_timeout(Some(patience)), "a timeout");
            if let Ok(length) = there.recv(&mut bytes) {
                return &bytes[..length] == b"here";
            }
            if left <= RESEND {
                return false;
            }
        }
    }

    /// Sends `length` bytes over TCP from here to `address` of `other`, and
    /// checks that they come as they were sent.
    pub fn streams(&self, other: &Machine, address: &str, length: usize) {
        let listener = other.on(|| TcpListener::bind((address, 0)));
        let listener = must(listener, "a listener");
        let port = must(listener.local_addr(), "an address").port();
        let reader = std::thread::spawn(move || {
            let (mut stream, _) = must(listener.accept(), "a connection");
            let mut bytes = Vec::new();
            must(stream.read_to_end(&mut bytes), "a stream");
            let right = |(at, byte): (usize, &u8)| *byte == (at / 7) as u8;
            bytes.len() == length && bytes.iter().enumerate().all(right)
        });
        let stream = self.on(|| TcpStream::connect((address, port)));
        let mut stream = must(stream, "a connection");
        let bytes: Vec<u8> = (0..length).map(|at| (at / 7) as u8).collect();
        must(stream.write_all(&bytes), "a stream");
        drop(stream);
        expect(reader.join().unwrap(), true, "what came through");
    }

    pub fn mtu(&self, name: &str, mtu: u32) {
        let body = link_body(self.index(name), 0, 0);
        let code = self.ask(RTM_NEWLINK, 0, &body, &[(IFLA_MTU, &mtu.to_ne_bytes())]);
        expect(code, 0, "an MTU");
    }

    /// Gives interface `name` an address such as `10.0.0.1/24`.
    pub fn address(&self, name: &str, address: &str) {
        let (address, length) = prefix(address);
        let (family, bytes) = octets(address);
        let body = ifaddrmsg(family, length, 0, self.index(name));
        let flags = IFA_F_NODAD.to_ne_bytes();
        let attributes = [
            (IFA_LOCAL, &bytes[..]),
            (IFA_ADDRESS, &bytes),
            (IFA_FLAGS, &flags),
        ];
        let code = self.ask(RTM_NEWADDR, CREATE, &body, &attributes);
        expect(code, 0, "an address");
    }

    /// Waits until interface `name` is in the group of each of its IPv6
    /// addresses, its own and `count` others, where machines ask for who has an
    /// address. Linux joins them a little after the calls that add the
    /// addresses.
    pub fn in_groups_of(&self, name: &str, count: usize) {
        // What the lines about the interface have in column `wanted`.
        let column = |path: &str, wanted: usize, of_name: usize| -> BTreeSet<String> {
            let text = must(fs::read_to_string(path), path);
            let lines = text.lines().filter_map(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                (fields[of_name] == name).then(|| fields[wanted].to_string())
            });
            lines.collect()
        };
        // How many addresses there are, and how many of them have no group.
        let look = || {
            let addresses = column("/proc/self/net/if_inet6", 0, 5);
            let groups = column("/proc/self/net/igmp6", 2, 1);
            let without = addresses.iter().filter(|address| {
                let group = format!("ff0200000000000000000001ff{}", &address[26..]);
                !groups.contains(&group)
            });
            (addresses.len(), without.count())
        };
        let joined = || {
            let (addresses, without) = self.on(look);
            addresses > count && without == 0
        };
        let state = || {
            let (addresses, without) = self.on(look);
            format!(": {without} of {addresses} addresses have none")
        };
        eventually_or("the groups of addresses", joined, state);
    }

    /// Asks for a route of `kind` to `to`, `default` or `default6`, in the
    /// main table, with the gateway `via` unless it is empty.
    pub fn try_route(&self, kind: u8, to: &str, via: &str, more: &[(u16, &[u8])]) -> i32 {
        let (address, length) = prefix(to);
        let (family, bytes) = octets(address);
        let mut body = rtmsg(family, length);
        body[6] = 0;
        body[7] = kind;
        let gateway = (!via.is_empty()).then(|| octets(parse(via)).1);
        let mut attributes = vec![(RTA_DST, &bytes[..])];
        attributes.extend(gateway.as_ref().map(|via| (RTA_GATEWAY, &via[..])));
        attributes.extend(more);
        self.ask(RTM_NEWROUTE, CREATE, &body, &attributes)
    }

    /// Asks for a route to each of the addresses `to` out of interface `name`,
    /// many in one send. No answer says whether they came.
    pub fn routes(&self, name: &str, to: impl IntoIterator<Item = IpAddr>) {
        self.routes_with(name, to.into_iter().map(|to| (to, None)));
    }

    /// [`Machine::routes`], each with the attribute that comes with it, if one
    /// does.
    pub fn routes_with(
        &self,
        name: &str,
        to: impl IntoIterator<Item = (IpAddr, Option<(u16, u32)>)>,
    ) {
        let index = self.index(name).to_ne_bytes();
        let mut to = to.into_iter().peekable();
        while to.peek().is_some() {
            let mut requests = Vec::new();
            for (address, more) in to.by_ref().take(500) {
                let (family, bytes) = octets(address);
                let mut body = rtmsg(family, prefix(&address.to_string()).1);
                let scope = if address.is_ipv4() { RT_SCOPE_LINK } else { 0 };
                (body[6], body[7]) = (scope, RTN_UNICAST);
                let request = Request::new(RTM_NEWROUTE, NLM_F_CREATE, 0, &body);
                let mut request = request.attr(RTA_DST, &bytes).attr(RTA_OIF, &index);
                if let Some((kind, value)) = more {
                    request = request.attr(kind, &value.to_ne_bytes());
                }
                let Request(mut one) = request;
                let length = one.len() as u32;
                one[..4].copy_from_slice(&length.to_ne_bytes());
                requests.extend(one);
            }
            let sent = netlink::tell(&self.netlink, None, &requests, 0);
            must(sent, "requests for routes");
        }
    }

    /// Adds a route to `to` by the gateway `via`.
    pub fn route(&self, to: &str, via: &str) {
        expect(self.try_route(RTN_UNICAST, to, via, &[]), 0, "a route");
    }

    /// Deletes the route to `to` in the main table, whoever made it.
    pub fn forget(&self, to: &str) -> i32 {
        let (address, length) = prefix(to);
        let (family, bytes) = octets(address);
        let mut body = rtmsg(family, length);
        body[5] = 0;
        body[6] = RT_SCOPE_NOWHERE;
        body[7] = 0;
        self.ask(RTM_DELROUTE, 0, &body, &[(RTA_DST, &bytes)])
    }

    /// How many fragments of IPv6 came that it put together.
    pub fn fragments(&self) -> u64 {
        let path = "/proc/net/snmp6";
        let text = must(self.on(|| fs::read_to_string(path)), path);
        let line = text.lines().find(|line| line.starts_with("Ip6ReasmReqds"));
        let number = line.and_then(|line| line.split_whitespace().nth(1));
        must(number.expect("a counter").parse(), "a number")
    }

    /// Writes `value` to `/proc/sys/net/<setting>`.
    pub fn set(&self, setting: &str, value: impl ToString) {
        let path = format!("/proc/sys/net/{setting}");
        must(self.on(|| fs::write(&path, value.to_string())), &path);
    }

    /// What `/proc/sys/net/<setting>` reads.
    pub fn get(&self, setting: &str) -> String {
        let path = format!("/proc/sys/net/{setting}");
        let text = must(self.on(|| fs::read_to_string(&path)), &path);
        text.trim().into()
    }
}

/// `name` of the TCP counters of `machine`.
pub fn tcp_count(machine: &Machine, name: &str) -> u64 {
    let read = |file: &str| must(fs::read_to_string(file), file);
    let counters = machine.on(|| {
        let own = "/proc/thread-self/net";
        [format!("{own}/snmp"), format!("{own}/netstat")].map(|file| read(&file))
    });
    let lines: Vec<&str> = counters.iter().flat_map(|text| text.lines()).collect();
    let value = lines.as_chunks::<2>().0.iter().find_map(|pair| {
        let mut all = pair[0].split(' ').zip(pair[1].split(' '));
        all.find(|(counter, _)| *counter == name)?.1.parse().ok()
    });
    value.unwrap_or_else(|| fail(format!("no counter {name}")))
}

/// The IPv6 addresses of one link and their full IFA_FLAGS.
pub fn ipv6_addresses(machine: &Machine, name: &str) -> Vec<(Ipv6Addr, u32)> {
    let index = machine.index(name).to_ne_bytes();
    let body = ifaddrmsg(AF_INET6 as u8, 0, 0, 0);
    let request = Request::new(RTM_GETADDR, NLM_F_DUMP, 33, &body);
    dump(&machine.netlink, request, RTM_NEWADDR, 33)
        .iter()
        .filter(|msg| msg.body[4..8] == index)
        .map(|msg| {
            let bytes: [u8; 16] = msg.attr(8, IFA_ADDRESS).unwrap().try_into().unwrap();
            let flags = u32::from_ne_bytes(msg.attr(8, 8).unwrap().try_into().unwrap());
            (bytes.into(), flags)
        })
        .collect()
}

/// Whether interface `name` has `count` IPv6 addresses or more, each with all
/// that comes with it. A worker of Linux finishes an address after the call that adds it,
/// also one that is not probed for: it takes the tentative flag away, tells the
/// listeners, adds the local route and joins the anycast group of a router.
/// A setting that changes meanwhile finds the address half done.
pub fn ipv6_ready(machine: &Machine, name: &str, count: usize) -> bool {
    let addresses = ipv6_addresses(machine, name);
    let mut body = route_dump();
    body[0] = AF_INET6 as u8;
    let request = Request::new(RTM_GETROUTE, NLM_F_DUMP, 34, &body);
    let routes = dump(&machine.netlink, request, RTM_NEWROUTE, 34);
    let local: Vec<_> = routes
        .iter()
        .filter(|route| route.body[7] == RTN_LOCAL)
        .filter_map(|route| route.attr(12, RTA_DST))
        .collect();
    let ready = |(address, flags): &(Ipv6Addr, u32)| {
        flags & IFA_F_TENTATIVE == 0 && local.contains(&address.octets().to_vec())
    };
    addresses.len() >= count && addresses.iter().all(ready)
}

/// Waits until `done`, for a few seconds at most.
pub fn eventually(what: &str, done: impl FnMut() -> bool) {
    eventually_or(what, done, String::new);
}

/// Does what [`eventually`] says, and tells the `state` if it fails.
pub fn eventually_or(what: &str, done: impl FnMut() -> bool, state: impl FnOnce() -> String) {
    within(Duration::from_secs(5), what, done, state);
}

/// Waits until `done`, for `most` at most, and tells the `state` if it fails.
pub fn within(
    most: Duration,
    what: &str,
    mut done: impl FnMut() -> bool,
    state: impl FnOnce() -> String,
) {
    let until = Instant::now() + most;
    while !done() {
        if Instant::now() > until {
            fail(format!("{what}: not in time{}", state()));
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// Runs the `parts` of a test at once, in a process each: only the first
/// thread of one has machines. It is the `main` of the test, which each
/// process enters again.
pub fn at_once(parts: &[(&str, fn())]) {
    if let Some(name) = std::env::args().nth(1) {
        let part = parts.iter().find(|part| part.0 == name);
        return part.expect("a part").1();
    }
    // A program with many tests in it knows by its name which one it is.
    let own = std::env::args_os().next().expect("a name");
    let start = |&(name, _): &(&str, fn())| {
        let mut command = Command::new("/proc/self/exe");
        let child = command.arg0(&own).arg(name).spawn();
        must(child, "spawn")
    };
    let children: Vec<_> = parts.iter().map(start).collect();
    for ((name, _), mut child) in parts.iter().zip(children) {
        let status = must(child.wait(), "wait");
        expect(status.success(), true, name);
    }
}

/// What a receive got.
#[derive(Debug, PartialEq)]
pub struct Got {
    pub length: usize,
    pub from: Option<SocketAddr>,
    pub flags: i32,
    /// The control messages that came with it, by level and type.
    pub controls: Vec<((i32, i32), Vec<u8>)>,
}

impl Got {
    /// The control message of `level` and `kind`, if there is one.
    pub fn told(&self, level: i32, kind: i32) -> Option<&[u8]> {
        let of_kind = |(which, _): &&(_, _)| *which == (level, kind);
        let found = self.controls.iter().find(of_kind);
        found.map(|(_, data)| &data[..])
    }
}

/// The control messages in `bytes`, by level and type.
pub fn controls(bytes: &[u8]) -> Vec<((i32, i32), Vec<u8>)> {
    let word = |at: usize| i32::from_ne_bytes(bytes[at..at + 4].try_into().unwrap());
    let mut controls = Vec::new();
    let mut at = 0;
    while at + 16 <= bytes.len() && word(at) >= 16 {
        let length = word(at) as usize;
        let data = bytes[at + 16..at + length].to_vec();
        controls.push(((word(at + 8), word(at + 12)), data));
        at += length.next_multiple_of(8);
    }
    controls
}

/// Receives a message into `data`, as `flags` ask.
pub fn read_message(socket: &impl AsRawFd, data: &mut [u8], flags: i32) -> std::io::Result<Got> {
    let mut vector = Iovec {
        base: data.as_mut_ptr().cast(),
        len: data.len(),
    };
    let mut from = Addr::empty();
    let mut control = [0u64; 64];
    let mut header = MsgHdr::new(&mut vector, Some(&mut from));
    header.control = control.as_mut_ptr().cast::<c_void>();
    header.controllen = 512;
    // SAFETY: the header names buffers of the lengths it gives.
    let received = unsafe { net::raw::recvmsg(socket.as_raw_fd(), &mut header, flags) };
    if received < 0 {
        return Err(std::io::Error::last_os_error());
    }
    from.len = header.namelen;
    let bytes: Vec<u8> = control.iter().flat_map(|word| word.to_ne_bytes()).collect();
    Ok(Got {
        length: received as usize,
        from: from.get(),
        flags: header.flags,
        controls: controls(&bytes[..header.controllen as usize]),
    })
}

/// Receives a datagram into `data`, and returns its length, the control
/// message of `level` and `kind` that comes with it, and who sent it.
pub fn told(
    socket: &UdpSocket,
    data: &mut [u8],
    level: i32,
    kind: i32,
) -> (usize, Vec<u8>, SocketAddr) {
    let message = read_message(socket, data, 0).unwrap_or_else(|error| fail(error));
    let from = message.from.expect("a sender");
    let (which, told) = message
        .controls
        .into_iter()
        .next()
        .expect("a control message");
    expect(which, (level, kind), "a control message");
    (message.length, told, from)
}

/// Sends `data` with one control message, which holds `asked`.
pub fn send_with(
    socket: &UdpSocket,
    to: SocketAddr,
    which: (i32, i32),
    asked: &[u8],
    data: &[u8],
) -> std::io::Result<()> {
    send_asking(socket, Some(Addr::new(to)), which, asked, data)
}

/// The same on a socket of any family, to where it is bound or connected
/// without an address.
pub fn send_asking(
    socket: &impl AsRawFd,
    mut to: Option<Addr>,
    (level, kind): (i32, i32),
    asked: &[u8],
    data: &[u8],
) -> std::io::Result<()> {
    let mut vector = Iovec {
        base: data.as_ptr() as *mut c_void,
        len: data.len(),
    };
    let mut control = [0u64; 16];
    let mut bytes = (16 + asked.len()).to_ne_bytes().to_vec();
    bytes.extend(level.to_ne_bytes());
    bytes.extend(kind.to_ne_bytes());
    bytes.extend(asked);
    for (word, piece) in control.iter_mut().zip(bytes.chunks(8)) {
        let mut whole = [0; 8];
        whole[..piece.len()].copy_from_slice(piece);
        *word = u64::from_ne_bytes(whole);
    }
    let mut header = MsgHdr::new(&mut vector, to.as_mut());
    header.control = control.as_mut_ptr().cast::<c_void>();
    header.controllen = bytes.len().next_multiple_of(8) as u32;
    // SAFETY: the header names buffers of the lengths it gives.
    let sent = unsafe { net::raw::sendmsg(socket.as_raw_fd(), &header, 0) };
    if sent < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}
