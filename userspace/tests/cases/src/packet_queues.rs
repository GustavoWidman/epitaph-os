//! A program that decides about packets, as `libnetfilter_queue` has it: a
//! netlink socket that a queue of its network namespace is bound to.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::os::fd::OwnedFd;

use crate::fail;
use crate::namespaces::must;
use crate::net::{poll_one, recv, set_int, POLLIN};
use crate::netlink::{self, Message, Request, NLMSG_ERROR, NLM_F_ACK};
use crate::networks::{with, Machine};
use crate::nftables::NETLINK_NETFILTER;

const SUBSYSTEM: u16 = 3 << 8;
const PACKET: u16 = SUBSYSTEM;
const VERDICT: u16 = SUBSYSTEM | 1;
const CONFIG: u16 = SUBSYSTEM | 2;
const VERDICT_BATCH: u16 = SUBSYSTEM | 3;

/// `NFQNL_CFG_CMD_*`
pub const BIND: u8 = 1;
pub const UNBIND: u8 = 2;

/// `NFQA_CFG_F_*`
pub const FAIL_OPEN: u32 = 1;
pub const CONNTRACK: u32 = 2;
pub const GSO: u32 = 4;
pub const UID_GID: u32 = 8;

/// `NFQA_*`
pub const MARK: u16 = 3;
pub const INPUT_DEVICE: u16 = 5;
pub const OUTPUT_DEVICE: u16 = 6;
pub const INPUT_PORT: u16 = 7;
pub const OUTPUT_PORT: u16 = 8;
pub const PAYLOAD: u16 = 10;
pub const CONNECTION: u16 = 11;
pub const CONNECTION_STATE: u16 = 12;
pub const WHOLE_LENGTH: u16 = 13;
pub const PACKET_INFO: u16 = 14;
pub const USER: u16 = 16;
pub const VLAN: u16 = 19;
pub const LINK_HEADER: u16 = 20;

/// `NF_*`
pub const DROPS: u32 = 0;
pub const ACCEPTS: u32 = 1;
pub const REPEATS: u32 = 4;
/// `NF_QUEUE_NR`
pub const fn to_queue(number: u16) -> u32 {
    (number as u32) << 16 | 3
}

/// What a program hears of a packet that waits.
pub struct Waiting(Message);

impl Waiting {
    pub fn attribute(&self, kind: u16) -> Option<Vec<u8>> {
        self.0.attr(4, kind)
    }

    pub fn number(&self, kind: u16) -> Option<u32> {
        let bytes = self.attribute(kind)?;
        Some(u32::from_be_bytes(bytes.try_into().expect("four bytes")))
    }

    fn header(&self) -> Vec<u8> {
        self.attribute(1).expect("`NFQA_PACKET_HDR`")
    }

    pub fn id(&self) -> u32 {
        u32::from_be_bytes(self.header()[..4].try_into().unwrap())
    }

    /// `NF_INET_*` or `NF_BR_*`
    pub fn hook(&self) -> u32 {
        self.header()[6].into()
    }

    pub fn payload(&self) -> Vec<u8> {
        self.attribute(PAYLOAD).unwrap_or_default()
    }
}

/// A queue that this program listens at.
pub struct Queue {
    pub socket: OwnedFd,
    number: u16,
    /// What came while it waited for an answer.
    before: RefCell<VecDeque<Message>>,
}

impl Queue {
    /// Queue `number` of `machine`, which hands all of its packets over.
    pub fn bind(machine: &Machine, number: u16) -> Queue {
        let queue = Queue::try_bind(machine, number);
        queue.unwrap_or_else(|error| fail(format!("binding queue {number}: errno {error}")))
    }

    pub fn try_bind(machine: &Machine, number: u16) -> Result<Queue, i32> {
        const SOL_NETLINK: i32 = 270;
        const NETLINK_NO_ENOBUFS: i32 = 5;
        let socket = machine.on(|| netlink::open_of(NETLINK_NETFILTER, 0));
        let set = set_int(&socket, SOL_NETLINK, NETLINK_NO_ENOBUFS, 1);
        must(set, "NETLINK_NO_ENOBUFS");
        let queue = Queue {
            socket,
            number,
            before: RefCell::default(),
        };
        match queue.command(BIND) {
            0 => {
                queue.copies(65535);
                Ok(queue)
            }
            error => Err(error),
        }
    }

    pub fn number(&self) -> u16 {
        self.number
    }

    /// Asks for something about the queue, and returns the error.
    fn ask(&self, kind: u16, number: u16, attributes: &[(u16, &[u8])]) -> i32 {
        let [high, low] = number.to_be_bytes();
        let request = Request::new(kind, NLM_F_ACK, 1, &[0, 0, high, low]);
        with(request, attributes).send(&self.socket);
        loop {
            let mut answer = None;
            for message in netlink::receive(&self.socket) {
                match message.kind {
                    NLMSG_ERROR => answer = Some(-message.error().0),
                    _ => self.before.borrow_mut().push_back(message),
                }
            }
            if let Some(answer) = answer {
                return answer;
            }
        }
    }

    pub fn configure(&self, attributes: &[(u16, &[u8])]) -> i32 {
        self.ask(CONFIG, self.number, attributes)
    }

    pub fn command(&self, command: u8) -> i32 {
        self.configure(&[(1, &[command, 0, 0, 0])])
    }

    fn set(&self, what: &str, attributes: &[(u16, &[u8])]) {
        match self.configure(attributes) {
            0 => {}
            error => fail(format!("{what} of a queue: errno {error}")),
        }
    }

    /// Hands over the first `range` bytes of each packet.
    pub fn copies(&self, range: u32) {
        const PACKETS: u8 = 2;
        let mode = [&range.to_be_bytes()[..], &[PACKETS]].concat();
        self.set("the copy mode", &[(2, &mode)]);
    }

    pub fn holds(&self, packets: u32) {
        self.set("the length", &[(3, &packets.to_be_bytes())]);
    }

    pub fn flags(&self, flags: u32) {
        let flags = flags.to_be_bytes();
        self.set("the flags", &[(4, &flags), (5, &flags)]);
    }

    /// The next packet.
    pub fn next(&self) -> Waiting {
        loop {
            if let Some(message) = self.before.borrow_mut().pop_front() {
                if message.kind != PACKET {
                    fail(format!("a queue says a message of type {}", message.kind));
                }
                return Waiting(message);
            }
            let more = netlink::receive(&self.socket);
            self.before.borrow_mut().extend(more);
        }
    }

    /// The next packet, if one comes within `patience` milliseconds.
    pub fn within(&self, patience: i32) -> Option<Waiting> {
        if self.before.borrow().is_empty() {
            let events = must(poll_one(&self.socket, POLLIN, patience), "poll");
            if events & POLLIN == 0 {
                return None;
            }
            let mut buffer = vec![0; 1 << 17];
            let length = must(recv(&self.socket, &mut buffer, 0), "reading a queue");
            let more = netlink::parse(&buffer[..length]);
            self.before.borrow_mut().extend(more);
        }
        Some(self.next())
    }

    /// The next packet, if one waits already.
    pub fn now(&self) -> Option<Waiting> {
        self.within(0)
    }

    /// What answers the verdict `verdict` about packet `id`.
    pub fn try_say(&self, id: u32, verdict: u32, more: &[(u16, &[u8])]) -> i32 {
        self.say_of(VERDICT, id, verdict, more)
    }

    fn say_of(&self, kind: u16, id: u32, verdict: u32, more: &[(u16, &[u8])]) -> i32 {
        let header = [verdict.to_be_bytes(), id.to_be_bytes()].concat();
        let attributes = [&[(2, &header[..])], more].concat();
        self.ask(kind, self.number, &attributes)
    }

    pub fn say(&self, packet: &Waiting, verdict: u32) {
        self.say_with(packet, verdict, &[]);
    }

    /// Has a packet go on with other attributes.
    pub fn say_with(&self, packet: &Waiting, verdict: u32, more: &[(u16, &[u8])]) {
        match self.try_say(packet.id(), verdict, more) {
            0 => {}
            error => fail(format!("the verdict {verdict:#x}: errno {error}")),
        }
    }

    /// Has all packets up to `last` go on.
    pub fn say_all(&self, last: &Waiting, verdict: u32, more: &[(u16, &[u8])]) {
        match self.say_of(VERDICT_BATCH, last.id(), verdict, more) {
            0 => {}
            error => fail(format!(
                "the verdict {verdict:#x} of a batch: errno {error}"
            )),
        }
    }

    /// Has a packet go on without waiting for an answer.
    pub fn say_quickly(&self, packet: &Waiting, verdict: u32) {
        let header = [verdict.to_be_bytes(), packet.id().to_be_bytes()].concat();
        let [high, low] = self.number.to_be_bytes();
        let request = Request::new(VERDICT, 0, 1, &[0, 0, high, low]);
        with(request, &[(2, &header)]).send(&self.socket);
    }

    /// The columns of the queue in `/proc/net/netfilter/nfnetlink_queue`, if it
    /// is there.
    pub fn shown(&self, machine: &Machine) -> Option<Vec<u32>> {
        let path = "/proc/net/netfilter/nfnetlink_queue";
        let text = machine.on(|| must(std::fs::read_to_string(path), path));
        let lines = text.lines().map(|line| {
            let columns = line.split_whitespace();
            columns.map(|column| column.parse().unwrap()).collect()
        });
        let mut lines = lines.filter(|line: &Vec<u32>| line[0] == self.number.into());
        lines.next()
    }
}
