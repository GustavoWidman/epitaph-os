//! What a program that watches a link finds first when the link goes: that
//! it is down, in a message of `NETLINK_ROUTE`, then the error of a packet
//! socket bound to it, and for a link that is deleted, that it is gone, and
//! at last the event of its device. DHCP
//! clients close their packet socket on the message, and complain about a
//! socket that fails without one. A link that only loses its carrier leaves
//! packet sockets alone.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::{Duration, Instant};

use cases::ev::{self, epoll_add, epoll_events, EPOLLERR, EPOLLIN};
use cases::fail;
use cases::identity::expect;
use cases::net::{
    get_int, poll_one, recv, IFF_RUNNING, IFF_UP, MSG_DONTWAIT, SOCK_RAW, SOL_SOCKET, SO_ERROR,
};
use cases::netlink::{self, NETLINK_KOBJECT_UEVENT, RTM_NEWLINK};
use cases::networks::{link_body, Machine};
use cases::packet::{bound, ETH_P_ALL};

const RTM_DELLINK: u16 = 17;
/// `RTMGRP_LINK`.
const LINKS: u32 = 1;
const ENETDOWN: i32 = 100;

const DOWNS: usize = 40;
const REMOVALS: usize = 10;

const MESSAGE: u64 = 1;
const PACKET: u64 = 2;
const EVENT: u64 = 3;

fn main() {
    let [one, two] = [Machine::new(), Machine::new()];
    for round in 0..REMOVALS {
        // Both ends on one machine go with either.
        one.join("wire", &one, "end");
        let both = [Watcher::new(&one, "wire"), Watcher::new(&one, "end")];
        sees(&both, &one, ["wire", "end"][round % 2], Turn::Gone);
    }
    one.join("wire", &two, "wire");
    let watcher = [Watcher::new(&one, "wire")];
    sees(&watcher, &two, "wire", Turn::NoCarrier);
    two.raise("wire");
    for _ in 0..DOWNS {
        sees(&watcher, &one, "wire", Turn::Down);
        one.raise("wire");
    }
    drop(watcher);
    expect(one.remove("wire"), 0, "the end of the pair");
    for round in 0..REMOVALS {
        one.join("wire", &two, "wire");
        let by = [&one, &two][round % 2];
        sees(&[Watcher::new(&one, "wire")], by, "wire", Turn::Gone);
    }
}

/// What happens to a link.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Turn {
    /// The other end goes down.
    NoCarrier,
    Down,
    Gone,
}

/// Has another thread do `turn` to the link `name` of `machine` and checks in
/// which order this one finds what comes of it for the links it watches.
fn sees(watchers: &[Watcher], machine: &Machine, name: &str, turn: Turn) {
    let mut found: Vec<Found> = Vec::new();
    for watcher in watchers {
        watcher.read();
        found.push(Found::default());
    }
    let index = machine.index(name);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let code = match turn {
                Turn::Gone => machine.ask(RTM_DELLINK, 0, &link_body(index, 0, 0), &[]),
                _ => machine.ask(RTM_NEWLINK, 0, &link_body(index, 0, IFF_UP), &[]),
            };
            expect(code, 0, "a link that goes");
        });
        let until = Instant::now() + Duration::from_secs(5);
        // Looks all the time, to find what is there only for a moment.
        while !found.iter().all(|found| found.is_all(turn)) {
            for (watcher, found) in watchers.iter().zip(&mut found) {
                watcher.look(turn, found);
            }
            if Instant::now() > until {
                fail(format!("only {found:?}"));
            }
        }
    });
    for watcher in watchers {
        expect(
            watcher.has_failed(),
            false,
            "an error that nothing explains",
        );
    }
}

/// The parts of a message about a link that count here: its type, and
/// whether the link is up and runs.
type Heard = (u16, bool, bool);

const DOWN: Heard = (RTM_NEWLINK, false, false);

/// What a watcher has found of a turn.
#[derive(Debug, Default)]
struct Found {
    heard: Vec<Heard>,
    failed: bool,
    /// Whether the device's event came.
    removed: bool,
}

impl Found {
    fn is_gone(&self) -> bool {
        self.heard.iter().any(|heard| heard.0 == RTM_DELLINK)
    }

    fn is_all(&self, turn: Turn) -> bool {
        match turn {
            Turn::NoCarrier => self.heard.contains(&(RTM_NEWLINK, true, false)),
            Turn::Down => self.failed,
            Turn::Gone => self.failed && self.is_gone() && self.removed,
        }
    }
}

struct Watcher {
    index: i32,
    /// What the event that its device is gone begins with.
    remove: String,
    messages: OwnedFd,
    packets: OwnedFd,
    events: OwnedFd,
    both: OwnedFd,
}

impl Watcher {
    /// Watches the link `name` of `machine`.
    fn new(machine: &Machine, name: &str) -> Watcher {
        let index = machine.index(name);
        let (messages, packets, events) = machine.on(|| {
            (
                netlink::open(LINKS),
                bound(SOCK_RAW, ETH_P_ALL, index),
                netlink::open_of(NETLINK_KOBJECT_UEVENT, 1),
            )
        });
        // SAFETY: the call takes no pointer, and nothing else has what it
        // returns.
        let both = unsafe {
            OwnedFd::from_raw_fd(ev::must(ev::epoll_create1(0) as isize, "epoll_create1") as i32)
        };
        epoll_add(both.as_raw_fd(), messages.as_raw_fd(), EPOLLIN, MESSAGE);
        epoll_add(both.as_raw_fd(), packets.as_raw_fd(), EPOLLERR, PACKET);
        epoll_add(both.as_raw_fd(), events.as_raw_fd(), EPOLLIN, EVENT);
        Watcher {
            index,
            remove: format!("remove@/devices/virtual/net/{name}\0"),
            messages,
            packets,
            events,
            both,
        }
    }

    /// Every message about the link that is there to read.
    fn read(&self) -> Vec<Heard> {
        let mut heard = Vec::new();
        let mut data = vec![0; 65536];
        while let Ok(length) = recv(&self.messages, &mut data, MSG_DONTWAIT) {
            for message in netlink::parse(&data[..length]) {
                let word =
                    |at: usize| u32::from_ne_bytes(message.body[at..at + 4].try_into().unwrap());
                if word(4) == self.index as u32 {
                    let has = |flag| word(8) & flag != 0;
                    heard.push((message.kind, has(IFF_UP), has(IFF_RUNNING)));
                }
            }
        }
        heard
    }

    /// Reads the events of devices, and returns whether the link's went.
    fn is_removed(&self) -> bool {
        let mut data = [0; 4096];
        let mut removed = false;
        while let Ok(length) = recv(&self.events, &mut data, MSG_DONTWAIT) {
            removed |= data[..length].starts_with(self.remove.as_bytes());
        }
        removed
    }

    fn has_failed(&self) -> bool {
        let events = poll_one(&self.packets, 0, 0).unwrap_or_else(|err| fail(err));
        events != 0
    }

    /// Adds what is there of `turn` at this moment to `found`.
    fn look(&self, turn: Turn, found: &mut Found) {
        let ready = epoll_events(self.both.as_raw_fd(), 0);
        let has = |which| ready.iter().any(|&(_, data)| data == which);
        found.removed |= has(EVENT) && self.is_removed();
        if !ready.is_empty() {
            found.heard.extend(self.read());
        }
        let heard = &found.heard;
        if has(PACKET) {
            if turn == Turn::NoCarrier || !heard.contains(&DOWN) {
                fail(format!("a packet socket failed after {heard:?}"));
            }
            let error = get_int(&self.packets, SOL_SOCKET, SO_ERROR);
            expect(error.ok(), Some(ENETDOWN), "the error of a packet socket");
            found.failed = true;
        }
        if found.is_gone() && !found.failed && !self.has_failed() {
            fail(format!("{heard:?} came before the packet socket failed"));
        }
        if found.removed && !found.is_gone() {
            fail(format!("the event of the device came after {heard:?}"));
        }
    }
}
