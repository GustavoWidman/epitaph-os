//! A queue that serves sockets of datagrams, which have something of each kind
//! as a kernel starts the next. Only the queue keeps them open.

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::Duration;

use cases::fail;
use cases::identity::{expect, must};
use cases::net::{set_int, SOL_SOCKET, SO_RCVBUF};
use cases::raw::EFAULT;
use cases::turns::Turns;
use disk::objects::{poll, IN};
use disk::written::Rng;
use epitaph::{Event, Label, Op, CLOSE, LOST, RUN, SEND, TROUBLE};

use super::kept::turn;

const IPPROTO_UDP: i32 = 17;
const UDP_SEGMENT: i32 = 103;
const ECONNREFUSED: u32 = 111;
/// How many come to a socket that has no room for all.
const FLOOD: usize = 100;

/// A socket that the queue serves, and one that sends to it.
struct Served {
    peer: UdpSocket,
    handle: u32,
}

pub struct Datagrams {
    turns: Turns,
    rng: Rng,
    /// A run that stays lent under all kernels.
    oldest: (Event, Vec<u8>),
    lends: Served,
    untold: Served,
    /// It has room for a few only.
    small: Served,
    moment: Option<Moment>,
}

/// What there is for one start.
struct Moment {
    /// A run of three that the program has.
    lent: (Event, Vec<u8>),
    /// Three that the program has not asked for since they came.
    unread: Vec<u8>,
    /// The event of this one could not be written.
    unsaid: Vec<u8>,
    /// All that the program may have of one, and how many messages came to it.
    full: (Served, Vec<Event>, usize),
    /// It sent to a port that nobody has.
    refused: u32,
    /// The queue has let go of this one, to which three came as one.
    left: (UdpSocket, Vec<u8>),
}

impl Datagrams {
    pub fn new() -> Self {
        let mut turns = Turns::new(16 << 20);
        let mut rng = Rng(6);
        let [lends, untold, small] = [(); 3].map(|()| served(&turns, None));
        let oldest = rng.bytes(5000);
        must(untold.peer.send(&oldest), "a datagram");
        let event = turns.expect(RUN, "the oldest");
        Self {
            turns,
            rng,
            oldest: (event, oldest),
            lends,
            untold,
            small,
            moment: None,
        }
    }

    /// Everything comes to be in its state. What a turn would tell of comes
    /// last.
    pub fn prepare(&mut self) {
        let turns = &mut self.turns;
        let mut bytes = |count| self.rng.bytes(count);

        let three = bytes(3000);
        send_as(&self.lends.peer, &three, 1000);
        let event = turns.expect(RUN, "a run of three");
        expect((event.len, event.value), (3000, 3), "a run of three");
        let lent = (event, three);

        let (full, mut events, mut sent) = (served(turns, Some(2_000_000)), Vec::new(), 0);
        let long = bytes(60_000);
        loop {
            must(full.peer.send(&long), "a datagram");
            sent += 1;
            match turns.next_within(Duration::from_millis(30)) {
                Some(event) => events.push(event),
                None => break,
            }
        }
        expect(events.len() > 1, true, "whether it has some");

        // The program knows of those that were lost up to here.
        must(self.small.peer.send(b"first"), "a datagram");
        loop {
            let event = turns.event();
            if event.kind == RUN {
                turns.release(&event);
                break;
            }
        }

        let own = bind();
        let left = connected(address(&own));
        let handle = turns.attach_datagrams(&own);
        turns.flush();
        let last = bytes(2100);
        send_as(&left, &last, 700);
        turns.tell(CLOSE, handle);
        turns.expect_silence("a queue before the next kernel");

        let unsaid = bytes(400);
        must(self.untold.peer.send(&unsaid), "a datagram");
        expect(poll(&turns.queue.fd(), IN), Ok(IN), "something to say");
        expect(turn(&turns.queue, &[], 1, 32), Err(EFAULT), "a bad place");

        let gone = address(&bind());
        let refused = turns.attach_datagrams(&connected(gone));
        let op = Op {
            code: SEND,
            handle: refused,
            ..Op::default()
        };
        expect(
            turn(&turns.queue, &[op], 0, 0),
            Ok(0),
            "a turn without room",
        );
        let unread = bytes(1020);
        for some in unread.chunks(500) {
            must(self.lends.peer.send(some), "a datagram");
        }
        for at in 0..FLOOD {
            must(self.small.peer.send(&bytes(1000 + at)), "a datagram");
        }
        self.moment = Some(Moment {
            lent,
            unread,
            unsaid,
            full: (full, events, sent),
            refused,
            left: (own, last),
        });
    }

    pub fn look(&mut self) {
        let Some(moment) = self.moment.take() else {
            fail("nothing was prepared");
        };
        let turns = &mut self.turns;
        let mut events = Vec::new();
        while let Some(event) = turns.next_within(Duration::from_millis(100)) {
            events.push(event);
        }
        // What the program could not be told comes before all else.
        expect(events[0].handle, self.untold.handle, "whose the first is");
        let mut of = |handle: u32| -> Vec<Event> {
            let own = events.iter().filter(|event| event.handle == handle);
            let own = own.copied().collect();
            events.retain(|event| event.handle != handle);
            own
        };
        for (handle, bytes, count) in [
            (self.untold.handle, &moment.unsaid, 1),
            (self.lends.handle, &moment.unread, 3),
        ] {
            let [event] = of(handle)[..] else {
                fail("not one event of a socket");
            };
            expect((event.kind, event.value), (RUN, count), "what it is");
            expect(turns.lent(&event) == bytes, true, "what came before");
            turns.release(&event);
        }
        let told = of(moment.refused);
        let told: Vec<_> = told.iter().map(|event| (event.kind, event.value)).collect();
        expect(told, vec![(TROUBLE, ECONNREFUSED)], "nobody was there");
        turns.tell(CLOSE, moment.refused);
        let came = of(self.small.handle);
        for (event, at) in came.iter().zip(1000..) {
            expect((event.kind, event.len), (RUN, at), "one of many");
            turns.release(event);
        }
        // Of the others there is nothing new.
        expect(events, vec![], "what else the queue says");

        must(self.small.peer.send(b"next"), "a datagram");
        let lost = turns.expect(LOST, "what had no room");
        expect(lost.value as usize, FLOOD - came.len(), "how many had none");
        let next = turns.expect(RUN, "the next");
        expect(turns.lent(&next), b"next", "the next");
        turns.release(&next);
        self.lent_goes_on(moment);
        self.turns.expect_silence("datagrams under the next kernel");
    }

    /// What was lent is there, and what waited comes once some is given back.
    fn lent_goes_on(&mut self, moment: Moment) {
        let turns = &mut self.turns;
        let (event, bytes) = &self.oldest;
        expect(turns.lent(event) == bytes, true, "the oldest");

        let (event, bytes) = moment.lent;
        expect(turns.lent(&event) == bytes, true, "a run that was lent");
        let label: Label = turns.label(&event);
        turns.give_run(self.lends.handle, &label, &event);
        turns.flush();
        come(&self.lends.peer, &bytes, 1000);

        let (served, events, sent) = moment.full;
        events.iter().for_each(|event| turns.release(event));
        for _ in events.len()..sent {
            let event = turns.expect(RUN, "one that waited");
            expect((event.handle, event.len), (served.handle, 60_000), "whose");
            turns.release(&event);
        }
        turns.tell(CLOSE, served.handle);
        turns.flush();

        let (socket, bytes) = moment.left;
        come(&socket, &bytes, 700);
    }

    pub fn end(mut self) {
        let (event, _) = &self.oldest;
        self.turns.release(event);
        self.turns.expect_silence("datagrams at last");
    }
}

fn bind() -> UdpSocket {
    let socket = must(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)), "bind");
    let patience = Some(Duration::from_secs(5));
    must(socket.set_read_timeout(patience), "a timeout");
    socket
}

fn address(socket: &UdpSocket) -> SocketAddr {
    must(socket.local_addr(), "getsockname")
}

fn connected(to: SocketAddr) -> UdpSocket {
    let socket = bind();
    must(socket.connect(to), "connect");
    socket
}

/// Has the queue serve a new socket, with room for `room` bytes, or for a few.
fn served(turns: &Turns, room: Option<i32>) -> Served {
    let own = bind();
    let room = room.unwrap_or(10_000);
    must(set_int(&own, SOL_SOCKET, SO_RCVBUF, room), "SO_RCVBUF");
    Served {
        peer: connected(address(&own)),
        handle: turns.attach_datagrams(&own),
    }
}

/// Sends `bytes` as datagrams of `each` bytes that stay one on their way.
fn send_as(socket: &UdpSocket, bytes: &[u8], each: i32) {
    let cut = |each| {
        must(
            set_int(socket, IPPROTO_UDP, UDP_SEGMENT, each),
            "UDP_SEGMENT",
        )
    };
    cut(each);
    must(socket.send(bytes), "datagrams");
    cut(0);
}

/// Reads `bytes` from `socket`, `each` in a datagram.
fn come(socket: &UdpSocket, bytes: &[u8], each: usize) {
    let mut room = vec![0; 1 << 16];
    for part in bytes.chunks(each) {
        let count = must(socket.recv(&mut room), "a datagram");
        expect(&room[..count] == part, true, "one of several");
    }
}
