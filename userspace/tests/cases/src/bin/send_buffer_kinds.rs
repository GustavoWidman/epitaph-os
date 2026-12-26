//! Sockets of every kind that sends packets, over an interface with a rate
//! far below theirs: each fills its send buffer, waits in `poll` for room and
//! goes on, and all it sent arrives, in order. A raw socket whose packets get
//! their header from the system may fill it twice, and is told in another way.

use std::net::SocketAddr;
use std::os::fd::{AsRawFd, OwnedFd};

use cases::identity::expect;
use cases::net::*;
use cases::networks::Machine;
use cases::packet::{bound, frame, ETH_P_TEST};

const RATE: u32 = 1_000_000;
/// Bytes that may wait: more than a send buffer lets a socket have there.
const LIMIT: u32 = 1_000_000;

const SIOCOUTQ: i32 = 0x5411;
const SO_RCVBUFFORCE: i32 = 33;
const ENOBUFS: i32 = 105;
const IPPROTO_RAW: i32 = 255;
/// A protocol number for experiments.
const PROTOCOL: i32 = 253;
const LENGTH: usize = 1000;
/// How many packets each kind sends at least, and at most until its buffer
/// is full, which takes more of them where the sender gets little time.
const COUNT: usize = 400;
const MOST: usize = 20 * COUNT;
/// More than any system counts for a packet of [`LENGTH`].
const ONE_MORE: i32 = 4096;

struct Way {
    kind: &'static str,
    sender: OwnedFd,
    receiver: OwnedFd,
    /// The bytes in front of what the receiver gets.
    head: usize,
    arrived: usize,
}

impl Way {
    fn packet(&self, number: usize) -> Vec<u8> {
        let mut payload = vec![0; LENGTH];
        payload[..8].copy_from_slice(&number.to_ne_bytes());
        match self.kind {
            "packet" => frame(ETH_P_TEST, &payload),
            "whole" => {
                let mut header = [0; 20];
                (header[0], header[8], header[9]) = (0x45, 64, PROTOCOL as u8);
                header[12..16].copy_from_slice(&[10, 9, 0, 1]);
                header[16..].copy_from_slice(&[10, 9, 0, 2]);
                [&header, &payload[..]].concat()
            }
            _ => payload,
        }
    }

    /// Takes what arrived, and checks that nothing is missing before it.
    fn receive(&mut self) {
        let mut data = [0; 2 * LENGTH];
        while let Ok(length) = recv(&self.receiver, &mut data, MSG_DONTWAIT) {
            expect(length, self.head + LENGTH, self.kind);
            let number = data[self.head..self.head + 8].try_into().unwrap();
            expect(usize::from_ne_bytes(number), self.arrived, self.kind);
            self.arrived += 1;
        }
    }

    /// Waits until the sender may go on, and takes what arrives meanwhile.
    fn wait_for_room(&mut self) {
        loop {
            let mut fds =
                [(&self.sender, POLLOUT), (&self.receiver, POLLIN)].map(|(fd, events)| PollFd {
                    fd: fd.as_raw_fd(),
                    events,
                    revents: 0,
                });
            // SAFETY: `fds` holds two valid pollfds.
            let ready = unsafe { raw::poll(fds.as_mut_ptr(), 2, 20_000) };
            assert!(ready > 0, "{}: never writable", self.kind);
            self.receive();
            if fds[0].revents & POLLOUT != 0 {
                return;
            }
        }
    }

    fn taken(&self) -> i32 {
        let mut taken = 0i32;
        // SAFETY: SIOCOUTQ writes one integer.
        let result = unsafe { raw::ioctl(self.sender.as_raw_fd(), SIOCOUTQ, &mut taken) };
        expect(result, 0, "SIOCOUTQ");
        taken
    }

    fn run(mut self) {
        let most: i32 = must(get_opt(&self.sender, SOL_SOCKET, SO_SNDBUF), "SO_SNDBUF");
        // All that waits in the sender's buffer, or twice that for a raw one,
        // may arrive before this runs again. The system doubles what it is told.
        let room = set_opt(&self.receiver, SOL_SOCKET, SO_RCVBUFFORCE, &(2 * most));
        must(room, "SO_RCVBUFFORCE");
        let (most, full) = match self.kind {
            "raw" => (2 * most, ENOBUFS),
            _ => (most, EAGAIN),
        };
        let (mut sent, mut waits) = (0, 0);
        while sent < COUNT || waits == 0 {
            assert!(sent < MOST, "{}: there was always room", self.kind);
            let packet = self.packet(sent);
            while let Err(error) = send(&self.sender, &packet, MSG_DONTWAIT) {
                expect(error.raw_os_error(), Some(full), self.kind);
                waits += 1;
                self.wait_for_room();
            }
            sent += 1;
            self.receive();
            let taken = self.taken();
            assert!(taken < most + ONE_MORE, "{}: {taken} bytes wait", self.kind);
        }
        while self.arrived < sent {
            let ready = must(poll_one(&self.receiver, POLLIN, 20_000), "poll");
            assert!(ready != 0, "{}: {} arrived", self.kind, self.arrived);
            self.receive();
        }
        expect(self.taken(), 0, self.kind);
    }
}

fn main() {
    let (here, there) = (Machine::new(), Machine::new());
    here.join("out", &there, "in");
    here.address("out", "10.9.0.1/24");
    there.address("in", "10.9.0.2/24");
    here.slow_down("out", RATE, LIMIT);

    let to: SocketAddr = "10.9.0.2:7000".parse().unwrap();
    for (kind, socket_type, protocol, theirs, head) in [
        ("datagram", SOCK_DGRAM, 0, 0, 0),
        ("raw", SOCK_RAW, PROTOCOL, PROTOCOL, 20),
        ("whole", SOCK_RAW, IPPROTO_RAW, PROTOCOL, 20),
    ] {
        let open = |protocol| must(socket_of(AF_INET, socket_type, protocol), kind);
        let sender = here.on(|| open(protocol));
        let receiver = there.on(|| open(theirs));
        must(bind(&receiver, to), "bind");
        must(connect(&sender, to), "connect");
        Way {
            kind,
            sender,
            receiver,
            head,
            arrived: 0,
        }
        .run();
    }
    let open = |machine: &Machine, name: &str| {
        let index = machine.index(name);
        machine.on(|| bound(SOCK_RAW, ETH_P_TEST, index))
    };
    Way {
        kind: "packet",
        sender: open(&here, "out"),
        receiver: open(&there, "in"),
        head: 14,
        arrived: 0,
    }
    .run();
}
