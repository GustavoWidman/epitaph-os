//! Threads that give one socket a port at once: one of them does, and the
//! socket that the others leave works.

use std::net::{Ipv4Addr, SocketAddr};
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::{hint, thread};

use cases::identity::{expect, must};
use cases::net::*;
use cases::networks::Machine;

const ROUNDS: usize = 1000;
const EINVAL: i32 = 22;

/// Where two threads wait for each other without sleep, which would let one of
/// them go long before the other.
#[derive(Default)]
struct Start(AtomicUsize);

impl Start {
    fn wait(&self) {
        self.0.fetch_add(1, Ordering::AcqRel);
        for tries in 0u32.. {
            if self.0.load(Ordering::Acquire) == 2 {
                return;
            }
            // There may be one CPU only.
            if tries > 10_000 {
                thread::yield_now();
            }
            hint::spin_loop();
        }
    }
}

fn tcp(reuse: bool) -> OwnedFd {
    let socket = must(socket(AF_INET, SOCK_STREAM), "socket");
    let set = set_int(&socket, SOL_SOCKET, SO_REUSEADDR, reuse.into());
    must(set, "reuse");
    socket
}

fn at(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, port))
}

/// A connection from port `from` gets to `socket`, which listens.
fn check(socket: &OwnedFd, from: u16, what: &str) {
    let to = at(must(local_addr(socket), "an address").port());
    let client = tcp(false);
    must(bind(&client, at(from)), "bind a client");
    must(connect(&client, to), what);
    let (_, peer) = must(accept(socket, 0), what);
    expect(peer, at(from), what);
}

fn error(result: std::io::Result<()>) -> i32 {
    result.map_or_else(|error| error.raw_os_error().unwrap_or(-1), |()| 0)
}

fn main() {
    // The one that binds the socket listens at once, while the other gives up.
    Machine::new().on(|| {
        for (port, reuse) in (10_000..)
            .zip([true, false].into_iter().cycle())
            .take(ROUNDS)
        {
            let (socket, both) = (tcp(reuse), Start::default());
            let race = || {
                both.wait();
                let bound = error(bind(&socket, at(port)));
                if bound == 0 {
                    must(listen(&socket, 4), "listen after bind");
                }
                bound
            };
            let mut got = thread::scope(|scope| {
                let other = scope.spawn(race);
                [race(), other.join().expect("a thread")]
            });
            got.sort();
            expect(got, [0, EINVAL], "binds to one port");
            check(&socket, port + 20_000, "after two binds");
        }
    });
    // `listen` can only pick the port that `bind` asks for.
    let machine = Machine::new();
    for port in (10_000..).take(ROUNDS) {
        machine.set("ipv4/ip_local_port_range", format!("{port} {port}"));
        machine.on(|| {
            let (socket, both) = (tcp(true), Start::default());
            let bound = thread::scope(|scope| {
                let other = scope.spawn(|| {
                    both.wait();
                    error(bind(&socket, at(port)))
                });
                both.wait();
                must(listen(&socket, 4), "listen beside bind");
                other.join().expect("a thread")
            });
            expect([0, EINVAL].contains(&bound), true, "bind beside listen");
            check(&socket, port + 20_000, "after bind and listen");
        });
    }
}
