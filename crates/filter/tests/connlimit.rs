//! What counts connections: the expression `ct count` of nftables.
mod common;

use std::net::IpAddr;

use common::{
    datagram, expression, hook, tcp, udp, verdict, Batch, World, ACCEPT, ACK, DROP, INSIDE,
    OUTSIDE, SYN,
};
use filter::{
    context::{family, Hook, Meta},
    hooks::Outcome,
    wire::Put,
};

const MANGLE: i32 = -150;
const SERVER: [u8; 4] = [192, 0, 2, 9];

/// `ct count over`
fn over(most: u32) -> Vec<u8> {
    const OVER: u32 = 1;
    expression("connlimit", |out| {
        out.be32(1, most);
        out.be32(2, OVER);
    })
}

fn rules(family: u8, count: Vec<u8>) -> Vec<u8> {
    Batch::new(family)
        .table()
        .base("a", "filter", (hook::PREROUTING, MANGLE), ACCEPT)
        .rule("a", &[count, verdict(DROP, None)])
        .end()
}

/// Drops the packets that `count` holds for.
fn world(family: u8, count: Vec<u8>) -> World {
    let mut world = World::new();
    world.load(&rules(family, count));
    world
}

/// Whether a packet gets through the machine.
fn passes(world: &World, bytes: Vec<u8>) -> bool {
    let (mut packet, mut meta) = (datagram(bytes), Meta::default());
    let (from, to) = (Some(&INSIDE), Some(&OUTSIDE));
    world.hook(Hook::Prerouting, &mut packet, &mut meta, from, None) == Outcome::Accept
        && world.hook(Hook::Postrouting, &mut packet, &mut meta, None, to) == Outcome::Accept
}

fn asks(world: &World, from: impl Into<IpAddr>, port: u16, to: impl Into<IpAddr>) -> bool {
    passes(world, udp((from.into(), port), (to.into(), 53), b"?"))
}

/// The client with this number.
fn client(number: u8) -> [u8; 4] {
    [10, 0, number, 5]
}

/// Has a client connect to the server, up to the packet that ends the
/// handshake, and says whether that one passes.
fn connects(world: &World, port: u16) -> bool {
    let (client, server) = ((client(0).into(), port), (SERVER.into(), 80));
    passes(world, tcp(client, server, SYN, 1, 0))
        && passes(world, tcp(server, client, SYN | ACK, 1, 2))
        && passes(world, tcp(client, server, ACK, 2, 2))
}

#[test]
fn connections_from_before_the_rule_do_not_count_beside_others() {
    let mut world = world(family::IPV4, over(9));
    assert!(connects(&world, 1000));
    let mut batch = Batch::named(family::IPV4, "later");
    batch
        .table()
        .base("a", "filter", (hook::PREROUTING, MANGLE), ACCEPT)
        .rule("a", &[over(1), verdict(DROP, None)]);
    world.load(&batch.end());
    assert!(asks(&world, client(0), 1000, SERVER), "the first to count");
    let old = tcp((client(0).into(), 1000), (SERVER.into(), 80), ACK, 2, 2);
    assert!(passes(&world, old), "it was there before");
    assert!(!asks(&world, client(0), 1001, SERVER), "the second");
}
