//! Which packets come from where the route back to them leads, as the match
//! `rpfilter` and the expression `fib` say.

use crate::common;

use std::net::IpAddr;

use common::{
    datagram, equals, expression, extension, hook, udp, verdict, Batch, Link, World, ACCEPT, DROP,
    INSIDE, OUTSIDE,
};
use filter::{
    context::{
        family::{IPV4, IPV6},
        Hook, Meta,
    },
    hooks::Outcome,
    wire::Put,
};

const STRICT: u8 = 0;
const LOOSE: u8 = 1;
const ACCEPT_LOCAL: u8 = 4;
const INVERTED: u8 = 8;

fn address(text: &str) -> IpAddr {
    text.parse().unwrap()
}

/// Whether a packet from `src` to `dst` that comes by `link` gets to the end
/// of `rule`.
fn holds(rule: &[Vec<u8>], (src, dst): (&str, &str), link: &Link) -> bool {
    let (src, dst) = (address(src), address(dst));
    let family = if src.is_ipv4() { IPV4 } else { IPV6 };
    let mut world = World::new();
    let rule = [rule, &[verdict(DROP, None)]].concat();
    world.load(
        &Batch::named(family, "raw")
            .table()
            .base("a", "filter", (hook::PREROUTING, -300), ACCEPT)
            .rule("a", &rule)
            .end(),
    );
    let mut packet = datagram(udp((src, 1000), (dst, 53), b"abc"));
    let mut meta = Meta::default();
    let outcome = world.hook(Hook::Prerouting, &mut packet, &mut meta, Some(link), None);
    outcome != Outcome::Accept
}

fn rpfilter(flags: u8) -> Vec<Vec<u8>> {
    vec![extension("match", "rpfilter", 0, &[flags])]
}

/// `fib saddr . iif oif` is `device`.
fn fib(device: u32) -> Vec<Vec<u8>> {
    const OF_SRC: u32 = 1;
    const BY_IIF: u32 = 8;
    let lookup = expression("fib", |o| {
        o.be32(1, 1);
        o.be32(2, 1);
        o.be32(3, OF_SRC | BY_IIF);
    });
    vec![lookup, equals(&device.to_ne_bytes())]
}

const LO: Link = Link(1, "lo");

#[test]
fn an_address_comes_from_where_its_route_leads() {
    // The other side has a route to everything, but a worse one.
    for (src, dst) in [("10.0.0.2", "192.0.2.9"), ("fd00::2", "2001:db8::9")] {
        let ends = (src, dst);
        assert!(holds(&rpfilter(STRICT), ends, &INSIDE), "{src}");
        assert!(holds(&fib(INSIDE.0), ends, &INSIDE), "{src}");
        assert!(!holds(&rpfilter(STRICT), ends, &OUTSIDE), "{src}");
        assert!(holds(&rpfilter(INVERTED), ends, &OUTSIDE), "{src}");
        assert!(holds(&rpfilter(LOOSE), ends, &OUTSIDE), "{src}");
        assert!(holds(&fib(0), ends, &OUTSIDE), "{src}");
    }
    for (src, dst) in [("192.0.2.9", "10.0.0.2"), ("2001:db8::9", "fd00::2")] {
        let ends = (src, dst);
        assert!(holds(&rpfilter(STRICT), ends, &OUTSIDE), "{src}");
        assert!(holds(&fib(OUTSIDE.0), ends, &OUTSIDE), "{src}");
        assert!(!holds(&rpfilter(STRICT), ends, &INSIDE), "{src}");
        assert!(holds(&fib(0), ends, &INSIDE), "{src}");
    }
}

#[test]
fn nobody_else_has_an_address_of_this_machine() {
    let ends = ("10.0.0.1", "192.0.2.9");
    assert!(!holds(&rpfilter(STRICT), ends, &INSIDE));
    assert!(!holds(&rpfilter(LOOSE), ends, &INSIDE));
    assert!(holds(&rpfilter(ACCEPT_LOCAL), ends, &INSIDE));
    assert!(!holds(&rpfilter(ACCEPT_LOCAL), ends, &OUTSIDE));
    assert!(holds(&rpfilter(ACCEPT_LOCAL | LOOSE), ends, &OUTSIDE));
    assert!(holds(&fib(0), ends, &INSIDE));
    // It may talk to itself.
    assert!(holds(&rpfilter(STRICT), ends, &LO));
    assert!(holds(&fib(LO.0), ends, &LO));
}

#[test]
fn somebody_without_an_address_may_ask_for_one() {
    for dst in ["255.255.255.255", "224.0.0.1"] {
        assert!(holds(&rpfilter(STRICT), ("0.0.0.0", dst), &INSIDE), "{dst}");
        assert!(holds(&fib(INSIDE.0), ("0.0.0.0", dst), &INSIDE), "{dst}");
    }
    assert!(!holds(&rpfilter(STRICT), ("0.0.0.0", "192.0.2.9"), &INSIDE));
    assert!(holds(&rpfilter(STRICT), ("::", "ff02::1"), &INSIDE));
    // Only a message of ICMPv6 is a question.
    assert!(!holds(&fib(INSIDE.0), ("::", "ff02::1"), &INSIDE));
}
