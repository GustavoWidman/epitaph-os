//! Which IPv4 sources a machine takes a packet from: `rp_filter`, and what
//! counts without it once somebody changed the rules or the local routes, or
//! when the packet goes back out where it came from.

use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use cases::identity::{expect, must};
use cases::net::{poll_one, AF_INET, POLLIN};
use cases::netlink::{RTA_DST, RTA_OIF};
use cases::networks::{at_once, Machine, CREATE};
use cases::tunnel::{checksum, Tunnel, IFF_NO_PI, IFF_TUN};

const OWN: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 1);
/// A neighbor.
const OTHER: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 9);

const RTM_NEWROUTE: u16 = 24;
const RTM_NEWRULE: u16 = 32;
const RTN_LOCAL: u8 = 2;
const RT_SCOPE_HOST: u8 = 254;
const RTPROT_STATIC: u8 = 4;
const MAIN: u8 = 254;
const FRA_PRIORITY: u16 = 6;
const TO_TABLE: u8 = 1;

/// An echo request.
fn echo(from: Ipv4Addr, to: Ipv4Addr) -> Vec<u8> {
    let mut packet = vec![0x45, 0, 0, 28, 0, 0, 0x40, 0, 64, 1, 0, 0];
    packet.extend(from.octets());
    packet.extend(to.octets());
    let sum = checksum(&packet);
    packet[10..12].copy_from_slice(&sum.to_be_bytes());
    let mut message = [8, 0, 0, 0, 0, 7, 0, 1];
    let sum = checksum(&message);
    message[2..4].copy_from_slice(&sum.to_be_bytes());
    packet.extend(message);
    packet
}

/// Whether a packet of ICMP type `kind` from `from` comes out for `to` after
/// `request` went in.
fn comes(tun: &Tunnel, request: &[u8], kind: u8, from: Ipv4Addr, to: Ipv4Addr) -> bool {
    must(tun.write(request), "an echo request");
    let end = Instant::now() + Duration::from_millis(300);
    while Instant::now() < end {
        must(poll_one(&tun.file, POLLIN, 50), "poll");
        while let Ok(packet) = tun.read() {
            if packet[0] == 0x45
                && packet[9] == 1
                && packet[12..16] == from.octets()
                && packet[16..20] == to.octets()
                && packet[20] == kind
            {
                return true;
            }
        }
    }
    false
}

/// Whether the machine answers an echo request from `from`.
fn answers(tun: &Tunnel, from: Ipv4Addr) -> bool {
    comes(tun, &echo(from, OWN), 0, OWN, from)
}

/// Whether the machine sends an echo request from `from` on to a neighbor.
fn forwards(tun: &Tunnel, from: Ipv4Addr) -> bool {
    comes(tun, &echo(from, OTHER), 8, from, OTHER)
}

/// A machine with a tunnel that is `OWN` in 10.77.0.0/24.
fn machine() -> (Machine, Tunnel) {
    let machine = Machine::new();
    let tun = machine.on(|| Tunnel::nonblocking("tun0", IFF_TUN | IFF_NO_PI));
    machine.address("tun0", "10.77.0.1/24");
    machine.raise("tun0");
    (machine, tun)
}

fn filter(machine: &Machine, filter: u8) {
    machine.set("ipv4/conf/all/rp_filter", filter);
    machine.set("ipv4/conf/tun0/rp_filter", filter);
}

/// Whether the machine takes packets from a neighbor, from the broadcast
/// address of its network and from its own address.
fn takes(machine: &Machine, tun: &Tunnel, of: u8) -> [bool; 3] {
    filter(machine, of);
    [[10, 77, 0, 2], [10, 77, 0, 255], [10, 77, 0, 1]].map(|from| answers(tun, from.into()))
}

const STRICT: [bool; 3] = [true, false, false];

fn with_the_rules_of_boot() {
    let (machine, tun) = machine();
    let plain = [0, 1, 2].map(|of| takes(&machine, &tun, of));
    println!("sources with the rules of boot: {plain:?}");
    expect(plain, [[true, true, false], STRICT, STRICT], "sources");
}

fn with_a_rule() {
    let (ruled, tun) = machine();
    let mut body = [0; 12];
    body[0] = AF_INET as u8;
    body[4] = MAIN;
    body[7] = TO_TABLE;
    let priority = 100u32.to_ne_bytes();
    let added = ruled.ask(RTM_NEWRULE, CREATE, &body, &[(FRA_PRIORITY, &priority)]);
    expect(added, 0, "a rule");
    let custom = [0, 1, 2].map(|of| takes(&ruled, &tun, of));
    println!("sources with a rule: {custom:?}");
    expect(custom, [STRICT; 3], "sources with a rule");
}

fn with_a_local_route() {
    let (routed, tun) = machine();
    let body = [
        AF_INET as u8,
        24,
        0,
        0,
        MAIN,
        RTPROT_STATIC,
        RT_SCOPE_HOST,
        RTN_LOCAL,
        0,
        0,
        0,
        0,
    ];
    let index = routed.index("lo").to_ne_bytes();
    let attributes = [(RTA_DST, &[10, 88, 0, 0][..]), (RTA_OIF, &index[..])];
    routed.raise("lo");
    let added = routed.ask(RTM_NEWROUTE, CREATE, &body, &attributes);
    expect(added, 0, "a local route");
    let local = takes(&routed, &tun, 0);
    println!("sources with a local route: {local:?}");
    expect(local, STRICT, "sources with a local route");
}

fn sent_back() {
    let (router, tun) = machine();
    router.set("ipv4/ip_forward", 1);
    filter(&router, 0);
    let sources = [[10, 77, 0, 2], [10, 77, 0, 255]];
    let returned = sources.map(|from| forwards(&tun, from.into()));
    for name in ["all", "tun0"] {
        router.set(&format!("ipv4/conf/{name}/send_redirects"), 0);
    }
    let quiet = sources.map(|from| forwards(&tun, from.into()));
    println!("sources sent back: {returned:?}, without redirects {quiet:?}");
    expect(returned, [true, false], "sources sent back");
    expect(quiet, [true, true], "sources sent back without redirects");
}

/// A source that is not taken shows in that nothing comes for a while.
fn main() {
    at_once(&[
        ("boot", with_the_rules_of_boot),
        ("rule", with_a_rule),
        ("route", with_a_local_route),
        ("back", sent_back),
    ]);
}
