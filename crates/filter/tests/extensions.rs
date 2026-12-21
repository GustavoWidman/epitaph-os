//! Which rules Linux takes with the matches and targets of iptables: what
//! each asks of the table, the hooks and the protocol of its rule.

mod common;

use abi::Errno;
use common::{extension, hook, verdict, Batch, World, ACCEPT, JUMP};
use filter::context::family::{INET, IPV4, IPV6};

const TCP: u16 = 6;
const UDP: u16 = 17;

/// A base chain: the name of its table, its type, hook and priority.
type Chain = (&'static str, &'static str, u32, i32);

const INPUT: Chain = ("filter", "filter", hook::INPUT, 0);
const OUTPUT: Chain = ("filter", "filter", hook::OUTPUT, 0);
const FORWARD: Chain = ("filter", "filter", hook::FORWARD, 0);
const PREROUTING: Chain = ("filter", "filter", hook::PREROUTING, 0);
const RAW: Chain = ("raw", "filter", hook::PREROUTING, -300);
const NAT: Chain = ("nat", "nat", hook::PREROUTING, -100);

/// The error of a rule, in a base chain and in a chain that one jumps to.
/// Both have the same.
fn refusal(
    family: u8,
    (table, kind, at, priority): Chain,
    protocol: Option<u16>,
    expression: &[u8],
) -> Option<Errno> {
    let [direct, jumped] = [false, true].map(|jumped| {
        let mut batch = Batch::named(family, table);
        batch
            .table()
            .base("base", kind, (at, priority), ACCEPT)
            .chain("other");
        let chain = if jumped { "other" } else { "base" };
        match protocol {
            Some(protocol) => batch.rule_for(chain, protocol, &[expression.to_vec()]),
            None => batch.rule(chain, &[expression.to_vec()]),
        };
        if jumped {
            batch.rule("base", &[verdict(JUMP, Some("other"))]);
        }
        let acks = World::new().run(&batch.end());
        acks.iter().find_map(|ack| ack.error)
    });
    assert_eq!(direct, jumped, "{table} {at} {protocol:?}");
    direct
}

fn reject(with: u32) -> Vec<u8> {
    extension("target", "REJECT", 0, &with.to_ne_bytes())
}

#[test]
fn reject_is_of_filter_tables_and_resets_tcp_only() {
    const PORT_UNREACHABLE: u32 = 3;
    const RESET: u32 = 7;
    let unreachable = reject(PORT_UNREACHABLE);
    let reset = reject(RESET);
    let no = Some(Errno::EINVAL);
    assert_eq!(refusal(IPV4, FORWARD, None, &unreachable), None);
    assert_eq!(refusal(IPV4, FORWARD, Some(TCP), &reset), None);
    assert_eq!(refusal(IPV4, FORWARD, None, &reset), no);
    assert_eq!(refusal(IPV4, FORWARD, Some(UDP), &reset), no);
    assert_eq!(refusal(IPV4, FORWARD, None, &reject(4)), no);
    // A value that means nothing only drops.
    assert_eq!(refusal(IPV4, FORWARD, None, &reject(200)), None);
    assert_eq!(refusal(IPV4, PREROUTING, None, &unreachable), no);
    let mangle = ("mangle", "filter", hook::INPUT, -150);
    assert_eq!(refusal(IPV6, mangle, Some(UDP), &unreachable), no);
    assert_eq!(refusal(IPV6, INPUT, None, &reject(6)), no);
    assert_eq!(refusal(IPV6, INPUT, Some(TCP), &reject(6)), None);
    assert_eq!(refusal(IPV6, INPUT, None, &reject(5)), no);
    assert_eq!(
        refusal(INET, FORWARD, None, &unreachable),
        Some(Errno::ENOENT)
    );
}

#[test]
fn clamping_takes_tcp_and_a_known_route() {
    let clamp = extension("target", "TCPMSS", 0, &u16::MAX.to_ne_bytes());
    let set = extension("target", "TCPMSS", 0, &1000_u16.to_ne_bytes());
    let no = Some(Errno::EINVAL);
    assert_eq!(refusal(IPV4, FORWARD, Some(TCP), &clamp), None);
    assert_eq!(refusal(IPV4, FORWARD, None, &clamp), no);
    assert_eq!(refusal(IPV4, FORWARD, Some(UDP), &clamp), no);
    assert_eq!(refusal(IPV4, INPUT, Some(TCP), &clamp), no);
    assert_eq!(refusal(IPV4, INPUT, Some(TCP), &set), None);
}

#[test]
fn an_interface_limits_addresses_only_where_there_is_one() {
    // The destination is local, on the interface in or out.
    let limited = |limit: u32| {
        let mut info = [0; 8];
        info[2] = 1 << 2;
        info[4..].copy_from_slice(&limit.to_ne_bytes());
        extension("match", "addrtype", 1, &info)
    };
    let (by_input, by_output) = (limited(4), limited(8));
    let no = Some(Errno::EINVAL);
    assert_eq!(refusal(IPV4, INPUT, None, &by_input), None);
    assert_eq!(refusal(IPV4, OUTPUT, None, &by_input), no);
    assert_eq!(refusal(IPV4, OUTPUT, None, &by_output), None);
    assert_eq!(refusal(IPV4, INPUT, None, &by_output), no);
    assert_eq!(refusal(IPV4, FORWARD, None, &limited(12)), no);
}

#[test]
fn extensions_keep_to_their_tables_and_hooks() {
    let no = Some(Errno::EINVAL);
    let mac = extension("match", "mac", 0, &[0; 12]);
    assert_eq!(refusal(IPV4, INPUT, None, &mac), None);
    assert_eq!(refusal(IPV4, OUTPUT, None, &mac), no);
    let checksum = extension("target", "CHECKSUM", 0, &[1]);
    let mangle = ("mangle", "filter", hook::INPUT, -150);
    assert_eq!(refusal(IPV4, mangle, None, &checksum), None);
    assert_eq!(refusal(IPV4, INPUT, None, &checksum), no);
    let notrack = extension("target", "NOTRACK", 0, &[]);
    assert_eq!(refusal(IPV4, RAW, None, &notrack), None);
    let late = ("raw", "filter", hook::PREROUTING, 0);
    assert_eq!(refusal(IPV4, late, None, &notrack), no);
    assert_eq!(refusal(IPV4, PREROUTING, None, &notrack), no);
    let mut range = [0; 20];
    range[0] = 1;
    let masquerade = extension("target", "MASQUERADE", 0, &range);
    let after = ("nat", "nat", hook::POSTROUTING, 100);
    assert_eq!(refusal(IPV4, after, None, &masquerade), None);
    assert_eq!(refusal(IPV4, NAT, None, &masquerade), no);
    let filtering = ("nat", "filter", hook::POSTROUTING, 100);
    assert_eq!(refusal(IPV4, filtering, None, &masquerade), no);
    assert_eq!(refusal(INET, after, None, &masquerade), Some(Errno::ENOENT));
}
