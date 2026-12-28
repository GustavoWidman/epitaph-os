//! Stateless address autoconfiguration of RFC 4862 over Ethernet: the
//! interface identifier a MAC makes by modified EUI-64 (RFC 4291 appendix
//! A), and the addresses it forms in a /64.

mod stable;
pub use stable::stable;

use crate::{
    conf::{Values6, V6},
    Instant,
};
use core::{
    net::{Ipv4Addr, Ipv6Addr},
    time::Duration,
};

use crate::wire::{ethernet::Mac, ndp};

/// The modified EUI-64 identifier: the MAC split by ff:fe, its
/// universal/local bit flipped.
pub fn interface_id(mac: Mac) -> [u8; 8] {
    let [a, b, c, d, e, f] = mac.0;
    [a ^ 0x02, b, c, 0xff, 0xfe, d, e, f]
}

/// The identifier of an interface that has the IPv4 address `address` for one
/// of a link, as RFC 5214 forms it: it says whether that one is unique in the
/// world.
pub fn interface_id_of_v4(address: Ipv4Addr) -> [u8; 8] {
    let [a, b, c, d] = address.octets();
    let shared = matches!(
        (a, b, c),
        (0 | 10 | 127 | 224..=239, _, _)
            | (169, 254, _)
            | (172, 16..=31, _)
            | (192, 168, _)
            | (192, 0, 2)
            | (192, 88, 99)
            | (198, 18..=19, _)
    ) || address.is_broadcast();
    [if shared { 0 } else { 2 }, 0, 0x5e, 0xfe, a, b, c, d]
}

/// The address `mac` forms in the /64 that `prefix` starts.
pub fn address(prefix: Ipv6Addr, mac: Mac) -> Ipv6Addr {
    address_of(prefix, interface_id(mac))
}

/// The address of the interface `id` in the /64 that `prefix` starts.
pub fn address_of(prefix: Ipv6Addr, id: [u8; 8]) -> Ipv6Addr {
    let mut octets = prefix.octets();
    octets[8..].copy_from_slice(&id);
    Ipv6Addr::from(octets)
}

/// The link-local address, in fe80::/64.
pub fn link_local(mac: Mac) -> Ipv6Addr {
    address(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), mac)
}

/// The address a router advertisement's prefix forms, when RFC 4862
/// section 5.5.3 lets it: autonomous, not link-local, a preferred lifetime
/// within the valid one, and 64 bits long. A valid lifetime of zero only
/// ends an address the prefix formed before; the caller creates none for
/// it.
pub fn from_prefix(prefix: &ndp::Prefix, mac: Mac) -> Option<Ipv6Addr> {
    let link_local = prefix.prefix.segments()[0] & 0xffc0 == 0xfe80;
    let usable =
        prefix.autonomous && !link_local && prefix.preferred <= prefix.valid && prefix.len == 64;
    usable.then(|| address(prefix.prefix, mac))
}

/// The random interface identifier of RFC 8981 section 3.3.1. The caller
/// retries with fresh bytes if the identifier is reserved.
pub fn temporary(prefix: Ipv6Addr, iid: [u8; 8]) -> Option<Ipv6Addr> {
    match u64::from_be_bytes(iid) {
        0
        | 0x0200_5eff_fe00_0000..=0x0200_5eff_feff_ffff
        | 0xfdff_ffff_ffff_ff80..=0xfdff_ffff_ffff_ffff => None,
        _ => {
            let mut bytes = prefix.octets();
            bytes[8..].copy_from_slice(&iid);
            Some(bytes.into())
        }
    }
}

/// RFC 4862 section 5.5.3(e). An unauthenticated advertisement may
/// shorten the remaining valid lifetime only as far as two hours.
/// An absent deadline denotes infinity.
pub fn renew_valid(
    current: Option<Instant>,
    advertised: Option<Instant>,
    now: Instant,
) -> Option<Instant> {
    let two_hours = now + Duration::from_secs(7200);
    let floor = current.map_or(two_hours, |at| at.min(two_hours));
    advertised.map(|at| at.max(floor))
}

/// How long after the `sent`th router solicitation the next one goes, which is
/// `last` after the one before it. An interface asks until a router answers,
/// ever less often (RFC 7559): the first may all be lost, as on the port of a
/// switch that looks for loops for half a minute before it forwards. A `limit`
/// that is not negative ends it.
pub fn next_solicitation(
    sent: u32,
    limit: i32,
    last: Option<Duration>,
    random: u32,
) -> Option<Duration> {
    const FIRST: u64 = 4_000;
    const MOST: u64 = 3_600_000;
    if u32::try_from(limit).is_ok_and(|limit| sent >= limit) {
        return None;
    }
    // Up to `by` milliseconds before or after `middle`, so that machines that
    // start together do not go on asking together.
    let around = |middle: u64, by: u64| middle - by + ((u64::from(random) * 2 * by) >> 32);
    let wait = match last.map(|last| last.as_millis() as u64) {
        None => around(FIRST, FIRST / 10),
        Some(last) => match around(2 * last, last / 10) {
            wait if wait > MOST => around(MOST, MOST / 10),
            wait => wait,
        },
    };
    Some(Duration::from_millis(wait))
}

/// Absolute deadlines for an RFC 8981 address. A new advertisement can
/// extend its life only within the limits measured from creation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lifetime {
    pub valid: Instant,
    pub preferred: Instant,
    pub regenerate: Instant,
}

fn seconds(conf: &Values6, setting: V6) -> u64 {
    conf.get(setting).max(0) as u64
}

/// RetransTimer is one second.
fn advance(conf: &Values6) -> u64 {
    seconds(conf, V6::RegenMinAdvance)
        + seconds(conf, V6::RegenMaxRetry) * seconds(conf, V6::DadTransmits)
}

pub fn desync_limit(conf: &Values6) -> u32 {
    seconds(conf, V6::MaxDesyncFactor)
        .min(seconds(conf, V6::TempPreferredLft).saturating_sub(advance(conf))) as u32
}

impl Lifetime {
    pub fn new(
        conf: &Values6,
        created: Instant,
        desync: u32,
        valid: Option<Instant>,
        preferred: Option<Instant>,
    ) -> Self {
        let limit = |at: Option<Instant>, seconds| {
            let cap = created + Duration::from_secs(seconds);
            at.map_or(cap, |at| cap.min(at))
        };
        let valid = limit(valid, seconds(conf, V6::TempValidLft));
        let advance = advance(conf);
        let lifetime = seconds(conf, V6::TempPreferredLft).saturating_sub(u64::from(desync));
        let preferred = valid.min(limit(preferred, lifetime.max(advance + 1)));
        let regenerate = Instant(
            preferred
                .0
                .saturating_sub(advance.saturating_mul(1_000_000_000)),
        );
        Self {
            valid,
            preferred,
            regenerate,
        }
    }
}

#[cfg(test)]
mod privacy_tests {
    use super::*;
    use crate::conf::Shared;

    #[test]
    fn reserved_identifiers() {
        let prefix = "2001:db8::1".parse().unwrap();
        for iid in [0u64, 0x0200_5eff_fe00_5213, 0xfdff_ffff_ffff_ff80] {
            assert_eq!(temporary(prefix, iid.to_be_bytes()), None);
        }
        assert_eq!(
            temporary(prefix, 2u64.to_be_bytes()),
            Some("2001:db8::2".parse().unwrap())
        );
    }

    #[test]
    fn advertised_lifetime_floor() {
        let now = Instant(0);
        let end = |s| Some(now + Duration::from_secs(s));
        assert_eq!(renew_valid(None, end(60), now), end(7200));
        assert_eq!(renew_valid(end(3600), end(0), now), end(3600));
        assert_eq!(renew_valid(end(60), end(120), now), end(120));
        assert_eq!(renew_valid(end(60), None, now), None);
    }

    #[test]
    fn lifetime_bounds() {
        let conf = Shared::<Values6>::default().of_new();
        let start = Instant(0);
        let after = |s| start + Duration::from_secs(s);
        // RFC 8981 section 3.8 default lifetimes.
        let life = Lifetime::new(&conf, start, 100, None, None);
        assert_eq!(life.valid, after(172800));
        assert_eq!(life.preferred, after(86300));
        assert_eq!(life.regenerate, after(86295));
        let short = Lifetime::new(&conf, start, 100, Some(after(17)), Some(after(15)));
        assert_eq!(short.regenerate, after(10));
        assert_eq!(short.valid, after(17));
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn an_ipv4_address_names_an_interface() {
        let id = |text: &str| super::interface_id_of_v4(text.parse().unwrap());
        assert_eq!(id("8.8.4.4"), [2, 0, 0x5e, 0xfe, 8, 8, 4, 4]);
        for shared in ["10.0.1.1", "172.31.0.1", "192.168.0.1", "169.254.0.1"] {
            assert_eq!(id(shared)[..4], [0, 0, 0x5e, 0xfe], "{shared}");
        }
        assert_eq!(id("172.32.0.1")[0], 2);
    }

    use super::*;

    const QEMU: Mac = Mac([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);

    fn addr(text: &str) -> Ipv6Addr {
        text.parse().unwrap()
    }

    #[test]
    fn a_router_is_asked_for_until_one_answers() {
        for (random, first, second, most) in [
            (0, 3_600, 6_840, 3_240),
            (1 << 31, 4_000, 8_000, 3_600),
            (u32::MAX, 4_399, 9_236, 3_959),
        ] {
            let mut waits = [Duration::ZERO; 100];
            let mut last = None;
            for (sent, wait) in (1..).zip(&mut waits) {
                last = next_solicitation(sent, -1, last, random);
                *wait = last.expect("no end");
            }
            assert_eq!(waits[0].as_millis(), first);
            assert_eq!(waits[1].as_millis(), second);
            assert_eq!(waits[99].as_secs(), most);
        }
        let limited = |sent| next_solicitation(sent, 3, None, 0).is_some();
        assert_eq!([1, 2, 3, 4].map(limited), [true, true, false, false]);
    }

    #[test]
    fn eui64_flips_the_universal_bit() {
        assert_eq!(
            interface_id(QEMU),
            [0x50, 0x54, 0x00, 0xff, 0xfe, 0x12, 0x34, 0x56]
        );
        // A locally administered MAC loses the bit.
        assert_eq!(interface_id(Mac([0x02, 0, 0, 0, 0, 1]))[0], 0x00);
        assert_eq!(link_local(QEMU), addr("fe80::5054:ff:fe12:3456"));
        // The prefix's host bits are replaced.
        assert_eq!(
            address(addr("fec0::1:2:3:4"), QEMU),
            addr("fec0::5054:ff:fe12:3456")
        );
    }

    #[test]
    fn only_usable_prefixes_form_addresses() {
        // What QEMU's user network advertises.
        let slirp = ndp::Prefix {
            prefix: addr("fec0::"),
            len: 64,
            on_link: true,
            autonomous: true,
            valid: 86400,
            preferred: 14400,
        };
        assert_eq!(
            from_prefix(&slirp, QEMU),
            Some(addr("fec0::5054:ff:fe12:3456"))
        );
        for prefix in [
            ndp::Prefix {
                autonomous: false,
                ..slirp
            },
            ndp::Prefix {
                prefix: addr("fe80::"),
                ..slirp
            },
            ndp::Prefix {
                preferred: 86401,
                ..slirp
            },
            ndp::Prefix { len: 48, ..slirp },
        ] {
            assert_eq!(from_prefix(&prefix, QEMU), None, "{prefix:?}");
        }
    }
}
