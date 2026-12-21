//! Stateless address autoconfiguration of RFC 4862 over Ethernet: the
//! interface identifier a MAC makes by modified EUI-64 (RFC 4291 appendix
//! A), and the addresses it forms in a /64.

mod stable;
pub use stable::stable;

use crate::{
    conf::{Values6, V6},
    Instant,
};
use core::{net::Ipv6Addr, time::Duration};

use crate::wire::{ethernet::Mac, ndp};

/// The modified EUI-64 identifier: the MAC split by ff:fe, its
/// universal/local bit flipped.
pub fn interface_id(mac: Mac) -> [u8; 8] {
    let [a, b, c, d, e, f] = mac.0;
    [a ^ 0x02, b, c, 0xff, 0xfe, d, e, f]
}

/// The address `mac` forms in the /64 that `prefix` starts.
pub fn address(prefix: Ipv6Addr, mac: Mac) -> Ipv6Addr {
    let mut octets = prefix.octets();
    octets[8..].copy_from_slice(&interface_id(mac));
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
    use super::*;

    const QEMU: Mac = Mac([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);

    fn addr(text: &str) -> Ipv6Addr {
        text.parse().unwrap()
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
