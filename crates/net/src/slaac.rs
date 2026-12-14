//! Stateless address autoconfiguration of RFC 4862 over Ethernet: the
//! interface identifier a MAC makes by modified EUI-64 (RFC 4291 appendix
//! A), and the addresses it forms in a /64.

use core::net::Ipv6Addr;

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
