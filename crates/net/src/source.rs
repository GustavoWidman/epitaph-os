//! IPv6 source selection, RFC 6724 sections 4 and 5.

use core::net::Ipv6Addr;

/// IPV6_ADDR_PREFERENCES (RFC 5014). Omitted groups keep their setting.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Preferences {
    temporary: Option<bool>,
    care_of: bool,
}

impl Preferences {
    pub fn with(self, bits: i32) -> Option<Self> {
        let temporary = match bits & 0x103 {
            0 => self.temporary,
            1 => Some(true),
            2 => Some(false),
            0x100 => None,
            _ => return None,
        };
        let care_of = match bits & 0x404 {
            0 => self.care_of,
            4 => true,
            0x400 => false,
            _ => return None,
        };
        (bits & 0x808 != 0x808).then_some(Self { temporary, care_of })
    }

    pub fn bits(self) -> i32 {
        let privacy = match self.temporary {
            Some(true) => 1,
            Some(false) => 2,
            None => 0x100,
        };
        privacy | if self.care_of { 4 } else { 0x400 }
    }
}

fn scope(addr: Ipv6Addr) -> i16 {
    match addr.segments()[0] {
        _ if addr.is_multicast() => (addr.segments()[0] & 15) as i16,
        _ if addr.is_loopback() || addr.is_unicast_link_local() => 2,
        first if first & 0xffc0 == 0xfec0 => 5,
        _ => 14,
    }
}

/// Linux's initial address label table.
fn label(addr: Ipv6Addr) -> u8 {
    match addr.segments() {
        _ if addr.is_loopback() => 0,
        [0, 0, 0, 0, 0, 0xffff, ..] => 4,
        [0, 0, 0, 0, 0, 0, ..] => 3,
        [0xfc00..=0xfdff, ..] => 5,
        [0xfec0..=0xfeff, ..] => 11,
        [0x2002, ..] => 2,
        [0x3ffe, ..] => 12,
        [0x2001, 0, ..] => 6,
        [0x2001, 0x10..=0x1f, ..] => 7,
        _ => 1,
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Candidate {
    pub addr: Ipv6Addr,
    pub prefix_len: u8,
    pub deprecated: bool,
    pub home: bool,
    pub outgoing: bool,
    pub temporary: bool,
    pub prefer_temporary: bool,
    pub optimistic: bool,
}

impl Candidate {
    /// Compare in rule order. The caller scans in insertion order and
    /// `max_by` keeps the last (newest) address among equal candidates.
    pub fn rank(self, dst: Ipv6Addr, prefs: Preferences) -> Option<impl Ord> {
        if !self.outgoing && (dst.is_multicast() || scope(dst) <= 2) {
            return None;
        }
        let size = scope(self.addr);
        let fit = if size >= scope(dst) {
            -size
        } else {
            size - 128
        };
        let common = (u128::from(self.addr) ^ u128::from(dst)).leading_zeros();
        Some((
            self.addr == dst,
            fit,
            !self.deprecated,
            self.home != prefs.care_of,
            self.outgoing,
            label(self.addr) == label(dst),
            self.temporary == prefs.temporary.unwrap_or(self.prefer_temporary),
            common.min(u32::from(self.prefix_len)),
            !self.optimistic,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(addr: &str) -> Candidate {
        Candidate {
            addr: addr.parse().unwrap(),
            prefix_len: 64,
            deprecated: false,
            home: false,
            outgoing: true,
            temporary: false,
            prefer_temporary: false,
            optimistic: false,
        }
    }

    #[test]
    fn source_examples() {
        // RFC 6724 section 10.1, scope, deprecation and longest prefix.
        let wins = |dst: &str, a: Candidate, b: Candidate| {
            let rank = |c: Candidate| c.rank(dst.parse().unwrap(), Preferences::default());
            assert!(rank(a) > rank(b));
        };
        let global = candidate("2001:db8:1::1");
        let local = candidate("fe80::1");
        wins("2001:db8:1::2", global, local);
        wins("fe80::2", local, global);
        let other = candidate("2001:db8:3::1");
        wins("2001:db8:1::2", global, other);
        wins(
            "2001:db8:1::2",
            other,
            Candidate {
                deprecated: true,
                ..global
            },
        );
        wins(
            "2001:db8:1::1",
            Candidate {
                deprecated: true,
                ..global
            },
            other,
        );
        wins("fd00::2", candidate("fd00::1"), global);
        wins(
            "2001:db8:1::2",
            Candidate {
                home: true,
                ..other
            },
            global,
        );
        wins(
            "2001:db8:1::2",
            other,
            Candidate {
                outgoing: false,
                ..global
            },
        );
    }

    #[test]
    fn preferences() {
        let default = Preferences::default();
        assert_eq!(default.bits(), 0x500);
        assert_eq!(default.with(1).unwrap().with(4).unwrap().bits(), 5);
        for bad in [3, 0x102, 0x404, 0x808] {
            assert!(default.with(bad).is_none());
        }
    }
}
