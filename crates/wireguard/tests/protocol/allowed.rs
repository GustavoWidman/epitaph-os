//! Which peer an address belongs to.

use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv6Addr},
};

use wireguard::allowed::{Allowed, Prefix};

use crate::ends::Random;

fn prefix(text: &str) -> Prefix {
    let (address, len) = text.split_once('/').unwrap();
    Prefix::new(address.parse().unwrap(), len.parse().unwrap()).unwrap()
}

/// Peers with one letter for a name, which is their id too.
#[derive(Default)]
struct Peers(Allowed<char>);

impl Peers {
    fn insert(&mut self, name: char, prefixes: &[&str]) {
        for text in prefixes {
            self.0.insert(prefix(text), u64::from(name), &name);
        }
    }

    fn remove(&mut self, name: char, text: &str) {
        self.0.remove(prefix(text), u64::from(name));
    }

    #[track_caller]
    fn check(&self, name: impl Into<Option<char>>, addresses: &[&str]) {
        let name = name.into();
        for address in addresses {
            let found = self.0.table().peer(address.parse().unwrap()).copied();
            assert_eq!(found, name, "{address}");
        }
    }

    fn list(&self, name: char) -> Vec<String> {
        let prefixes = self.0.of(u64::from(name), 0);
        prefixes
            .map(|(_, prefix)| format!("{}/{}", prefix.address(), prefix.bits()))
            .collect()
    }
}

/// The IPv4 cases of wireguard-go's `allowedips_test.go`.
#[test]
fn ipv4() {
    let mut peers = Peers::default();
    peers.insert('a', &["192.168.4.0/24"]);
    peers.insert('b', &["192.168.4.4/32"]);
    peers.insert('c', &["192.168.0.0/16"]);
    peers.insert('d', &["192.95.5.64/27"]);
    // Takes it over, and says so with another address of it.
    peers.insert('c', &["192.95.5.65/27"]);
    peers.insert('e', &["0.0.0.0/0"]);
    peers.insert('g', &["64.15.112.0/20"]);
    peers.insert('h', &["64.15.123.211/25"]);
    peers.insert('a', &["10.0.0.0/25", "10.1.0.0/30"]);
    peers.insert('b', &["10.0.0.128/25", "10.1.0.4/30"]);
    peers.insert('c', &["10.1.0.8/29"]);
    peers.insert('d', &["10.1.0.16/29"]);

    peers.check(
        'a',
        &["192.168.4.20", "192.168.4.0", "10.0.0.52", "10.1.0.2"],
    );
    peers.check('b', &["192.168.4.4", "10.0.0.220", "10.1.0.6"]);
    peers.check('c', &["192.168.200.182", "192.95.5.68", "10.1.0.10"]);
    peers.check('d', &["10.1.0.20"]);
    peers.check('e', &["192.95.5.96"]);
    peers.check('g', &["64.15.116.26", "64.15.127.3", "64.15.123.1"]);
    peers.check('h', &["64.15.123.128", "64.15.123.129"]);
    // All of IPv4 is none of IPv6.
    peers.check(None, &["::", "::ffff:192.168.4.4"]);

    let alone = ["1.0.0.0", "64.0.0.0", "128.0.0.0", "192.0.0.0", "255.0.0.0"];
    peers.insert(
        'a',
        &alone
            .map(|address| format!("{address}/32"))
            .each_ref()
            .map(|s| &s[..]),
    );
    peers.check('a', &alone);
    let had = peers.0.of('a'.into(), 0).count();
    assert_eq!(peers.0.remove_some('a'.into(), 100), had);
    peers.check('e', &alone);
    peers.check('c', &["192.168.4.20"]);
    for name in "bcdegh".chars() {
        peers.0.remove_some(name.into(), 100);
    }
    peers.check(None, &["192.168.4.4", "10.1.0.20", "1.2.3.4"]);
}

/// The IPv6 cases.
#[test]
fn ipv6() {
    let mut peers = Peers::default();
    let own = "2404:6800:4004:800:dead:beef:dead:beef";
    peers.insert('d', &["2607:5300:6000:6b00::c05f:543/128"]);
    peers.insert('c', &["2607:5300:6000:6b00::/64"]);
    peers.insert('e', &["::/0"]);
    peers.insert('f', &["::/0"]);
    peers.insert('g', &["2404:6800::/32"]);
    peers.insert('h', &[&format!("{own}/64")]);
    peers.insert('a', &[&format!("{own}/128")]);
    peers.insert('b', &["2444:6800:f0e4:800:eeae:beef::/98"]);

    peers.check('d', &["2607:5300:6000:6b00::c05f:543"]);
    peers.check('c', &["2607:5300:6000:6b00::c02e:1ee"]);
    peers.check(
        'f',
        &[
            "2607:5300:6000:6b01::",
            "2404:67ff:4004:806::1",
            "2404:6801::",
        ],
    );
    peers.check(
        'g',
        &[
            "2404:6800:4004:806::1006",
            "2404:6800:4004:806:0:1234:0:5678",
        ],
    );
    peers.check(
        'h',
        &[
            "2404:6800:4004:800::",
            "2404:6800:4004:800:1010:1010:1010:1010",
        ],
    );
    peers.check('a', &[own]);
    peers.check('b', &["2444:6800:f0e4:800:eeae:beef:1010:1010"]);
    peers.check(None, &["10.0.0.1"]);
    assert!(peers.list('e').is_empty());
}

/// Only the prefix itself goes, and only from its peer.
#[test]
fn a_prefix_can_be_taken_back() {
    let mut peers = Peers::default();
    peers.insert('a', &["1.0.0.0/32", "192.0.0.0/24", "2001:db8::/98"]);
    peers.remove('a', "192.0.0.0/32");
    peers.remove('b', "192.0.0.0/24");
    peers.remove('a', "2001:db8::/96");
    peers.check('a', &["192.0.0.1", "2001:db8::1"]);
    peers.remove('a', "192.0.0.9/24");
    peers.remove('a', "2001:db8::/98");
    peers.check(None, &["192.0.0.1", "2001:db8::1"]);
    assert_eq!(peers.list('a'), ["1.0.0.0/32"]);
}

/// In the order they came, wherever they are. One that is given again moves
/// to the end.
#[test]
fn prefixes_are_listed_as_they_came() {
    let mut peers = Peers::default();
    peers.insert(
        'a',
        &["192.95.5.93/27", "2607:5300::1/128", "10.1.0.20/29", "::/0"],
    );
    let all = ["192.95.5.64/27", "2607:5300::1/128", "10.1.0.16/29", "::/0"];
    assert_eq!(peers.list('a'), all);
    peers.insert('a', &["192.95.5.64/27"]);
    assert_eq!(peers.list('a')[3], "192.95.5.64/27");
    assert_eq!(peers.list('a').len(), 4);

    // A listing goes on where it stopped, whatever changed meanwhile.
    let (place, _) = peers.0.of('a'.into(), 0).nth(1).unwrap();
    peers.remove('a', "2607:5300::1/128");
    peers.insert('b', &["10.1.0.16/29"]);
    let rest: Vec<_> = peers
        .0
        .of('a'.into(), place + 1)
        .map(|(_, prefix)| prefix)
        .collect();
    assert_eq!(rest, [prefix("::/0"), prefix("192.95.5.64/27")]);
}

#[test]
fn a_copy_stays_as_it_was() {
    let mut peers = Peers::default();
    peers.insert('a', &["10.0.0.0/8"]);
    let before = peers.0.table().clone();
    peers.insert('b', &["10.0.0.0/8"]);
    peers.0.remove_some('b'.into(), 1);
    let address = "10.1.1.1".parse().unwrap();
    assert_eq!(before.peer(address), Some(&'a'));
    assert_eq!(peers.0.table().peer(address), None);
}

#[test]
fn a_prefix_is_no_longer_than_an_address() {
    let [v4, v6]: [IpAddr; 2] = ["1.2.3.4", "::1"].map(|address| address.parse().unwrap());
    assert!(Prefix::new(v4, 32).is_some() && Prefix::new(v4, 33).is_none());
    assert!(Prefix::new(v6, 128).is_some() && Prefix::new(v6, 129).is_none());
    assert_eq!(Prefix::new(v4, 0), Some(prefix("0.0.0.0/0")));
    assert_eq!(Prefix::new(v6, 0), Some(prefix("::/0")));
}

/// Against a list that is searched from end to end.
#[test]
fn agrees_with_a_list() {
    let mut random = Random::new(9);
    let address = |random: &mut Random| -> IpAddr {
        // Few distinct bits, so that prefixes nest and meet again.
        let bits = random.number() & random.number() & 0x0f0f_00ff;
        match random.chance(50) {
            true => IpAddr::V4((bits as u32).into()),
            false => IpAddr::V6(Ipv6Addr::from(u128::from(bits) << random.below(97))),
        }
    };
    let mut allowed = Allowed::default();
    let mut list: BTreeMap<Prefix, u64> = BTreeMap::new();
    for step in 0..20_000 {
        let to = address(&mut random);
        let most = if to.is_ipv4() { 33 } else { 129 };
        let prefix = Prefix::new(to, random.below(most) as u8).unwrap();
        let id = random.below(12);
        match random.below(100) {
            0 => {
                let had = list.values().filter(|owner| **owner == id).count();
                let some = allowed.remove_some(id, had / 2);
                assert_eq!(some, had / 2);
                assert_eq!(allowed.of(id, 0).count(), had - some);
                assert_eq!(allowed.remove_some(id, usize::MAX), had - some);
                list.retain(|_, owner| *owner != id);
            }
            1..40 => {
                allowed.remove(prefix, id);
                if list.get(&prefix) == Some(&id) {
                    list.remove(&prefix);
                }
            }
            _ => {
                allowed.insert(prefix, id, &id);
                list.insert(prefix, id);
            }
        }
        let wanted = address(&mut random);
        let within = |prefix: &Prefix| {
            prefix.address().is_ipv4() == wanted.is_ipv4()
                && Prefix::new(wanted, prefix.bits()) == Some(*prefix)
        };
        let best = list.iter().filter(|(prefix, _)| within(prefix));
        let best = best
            .max_by_key(|(prefix, _)| prefix.bits())
            .map(|(_, id)| id);
        assert_eq!(allowed.table().peer(wanted), best);
        if step % 500 == 0 {
            for id in 0..12 {
                let mut has: Vec<_> = allowed.of(id, 0).map(|(_, prefix)| prefix).collect();
                has.sort();
                let owned = list.iter().filter(|(_, owner)| **owner == id);
                assert!(owned.map(|(prefix, _)| *prefix).eq(has));
            }
        }
    }
}
