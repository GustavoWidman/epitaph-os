//! Stable link-local addresses on virtual Ethernet and TUN links.
use cases::{networks::*, tunnel::*};
use std::{fs, net::Ipv6Addr};

fn stable(m: &Machine, name: &str) -> Ipv6Addr {
    let mut found = None;
    eventually("a stable address", || {
        found = ipv6_addresses(m, name)
            .into_iter()
            .find(|(a, f)| a.is_unicast_link_local() && f & 0x8c0 == 0x880);
        found.is_some()
    });
    found.unwrap().0
}

fn mode_of(m: &Machine, name: &str) -> u8 {
    let mut link = m.link(name);
    link.body = link.attr(16, 26).unwrap();
    link.body = link.attr(0, 10).unwrap();
    link.attr(0, 8).unwrap()[0]
}

fn main() {
    let m = Machine::new();
    let p = Machine::new();
    m.join("lan", &p, "peer");
    m.lower("lan");
    let mode = "ipv6/conf/lan/addr_gen_mode";
    let secret = "ipv6/conf/lan/stable_secret";
    let write = |s: &str| m.on(|| fs::write(format!("/proc/sys/net/{mode}"), s));
    assert_eq!(write("2").unwrap_err().raw_os_error(), Some(22));
    assert_eq!(write("4").unwrap_err().raw_os_error(), Some(22));
    m.set(mode, 1);
    m.raise("lan");
    assert!(ipv6_addresses(&m, "lan").is_empty());
    m.lower("lan");
    m.set(secret, "2001:db8::1");
    assert_eq!(m.get(mode), "2");
    assert_eq!(mode_of(&m, "lan"), 2);
    assert_eq!(
        m.get(secret).parse::<Ipv6Addr>().unwrap(),
        "2001:db8::1".parse::<Ipv6Addr>().unwrap()
    );
    m.raise("lan");
    let first = stable(&m, "lan");
    // veth has an all-zero permanent hardware address. Linux takes the
    // identifier from two native-endian words of the SHA-1 state.
    #[cfg(target_endian = "little")]
    assert_eq!(
        first,
        "fe80::88cf:4891:a68c:e03f".parse::<Ipv6Addr>().unwrap()
    );
    m.lower("lan");
    m.raise("lan");
    assert_eq!(stable(&m, "lan"), first);
    m.lower("lan");
    m.set(secret, "2001:db8::2");
    m.raise("lan");
    assert_ne!(stable(&m, "lan"), first);
    let _tun = m.on(|| Tunnel::new("wire", IFF_TUN | IFF_NO_PI));
    m.raise("wire");
    let first = stable(&m, "wire");
    assert_eq!(m.get("ipv6/conf/wire/addr_gen_mode"), "3");
    assert_eq!(mode_of(&m, "wire"), 3);
    m.lower("wire");
    m.raise("wire");
    assert_eq!(stable(&m, "wire"), first);
}
