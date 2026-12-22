//! `SocketBindAllow=`, `SocketBindDeny=` and `RestrictNetworkInterfaces=`:
//! what unit files say, and what the programs made of it let sockets do.

mod common;

use std::io;
use std::net::SocketAddr;

use bpf::device::Instruction;
use bpf::skb;
use bpf::socket::{Address, Context, Fields, Kind, Program};
use common::Tree;
use unit::config::networks::{is_interface, BindRule, AF_INET, AF_INET6, IPPROTO_TCP, IPPROTO_UDP};
use unit::config::Unit;
use unit::networks::{bind_program, interface_program, replace_programs};

fn parse(settings: &str) -> Unit {
    let text = format!("[Service]\nExecStart=/daemon\n{settings}\n");
    Tree::units(&[("a.service", &text)]).load("a.service")
}

#[test]
fn bind_rules_have_three_parts() {
    let rule = |family, protocol, ports, first| {
        Some(BindRule {
            family,
            protocol,
            ports,
            first,
        })
    };
    let table = [
        ("any", rule(0, 0, 0, 0), "any"),
        ("80", rule(0, 0, 1, 80), "80"),
        ("0", rule(0, 0, 1, 0), "0"),
        ("0-65535", rule(0, 0, 0, 0), "any"),
        ("1-65535", rule(0, 0, 65535, 1), "1-65535"),
        ("ipv4", rule(AF_INET, 0, 0, 0), "ipv4:any"),
        ("tcp", rule(0, IPPROTO_TCP, 0, 0), "tcp:any"),
        (
            "ipv6:udp:1000-1010",
            rule(AF_INET6, IPPROTO_UDP, 11, 1000),
            "ipv6:udp:1000-1010",
        ),
        ("ipv4:7", rule(AF_INET, 0, 1, 7), "ipv4:7"),
    ];
    for (text, parsed, shown) in table {
        assert_eq!(BindRule::parse(text), parsed, "{text}");
        assert_eq!(parsed.unwrap().to_string(), shown);
    }
    for text in [
        "",
        ":",
        "ipv4:",
        "tcp:ipv4",
        "ipv5",
        "tcp:80:90",
        "80:tcp",
        "+80",
        "65536",
        "9-8",
        "1-2-3",
        "80 81",
    ] {
        assert_eq!(BindRule::parse(text), None, "{text}");
    }
}

#[test]
fn units_collect_rules_and_names() {
    let unit = parse(
        "SocketBindDeny=any\nSocketBindAllow=1\nSocketBindAllow=\nSocketBindAllow=tcp:2\n\
         SocketBindAllow=ipv6:3-4\nRestrictNetworkInterfaces=eth0 eth1\n\
         RestrictNetworkInterfaces=~eth1 eth2\nRestrictNetworkInterfaces=lo",
    );
    assert!(unit.not_applied().is_empty());
    assert!(unit.notices.is_empty());
    assert_eq!(unit.resources.binds.deny, [BindRule::default()]);
    let allow: Vec<_> = unit.resources.binds.allow.iter().collect();
    assert_eq!(allow.len(), 2);
    assert_eq!(allow[1].to_string(), "ipv6:3-4");
    let interfaces = unit.resources.interfaces;
    assert!(interfaces.allow);
    assert!(interfaces.names.iter().eq(["eth0", "lo"]));

    let unit = parse("RestrictNetworkInterfaces=a\nRestrictNetworkInterfaces=\nRestrictNetworkInterfaces=~\"b\" 5 c");
    assert_eq!(unit.notices.len(), 1);
    assert!(!unit.resources.interfaces.allow);
    assert!(unit.resources.interfaces.names.iter().eq(["b", "c"]));
    let unit = parse("SocketBindAllow=80 81");
    assert_eq!(unit.notices.len(), 1);
    assert!(unit.resources.binds.allow.is_empty());

    assert!(is_interface("a-very-long-name-of-an-interface.100"));
    for name in ["", ".", "..", "all", "default", "12", "a:1", "a/b", "a%b"] {
        assert!(!is_interface(name), "{name}");
    }
}

/// Whether the program made of `settings` lets a socket be bound to `to`.
fn bound(settings: &str, protocol: i32, to: &str) -> bool {
    let address: SocketAddr = to.parse().unwrap();
    let (family, kind) = match address.is_ipv4() {
        true => (AF_INET, Kind::Bind4),
        false => (AF_INET6, Kind::Bind6),
    };
    let rules = parse(settings).resources.binds;
    let Some(code) = bind_program(&rules, family) else {
        return true;
    };
    let program = Program::check(code, kind, |_| None).unwrap();
    let mut fields = Address {
        address,
        asked_family: family as u32,
        family: family as u32,
        kind: 1,
        protocol: protocol as u32,
        source: None,
    }
    .encode();
    let mut context = Context::new(Fields::Address(&mut fields), &[0; 80]);
    program.run(&mut context) == 1
}

#[test]
fn an_allowed_port_wins_over_a_denied_one() {
    let (tcp, udp) = (IPPROTO_TCP, IPPROTO_UDP);
    let settings = "SocketBindDeny=any\nSocketBindAllow=tcp:80\nSocketBindAllow=ipv6:1000-1010";
    assert!(bound(settings, tcp, "0.0.0.0:80"));
    assert!(bound(settings, tcp, "[::]:80"));
    assert!(!bound(settings, udp, "0.0.0.0:80"));
    assert!(!bound(settings, tcp, "0.0.0.0:0"));
    assert!(!bound(settings, tcp, "0.0.0.0:1005"));
    for (port, allowed) in [(999, false), (1000, true), (1010, true), (1011, false)] {
        assert_eq!(bound(settings, udp, &format!("[::1]:{port}")), allowed);
    }

    let settings = "SocketBindDeny=ipv4:udp:53\nSocketBindDeny=65535";
    assert!(!bound(settings, udp, "127.0.0.1:53"));
    assert!(bound(settings, tcp, "127.0.0.1:53"));
    assert!(bound(settings, udp, "[::1]:53"));
    assert!(!bound(settings, udp, "[::1]:65535"));

    // What follows a rule about everything has no say.
    let settings = "SocketBindAllow=any\nSocketBindAllow=1\nSocketBindDeny=any\nSocketBindDeny=2";
    assert!(bound(settings, tcp, "0.0.0.0:2"));
    assert!(bind_program(&parse("SocketBindAllow=1").resources.binds, AF_INET).is_none());
    let v4 = parse("SocketBindDeny=ipv4").resources.binds;
    assert!(bind_program(&v4, AF_INET6).is_none());
}

#[test]
fn packets_pass_the_interfaces_of_the_list() {
    struct Passing(u32);
    impl skb::Packet for Passing {
        fn length(&self) -> u32 {
            60
        }
        fn protocol(&self) -> u16 {
            0x08
        }
        fn load(&self, _: u32, _: &mut [u8]) -> bool {
            false
        }
        fn interface(&self) -> u32 {
            self.0
        }
    }
    let passes = |allow, listed: &[u32], index| {
        let code: Vec<Instruction> = interface_program(allow, listed);
        let program = skb::Program::check(code, |_| None).unwrap();
        program.allows(&Passing(index))
    };
    for index in 1..5 {
        assert_eq!(passes(true, &[1, 3], index), index % 2 == 1);
        assert_eq!(passes(false, &[1, 3], index), index % 2 == 0);
        assert!(!passes(true, &[], index));
        assert!(passes(false, &[], index));
    }
}

/// Replaces the programs 1 and 2 with 3 and 4, where `refuses` says which
/// change fails. Returns what is held after that and what is attached.
fn replaced(refuses: (u32, bool)) -> (io::Result<()>, Vec<u32>, Vec<(u32, usize)>) {
    let mut held = vec![1, 2];
    let mut attached = vec![(1, 0), (2, 1)];
    let result = replace_programs(&mut held, vec![3, 4], |&program, hook, attach| {
        if refuses == (program, attach) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if attach {
            attached.push((program, hook));
        } else {
            attached.retain(|&it| it != (program, hook));
        }
        Ok(())
    });
    (result, held, attached)
}

#[test]
fn programs_that_are_attached_are_held() {
    let (result, held, attached) = replaced((0, true));
    assert!(result.is_ok());
    assert_eq!((held, attached), (vec![3, 4], vec![(3, 0), (4, 1)]));
    // The old policy stays whole if the new one cannot be.
    for program in [3, 4] {
        let (result, held, attached) = replaced((program, true));
        assert!(result.is_err());
        assert_eq!((held, attached), (vec![1, 2], vec![(1, 0), (2, 1)]));
    }
    // An old program that stays takes no new one with it.
    let (result, held, attached) = replaced((1, false));
    assert!(result.is_ok());
    assert_eq!((held, attached), (vec![3, 4], vec![(1, 0), (3, 0), (4, 1)]));
}
