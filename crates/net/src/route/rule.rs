//! Policy routing: the rules that say which tables a packet's route is
//! looked up in, `ip rule`.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::{table, Prefix};
use crate::{
    hash::{Ends, Secret},
    pieces::Pieces,
    wire::protocol::{TCP, UDP},
};

/// `IFNAMSIZ`.
pub const NAME_SIZE: usize = 16;

/// Who added a rule, for the rules there are at boot.
pub const PROTOCOL_KERNEL: u8 = 2;

/// What a packet's route depends on.
#[derive(Clone, Copy, Debug)]
pub struct Flow {
    pub src: Option<IpAddr>,
    pub dst: IpAddr,
    /// The interface the packet came by: `lo` for one of this machine's.
    pub iif: u32,
    /// The interface it has to leave by, zero for any.
    pub oif: u32,
    pub mark: u32,
    pub uid: u32,
    pub tos: u8,
    pub protocol: u8,
    pub sport: u16,
    pub dport: u16,
    /// What chooses among the hops of a route.
    pub hash: u32,
}

impl Flow {
    /// A packet of this machine to `dst`, with nothing else known of it.
    pub fn to(dst: IpAddr) -> Flow {
        Flow {
            src: None,
            dst,
            iif: 1,
            oif: 0,
            mark: 0,
            uid: 0,
            tos: 0,
            protocol: 0,
            sport: 0,
            dport: 0,
            hash: 0,
        }
    }

    /// Takes the ports from `upper`, the header after the IP one, when its
    /// protocol has any.
    pub fn read_ports(&mut self, upper: &[u8]) {
        if let (TCP | UDP, [s0, s1, d0, d1, ..]) = (self.protocol, upper) {
            self.sport = u16::from_be_bytes([*s0, *s1]);
            self.dport = u16::from_be_bytes([*d0, *d1]);
        }
    }

    /// Sets the hash that chooses among the hops of a route, from the
    /// addresses and, with `ports`, from the protocol and the ports too.
    /// `secret` keeps others from knowing what goes where.
    pub fn spread(&mut self, secret: &Secret, ports: bool) {
        let src = self.src.unwrap_or(match self.dst {
            IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
            IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
        });
        let (sport, dport, protocol) = match ports {
            true => (self.sport, self.dport, self.protocol),
            false => (0, 0, 0),
        };
        let [src, dst] = [(src, sport), (self.dst, dport)].map(SocketAddr::from);
        let hash = secret.hash(Ends::new(src, dst, protocol.into()).words());
        self.hash = (hash >> 32) as u32;
    }
}

/// An interface a rule names, which need not be there.
#[derive(Clone, Copy, Debug)]
pub struct Interface {
    pub name: [u8; NAME_SIZE],
    /// Its index, zero while there is none of the name.
    pub index: u32,
}

impl PartialEq for Interface {
    fn eq(&self, other: &Interface) -> bool {
        self.name == other.name
    }
}

impl Eq for Interface {}

/// What a rule does with a packet it matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Looks the route up in a table, and goes on when it has none.
    Lookup(u32),
    /// Goes on with the first rule of a priority, when there is one.
    Goto(u32),
    Nop,
    Blackhole,
    Unreachable,
    Prohibit,
}

impl Action {
    /// `FR_ACT_*`.
    pub fn raw(self) -> u8 {
        match self {
            Action::Lookup(_) => 1,
            Action::Goto(_) => 2,
            Action::Nop => 3,
            Action::Blackhole => 6,
            Action::Unreachable => 7,
            Action::Prohibit => 8,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub priority: u32,
    pub src: Option<Prefix>,
    pub dst: Option<Prefix>,
    pub iif: Option<Interface>,
    pub oif: Option<Interface>,
    pub tos: u8,
    pub mark: u32,
    pub mask: u32,
    /// The first and the last user.
    pub uids: Option<(u32, u32)>,
    pub ip_protocol: u8,
    pub sports: Option<(u16, u16)>,
    pub dports: Option<(u16, u16)>,
    /// Matches what the rest does not.
    pub invert: bool,
    pub action: Action,
    /// Passes over a route found whose prefix is this long or shorter.
    pub suppress_prefix: Option<u32>,
    /// `FRA_PROTOCOL`.
    pub protocol: u8,
}

impl Rule {
    /// A rule for every packet.
    pub fn new(priority: u32, action: Action) -> Rule {
        Rule {
            priority,
            src: None,
            dst: None,
            iif: None,
            oif: None,
            tos: 0,
            mark: 0,
            mask: 0,
            uids: None,
            ip_protocol: 0,
            sports: None,
            dports: None,
            invert: false,
            action,
            suppress_prefix: None,
            protocol: 0,
        }
    }

    fn matches(&self, flow: &Flow) -> bool {
        let is = |wanted: Option<Interface>, index: u32| {
            wanted.is_none_or(|wanted| wanted.index != 0 && wanted.index == index)
        };
        let within = |wanted: Option<Prefix>, addr: Option<IpAddr>| {
            wanted.is_none_or(|prefix| addr.is_some_and(|addr| prefix.contains(addr)))
        };
        let among = |wanted: Option<(u16, u16)>, port: u16| {
            wanted.is_none_or(|(first, last)| (first..=last).contains(&port))
        };
        let all = is(self.iif, flow.iif)
            && is(self.oif, flow.oif)
            && (self.mark ^ flow.mark) & self.mask == 0
            && self
                .uids
                .is_none_or(|(first, last)| (first..=last).contains(&flow.uid))
            && within(self.src, flow.src)
            && within(self.dst, Some(flow.dst))
            && (self.tos == 0 || self.tos == flow.tos)
            && (self.ip_protocol == 0 || self.ip_protocol == flow.protocol)
            && among(self.sports, flow.sport)
            && among(self.dports, flow.dport);
        all != self.invert
    }
}

/// What the rules say of a packet before any table is asked, and after the
/// last one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// No rule leads to a route, or one says so: `ENETUNREACH`.
    Unreachable,
    Blackhole,
    Prohibit,
}

/// The rules of one family, by priority.
#[derive(Clone, Debug)]
pub struct Rules {
    list: Pieces<Rule>,
    /// Every rule takes every packet and looks in a table: nothing but the
    /// destination decides, as with the rules there are at boot.
    plain: bool,
    /// A rule came or went since boot.
    custom: bool,
}

impl Rules {
    /// The rules there are at boot; IPv6 has none for the default table.
    pub fn new(v6: bool) -> Rules {
        let rule = |priority, table| Rule {
            protocol: PROTOCOL_KERNEL,
            ..Rule::new(priority, Action::Lookup(table))
        };
        let rules = [
            rule(0, table::LOCAL),
            rule(32766, table::MAIN),
            rule(32767, table::DEFAULT),
        ];
        Rules {
            list: rules.into_iter().take(3 - usize::from(v6)).collect(),
            plain: true,
            custom: false,
        }
    }

    /// The rules `list`, which are in their order.
    pub fn from_list(v6: bool, list: impl Iterator<Item = Rule>) -> Rules {
        let at_boot = Rules::new(v6);
        let mut rules = Rules {
            list: Pieces::new(),
            ..at_boot
        };
        list.for_each(|rule| rules.put(rule));
        rules.changed();
        rules.custom = !rules.iter().eq(Rules::new(v6).iter());
        rules
    }

    pub fn iter(&self) -> impl Iterator<Item = &Rule> + Clone {
        self.list.iter()
    }

    /// Whether more than the destination decides a route.
    pub fn is_plain(&self) -> bool {
        self.plain
    }

    /// Whether they are other than those there are at boot, or once were.
    pub fn are_custom(&self) -> bool {
        self.custom
    }

    /// The priority Linux gives a rule added without one: one before the
    /// second rule's.
    pub fn free_priority(&self) -> u32 {
        match self.list.get(1) {
            Some(second) => second.priority.saturating_sub(1),
            None => 0,
        }
    }

    /// Whether there is a rule that differs from `rule` in nothing.
    pub fn contains(&self, rule: &Rule) -> bool {
        self.list.contains(rule)
    }

    /// Adds `rule` after those of its priority.
    pub fn add(&mut self, rule: Rule) {
        self.put(rule);
        self.changed();
    }

    fn put(&mut self, rule: Rule) {
        let priority = rule.priority;
        // The way there does not get longer with the list.
        let is_before = |held: &Rule| held.priority <= priority;
        self.list.insert_new(is_before, |_| false, rule);
    }

    /// Removes the first rule `matches` picks.
    pub fn remove(&mut self, matches: impl FnMut(&Rule) -> bool) -> Option<Rule> {
        let at = self.list.iter().position(matches)?;
        let rule = self.list.remove(at);
        self.changed();
        Some(rule)
    }

    /// Gives the interfaces the rules name their index, as `index` has it,
    /// zero for one that is gone.
    pub fn resolve(&mut self, index: impl Fn(&[u8; NAME_SIZE]) -> u32) {
        for rule in self.list.iter_mut() {
            for interface in rule.iif.iter_mut().chain(&mut rule.oif) {
                interface.index = index(&interface.name);
            }
        }
    }

    /// The interfaces that the rules name.
    pub fn interfaces(&self) -> impl Iterator<Item = &Interface> {
        self.list.iter().flat_map(|r| r.iif.iter().chain(&r.oif))
    }

    fn changed(&mut self) {
        self.custom = true;
        self.plain = self.list.iter().all(|rule| {
            let Action::Lookup(_) = rule.action else {
                return false;
            };
            let all = Rule {
                protocol: rule.protocol,
                ..Rule::new(rule.priority, rule.action)
            };
            *rule == all
        });
    }

    /// Asks `lookup` for a route of `flow` in the tables the rules lead to,
    /// in order, with the shortest prefix it may have, until it has one.
    #[inline]
    pub fn find<R>(
        &self,
        flow: &Flow,
        mut lookup: impl FnMut(u32, Option<u32>) -> Option<R>,
    ) -> Result<R, Refusal> {
        let mut rules = self.list.from(0);
        while let Some(rule) = rules.next() {
            if !self.plain && !rule.matches(flow) {
                continue;
            }
            match rule.action {
                Action::Lookup(table) => {
                    if let Some(found) = lookup(table, rule.suppress_prefix) {
                        return Ok(found);
                    }
                }
                // A jump only goes forward, so the loop ends.
                Action::Goto(priority) if priority > rule.priority => {
                    let target = self.list.partition_point(|r| r.priority < priority);
                    let from = self.list.from(target);
                    if from.clone().next().is_some_and(|r| r.priority == priority) {
                        rules = from;
                    }
                }
                Action::Goto(_) | Action::Nop => {}
                Action::Blackhole => return Err(Refusal::Blackhole),
                Action::Unreachable => return Err(Refusal::Unreachable),
                Action::Prohibit => return Err(Refusal::Prohibit),
            }
        }
        Err(Refusal::Unreachable)
    }
}

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};

    use super::*;

    #[test]
    fn a_flow_is_spread_by_its_ports_only_if_they_count() {
        let secret = Secret([7, 9]);
        let hash = |dst: &str, sport: u16, ports: bool| {
            let mut flow = Flow::to(dst.parse().unwrap());
            (flow.protocol, flow.sport) = (TCP, sport);
            flow.spread(&secret, ports);
            flow.hash
        };
        for (one, other) in [("10.0.0.1", "10.0.0.2"), ("2001:db8::1", "2001:db8::2")] {
            assert_eq!(hash(one, 1, false), hash(one, 2, false));
            assert_ne!(hash(one, 1, true), hash(one, 2, true));
            assert_ne!(hash(one, 1, false), hash(other, 1, false));
        }
    }

    /// The tables a packet of `flow` is looked up in.
    fn tables(rules: &Rules, flow: &Flow) -> (Vec<u32>, Refusal) {
        let mut seen = Vec::new();
        let none: Result<(), Refusal> = rules.find(flow, |table, _| {
            seen.push(table);
            None
        });
        (seen, none.unwrap_err())
    }

    fn flow() -> Flow {
        Flow {
            src: Some("10.0.0.1".parse().unwrap()),
            ..Flow::to("192.0.2.1".parse().unwrap())
        }
    }

    fn prefix(text: &str, len: u8) -> Option<Prefix> {
        Prefix::new(text.parse().unwrap(), len)
    }

    fn named(name: &[u8], index: u32) -> Option<Interface> {
        let mut padded = [0; NAME_SIZE];
        padded[..name.len()].copy_from_slice(name);
        Some(Interface {
            name: padded,
            index,
        })
    }

    #[test]
    fn rules_at_boot() {
        let rules = Rules::new(false);
        assert!(rules.is_plain());
        assert_eq!(tables(&rules, &flow()).0, [255, 254, 253]);
        assert_eq!(tables(&Rules::new(true), &flow()).0, [255, 254]);
        assert_eq!(rules.free_priority(), 32765);
    }

    #[test]
    fn rules_from_a_list_are_as_they_were() {
        for v6 in [false, true] {
            let at_boot = Rules::from_list(v6, Rules::new(v6).iter().cloned());
            assert!(at_boot.is_plain() && !at_boot.are_custom());
            let mut rules = Rules::new(v6);
            for mark in [2, 1] {
                rules.add(Rule {
                    mark,
                    mask: 3,
                    ..Rule::new(100, Action::Lookup(7))
                });
            }
            let again = Rules::from_list(v6, rules.iter().cloned());
            assert!(again.iter().eq(rules.iter()));
            assert!(!again.is_plain() && again.are_custom());
            assert!(Rules::from_list(v6, core::iter::empty()).are_custom());
        }
    }

    #[test]
    fn each_selector_decides() {
        let matching = Flow {
            iif: 3,
            oif: 4,
            mark: 0x1_0012,
            uid: 1000,
            tos: 0x10,
            protocol: 6,
            sport: 1234,
            dport: 80,
            ..flow()
        };
        let rule = Rule::new(100, Action::Lookup(7));
        let cases = [
            Rule {
                src: prefix("10.0.0.0", 8),
                ..rule.clone()
            },
            Rule {
                dst: prefix("192.0.2.1", 32),
                ..rule.clone()
            },
            Rule {
                iif: named(b"a", 3),
                ..rule.clone()
            },
            Rule {
                oif: named(b"b", 4),
                ..rule.clone()
            },
            Rule {
                mark: 0x1_0000,
                mask: 0xff_0000,
                ..rule.clone()
            },
            Rule {
                uids: Some((1000, 1000)),
                ..rule.clone()
            },
            Rule {
                tos: 0x10,
                ..rule.clone()
            },
            Rule {
                ip_protocol: 6,
                ..rule.clone()
            },
            Rule {
                sports: Some((1000, 2000)),
                ..rule.clone()
            },
            Rule {
                dports: Some((80, 80)),
                ..rule.clone()
            },
        ];
        let other = Flow {
            src: None,
            dst: "192.0.2.2".parse().unwrap(),
            uid: 1,
            ..flow()
        };
        for rule in cases {
            let mut rules = Rules::new(false);
            rules.add(rule.clone());
            assert!(!rules.is_plain());
            assert_eq!(tables(&rules, &matching).0, [255, 7, 254, 253], "{rule:?}");
            assert_eq!(tables(&rules, &other).0, [255, 254, 253], "{rule:?}");
            rules.remove(|r| *r == rule).unwrap();
            assert!(rules.is_plain());
            rules.add(Rule {
                invert: true,
                ..rule.clone()
            });
            assert_eq!(tables(&rules, &matching).0, [255, 254, 253], "not {rule:?}");
            assert_eq!(tables(&rules, &other).0, [255, 7, 254, 253], "not {rule:?}");
        }
    }

    #[test]
    fn an_interface_that_is_gone_matches_nothing() {
        let mut rules = Rules::new(false);
        rules.add(Rule {
            oif: named(b"gone", 0),
            ..Rule::new(5, Action::Lookup(7))
        });
        assert_eq!(rules.interfaces().count(), 1);
        assert_eq!(tables(&rules, &flow()).0, [255, 254, 253]);
        rules.resolve(|name| if name.starts_with(b"gone\0") { 9 } else { 0 });
        let through = Flow { oif: 9, ..flow() };
        assert_eq!(tables(&rules, &through).0, [255, 7, 254, 253]);
    }

    #[test]
    fn jumps_and_refusals() {
        let mut rules = Rules::new(false);
        rules.add(Rule::new(10, Action::Goto(30)));
        rules.add(Rule::new(20, Action::Lookup(20)));
        // Without a rule of that priority, and backwards, a jump does
        // nothing.
        assert_eq!(tables(&rules, &flow()).0, [255, 20, 254, 253]);
        rules.add(Rule::new(40, Action::Goto(10)));
        rules.add(Rule::new(30, Action::Nop));
        assert_eq!(tables(&rules, &flow()).0, [255, 254, 253]);
        for (action, refusal) in [
            (Action::Blackhole, Refusal::Blackhole),
            (Action::Unreachable, Refusal::Unreachable),
            (Action::Prohibit, Refusal::Prohibit),
        ] {
            rules.add(Rule::new(50, action));
            assert_eq!(tables(&rules, &flow()), (vec![255], refusal));
            rules.remove(|r| r.priority == 50).unwrap();
        }
    }
}
