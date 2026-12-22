//! What sockets of a unit may bind to, and the interfaces that its packets may
//! pass: `SocketBindAllow=`, `SocketBindDeny=` and
//! `RestrictNetworkInterfaces=`.

use std::collections::BTreeSet;

use super::Outcome;
use crate::words::{split_with, Syntax};

pub const AF_INET: i32 = 2;
pub const AF_INET6: i32 = 10;
pub const IPPROTO_TCP: i32 = 6;
pub const IPPROTO_UDP: i32 = 17;

/// Addresses that sockets are bound to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BindRule {
    /// [`AF_INET`], [`AF_INET6`], or zero for both.
    pub family: i32,
    /// [`IPPROTO_TCP`], [`IPPROTO_UDP`], or zero for all.
    pub protocol: i32,
    /// How many ports from `first` on; zero for all there are.
    pub ports: u16,
    pub first: u16,
}

impl BindRule {
    /// Reads `[ipv4:|ipv6:][tcp:|udp:][PORT|FIRST-LAST|any]`, of which any
    /// part may be missing, but not all.
    pub fn parse(text: &str) -> Option<BindRule> {
        let mut rule = BindRule::default();
        let mut words = text.split(':').peekable();
        rule.family = match words.peek() {
            Some(&"ipv4") => AF_INET,
            Some(&"ipv6") => AF_INET6,
            _ => 0,
        };
        if rule.family != 0 {
            words.next();
        }
        rule.protocol = match words.peek() {
            Some(&"tcp") => IPPROTO_TCP,
            Some(&"udp") => IPPROTO_UDP,
            _ => 0,
        };
        if rule.protocol != 0 {
            words.next();
        }
        match words.next() {
            None | Some("any") => {}
            Some(ports) => {
                let port = |text: &str| {
                    let digits = text.bytes().all(|byte| byte.is_ascii_digit());
                    text.parse::<u16>().ok().filter(|_| digits)
                };
                let (first, last) = ports.split_once('-').unwrap_or((ports, ports));
                let (first, last) = (port(first)?, port(last)?);
                // All of them make zero again.
                rule.ports = last.checked_sub(first)?.wrapping_add(1);
                rule.first = first;
            }
        }
        words.next().is_none().then_some(rule)
    }

    /// The ports it is about, unless those are all.
    pub fn range(&self) -> Option<(u16, u16)> {
        (self.ports != 0).then(|| (self.first, self.first.saturating_add(self.ports - 1)))
    }
}

impl std::fmt::Display for BindRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.family {
            AF_INET => f.write_str("ipv4:")?,
            AF_INET6 => f.write_str("ipv6:")?,
            _ => {}
        }
        match self.protocol {
            IPPROTO_TCP => f.write_str("tcp:")?,
            IPPROTO_UDP => f.write_str("udp:")?,
            _ => {}
        }
        match self.range() {
            None => f.write_str("any"),
            Some((first, last)) if first == last => write!(f, "{first}"),
            Some((first, last)) => write!(f, "{first}-{last}"),
        }
    }
}

/// `SocketBindAllow=` and `SocketBindDeny=`. A socket may be bound to what
/// the first allows, and else to what the second does not deny.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BindRules {
    pub allow: Vec<BindRule>,
    pub deny: Vec<BindRule>,
}

impl BindRules {
    /// The list that `key` sets.
    pub fn list(&mut self, key: &str) -> &mut Vec<BindRule> {
        match key {
            "SocketBindAllow" => &mut self.allow,
            _ => &mut self.deny,
        }
    }

    pub(super) fn set(&mut self, key: &str, value: &str) -> Result<Outcome, String> {
        let list = self.list(key);
        if value.is_empty() {
            list.clear();
        } else {
            list.push(BindRule::parse(value).ok_or("not an address family, protocol or port")?);
        }
        Ok(Outcome::Applied)
    }
}

/// `RestrictNetworkInterfaces=`
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Interfaces {
    /// Packets may pass those named only, not all others.
    pub allow: bool,
    /// There is no limit without any.
    pub names: BTreeSet<String>,
}

impl Interfaces {
    /// The first names decide which kind of list it is. After that, names of
    /// the other kind are taken off it.
    pub fn add(&mut self, allow: bool, names: impl IntoIterator<Item = String>) {
        if self.names.is_empty() {
            self.allow = allow;
        }
        for name in names {
            if self.allow == allow {
                self.names.insert(name);
            } else {
                self.names.remove(&name);
            }
        }
    }

    pub(super) fn set(&mut self, value: &str) -> Result<Outcome, String> {
        if value.is_empty() {
            self.names.clear();
            return Ok(Outcome::Applied);
        }
        let (allow, value) = match value.strip_prefix('~') {
            Some(value) => (false, value),
            None => (true, value),
        };
        let words = split_with(value, Syntax::Unquote).map_err(|error| error.to_string())?;
        let (names, invalid) = words
            .into_iter()
            .partition::<Vec<_>, _>(|name| is_interface(name));
        self.add(allow, names);
        Ok(match invalid.is_empty() {
            true => Outcome::Applied,
            false => Outcome::Partly(format!("invalid interface names: {}", invalid.join(" "))),
        })
    }
}

/// Whether `name` can name an interface, be it as one of its other names,
/// which may be longer.
pub fn is_interface(name: &str) -> bool {
    !name.is_empty()
        && name.len() < 128
        && !matches!(name, "." | ".." | "all" | "default")
        && !name.bytes().all(|byte| byte.is_ascii_digit())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b':' | b'/' | b'%'))
}
