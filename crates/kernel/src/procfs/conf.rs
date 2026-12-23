//! `/proc/sys/net/ipv4/conf` and `/proc/sys/net/ipv6/conf`: a directory of
//! settings for each interface of the caller's network namespace, one for
//! all of them and one for those to come.

use alloc::{format, string::String, vec::Vec};

use ::cgroup::number;
use abi::Errno;
use cred::Capability;
use net::conf::{Whose, V4, V6};
use vfs::Result;

use crate::{
    namespace::Net,
    netdev::{Config, Link},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Family {
    V4,
    V6,
}

impl Family {
    pub fn settings(self) -> impl Iterator<Item = &'static str> {
        let (v4, v6) = match self {
            Family::V4 => (V4::ALL, &[][..]),
            Family::V6 => (&[][..], V6::ALL),
        };
        v4.iter()
            .map(|s| s.name())
            .chain(v6.iter().map(|s| s.name()))
            .chain((self == Family::V6).then_some("stable_secret"))
    }

    /// The place of the setting `name`.
    pub fn setting(self, name: &[u8]) -> Result<usize> {
        self.settings()
            .position(|setting| setting.as_bytes() == name)
            .ok_or(Errno::ENOENT)
    }
}

/// The settings called `name`: those of an interface, `all` or `default`.
pub(super) fn find(name: &[u8]) -> Result<Whose> {
    match name {
        b"all" => Ok(Whose::All),
        b"default" => Ok(Whose::Default),
        _ => {
            let config = Net::current().config();
            let link = config.link_named(name).ok_or(Errno::ENOENT)?;
            Ok(Whose::Interface(link.index()))
        }
    }
}

pub(super) fn all() -> Vec<(Vec<u8>, Whose)> {
    let config = Net::current().config();
    let named = |link: &Link| {
        let name = link.interface.name.as_bytes().to_vec();
        (name, Whose::Interface(link.index()))
    };
    let shared = [
        (b"all".to_vec(), Whose::All),
        (b"default".to_vec(), Whose::Default),
    ];
    shared
        .into_iter()
        .chain(config.links.iter().map(named))
        .collect()
}

/// The inode number of the directory of a family, of one in it, or of the
/// `at`th file in that, past those of fixed files.
pub(super) fn ino(family: Family, whose: Option<Whose>, at: usize) -> u64 {
    let whose = match whose {
        None => 0,
        Some(Whose::All) => 1,
        Some(Whose::Default) => 2,
        Some(Whose::Interface(index)) => 2 + u64::from(index),
    };
    let family = u64::from(family == Family::V6);
    1 << 60 | whose << 9 | family << 8 | at as u64
}

/// The value of a setting; `None` when the interface is gone.
pub(super) fn value(config: &Config, family: Family, whose: Whose, at: usize) -> Option<i32> {
    let link = match whose {
        Whose::Interface(index) => Some(config.link(index)?),
        _ => None,
    };
    Some(match family {
        Family::V4 => match (whose, link) {
            (_, Some(link)) => link.conf4,
            (Whose::All, _) => config.conf4.all,
            _ => config.conf4.default,
        }
        .get(V4::ALL[at]),
        Family::V6 => match (whose, link) {
            (_, Some(link)) => link.conf6,
            (Whose::All, _) => config.conf6.all,
            _ => config.conf6.default,
        }
        .get(V6::ALL[at]),
    })
}

pub(super) fn read(net: &Net, family: Family, whose: Whose, at: usize) -> Result<Vec<u8>> {
    if family == Family::V6 && at == V6::ALL.len() {
        let config = net.config();
        let addr = config.stable_secret(whose).ok_or(Errno::EIO)?;
        let [a, b, c, d, e, f, g, h] = addr.segments();
        return Ok(
            format!("{a:04x}:{b:04x}:{c:04x}:{d:04x}:{e:04x}:{f:04x}:{g:04x}:{h:04x}\n")
                .into_bytes(),
        );
    }
    let value = value(&net.config(), family, whose, at);
    Ok(text(value.ok_or(Errno::ENOENT)?).into_bytes())
}

pub(super) fn write(net: &Net, family: Family, whose: Whose, at: usize, text: &[u8]) -> Result<()> {
    if family == Family::V6 && at == V6::ALL.len() {
        let secret = core::str::from_utf8(text)
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .ok_or(Errno::EIO)?;
        return net.between_sweeps(|| net.change(|draft| draft.set_secret(whose, secret)));
    }
    if family == Family::V4 && V4::ALL[at] == V4::Forwarding {
        check_forwarder(net)?;
    }
    let value = parse(text)?;
    net.between_sweeps(|| {
        net.change(|draft| match family {
            Family::V4 => draft.configure_v4(whose, V4::ALL[at], value),
            Family::V6 => draft.configure_v6(whose, V6::ALL[at], value),
        })
    })
}

/// Whether the caller may have IPv4 forwarded. Unlike for other settings, it
/// does not do to be the host's root. `EPERM` if not.
fn check_forwarder(net: &Net) -> Result<()> {
    let is_allowed = net.allows(Capability::NetAdmin);
    is_allowed.then_some(()).ok_or(Errno::EPERM)
}

fn text(value: i32) -> String {
    format!("{value}\n")
}

pub(super) fn parse(text: &[u8]) -> Result<i32> {
    number::int(number::trimmed(text)?)
}

/// `/proc/sys/net/ipv4/ip_forward`, another name of
/// `/proc/sys/net/ipv4/conf/all/forwarding`.
pub(super) fn ip_forward(net: &Net) -> String {
    text(net.config().conf4.all.get(V4::Forwarding))
}

pub(super) fn set_ip_forward(net: &Net, text: &[u8]) -> Result<()> {
    check_forwarder(net)?;
    let value = parse(text)?;
    net.between_sweeps(|| net.change(|draft| draft.configure_v4(Whose::All, V4::Forwarding, value)))
}
