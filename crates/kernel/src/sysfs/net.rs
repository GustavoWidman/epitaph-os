//! What an interface has in its directory: its settings and counts, and, for
//! a bridge and its ports, theirs.

use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};

use ::uevent::Request;
use abi::Errno;
use cred::Capability;
use net::{
    bridge::{Flags, Origin},
    netlink::ifla_br,
    wire::ethernet::Mac,
};
use vfs::Result;

use super::{
    device::POWER,
    file::{count, File, Files, Read, Table, PAGE},
};
use crate::{
    inet,
    netdev::{
        above::bridge_of,
        bridge::{
            Bridge, Layout, PortReport, Report, Setting, GROUP_ADDRESS, PORT_SETTINGS, SETTINGS,
            SHARDS, SWITCHES,
        },
        config::{Draft, Link},
        netlink::uevent,
        Kind, What,
    },
    process::cred,
    walk::{ByKey, MOST},
};

/// Changes the configuration that `link` is in, as who administers it may.
fn change(link: &Link, make: impl FnOnce(&mut Draft) -> Result<()>) -> Result<()> {
    may_change(link)?;
    let net = &link.interface.net;
    net.between_sweeps(|| net.change(make))
}

/// `EPERM` unless the caller administers the network that `link` is in.
fn may_change(link: &Link) -> Result<()> {
    link.interface.net.require(Capability::NetAdmin)
}

/// Address `end` of a tunnel in the form of a link's, or none of a TUN.
fn tunnel_address(link: &Link, end: usize) -> String {
    let What::Tunnel(tunnel) = link.interface.what() else {
        return "\n".into();
    };
    let address = tunnel.addresses()[end];
    let bytes: Vec<String> = (address.as_bytes().iter())
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("{}\n", bytes.join(":"))
}

/// What there is of every interface.
const OWN: &[File<Link>] = &[
    File::text("addr_assign_type", |link| {
        Ok(format!("{}\n", link.interface.mac_origin()))
    }),
    File::text("addr_len", |link| {
        let len = match link.interface.what() {
            _ if link.interface.kind != Kind::Bare => 6,
            What::Tunnel(tunnel) => tunnel.addresses()[0].as_bytes().len(),
            _ => 0,
        };
        Ok(format!("{len}\n"))
    }),
    File::text("address", |link| {
        Ok(match link.interface.kind {
            Kind::Bare => tunnel_address(link, 0),
            _ => format!("{}\n", link.interface.mac),
        })
    }),
    File::text("broadcast", |link| {
        Ok(match link.interface.kind {
            Kind::Bare => tunnel_address(link, 1),
            Kind::Loopback => format!("{}\n", Mac::ZERO),
            Kind::Ethernet => format!("{}\n", Mac::BROADCAST),
        })
    }),
    File::text("carrier", |link| match link.is_up() {
        true => Ok(format!("{}\n", u8::from(link.interface.carrier()))),
        false => Err(Errno::EINVAL),
    }),
    File::text("carrier_changes", |link| {
        let (up, down) = link.interface.carrier_changes();
        Ok(format!("{}\n", up.wrapping_add(down)))
    }),
    File::text("carrier_down_count", |link| {
        Ok(format!("{}\n", link.interface.carrier_changes().1))
    }),
    File::text("carrier_up_count", |link| {
        Ok(format!("{}\n", link.interface.carrier_changes().0))
    }),
    File::fixed("dev_id", "0x0\n"),
    File::fixed("dev_port", "0\n"),
    File::text("dormant", |link| match link.is_up() {
        true => Ok("0\n".into()),
        false => Err(Errno::EINVAL),
    }),
    File::text("duplex", |link| pace(link).map(|(_, duplex)| duplex.into())),
    File::setting(
        "flags",
        |link| Ok(format!("{:#x}\n", link.all_flags() & 0xffff)),
        |link, text| {
            let flags = count(text)?;
            change(link, |draft| draft.set_flags(link.index(), flags))
        },
    ),
    File {
        name: "ifalias",
        read: Read::Name(|link| {
            Ok(match link.alias.is_empty() {
                true => Vec::new(),
                false => [&link.alias[..], b"\n"].concat(),
            })
        }),
        write: Some(|link, text| {
            let alias = text.strip_suffix(b"\n").unwrap_or(text);
            change(link, |draft| draft.set_alias(link.index(), alias))
        }),
    },
    File::text("ifindex", |link| Ok(format!("{}\n", link.index()))),
    File::text("iflink", |link| {
        let other = link.interface.counterpart();
        let index = other.map_or(link.index(), |other| other.index);
        Ok(format!("{index}\n"))
    }),
    File::fixed("link_mode", "0\n"),
    File::setting(
        "mtu",
        |link| Ok(format!("{}\n", link.mtu)),
        |link, text| {
            let mtu = count(text)? as usize;
            change(link, |draft| draft.set_mtu(link.index(), mtu))
        },
    ),
    File::text("name_assign_type", |link| {
        match link.interface.what() {
            // Numbered as the kernel found them.
            What::Card => Err(Errno::EINVAL),
            _ => Ok("3\n".into()),
        }
    }),
    File::setting(
        "netdev_group",
        |link| Ok(format!("{}\n", link.group)),
        |link, text| {
            let group = count(text)?;
            change(link, |draft| draft.set_group(link.index(), group))
        },
    ),
    File::text("operstate", |link| {
        let state = match link.operational_state() {
            0 => "unknown",
            2 => "down",
            _ => "up",
        };
        Ok(format!("{state}\n"))
    }),
    File::fixed("proto_down", "0\n"),
    File::text("speed", |link| {
        pace(link).map(|(speed, _)| format!("{speed}\n"))
    }),
    File::setting(
        "tx_queue_len",
        |link| Ok(format!("{}\n", link.queue_len)),
        |link, text| {
            let len = count(text)?;
            change(link, |draft| draft.set_queue_len(link.index(), len))
        },
    ),
    File::text("type", |link| {
        Ok(format!("{}\n", link.interface.hardware_type()))
    }),
    File::setting(
        "uevent",
        |link| Ok(link.interface.keys()),
        |link, text| {
            let request = Request::parse(text)?;
            uevent::announce_link(&link.interface, request.action, &request.keys)
        },
    ),
];

/// What there is of a TUN device beside.
const OF_TUN: &[File<Link>] = &[
    File::text("group", |link| match link.interface.what() {
        What::Tun(tun) => Ok(match tun.group() {
            Some(group) => format!("{}\n", cred().user_ns.shown_gid(group)),
            None => "-1\n".into(),
        }),
        _ => Err(Errno::EINVAL),
    }),
    File::text("owner", |link| match link.interface.what() {
        What::Tun(tun) => Ok(match tun.owner() {
            Some(owner) => format!("{}\n", cred().user_ns.shown_uid(owner)),
            None => "-1\n".into(),
        }),
        _ => Err(Errno::EINVAL),
    }),
    File::text("tun_flags", |link| match link.interface.what() {
        What::Tun(tun) => Ok(format!("{:#x}\n", tun.flags())),
        _ => Err(Errno::EINVAL),
    }),
];

/// `speed` is signed here: ethtool's SPEED_UNKNOWN reads as -1.
fn pace(link: &Link) -> Result<(i32, &'static str)> {
    if !link.is_up() {
        return Err(Errno::EINVAL);
    }
    match link.interface.what() {
        What::Veth => return Ok((10_000, "full\n")),
        What::Bridge(_) => return Ok((-1, "unknown\n")),
        What::Tun(_) => {}
        What::Card if link.interface.kind == Kind::Ethernet => {}
        _ => return Err(Errno::EINVAL),
    }
    let Some((speed, full)) = link.interface.device().and_then(|d| d.speed_duplex()) else {
        return Ok((-1, "unknown\n"));
    };
    Ok((speed as i32, if full { "full\n" } else { "half\n" }))
}

/// `statistics`, of which the counts nothing here counts are zero.
struct Statistics<'a>(&'a Link);

impl Files for Statistics<'_> {
    fn directory(&self) -> &str {
        "statistics"
    }

    fn list(&self, emit: &mut dyn FnMut(&str, u32, u64)) {
        STATISTICS.iter().for_each(|name| emit(name, 0o444, PAGE));
    }

    fn read(&self, name: &str) -> Option<Result<Vec<u8>>> {
        let known = STATISTICS.contains(&name);
        known.then(|| Ok(format!("{}\n", statistic(self.0, name)).into_bytes()))
    }

    fn write(&self, _name: &str, _text: &[u8]) -> Option<Result<()>> {
        None
    }
}

const STATISTICS: [&str; 24] = [
    "collisions",
    "multicast",
    "rx_bytes",
    "rx_compressed",
    "rx_crc_errors",
    "rx_dropped",
    "rx_errors",
    "rx_fifo_errors",
    "rx_frame_errors",
    "rx_length_errors",
    "rx_missed_errors",
    "rx_nohandler",
    "rx_over_errors",
    "rx_packets",
    "tx_aborted_errors",
    "tx_bytes",
    "tx_carrier_errors",
    "tx_compressed",
    "tx_dropped",
    "tx_errors",
    "tx_fifo_errors",
    "tx_heartbeat_errors",
    "tx_packets",
    "tx_window_errors",
];

fn statistic(link: &Link, name: &str) -> u64 {
    let stats = link.interface.stats();
    match name {
        "multicast" => stats.rx_multicast,
        "rx_bytes" => stats.rx_bytes,
        "rx_dropped" => stats.rx_dropped,
        "rx_errors" => stats.rx_errors,
        "rx_packets" => stats.rx_packets,
        "tx_bytes" => stats.tx_bytes,
        "tx_dropped" => stats.tx_dropped,
        "tx_errors" => stats.tx_errors,
        "tx_packets" => stats.tx_packets,
        _ => 0,
    }
}

/// The identifier of a bridge as text.
fn id_text(id: [u8; 8]) -> String {
    let [a, b, rest @ ..] = id;
    let mac: String = rest.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("{a:02x}{b:02x}.{mac}\n")
}

/// A setting as its file has it.
fn setting_text(setting: &Setting, value: u64) -> String {
    match (setting.kind, setting.name) {
        (ifla_br::VLAN_PROTOCOL, "vlan_protocol") => format!("{value:#06x}\n"),
        (_, "group_fwd_mask") => format!("{value:#x}\n"),
        _ => format!("{value}\n"),
    }
}

/// The bridge that `link` is.
fn bridge(link: &Link) -> Result<&Bridge> {
    bridge_of(&link.interface).ok_or(Errno::ENODEV)
}

/// What the bridge `link` says of the spanning tree.
fn report(link: &Link) -> Result<Report> {
    let bridge = bridge(link)?;
    Ok(bridge.report(&bridge.layout()))
}

fn of_tree(link: &Link, read: impl FnOnce(&Report) -> u64) -> Result<String> {
    Ok(format!("{}\n", read(&report(link)?)))
}

/// `bridge`: how it forwards and what it found out.
const OF_BRIDGE: &[File<Link>] = &[
    File::text("bridge_id", |link| Ok(id_text(bridge(link)?.layout().id()))),
    File {
        name: "flush",
        read: Read::Never,
        write: Some(|link, _| {
            may_change(link)?;
            let bridge = bridge(link)?;
            bridge.sweep(|_, _, station| !station.stays());
            Ok(())
        }),
    },
    File::fixed("gc_timer", "0\n"),
    File::text("group_addr", |_| Ok(format!("{GROUP_ADDRESS}\n"))),
    File::text("hello_timer", |link| of_tree(link, |tree| tree.hello)),
    File::text("root_id", |link| Ok(id_text(report(link)?.root))),
    File::text("root_path_cost", |link| {
        of_tree(link, |tree| tree.cost.into())
    }),
    File::text("root_port", |link| {
        of_tree(link, |tree| tree.root_port.into())
    }),
    File::text("tcn_timer", |link| of_tree(link, |tree| tree.notice)),
    File::text("topology_change", |link| {
        of_tree(link, |tree| tree.change.into())
    }),
    File::text("topology_change_detected", |link| {
        of_tree(link, |tree| tree.detected.into())
    }),
    File::text("topology_change_timer", |link| {
        of_tree(link, |tree| tree.settled)
    }),
];

/// The [`SETTINGS`] of a bridge, in `bridge` too.
struct BridgeSettings<'a>(&'a Link);

impl Files for BridgeSettings<'_> {
    fn directory(&self) -> &str {
        "bridge"
    }

    fn list(&self, emit: &mut dyn FnMut(&str, u32, u64)) {
        for setting in SETTINGS.iter().filter(|setting| !setting.name.is_empty()) {
            emit(setting.name, 0o644, PAGE);
        }
    }

    fn read(&self, name: &str) -> Option<Result<Vec<u8>>> {
        let setting = SETTINGS.iter().find(|setting| setting.name == name)?;
        Some(bridge(self.0).map(|bridge| {
            let value = bridge.shown(&bridge.layout(), setting.kind);
            setting_text(setting, value).into_bytes()
        }))
    }

    fn write(&self, name: &str, text: &[u8]) -> Option<Result<()>> {
        let setting = SETTINGS.iter().find(|setting| setting.name == name)?;
        let write = || {
            may_change(self.0)?;
            let value = u64::from(count(text)?);
            bridge(self.0)?.change(|layout| {
                let pvid = setting.kind == ifla_br::VLAN_DEFAULT_PVID;
                if pvid && layout.switch.vlan_filtering {
                    return Err(Errno::EPERM);
                }
                layout.set(setting.kind, value)
            })?;
            self.0.interface.announce();
            Ok(())
        };
        Some(write())
    }
}

/// Calls `then` with how the bridge is laid out that `link` is a port of,
/// and the port's place in that.
fn with_port<R>(link: &Link, then: impl FnOnce(&Layout, usize) -> R) -> Result<R> {
    let (bridge, _) = link.interface.bridge().ok_or(Errno::ENODEV)?;
    let layout = bridge_of(&bridge).ok_or(Errno::ENODEV)?.layout();
    let place = layout.find(&link.interface).ok_or(Errno::ENODEV)?;
    Ok(then(&layout, place))
}

/// Changes something of the port `link` in the layout of its bridge.
fn change_port(link: &Link, make: impl FnOnce(&mut Layout, usize) -> Result<()>) -> Result<()> {
    may_change(link)?;
    let (bridge, _) = link.interface.bridge().ok_or(Errno::ENODEV)?;
    let bridge = bridge_of(&bridge).ok_or(Errno::ENODEV)?;
    bridge.change(|layout| {
        let place = layout.find(&link.interface).ok_or(Errno::ENODEV)?;
        make(layout, place)
    })?;
    link.interface.announce();
    Ok(())
}

/// What the bridge says of the spanning tree on the link of its port `link`.
fn port_report(link: &Link) -> Result<PortReport> {
    let (bridge, _) = link.interface.bridge().ok_or(Errno::ENODEV)?;
    let bridge = bridge_of(&bridge).ok_or(Errno::ENODEV)?;
    let layout = bridge.layout();
    let place = layout.find(&link.interface).ok_or(Errno::ENODEV)?;
    Ok(bridge.port_report(&layout, place))
}

fn of_port_tree(link: &Link, read: impl FnOnce(&PortReport) -> u64) -> Result<String> {
    Ok(format!("{}\n", read(&port_report(link)?)))
}

/// `brport`: how the bridge treats the port and what it found out there.
const OF_PORT: &[File<Link>] = &[
    File::text("change_ack", |link| {
        of_port_tree(link, |port| port.acknowledge.into())
    }),
    File::text("config_pending", |link| {
        of_port_tree(link, |port| port.pending.into())
    }),
    File::text("designated_bridge", |link| {
        Ok(id_text(port_report(link)?.bridge))
    }),
    File::text("designated_cost", |link| {
        of_port_tree(link, |port| port.cost.into())
    }),
    File::text("designated_port", |link| {
        of_port_tree(link, |port| port.port.into())
    }),
    File::text("designated_root", |link| {
        Ok(id_text(port_report(link)?.root))
    }),
    File {
        name: "flush",
        read: Read::Never,
        write: Some(|link, _| {
            may_change(link)?;
            let (bridge, number) = link.interface.bridge().ok_or(Errno::ENODEV)?;
            let bridge = bridge_of(&bridge).ok_or(Errno::ENODEV)?;
            bridge.sweep(|_, _, station| station.port == number && !station.stays());
            Ok(())
        }),
    },
    File::text("forward_delay_timer", |link| {
        of_port_tree(link, |port| port.forward)
    }),
    File::text("hold_timer", |link| of_port_tree(link, |port| port.hold)),
    File::text("message_age_timer", |link| {
        of_port_tree(link, |port| port.aged)
    }),
    File::text("port_id", |link| {
        with_port(link, |layout, at| {
            let number = layout.switch.ports[at].number;
            format!("{:#x}\n", layout.members[at].id(number))
        })
    }),
    File::text("port_no", |link| {
        with_port(link, |layout, at| {
            format!("{:#x}\n", layout.switch.ports[at].number)
        })
    }),
    File::setting(
        "state",
        |link| {
            with_port(link, |layout, at| {
                format!("{}\n", layout.switch.ports[at].state as u8)
            })
        },
        |link, text| {
            may_change(link)?;
            let state = u8::try_from(count(text)?).map_err(|_| Errno::EINVAL)?;
            change_port(link, |layout, at| layout.set_state(at, state))
        },
    ),
    File::fixed("uevent", ""),
];

/// The [`SWITCHES`] and [`PORT_SETTINGS`] of a port, in `brport` too.
struct PortSettings<'a>(&'a Link);

/// A file of [`PortSettings`].
enum OfPort {
    Switch(Flags, u16),
    Setting(&'static Setting),
}

impl OfPort {
    fn find(name: &str) -> Option<OfPort> {
        let mut switches = SWITCHES.iter();
        let switch = switches.find(|switch| switch.2 == name);
        let mut settings = PORT_SETTINGS.iter();
        switch
            .map(|&(flag, kind, _)| OfPort::Switch(flag, kind))
            .or_else(|| {
                settings
                    .find(|setting| setting.name == name)
                    .map(OfPort::Setting)
            })
    }
}

impl Files for PortSettings<'_> {
    fn directory(&self) -> &str {
        "brport"
    }

    fn list(&self, emit: &mut dyn FnMut(&str, u32, u64)) {
        let switches = SWITCHES.iter().map(|switch| switch.2);
        let settings = PORT_SETTINGS.iter().map(|setting| setting.name);
        for name in switches.chain(settings).filter(|name| !name.is_empty()) {
            emit(name, 0o644, PAGE);
        }
    }

    fn read(&self, name: &str) -> Option<Result<Vec<u8>>> {
        let file = OfPort::find(name)?;
        let text = with_port(self.0, |layout, at| match file {
            OfPort::Switch(flag, _) => {
                let on = layout.switch.ports[at].flags.has(flag);
                format!("{}\n", u8::from(on))
            }
            OfPort::Setting(setting) => setting_text(setting, layout.members[at].get(setting.kind)),
        });
        Some(text.map(String::into_bytes))
    }

    fn write(&self, name: &str, text: &[u8]) -> Option<Result<()>> {
        let kind = match OfPort::find(name)? {
            OfPort::Switch(_, kind) => kind,
            OfPort::Setting(setting) => setting.kind,
        };
        let write = || {
            may_change(self.0)?;
            let value = u64::from(count(text)?);
            change_port(self.0, |layout, at| layout.set_port(at, kind, value))
        };
        Some(write())
    }
}

/// The stations of a bridge, in its own directory.
const FORWARDS: &[File<Link>] = &[File {
    name: "brforward",
    read: Read::Bytes(
        |link| bridge(link).map_or(Ok(Vec::new()), forwards),
        |_| PAGE,
    ),
    write: None,
}];

/// `struct __fdb_entry` of each station without a VLAN of its own, which
/// `brctl showmacs` reads.
fn forwards(bridge: &Bridge) -> Result<Vec<u8>> {
    const ENTRY: usize = 16;
    let now = inet::now();
    let mut out = Vec::new();
    let list = |shard, from| Ok(bridge.some_stations(shard, from, MOST));
    let all = ByKey::default().on((0..SHARDS).enumerate(), list, |_, (mac, vid), station| {
        if vid != 0 || station.port == 0 {
            return true;
        }
        let age = match station.stays() {
            true => 0,
            false => (now.since(station.updated).as_millis() / 10) as u32,
        };
        let [low, high] = station.port.to_le_bytes();
        if out.try_reserve(ENTRY).is_err() {
            return false;
        }
        out.extend(mac.0);
        out.extend([low, (station.origin == Origin::Local).into()]);
        out.extend(age.to_ne_bytes());
        out.extend([high, 0, 0, 0]);
        true
    });
    match all? {
        true => Ok(out),
        false => Err(Errno::ENOMEM),
    }
}

/// How many bytes a transmit ring has outstanding, and may have.
struct ByteLimits<'a> {
    directory: String,
    link: &'a Link,
    index: usize,
}

impl ByteLimits<'_> {
    const HELD: &'static str = "inflight";
    const SETTINGS: [&'static str; 4] = ["limit", "limit_min", "limit_max", "hold_time"];
    /// The largest limit a file takes, `DQL_MAX_LIMIT`.
    const LARGEST: usize = 1_879_048_192;

    fn visit<R>(&self, then: impl FnOnce(&mut queue::ByteLimit) -> R) -> Option<R> {
        let (mut then, mut out) = (Some(then), None);
        self.link
            .interface
            .device()?
            .byte_limit(self.index, &mut |limit| {
                out = then.take().map(|then| then(limit));
            });
        out
    }
}

impl Files for ByteLimits<'_> {
    fn directory(&self) -> &str {
        &self.directory
    }

    fn list(&self, emit: &mut dyn FnMut(&str, u32, u64)) {
        emit(Self::HELD, 0o444, PAGE);
        for name in Self::SETTINGS {
            emit(name, 0o644, PAGE);
        }
    }

    fn read(&self, name: &str) -> Option<Result<Vec<u8>>> {
        let value = self.visit(|limit| {
            let (min, max) = limit.bounds();
            Some(match name {
                Self::HELD => limit.inflight(),
                "limit" => limit.limit(),
                "limit_min" => min,
                "limit_max" => max,
                "hold_time" => (limit.hold / 1_000_000) as usize,
                _ => return None,
            })
        })??;
        Some(Ok(format!("{value}\n").into_bytes()))
    }

    fn write(&self, name: &str, text: &[u8]) -> Option<Result<()>> {
        if !Self::SETTINGS.contains(&name) {
            return None;
        }
        let value = match count(text) {
            Ok(value) if name == "hold_time" || value as usize <= Self::LARGEST => value as usize,
            Ok(_) => return Some(Err(Errno::EINVAL)),
            Err(why) => return Some(Err(why)),
        };
        self.visit(|limit| {
            let (min, max) = limit.bounds();
            match name {
                "limit" => limit.set(value),
                "limit_min" => limit.bound(value, max),
                "limit_max" => limit.bound(min, value),
                _ => limit.hold = value as u64 * 1_000_000,
            }
        })
        .map(Ok)
    }
}

/// Calls `then` with the files about `link`.
pub fn with_files<R>(link: &Link, then: impl FnOnce(&[&dyn Files]) -> R) -> R {
    let of = |directory, files| Table {
        directory,
        files,
        of: link,
    };
    let own = of("", OWN);
    let power = Table {
        directory: "power",
        files: POWER,
        of: &(),
    };
    let counts = Statistics(link);
    let tun = matches!(link.interface.what(), What::Tun(_));
    let mut files: Vec<&dyn Files> = Vec::from([&own as &dyn Files, &power, &counts]);
    let of_tun = of("", OF_TUN);
    if tun {
        files.push(&of_tun);
    }
    let (of_bridge, settings) = (of("bridge", OF_BRIDGE), BridgeSettings(link));
    let (stations, ports) = (of("", FORWARDS), of("brif", &[]));
    if bridge(link).is_ok() {
        files.extend([&of_bridge as &dyn Files, &settings, &stations, &ports]);
    }
    let (of_port, port_settings) = (of("brport", OF_PORT), PortSettings(link));
    if link.interface.bridge().is_some() {
        files.extend([&of_port as &dyn Files, &port_settings]);
    }
    let limits: Vec<_> = link
        .interface
        .device()
        .filter(|d| d.hardware().is_some())
        .into_iter()
        .flat_map(|d| 0..d.queue_pairs())
        .map(|index| ByteLimits {
            link,
            index,
            directory: format!("queues/tx-{index}/byte_queue_limits"),
        })
        .collect();
    files.extend(limits.iter().map(|q| q as &dyn Files));
    then(&files)
}

/// Each queue in use has a directory of its own, in each direction.
pub fn directories(link: &Link, at: &str) -> Vec<String> {
    match at {
        "" => Vec::from([String::from("queues")]),
        "queues" => {
            let count = link
                .interface
                .device()
                .map_or(1, |device| device.queue_pairs());
            (0..count)
                .flat_map(|i| [format!("rx-{i}"), format!("tx-{i}")])
                .collect()
        }
        _ => Vec::new(),
    }
}

/// The links in the directory `at` of `link`, each with the path from the
/// root of what it leads to.
pub fn links(link: &Link, at: &str) -> Vec<(String, String)> {
    let interface = &link.interface;
    let master = || {
        let config = interface.net.config();
        config
            .link(link.master)
            .map(|link| link.interface.path().to_string())
    };
    let mut links = Vec::new();
    let mut add = |name: &str, path: String| links.push((name.to_string(), path));
    match at {
        "" => {
            add("subsystem", "class/net".to_string());
            if let Some(on) = interface.device().and_then(|device| device.hardware()) {
                add("device", on.path.clone());
            }
            if let Some(master) = master() {
                add("master", master);
            }
        }
        "brport" => {
            if let Some(master) = master() {
                add("bridge", master);
            }
        }
        "brif" => {
            let members = bridge(link).map(Bridge::members).unwrap_or_default();
            for port in members.iter().filter_map(|port| port.interface()) {
                add(
                    port.name.to_string().as_str(),
                    format!("{}/brport", port.path()),
                );
            }
        }
        _ => {}
    }
    links
}
