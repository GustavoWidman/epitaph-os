//! The interfaces of a network namespace in `/sys`: `/sys/class/net` has a
//! link for each, to the directory with its settings and counts, and, for a
//! bridge and its ports, theirs. Every lookup and every read takes them as
//! they are then.

use alloc::{format, string::String, sync::Arc, vec::Vec};

use ::cgroup::number;
use abi::{Errno, Timespec};
use cred::Capability;
use net::{
    bridge::Origin,
    netlink::{ifla_br, ifla_brport},
    wire::ethernet::Mac,
};
use vfs::{
    inotify::Identity, Access, Dev, DirEntry, FileType, Inode, Metadata, NewNode, Result, SetAttr,
    WriteAt,
};

use crate::{
    inet,
    namespace::Net,
    netdev::{
        above::bridge_of,
        bridge::{Bridge, Layout, Setting, GROUP_ADDRESS, PORT_SETTINGS, SETTINGS, SWITCHES},
        config::Link,
        Interface, Kind, What,
    },
    process::cred,
};

/// A file or directory. Interfaces go by their index, files by their place
/// in the list of the directory they are in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Node {
    /// `/sys/class/net`.
    Class,
    /// `/sys/devices/virtual/net`, or that of cards.
    Devices {
        cards: bool,
    },
    /// The link to an interface in `/sys/class/net`.
    Interface(u32),
    /// A directory of an interface.
    Dir(u32, Dir),
    File(u32, Dir, usize),
    /// `master` of a port, `brport/bridge`, or `brif/<port>` of a bridge.
    Master(u32),
    OfPort(u32),
    Member(u32, u32),
    /// `subsystem`.
    Subsystem(u32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Dir {
    Own,
    Statistics,
    Bridge,
    Members,
    Port,
}

type Read = fn(&Link) -> Result<String>;
type Write = fn(&Net, &Link, &[u8]) -> Result<()>;

/// A file of an interface.
struct File {
    name: &'static str,
    read: Read,
    write: Option<Write>,
}

const fn file(name: &'static str, read: Read) -> File {
    File {
        name,
        read,
        write: None,
    }
}

const fn setting(name: &'static str, read: Read, write: Write) -> File {
    File {
        name,
        read,
        write: Some(write),
    }
}

fn count(text: &[u8]) -> Result<u32> {
    let value = number::integer(number::trimmed(text)?)?;
    u32::try_from(value).map_err(|_| Errno::ERANGE)
}

/// What there is of every interface.
const OWN: &[File] = &[
    file("addr_assign_type", |link| {
        let chosen = !matches!(link.interface.what(), What::Card);
        Ok(format!("{}\n", if chosen { 3 } else { 0 }))
    }),
    file("addr_len", |link| {
        let len = if link.interface.kind == Kind::Bare {
            0
        } else {
            6
        };
        Ok(format!("{len}\n"))
    }),
    file("address", |link| {
        Ok(match link.interface.kind {
            Kind::Bare => "\n".into(),
            _ => format!("{}\n", link.interface.mac),
        })
    }),
    file("broadcast", |link| {
        Ok(match link.interface.kind {
            Kind::Bare => "\n".into(),
            Kind::Loopback => format!("{}\n", Mac::ZERO),
            Kind::Ethernet => format!("{}\n", Mac::BROADCAST),
        })
    }),
    file("carrier", |link| match link.is_up() {
        true => Ok(format!("{}\n", u8::from(link.interface.carrier()))),
        false => Err(Errno::EINVAL),
    }),
    file("dev_id", |_| Ok("0x0\n".into())),
    file("dev_port", |_| Ok("0\n".into())),
    file("dormant", |link| match link.is_up() {
        true => Ok("0\n".into()),
        false => Err(Errno::EINVAL),
    }),
    file("duplex", |link| pace(link).map(|(_, duplex)| duplex.into())),
    setting(
        "flags",
        |link| Ok(format!("{:#x}\n", link.all_flags() & 0xffff)),
        |net, link, text| {
            let flags = count(text)?;
            net.change(|draft| draft.set_flags(link.index(), flags))
        },
    ),
    setting(
        "ifalias",
        |link| {
            let alias = String::from_utf8_lossy(&link.alias);
            Ok(match alias.is_empty() {
                true => String::new(),
                false => format!("{alias}\n"),
            })
        },
        |net, link, text| {
            let alias = text.strip_suffix(b"\n").unwrap_or(text);
            net.change(|draft| draft.set_alias(link.index(), alias))
        },
    ),
    file("group", |link| match link.interface.what() {
        What::Tun(tun) => Ok(match tun.group() {
            Some(group) => format!("{}\n", cred().user_ns.shown_gid(group)),
            None => "-1\n".into(),
        }),
        _ => Err(Errno::EINVAL),
    }),
    file("ifindex", |link| Ok(format!("{}\n", link.index()))),
    file("iflink", |link| {
        let other = link.interface.counterpart();
        let index = other.map_or(link.index(), |other| other.index);
        Ok(format!("{index}\n"))
    }),
    file("link_mode", |_| Ok("0\n".into())),
    setting(
        "mtu",
        |link| Ok(format!("{}\n", link.mtu)),
        |net, link, text| {
            let mtu = count(text)? as usize;
            net.change(|draft| draft.set_mtu(link.index(), mtu))
        },
    ),
    file("name_assign_type", |link| {
        match link.interface.what() {
            // Numbered as the kernel found them.
            What::Card => Err(Errno::EINVAL),
            _ => Ok("3\n".into()),
        }
    }),
    setting(
        "netdev_group",
        |link| Ok(format!("{}\n", link.group)),
        |net, link, text| {
            let group = count(text)?;
            net.change(|draft| draft.set_group(link.index(), group))
        },
    ),
    file("operstate", |link| {
        let state = match link.operational_state() {
            0 => "unknown",
            2 => "down",
            _ => "up",
        };
        Ok(format!("{state}\n"))
    }),
    file("owner", |link| match link.interface.what() {
        What::Tun(tun) => Ok(match tun.owner() {
            Some(owner) => format!("{}\n", cred().user_ns.shown_uid(owner)),
            None => "-1\n".into(),
        }),
        _ => Err(Errno::EINVAL),
    }),
    file("proto_down", |_| Ok("0\n".into())),
    file("speed", |link| pace(link).map(|(speed, _)| speed.into())),
    setting(
        "tx_queue_len",
        |link| Ok(format!("{}\n", link.queue_len)),
        |net, link, text| {
            let len = count(text)?;
            net.change(|draft| draft.set_queue_len(link.index(), len))
        },
    ),
    file("tun_flags", |link| match link.interface.what() {
        What::Tun(tun) => Ok(format!("{:#x}\n", tun.flags())),
        _ => Err(Errno::EINVAL),
    }),
    file("type", |link| {
        Ok(format!("{}\n", link.interface.kind.hardware_type()))
    }),
    file("uevent", |link| {
        let kind = match link.interface.what() {
            What::Bridge(_) => "DEVTYPE=bridge\n",
            What::Vlan(_) => "DEVTYPE=vlan\n",
            _ => "",
        };
        let name = &link.interface.name;
        Ok(format!(
            "{kind}INTERFACE={name}\nIFINDEX={}\n",
            link.index()
        ))
    }),
];

/// `speed` and `duplex`: of a link that exists only here, what Linux says of
/// such ones, and of others that nobody knows.
fn pace(link: &Link) -> Result<(&'static str, &'static str)> {
    if !link.is_up() {
        return Err(Errno::EINVAL);
    }
    match link.interface.what() {
        What::Veth | What::Tun(_) => Ok(("10000\n", "full\n")),
        What::Card if link.interface.kind == Kind::Ethernet => Ok(("-1\n", "unknown\n")),
        What::Bridge(_) => Ok(("-1\n", "unknown\n")),
        _ => Err(Errno::EINVAL),
    }
}

/// The counts, of which the ones nothing here counts are zero.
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

/// What there is of a bridge beside its [`SETTINGS`].
const OF_BRIDGE: [&str; 11] = [
    "bridge_id",
    "flush",
    "gc_timer",
    "group_addr",
    "hello_timer",
    "root_id",
    "root_path_cost",
    "root_port",
    "tcn_timer",
    "topology_change",
    "topology_change_detected",
];

/// What there is of a port beside its [`SWITCHES`] and [`PORT_SETTINGS`].
const OF_PORT: [&str; 14] = [
    "change_ack",
    "config_pending",
    "designated_bridge",
    "designated_cost",
    "designated_port",
    "designated_root",
    "flush",
    "forward_delay_timer",
    "hold_timer",
    "message_age_timer",
    "port_id",
    "port_no",
    "state",
    "uevent",
];

/// `brforward`, after the files of every interface.
const FORWARDS: &str = "brforward";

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

fn bridge_text(bridge: &Bridge, at: usize) -> Result<String> {
    let layout = bridge.layout();
    if let Some(setting) = SETTINGS.get(at) {
        return Ok(setting_text(setting, layout.get(setting.kind)));
    }
    Ok(
        match *OF_BRIDGE.get(at - SETTINGS.len()).ok_or(Errno::ENOENT)? {
            "bridge_id" | "root_id" => id_text(layout.id()),
            "group_addr" => format!("{GROUP_ADDRESS}\n"),
            "flush" => return Err(Errno::EACCES),
            _ => "0\n".into(),
        },
    )
}

fn port_text(layout: &Layout, interface: &Interface, at: usize) -> Result<String> {
    let place = layout.find(interface).ok_or(Errno::ENODEV)?;
    let (port, member) = (&layout.switch.ports[place], &layout.members[place]);
    if let Some((flag, ..)) = SWITCHES.get(at) {
        return Ok(format!("{}\n", u8::from(port.flags.has(*flag))));
    }
    let at = at - SWITCHES.len();
    if let Some(setting) = PORT_SETTINGS.get(at) {
        return Ok(setting_text(setting, member.get(setting.kind)));
    }
    let id = member.id(port.number);
    Ok(
        match *OF_PORT.get(at - PORT_SETTINGS.len()).ok_or(Errno::ENOENT)? {
            "designated_bridge" | "designated_root" => id_text(layout.id()),
            "designated_port" => format!("{id}\n"),
            "port_id" => format!("{id:#x}\n"),
            "port_no" => format!("{:#x}\n", port.number),
            "state" => format!("{}\n", port.state as u8),
            "flush" => return Err(Errno::EACCES),
            "uevent" => String::new(),
            _ => "0\n".into(),
        },
    )
}

/// `struct __fdb_entry` of each station without a VLAN of its own, which
/// `brctl showmacs` reads.
fn forwards(bridge: &Bridge) -> Vec<u8> {
    let now = inet::now();
    let mut out = Vec::new();
    for (mac, vid, station) in bridge.stations() {
        if vid != 0 || station.port == 0 {
            continue;
        }
        let age = match station.stays() {
            true => 0,
            false => (now.since(station.updated).as_millis() / 10) as u32,
        };
        let [low, high] = station.port.to_le_bytes();
        out.extend(mac.0);
        out.extend([low, (station.origin == Origin::Local).into()]);
        out.extend(age.to_ne_bytes());
        out.extend([high, 0, 0, 0]);
    }
    out
}

/// Those of [`OWN`] that only a TUN device has.
const OF_TUN: [&str; 3] = ["group", "owner", "tun_flags"];

/// The files of a directory, each with its place there.
fn files(dir: Dir, interface: &Interface) -> Vec<(&'static str, usize)> {
    let (first, second, third): (Vec<&str>, Vec<&str>, &[&str]) = match dir {
        Dir::Own => {
            let own = OWN.iter().map(|file| file.name).collect();
            let more: &[&str] = match interface.what() {
                What::Bridge(_) => &[FORWARDS],
                _ => &[],
            };
            (own, Vec::new(), more)
        }
        Dir::Statistics => (Vec::new(), Vec::new(), &STATISTICS),
        Dir::Bridge => {
            let settings = SETTINGS.iter().map(|setting| setting.name);
            (settings.collect(), Vec::new(), &OF_BRIDGE)
        }
        Dir::Port => {
            let switches = SWITCHES.iter().map(|switch| switch.2);
            let settings = PORT_SETTINGS.iter().map(|setting| setting.name);
            (switches.collect(), settings.collect(), &OF_PORT)
        }
        Dir::Members => return Vec::new(),
    };
    let names = first.into_iter().chain(second).chain(third.iter().copied());
    names
        .enumerate()
        .filter(|(_, name)| !name.is_empty())
        .filter(|(_, name)| {
            dir != Dir::Own || !OF_TUN.contains(name) || matches!(interface.what(), What::Tun(_))
        })
        .map(|(at, name)| (name, at))
        .collect()
}

fn name_of(dir: Dir) -> &'static str {
    match dir {
        Dir::Own => "",
        Dir::Statistics => "statistics",
        Dir::Bridge => "bridge",
        Dir::Members => "brif",
        Dir::Port => "brport",
    }
}

fn is_card(link: &Link) -> bool {
    matches!(link.interface.what(), What::Card) && link.interface.kind != Kind::Loopback
}

pub(super) struct Entry {
    net: Net,
    dev: Dev,
    node: Node,
}

impl Entry {
    pub fn class(net: &Net, dev: Dev) -> Arc<Entry> {
        Entry::new(net.clone(), dev, Node::Class)
    }

    pub fn devices(net: &Net, dev: Dev, cards: bool) -> Arc<Entry> {
        Entry::new(net.clone(), dev, Node::Devices { cards })
    }

    fn new(net: Net, dev: Dev, node: Node) -> Arc<Entry> {
        Arc::new(Entry { net, dev, node })
    }

    fn link(&self, index: u32) -> Result<Link> {
        let config = self.net.config();
        config.link(index).cloned().ok_or(Errno::ENODEV)
    }

    /// The name of interface `index`.
    fn name(&self, index: u32) -> Result<Vec<u8>> {
        Ok(self.link(index)?.interface.name.as_bytes().to_vec())
    }

    /// Writes the text of the file.
    fn text(&self) -> Result<Vec<u8>> {
        let Node::File(index, dir, at) = self.node else {
            return Err(Errno::EISDIR);
        };
        let link = self.link(index)?;
        let interface = &link.interface;
        let text = match dir {
            Dir::Own => match OWN.get(at) {
                Some(file) => (file.read)(&link)?,
                None => return Ok(forwards(bridge_of(interface).ok_or(Errno::ENODEV)?)),
            },
            Dir::Statistics => format!("{}\n", statistic(&link, STATISTICS[at])),
            Dir::Bridge => bridge_text(bridge_of(interface).ok_or(Errno::ENODEV)?, at)?,
            Dir::Port => {
                let (bridge, _) = interface.bridge().ok_or(Errno::ENODEV)?;
                let layout = bridge_of(&bridge).ok_or(Errno::ENODEV)?.layout();
                port_text(&layout, interface, at)?
            }
            Dir::Members => return Err(Errno::EISDIR),
        };
        Ok(text.into_bytes())
    }

    /// Whether the file takes writes, and whether it can be read.
    fn access(&self) -> (bool, bool) {
        let Node::File(_, dir, at) = self.node else {
            return (false, true);
        };
        match dir {
            Dir::Own => (OWN.get(at).is_some_and(|file| file.write.is_some()), true),
            Dir::Bridge => match at.checked_sub(SETTINGS.len()) {
                None => (true, true),
                Some(at) => (OF_BRIDGE[at] == "flush", OF_BRIDGE[at] != "flush"),
            },
            Dir::Port => match at.checked_sub(SWITCHES.len() + PORT_SETTINGS.len()) {
                None => (true, true),
                Some(at) => (
                    matches!(OF_PORT[at], "flush" | "state"),
                    OF_PORT[at] != "flush",
                ),
            },
            _ => (false, true),
        }
    }

    fn write(&self, text: &[u8]) -> Result<()> {
        let Node::File(index, dir, at) = self.node else {
            return Err(Errno::EINVAL);
        };
        self.net.require(Capability::NetAdmin)?;
        let link = self.link(index)?;
        match dir {
            Dir::Own => {
                let write = OWN.get(at).and_then(|file| file.write);
                write.ok_or(Errno::EINVAL)?(&self.net, &link, text)
            }
            Dir::Bridge => {
                let bridge = bridge_of(&link.interface).ok_or(Errno::ENODEV)?;
                let value = u64::from(count(text)?);
                let Some(setting) = SETTINGS.get(at) else {
                    bridge.sweep(|_, _, station| !station.stays());
                    return Ok(());
                };
                bridge.change(|layout| {
                    let pvid = setting.kind == ifla_br::VLAN_DEFAULT_PVID;
                    if pvid && layout.switch.vlan_filtering {
                        return Err(Errno::EPERM);
                    }
                    layout.set(setting.kind, value)
                })?;
                link.interface.announce();
                Ok(())
            }
            Dir::Port => {
                let (bridge, number) = link.interface.bridge().ok_or(Errno::ENODEV)?;
                let bridge = bridge_of(&bridge).ok_or(Errno::ENODEV)?;
                let value = count(text)?;
                let kind = match at.checked_sub(SWITCHES.len()) {
                    None => SWITCHES[at].1,
                    Some(at) => match PORT_SETTINGS.get(at) {
                        Some(setting) => setting.kind,
                        None if OF_PORT[at - PORT_SETTINGS.len()] == "state" => ifla_brport::STATE,
                        None => {
                            bridge.sweep(|_, _, s| s.port == number && !s.stays());
                            return Ok(());
                        }
                    },
                };
                bridge.change(|layout| {
                    let at = layout.find(&link.interface).ok_or(Errno::ENODEV)?;
                    match kind {
                        ifla_brport::STATE => {
                            let state = u8::try_from(value).map_err(|_| Errno::EINVAL)?;
                            layout.set_state(at, state)
                        }
                        kind => layout.set_port(at, kind, value.into()),
                    }
                })?;
                link.interface.announce();
                Ok(())
            }
            _ => Err(Errno::EINVAL),
        }
    }

    /// What a directory has in it.
    fn entries(&self) -> Result<Vec<(Vec<u8>, Node)>> {
        let named = |name: &str, node| (name.as_bytes().to_vec(), node);
        let config = self.net.config();
        Ok(match self.node {
            Node::Class | Node::Devices { .. } => config
                .links
                .iter()
                .filter(|link| match self.node {
                    Node::Devices { cards } => is_card(link) == cards,
                    _ => true,
                })
                .map(|link| {
                    let node = match self.node {
                        Node::Class => Node::Interface(link.index()),
                        _ => Node::Dir(link.index(), Dir::Own),
                    };
                    (link.interface.name.as_bytes().to_vec(), node)
                })
                .collect(),
            Node::Dir(index, Dir::Members) => {
                let link = self.link(index)?;
                let bridge = bridge_of(&link.interface).ok_or(Errno::ENODEV)?;
                let members = bridge.members().into_iter();
                members
                    .filter_map(|port| port.interface())
                    .map(|port| {
                        let node = Node::Member(index, port.index);
                        (port.name.as_bytes().to_vec(), node)
                    })
                    .collect()
            }
            Node::Dir(index, dir) => {
                let link = self.link(index)?;
                let files = files(dir, &link.interface).into_iter();
                let mut entries: Vec<(Vec<u8>, Node)> = files
                    .map(|(name, at)| named(name, Node::File(index, dir, at)))
                    .collect();
                let mut more = |name, node| entries.push(named(name, node));
                let port = link.interface.bridge().is_some();
                match dir {
                    Dir::Own => {
                        let mut inner = |dir| more(name_of(dir), Node::Dir(index, dir));
                        inner(Dir::Statistics);
                        if bridge_of(&link.interface).is_some() {
                            inner(Dir::Bridge);
                            inner(Dir::Members);
                        }
                        if port {
                            inner(Dir::Port);
                            more("master", Node::Master(index));
                        }
                        more("subsystem", Node::Subsystem(index));
                    }
                    Dir::Port => more("bridge", Node::OfPort(index)),
                    _ => {}
                }
                entries
            }
            _ => return Err(Errno::ENOTDIR),
        })
    }

    /// Whether the directory is there still.
    fn is_there(&self) -> bool {
        let Node::Dir(index, dir) = self.node else {
            return true;
        };
        let Ok(link) = self.link(index) else {
            return false;
        };
        match dir {
            Dir::Own | Dir::Statistics => true,
            Dir::Bridge | Dir::Members => bridge_of(&link.interface).is_some(),
            Dir::Port => link.interface.bridge().is_some(),
        }
    }
}

impl Node {
    fn file_type(self) -> FileType {
        match self {
            Node::Class | Node::Devices { .. } | Node::Dir(..) => FileType::Directory,
            Node::File(..) => FileType::Regular,
            _ => FileType::Symlink,
        }
    }

    fn ino(self) -> u64 {
        let of = |index: u32, kind: u64, at: usize| {
            1 << 60 | u64::from(index) << 16 | kind << 10 | at as u64
        };
        match self {
            Node::Class => 1 << 61,
            Node::Devices { cards } => (1 << 61) | (1 + u64::from(cards)),
            Node::Interface(index) => of(index, 0, 0),
            Node::Master(index) => of(index, 0, 1),
            Node::OfPort(index) => of(index, 0, 2),
            Node::Subsystem(index) => of(index, 0, 3),
            Node::Dir(index, dir) => of(index, 1 + dir as u64, 0),
            Node::File(index, dir, at) => of(index, 1 + dir as u64, at + 1),
            Node::Member(bridge, port) => 1 << 62 | u64::from(bridge) << 30 | u64::from(port),
        }
    }
}

impl Inode for Entry {
    fn metadata(&self) -> Metadata {
        let (perm, size) = match self.node.file_type() {
            FileType::Directory => (0o755, 0),
            FileType::Symlink => (0o777, 0),
            _ => match self.access() {
                (true, true) => (0o644, 4096),
                (true, false) => (0o200, 4096),
                (false, _) => (0o444, 4096),
            },
        };
        let nlink = match self.node.file_type() {
            FileType::Directory => 2,
            _ => 1,
        };
        let owner = &self.net.origin.owner;
        let start = Timespec::default();
        Metadata {
            ino: self.node.ino(),
            file_type: self.node.file_type(),
            perm,
            nlink,
            uid: owner.global_uid(0).unwrap_or(0),
            gid: owner.global_gid(0).unwrap_or(0),
            rdev: Dev::default(),
            size,
            blocks: 0,
            atime: start,
            mtime: start,
            ctime: start,
        }
    }

    fn identity(&self) -> Identity {
        Identity(self.dev.minor.into(), self.node.ino())
    }

    fn is_setting(&self) -> bool {
        matches!(self.node, Node::File(..))
    }

    /// The bits hold for root.
    fn withholds(&self, _access: Access) -> bool {
        matches!(self.node, Node::File(..)) && !self.access().0
    }

    /// Only the truncation of opening a file for writing, which changes
    /// nothing.
    fn setattr(&self, attr: &SetAttr) -> Result<()> {
        let truncation = SetAttr {
            size: attr.size,
            mtime: attr.mtime,
            ..SetAttr::default()
        };
        match self.access().0 && *attr == truncation {
            true => Ok(()),
            false => Err(Errno::EPERM),
        }
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        Ok(super::copy_at(&self.text()?, offset, buf))
    }

    fn write_at(&self, at: WriteAt, buf: &[u8]) -> Result<(usize, u64)> {
        self.write(buf)?;
        let start = match at {
            WriteAt::Offset(offset) => offset,
            WriteAt::End => 0,
        };
        Ok((buf.len(), start + buf.len() as u64))
    }

    fn lookup(&self, name: &[u8]) -> Result<Arc<dyn Inode>> {
        let entries = match self.node {
            Node::Class | Node::Devices { .. } | Node::Dir(..) if !self.is_there() => {
                return Err(Errno::ENOENT)
            }
            _ => self.entries()?,
        };
        let (_, node) = entries
            .into_iter()
            .find(|(entry, _)| entry == name)
            .ok_or(Errno::ENOENT)?;
        Ok(Entry::new(self.net.clone(), self.dev, node))
    }

    fn create(&self, _name: &[u8], _new: NewNode<'_>) -> Result<Arc<dyn Inode>> {
        Err(Errno::EPERM)
    }

    fn readdir(&self, cookie: u64, emit: &mut dyn FnMut(DirEntry<'_>) -> bool) -> Result<()> {
        let entries = self.entries()?;
        for (index, (name, node)) in entries.iter().enumerate().skip(cookie as usize) {
            let more = emit(DirEntry {
                ino: node.ino(),
                file_type: node.file_type(),
                name,
                next: index as u64 + 1,
            });
            if !more {
                break;
            }
        }
        Ok(())
    }

    fn readlink(&self) -> Result<Vec<u8>> {
        let to = |path: &[u8], index: u32| -> Result<Vec<u8>> {
            Ok([path, &self.name(index)?].concat())
        };
        match self.node {
            Node::Interface(index) => {
                let kind: &[u8] = match is_card(&self.link(index)?) {
                    true => b"../../devices/platform/net/",
                    false => b"../../devices/virtual/net/",
                };
                to(kind, index)
            }
            Node::Subsystem(_) => Ok(b"../../../../class/net".to_vec()),
            Node::Master(index) => to(b"../../../virtual/net/", self.link(index)?.master),
            Node::OfPort(index) => to(b"../../../../virtual/net/", self.link(index)?.master),
            Node::Member(_, port) => {
                let kind: &[u8] = match is_card(&self.link(port)?) {
                    true => b"../../../../platform/net/",
                    false => b"../../../../virtual/net/",
                };
                Ok([&to(kind, port)?[..], b"/brport"].concat())
            }
            _ => Err(Errno::EINVAL),
        }
    }
}
