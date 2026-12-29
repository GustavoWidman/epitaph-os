//! Netlink messages as `NETLINK_ROUTE` uses them: the header, the fixed
//! bodies of links, addresses, routes, rules and neighbors, and attributes.
//!
//! [`messages`] and [`attributes`] walk untrusted bytes. Every length is
//! checked against what is left, and a walk ends at the first one that does
//! not fit, as Linux's `nlmsg_ok` and `nla_ok` end theirs. A [`Writer`]
//! builds messages within a limit and takes back one that passes it, which
//! is how a dump fills one buffer after another.
//!
//! Numbers are in the host's order, as on every Linux.

use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// `NLMSG_HDRLEN`.
pub const HEADER: usize = 16;
/// `NLA_HDRLEN`.
pub const ATTRIBUTE: usize = 4;
/// The bits of an attribute's type that name it: `NLA_TYPE_MASK`.
const TYPE_MASK: u16 = 0x3fff;
/// The bit that says that an attribute holds others: `NLA_F_NESTED`.
pub const NESTED: u16 = 0x8000;

/// Message types.
pub mod kind {
    pub const ERROR: u16 = 2;
    pub const DONE: u16 = 3;
    /// Types below this control netlink itself.
    pub const MIN: u16 = 0x10;

    pub const NEW_LINK: u16 = 16;
    pub const DEL_LINK: u16 = 17;
    pub const GET_LINK: u16 = 18;
    pub const SET_LINK: u16 = 19;
    pub const NEW_ADDRESS: u16 = 20;
    pub const DEL_ADDRESS: u16 = 21;
    pub const GET_ADDRESS: u16 = 22;
    pub const NEW_MULTICAST: u16 = 56;
    pub const DEL_MULTICAST: u16 = 57;
    pub const GET_MULTICAST: u16 = 58;
    pub const NEW_ROUTE: u16 = 24;
    pub const DEL_ROUTE: u16 = 25;
    pub const GET_ROUTE: u16 = 26;
    pub const NEW_NEIGHBOR: u16 = 28;
    pub const DEL_NEIGHBOR: u16 = 29;
    pub const GET_NEIGHBOR: u16 = 30;
    pub const NEW_RULE: u16 = 32;
    pub const DEL_RULE: u16 = 33;
    pub const GET_RULE: u16 = 34;
    pub const NEW_QDISC: u16 = 36;
    pub const DEL_QDISC: u16 = 37;
    pub const GET_QDISC: u16 = 38;
    pub const NEW_CLASS: u16 = 40;
    pub const DEL_CLASS: u16 = 41;
    pub const GET_CLASS: u16 = 42;
    pub const NEW_NAMESPACE: u16 = 88;
    pub const GET_NAMESPACE: u16 = 90;
    pub const NEW_STATS: u16 = 92;
    pub const GET_STATS: u16 = 94;
    pub const NEW_NEXTHOP: u16 = 104;
    pub const DEL_NEXTHOP: u16 = 105;
    pub const GET_NEXTHOP: u16 = 106;
    pub const NEW_NEXTHOP_BUCKET: u16 = 116;
    pub const DEL_NEXTHOP_BUCKET: u16 = 117;
    pub const GET_NEXTHOP_BUCKET: u16 = 118;
    /// `RTM_MAX`: the last type `NETLINK_ROUTE` gives a meaning.
    pub const MAX: u16 = 123;
}

/// Header flags, `NLM_F_*`.
pub mod flags {
    pub const REQUEST: u16 = 0x1;
    pub const MULTI: u16 = 0x2;
    pub const ACK: u16 = 0x4;
    pub const ECHO: u16 = 0x8;
    /// Of a dump: what it lists changed since its last part.
    pub const DUMP_INTR: u16 = 0x10;
    /// Of a get: either bit asks for a dump.
    pub const DUMP: u16 = 0x300;
    /// Of a new object.
    pub const REPLACE: u16 = 0x100;
    pub const EXCL: u16 = 0x200;
    pub const CREATE: u16 = 0x400;
    pub const APPEND: u16 = 0x800;
    /// Of a deletion: everything that matches goes.
    pub const BULK: u16 = 0x200;
    /// Of an acknowledgment: the request is not all there.
    pub const CAPPED: u16 = 0x100;
    /// The acknowledgment has attributes.
    pub const ACK_TLVS: u16 = 0x200;
    /// The dump has only what its request asked for.
    pub const DUMP_FILTERED: u16 = 0x20;
}

/// Attributes of a link.
pub mod ifla {
    pub const ADDRESS: u16 = 1;
    pub const BROADCAST: u16 = 2;
    pub const IFNAME: u16 = 3;
    pub const MTU: u16 = 4;
    pub const LINK: u16 = 5;
    pub const QDISC: u16 = 6;
    pub const STATS: u16 = 7;
    pub const MASTER: u16 = 10;
    pub const TXQLEN: u16 = 13;
    pub const OPERSTATE: u16 = 16;
    pub const LINKMODE: u16 = 17;
    pub const LINKINFO: u16 = 18;
    pub const NET_NS_PID: u16 = 19;
    pub const STATS64: u16 = 23;
    pub const PROTINFO: u16 = 12;
    pub const IFALIAS: u16 = 20;
    pub const AF_SPEC: u16 = 26;
    pub const GROUP: u16 = 27;
    pub const NET_NS_FD: u16 = 28;
    pub const EXT_MASK: u16 = 29;
    pub const PROMISCUITY: u16 = 30;
    pub const NUM_TX_QUEUES: u16 = 31;
    pub const NUM_RX_QUEUES: u16 = 32;
    pub const CARRIER: u16 = 33;
    pub const CARRIER_CHANGES: u16 = 35;
    pub const LINK_NETNSID: u16 = 37;
    pub const CARRIER_UP_COUNT: u16 = 47;
    pub const CARRIER_DOWN_COUNT: u16 = 48;
    pub const MIN_MTU: u16 = 50;
    pub const MAX_MTU: u16 = 51;
    pub const ALT_IFNAME: u16 = 53;
    pub const PERM_ADDRESS: u16 = 54;
    pub const PROTO_DOWN: u16 = 39;
    pub const GSO_MAX_SEGS: u16 = 40;
    pub const GSO_MAX_SIZE: u16 = 41;
    pub const GRO_MAX_SIZE: u16 = 58;
    pub const TSO_MAX_SIZE: u16 = 59;
    pub const TSO_MAX_SEGS: u16 = 60;
    pub const ALLMULTI: u16 = 61;
    pub const GSO_IPV4_MAX_SIZE: u16 = 63;
    pub const GRO_IPV4_MAX_SIZE: u16 = 64;
}

/// Attributes in `IFLA_LINKINFO`, and in its `IFLA_INFO_DATA` for a `veth`.
pub mod info {
    pub const KIND: u16 = 1;
    pub const DATA: u16 = 2;
    pub const SLAVE_KIND: u16 = 4;
    pub const SLAVE_DATA: u16 = 5;
    pub const PEER: u16 = 1;
}

/// `IFLA_INFO_DATA` of tunnels without a GRE header.
pub mod ifla_iptun {
    pub const LINK: u16 = 1;
    pub const LOCAL: u16 = 2;
    pub const REMOTE: u16 = 3;
    pub const TTL: u16 = 4;
    pub const TOS: u16 = 5;
    pub const ENCAP_LIMIT: u16 = 6;
    pub const FLOWINFO: u16 = 7;
    pub const FLAGS: u16 = 8;
    pub const PROTO: u16 = 9;
    pub const PMTUDISC: u16 = 10;
    pub const RD_PREFIX: u16 = 11;
    pub const RD_RELAY_PREFIX: u16 = 12;
    pub const RD_PREFIX_LEN: u16 = 13;
    pub const RD_RELAY_PREFIX_LEN: u16 = 14;
    pub const ENCAP_TYPE: u16 = 15;
    pub const ENCAP_FLAGS: u16 = 16;
    pub const ENCAP_SPORT: u16 = 17;
    pub const ENCAP_DPORT: u16 = 18;
    pub const COLLECT_METADATA: u16 = 19;
    pub const FWMARK: u16 = 20;
}

/// `IFLA_INFO_DATA` of tunnels with a GRE header.
pub mod ifla_gre {
    pub const LINK: u16 = 1;
    pub const IFLAGS: u16 = 2;
    pub const OFLAGS: u16 = 3;
    pub const IKEY: u16 = 4;
    pub const OKEY: u16 = 5;
    pub const LOCAL: u16 = 6;
    pub const REMOTE: u16 = 7;
    pub const TTL: u16 = 8;
    pub const TOS: u16 = 9;
    pub const PMTUDISC: u16 = 10;
    pub const ENCAP_LIMIT: u16 = 11;
    pub const FLOWINFO: u16 = 12;
    pub const FLAGS: u16 = 13;
    pub const ENCAP_TYPE: u16 = 14;
    pub const ENCAP_FLAGS: u16 = 15;
    pub const ENCAP_SPORT: u16 = 16;
    pub const ENCAP_DPORT: u16 = 17;
    pub const COLLECT_METADATA: u16 = 18;
    pub const IGNORE_DF: u16 = 19;
    pub const FWMARK: u16 = 20;
}

/// `IFLA_INFO_DATA` of a `vlan`.
pub mod ifla_vlan {
    pub const ID: u16 = 1;
    pub const FLAGS: u16 = 2;
    pub const EGRESS_QOS: u16 = 3;
    pub const INGRESS_QOS: u16 = 4;
    pub const PROTOCOL: u16 = 5;
}

/// `IFLA_INFO_DATA` of a `macvlan`.
pub mod ifla_macvlan {
    pub const MODE: u16 = 1;
    pub const FLAGS: u16 = 2;
}

/// `IFLA_INFO_DATA` of a `tun`, which is only told.
pub mod ifla_tun {
    pub const OWNER: u16 = 1;
    pub const GROUP: u16 = 2;
    pub const TYPE: u16 = 3;
    pub const PI: u16 = 4;
    pub const VNET_HDR: u16 = 5;
    pub const PERSIST: u16 = 6;
    pub const MULTI_QUEUE: u16 = 7;
    pub const NUM_QUEUES: u16 = 8;
    pub const NUM_DISABLED_QUEUES: u16 = 9;
}

/// `IFLA_INFO_DATA` of a `bridge`.
pub mod ifla_br {
    pub const FORWARD_DELAY: u16 = 1;
    pub const HELLO_TIME: u16 = 2;
    pub const MAX_AGE: u16 = 3;
    pub const AGEING_TIME: u16 = 4;
    pub const STP_STATE: u16 = 5;
    pub const PRIORITY: u16 = 6;
    pub const VLAN_FILTERING: u16 = 7;
    pub const VLAN_PROTOCOL: u16 = 8;
    pub const GROUP_FWD_MASK: u16 = 9;
    pub const ROOT_ID: u16 = 10;
    pub const BRIDGE_ID: u16 = 11;
    pub const ROOT_PORT: u16 = 12;
    pub const ROOT_PATH_COST: u16 = 13;
    pub const TOPOLOGY_CHANGE: u16 = 14;
    pub const TOPOLOGY_CHANGE_DETECTED: u16 = 15;
    pub const HELLO_TIMER: u16 = 16;
    pub const TCN_TIMER: u16 = 17;
    pub const TOPOLOGY_CHANGE_TIMER: u16 = 18;
    pub const GC_TIMER: u16 = 19;
    pub const GROUP_ADDR: u16 = 20;
    pub const FDB_FLUSH: u16 = 21;
    pub const MCAST_ROUTER: u16 = 22;
    pub const MCAST_SNOOPING: u16 = 23;
    pub const MCAST_QUERY_USE_IFADDR: u16 = 24;
    pub const MCAST_QUERIER: u16 = 25;
    pub const MCAST_HASH_ELASTICITY: u16 = 26;
    pub const MCAST_HASH_MAX: u16 = 27;
    pub const MCAST_LAST_MEMBER_CNT: u16 = 28;
    pub const MCAST_STARTUP_QUERY_CNT: u16 = 29;
    pub const MCAST_LAST_MEMBER_INTVL: u16 = 30;
    pub const MCAST_MEMBERSHIP_INTVL: u16 = 31;
    pub const MCAST_QUERIER_INTVL: u16 = 32;
    pub const MCAST_QUERY_INTVL: u16 = 33;
    pub const MCAST_QUERY_RESPONSE_INTVL: u16 = 34;
    pub const MCAST_STARTUP_QUERY_INTVL: u16 = 35;
    pub const NF_CALL_IPTABLES: u16 = 36;
    pub const NF_CALL_IP6TABLES: u16 = 37;
    pub const NF_CALL_ARPTABLES: u16 = 38;
    pub const VLAN_DEFAULT_PVID: u16 = 39;
    pub const VLAN_STATS_ENABLED: u16 = 41;
    pub const MCAST_STATS_ENABLED: u16 = 42;
    pub const MCAST_IGMP_VERSION: u16 = 43;
    pub const MCAST_MLD_VERSION: u16 = 44;
    pub const VLAN_STATS_PER_PORT: u16 = 45;
    pub const MULTI_BOOLOPT: u16 = 46;
    pub const FDB_N_LEARNED: u16 = 48;
    pub const FDB_MAX_LEARNED: u16 = 49;
    pub const STP_MODE: u16 = 50;
}

/// `IFLA_INFO_SLAVE_DATA` and `IFLA_PROTINFO` of a port of a bridge.
pub mod ifla_brport {
    pub const STATE: u16 = 1;
    pub const PRIORITY: u16 = 2;
    pub const COST: u16 = 3;
    pub const MODE: u16 = 4;
    pub const GUARD: u16 = 5;
    pub const PROTECT: u16 = 6;
    pub const FAST_LEAVE: u16 = 7;
    pub const LEARNING: u16 = 8;
    pub const UNICAST_FLOOD: u16 = 9;
    pub const PROXYARP: u16 = 10;
    pub const PROXYARP_WIFI: u16 = 12;
    pub const ROOT_ID: u16 = 13;
    pub const BRIDGE_ID: u16 = 14;
    pub const DESIGNATED_PORT: u16 = 15;
    pub const DESIGNATED_COST: u16 = 16;
    pub const ID: u16 = 17;
    pub const NO: u16 = 18;
    pub const TOPOLOGY_CHANGE_ACK: u16 = 19;
    pub const CONFIG_PENDING: u16 = 20;
    pub const MESSAGE_AGE_TIMER: u16 = 21;
    pub const FORWARD_DELAY_TIMER: u16 = 22;
    pub const HOLD_TIMER: u16 = 23;
    pub const FLUSH: u16 = 24;
    pub const MULTICAST_ROUTER: u16 = 25;
    pub const MCAST_FLOOD: u16 = 27;
    pub const MCAST_TO_UCAST: u16 = 28;
    pub const VLAN_TUNNEL: u16 = 29;
    pub const BCAST_FLOOD: u16 = 30;
    pub const GROUP_FWD_MASK: u16 = 31;
    pub const NEIGH_SUPPRESS: u16 = 32;
    pub const ISOLATED: u16 = 33;
    pub const MCAST_EHT_HOSTS_LIMIT: u16 = 37;
    pub const MCAST_EHT_HOSTS_CNT: u16 = 38;
    pub const LOCKED: u16 = 39;
}

/// Attributes in `IFLA_AF_SPEC` of `AF_BRIDGE`.
pub mod ifla_bridge {
    pub const FLAGS: u16 = 0;
    pub const MODE: u16 = 1;
    pub const VLAN_INFO: u16 = 2;

    /// The request is for the bridge's own interface, or for the port.
    pub const FLAGS_MASTER: u16 = 1;
    pub const FLAGS_SELF: u16 = 2;

    /// `struct bridge_vlan_info`'s flags.
    pub const VLAN_MASTER: u16 = 1;
    pub const VLAN_PVID: u16 = 1 << 1;
    pub const VLAN_UNTAGGED: u16 = 1 << 2;
    pub const VLAN_RANGE_BEGIN: u16 = 1 << 3;
    pub const VLAN_RANGE_END: u16 = 1 << 4;
}

/// Attributes of an address.
pub mod ifa {
    pub const ADDRESS: u16 = 1;
    pub const LOCAL: u16 = 2;
    pub const LABEL: u16 = 3;
    pub const BROADCAST: u16 = 4;
    pub const CACHEINFO: u16 = 6;
    pub const MULTICAST: u16 = 7;
    pub const MC_USERS: u16 = 12;
    pub const FLAGS: u16 = 8;
    pub const RT_PRIORITY: u16 = 9;
    pub const PROTO: u16 = 11;
}

/// Attributes of a route.
pub mod rta {
    pub const DST: u16 = 1;
    pub const SRC: u16 = 2;
    pub const IIF: u16 = 3;
    pub const OIF: u16 = 4;
    pub const GATEWAY: u16 = 5;
    pub const PRIORITY: u16 = 6;
    pub const PREFSRC: u16 = 7;
    pub const METRICS: u16 = 8;
    pub const MULTIPATH: u16 = 9;
    pub const CACHEINFO: u16 = 12;
    pub const TABLE: u16 = 15;
    pub const VIA: u16 = 18;
    pub const PREF: u16 = 20;
    pub const ENCAP: u16 = 22;
    pub const EXPIRES: u16 = 23;
    pub const UID: u16 = 25;
    pub const MARK: u16 = 16;
    pub const IP_PROTO: u16 = 27;
    pub const SPORT: u16 = 28;
    pub const DPORT: u16 = 29;
    pub const NH_ID: u16 = 30;
}

/// `FRA_*`, the attributes of rules.
pub mod fra {
    pub const DST: u16 = 1;
    pub const SRC: u16 = 2;
    pub const IIFNAME: u16 = 3;
    pub const GOTO: u16 = 4;
    pub const PRIORITY: u16 = 6;
    pub const FWMARK: u16 = 10;
    pub const FLOW: u16 = 11;
    pub const TUN_ID: u16 = 12;
    pub const SUPPRESS_IFGROUP: u16 = 13;
    pub const SUPPRESS_PREFIXLEN: u16 = 14;
    pub const TABLE: u16 = 15;
    pub const FWMASK: u16 = 16;
    pub const OIFNAME: u16 = 17;
    pub const L3MDEV: u16 = 19;
    pub const UID_RANGE: u16 = 20;
    pub const PROTOCOL: u16 = 21;
    pub const IP_PROTO: u16 = 22;
    pub const SPORT_RANGE: u16 = 23;
    pub const DPORT_RANGE: u16 = 24;
    pub const DSCP: u16 = 25;
    pub const FLOWLABEL: u16 = 26;
    pub const FLOWLABEL_MASK: u16 = 27;
    pub const SPORT_MASK: u16 = 28;
    pub const DPORT_MASK: u16 = 29;
    pub const DSCP_MASK: u16 = 30;
}

/// Groups of a link's counts, `IFLA_STATS_*`.
pub mod stats {
    pub const LINK_64: u16 = 1;
    pub const MAX: u16 = 5;

    /// The bit of a request's filter that asks for a group.
    pub const fn filter(group: u16) -> u32 {
        1 << (group - 1)
    }
}

/// Attributes of a neighbor.
pub mod nda {
    pub const DST: u16 = 1;
    pub const LLADDR: u16 = 2;
    pub const CACHEINFO: u16 = 3;
    pub const PROBES: u16 = 4;
    pub const VLAN: u16 = 5;
    pub const IFINDEX: u16 = 8;
    pub const MASTER: u16 = 9;
}

/// Attributes of the number of a network namespace, `NETNSA_*`.
pub mod netnsa {
    pub const NUMBER: u16 = 1;
    /// A process in it, or a descriptor of it.
    pub const PID: u16 = 2;
    pub const FD: u16 = 3;
    /// The number of the namespace to look in, and what is the number in the
    /// one that asks then.
    pub const TARGET: u16 = 4;
    pub const CURRENT: u16 = 5;
}

/// Attributes of a nexthop, `NHA_*`.
pub mod nha {
    pub const ID: u16 = 1;
    pub const GROUP: u16 = 2;
    pub const GROUP_TYPE: u16 = 3;
    pub const BLACKHOLE: u16 = 4;
    pub const OIF: u16 = 5;
    pub const GATEWAY: u16 = 6;
    pub const ENCAP_TYPE: u16 = 7;
    pub const ENCAP: u16 = 8;
    pub const GROUPS: u16 = 9;
    pub const MASTER: u16 = 10;
    pub const FDB: u16 = 11;
    pub const RES_GROUP: u16 = 12;
    pub const RES_BUCKET: u16 = 13;
    pub const OP_FLAGS: u16 = 14;
    pub const HW_STATS_ENABLE: u16 = 16;

    /// The flags a request may have in `OP_FLAGS`: for the counts of the
    /// kernel and for those of the hardware.
    pub const KNOWN_OP_FLAGS: u32 = 0x3;
    /// In the `OP_FLAGS` of an answer: a group's reserved field is zero.
    pub const RESERVED_ZERO: u32 = 1 << 31;
    /// `NEXTHOP_GRP_TYPE_RES`: a group whose packets keep to their nexthop
    /// when others change, the last type there is.
    pub const RESILIENT: u16 = 1;
    /// In `RES_BUCKET`.
    pub const BUCKET_INDEX: u16 = 1;
    pub const BUCKET_NEXTHOP: u16 = 3;
}

/// Multicast groups, `RTNLGRP_*`.
pub mod group {
    pub const LINK: u32 = 1;
    pub const NEIGHBOR: u32 = 3;
    pub const IPV4_ADDRESS: u32 = 5;
    pub const IPV4_ROUTE: u32 = 7;
    pub const IPV4_RULE: u32 = 8;
    pub const IPV6_ADDRESS: u32 = 9;
    pub const IPV6_ROUTE: u32 = 11;
    pub const IPV6_RULE: u32 = 19;
    pub const NEXTHOP: u32 = 32;
    pub const IPV4_MULTICAST: u32 = 37;
    pub const IPV6_MULTICAST: u32 = 38;
    /// `RTNLGRP_MAX`.
    pub const MAX: u32 = 38;
}

/// Why a request's body or attribute is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// `EINVAL`: the body is shorter than its fixed part.
    Truncated,
    /// `ERANGE`: an attribute is shorter than its value.
    Range,
    /// `EINVAL`: an attribute is not one that belongs there, or its value is
    /// none it can have.
    Invalid,
}

pub type Result<T> = core::result::Result<T, Error>;

/// The length `length` takes with its padding, `NLMSG_ALIGN`.
const fn align(length: usize) -> usize {
    (length + 3) & !3
}

fn word(bytes: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes(bytes[at..at + 4].try_into().expect("4 bytes"))
}

fn half(bytes: &[u8], at: usize) -> u16 {
    u16::from_ne_bytes([bytes[at], bytes[at + 1]])
}

/// `struct nlmsghdr`, without its length.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Header {
    pub kind: u16,
    pub flags: u16,
    pub seq: u32,
    pub port: u32,
}

/// A message as received.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Message<'a> {
    pub header: Header,
    /// The whole message, its header too, as an error quotes it.
    pub whole: &'a [u8],
}

impl<'a> Message<'a> {
    pub fn body(&self) -> &'a [u8] {
        &self.whole[HEADER..]
    }

    /// The fixed part of the body, and the attributes after it.
    pub fn parse<T: Body>(&self) -> Result<(T, &'a [u8])> {
        let body = self.body();
        let fixed = body.get(..T::LEN).ok_or(Error::Truncated)?;
        Ok((T::parse(fixed), body.get(align(T::LEN)..).unwrap_or(&[])))
    }
}

/// The messages in `bytes`, up to the first whose length is short of a
/// header or past the end.
pub fn messages(mut bytes: &[u8]) -> impl Iterator<Item = Message<'_>> {
    core::iter::from_fn(move || {
        if bytes.len() < HEADER {
            return None;
        }
        let length = word(bytes, 0) as usize;
        if length < HEADER || length > bytes.len() {
            return None;
        }
        let whole = &bytes[..length];
        bytes = bytes.get(align(length)..).unwrap_or(&[]);
        Some(Message {
            header: Header {
                kind: half(whole, 4),
                flags: half(whole, 6),
                seq: word(whole, 8),
                port: word(whole, 12),
            },
            whole,
        })
    })
}

/// The attributes in `bytes` with their types, up to the first whose length
/// is short of a header or past the end.
pub fn attributes(mut bytes: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    core::iter::from_fn(move || {
        let (kind, value) = take_attribute(&mut bytes)?;
        Some((kind & TYPE_MASK, value))
    })
}

/// Has `change` do something to the value of each attribute in `bytes`, which
/// it gets with the type.
pub fn change_attributes(bytes: &mut [u8], mut change: impl FnMut(u16, &mut [u8])) {
    let mut at = 0;
    while let Some((kind, value)) = take_attribute(&mut &bytes[at..]) {
        let start = at + ATTRIBUTE;
        let end = start + value.len();
        change(kind & TYPE_MASK, &mut bytes[start..end]);
        at = align(end).min(bytes.len());
    }
}

/// Takes the first attribute from `bytes`, with the flags of its type.
fn take_attribute<'a>(bytes: &mut &'a [u8]) -> Option<(u16, &'a [u8])> {
    let all = *bytes;
    if all.len() < ATTRIBUTE {
        return None;
    }
    let length = usize::from(half(all, 0));
    if length < ATTRIBUTE || length > all.len() {
        return None;
    }
    *bytes = all.get(align(length)..).unwrap_or(&[]);
    Some((half(all, 2), &all[ATTRIBUTE..length]))
}

/// What the value of an attribute has to be like.
#[derive(Clone, Copy, Debug)]
pub enum Rule {
    /// A number of so many bytes.
    Number(usize),
    /// A 32-bit number with no other bits than these.
    Flags(u32),
    /// So many bytes.
    Exactly(usize),
    /// So many bytes or more.
    AtLeast(usize),
    /// A string of at most so many bytes with a zero after it.
    String(usize),
    /// Attributes.
    Nested,
    /// Attributes, each of which holds others that are as these rules say.
    List(&'static [Rule]),
}

impl Rule {
    fn check(self, value: &[u8], nested: bool) -> Result<()> {
        let numbers = match self {
            Rule::Number(size) => size,
            Rule::Flags(_) => size_of::<u32>(),
            _ => value.len(),
        };
        if value.len() != numbers || nested != matches!(self, Rule::Nested | Rule::List(_)) {
            return Err(Error::Invalid);
        }
        let fits = match self {
            Rule::Number(_) => true,
            Rule::Flags(known) if word(value, 0) & !known != 0 => return Err(Error::Invalid),
            Rule::Flags(_) => true,
            Rule::Exactly(size) => value.len() == size,
            Rule::AtLeast(size) => value.len() >= size,
            Rule::String(most) => {
                let start = &value[..value.len().min(most + 1)];
                if !start.contains(&0) {
                    return Err(Error::Invalid);
                }
                value.strip_suffix(&[0]).unwrap_or(value).len() <= most
            }
            Rule::Nested | Rule::List(_) => value.is_empty() || value.len() >= ATTRIBUTE,
        };
        match self {
            _ if !fits => Err(Error::Range),
            Rule::List(rules) => attributes(value).try_for_each(|(_, value)| match value.len() {
                0 => Ok(()),
                1..ATTRIBUTE => Err(Error::Range),
                _ => Attributes(value).check(rules),
            }),
            _ => Ok(()),
        }
    }
}

/// The attributes of one message, to look up by type.
#[derive(Clone, Copy, Debug)]
pub struct Attributes<'a>(&'a [u8]);

impl<'a> Attributes<'a> {
    pub fn new(bytes: &'a [u8]) -> Attributes<'a> {
        Attributes(bytes)
    }

    pub fn iter(&self) -> impl Iterator<Item = (u16, &'a [u8])> {
        attributes(self.0)
    }

    /// Whether they are as `rules` say, where the first is about type 1, and
    /// nothing else is there: what Linux calls strict validation.
    pub fn check(&self, rules: &[Rule]) -> Result<()> {
        let mut rest = self.0;
        while let Some((kind, value)) = take_attribute(&mut rest) {
            let at = usize::from(kind & TYPE_MASK);
            let rule = at.checked_sub(1).and_then(|at| rules.get(at));
            let rule = rule.ok_or(Error::Invalid)?;
            rule.check(value, kind & NESTED != 0)?;
        }
        match rest {
            [] => Ok(()),
            _ => Err(Error::Invalid),
        }
    }

    /// The attributes in each attribute of a list, all of which have to be
    /// marked as holding some.
    pub fn list(&self) -> impl Iterator<Item = Result<Attributes<'a>>> {
        let mut rest = self.0;
        core::iter::from_fn(move || {
            let (kind, value) = take_attribute(&mut rest)?;
            Some(match kind & NESTED {
                0 => Err(Error::Invalid),
                _ => Ok(Attributes(value)),
            })
        })
    }

    /// The value of attribute `kind`: the last one's when there are several.
    pub fn get(&self, kind: u16) -> Option<&'a [u8]> {
        self.iter()
            .filter(|&(found, _)| found == kind)
            .map(|(_, value)| value)
            .last()
    }

    /// The first `N` bytes of attribute `kind`.
    pub fn array<const N: usize>(&self, kind: u16) -> Result<Option<[u8; N]>> {
        self.get(kind)
            .map(|value| value.first_chunk().copied().ok_or(Error::Range))
            .transpose()
    }

    pub fn u32(&self, kind: u16) -> Result<Option<u32>> {
        Ok(self.array(kind)?.map(u32::from_ne_bytes))
    }

    pub fn u8(&self, kind: u16) -> Result<Option<u8>> {
        Ok(self.array::<1>(kind)?.map(|[byte]| byte))
    }

    pub fn u16(&self, kind: u16) -> Result<Option<u16>> {
        Ok(self.array(kind)?.map(u16::from_ne_bytes))
    }

    /// The address of a `struct rtvia`.
    pub fn via(&self, kind: u16) -> Result<Option<IpAddr>> {
        let Some(bytes) = self.get(kind) else {
            return Ok(None);
        };
        let (family, address) = bytes.split_first_chunk().ok_or(Error::Truncated)?;
        Ok(Some(match (u16::from_ne_bytes(*family), address.len()) {
            (2, 4) => IpAddr::from(<[u8; 4]>::try_from(address).expect("4 bytes")),
            (10, 16) => IpAddr::from(<[u8; 16]>::try_from(address).expect("16 bytes")),
            _ => return Err(Error::Truncated),
        }))
    }

    /// The attributes in an attribute.
    pub fn nested(&self, kind: u16) -> Option<Attributes<'a>> {
        self.get(kind).map(Attributes::new)
    }

    /// Attribute `kind` as an IPv6 address if `v6`, else an IPv4 one.
    pub fn ip(&self, kind: u16, v6: bool) -> Result<Option<IpAddr>> {
        Ok(if v6 {
            self.array::<16>(kind)?.map(|a| Ipv6Addr::from(a).into())
        } else {
            self.array::<4>(kind)?.map(|a| Ipv4Addr::from(a).into())
        })
    }

    /// Attribute `kind` as a string, up to its first zero.
    pub fn string(&self, kind: u16) -> Option<&'a [u8]> {
        let value = self.get(kind)?;
        value.split(|&byte| byte == 0).next()
    }
}

/// The fixed part of a message's body.
pub trait Body: Sized {
    const LEN: usize;

    /// Reads the body at the front of `bytes`, at least `LEN` of them.
    fn parse(bytes: &[u8]) -> Self;
    /// Appends the body to `out`.
    fn emit(&self, out: &mut Room);
}

/// `struct tcmsg`, for disciplines and their classes.
#[derive(Clone, Copy, Default, Debug)]
pub struct TrafficBody {
    pub family: u8,
    pub index: i32,
    pub handle: u32,
    pub parent: u32,
    pub info: u32,
}
impl Body for TrafficBody {
    const LEN: usize = 20;
    fn parse(bytes: &[u8]) -> Self {
        Self {
            family: bytes[0],
            index: word(bytes, 4) as i32,
            handle: word(bytes, 8),
            parent: word(bytes, 12),
            info: word(bytes, 16),
        }
    }
    fn emit(&self, out: &mut Room) {
        out.extend([self.family, 0, 0, 0]);
        for value in [self.index as u32, self.handle, self.parent, self.info] {
            out.extend(value.to_ne_bytes());
        }
    }
}

/// `struct ifinfomsg`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LinkBody {
    pub family: u8,
    pub hardware: u16,
    pub index: i32,
    pub flags: u32,
    pub change: u32,
}

impl Body for LinkBody {
    const LEN: usize = 16;

    fn parse(bytes: &[u8]) -> LinkBody {
        LinkBody {
            family: bytes[0],
            hardware: half(bytes, 2),
            index: word(bytes, 4) as i32,
            flags: word(bytes, 8),
            change: word(bytes, 12),
        }
    }

    fn emit(&self, out: &mut Room) {
        out.extend([self.family, 0]);
        out.extend(self.hardware.to_ne_bytes());
        out.extend(self.index.to_ne_bytes());
        out.extend(self.flags.to_ne_bytes());
        out.extend(self.change.to_ne_bytes());
    }
}

/// `struct ifaddrmsg`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AddressBody {
    pub family: u8,
    pub prefix_len: u8,
    pub flags: u8,
    pub scope: u8,
    pub index: u32,
}

impl Body for AddressBody {
    const LEN: usize = 8;

    fn parse(bytes: &[u8]) -> AddressBody {
        AddressBody {
            family: bytes[0],
            prefix_len: bytes[1],
            flags: bytes[2],
            scope: bytes[3],
            index: word(bytes, 4),
        }
    }

    fn emit(&self, out: &mut Room) {
        out.extend([self.family, self.prefix_len, self.flags, self.scope]);
        out.extend(self.index.to_ne_bytes());
    }
}

/// `struct rtmsg`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RouteBody {
    pub family: u8,
    pub dst_len: u8,
    pub src_len: u8,
    pub tos: u8,
    pub table: u8,
    pub protocol: u8,
    pub scope: u8,
    pub kind: u8,
    pub flags: u32,
}

impl Body for RouteBody {
    const LEN: usize = 12;

    fn parse(bytes: &[u8]) -> RouteBody {
        RouteBody {
            family: bytes[0],
            dst_len: bytes[1],
            src_len: bytes[2],
            tos: bytes[3],
            table: bytes[4],
            protocol: bytes[5],
            scope: bytes[6],
            kind: bytes[7],
            flags: word(bytes, 8),
        }
    }

    fn emit(&self, out: &mut Room) {
        out.extend([self.family, self.dst_len, self.src_len, self.tos]);
        out.extend([self.table, self.protocol, self.scope, self.kind]);
        out.extend(self.flags.to_ne_bytes());
    }
}

/// `struct if_stats_msg`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StatsBody {
    /// What lies between the family and the index, zero in a strict request.
    pub padding: u32,
    pub index: i32,
    /// The groups asked for, by [`stats::filter`].
    pub filter: u32,
}

impl Body for StatsBody {
    const LEN: usize = 12;

    fn parse(bytes: &[u8]) -> StatsBody {
        StatsBody {
            padding: u32::from_ne_bytes([0, bytes[1], bytes[2], bytes[3]]),
            index: word(bytes, 4) as i32,
            filter: word(bytes, 8),
        }
    }

    fn emit(&self, out: &mut Room) {
        out.extend([0; 4]);
        out.extend(self.index.to_ne_bytes());
        out.extend(self.filter.to_ne_bytes());
    }
}

/// `struct fib_rule_hdr`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RuleBody {
    pub family: u8,
    pub dst_len: u8,
    pub src_len: u8,
    pub tos: u8,
    pub table: u8,
    pub action: u8,
    pub flags: u32,
}

impl Body for RuleBody {
    const LEN: usize = 12;

    fn parse(bytes: &[u8]) -> RuleBody {
        RuleBody {
            family: bytes[0],
            dst_len: bytes[1],
            src_len: bytes[2],
            tos: bytes[3],
            table: bytes[4],
            action: bytes[7],
            flags: word(bytes, 8),
        }
    }

    fn emit(&self, out: &mut Room) {
        out.extend([self.family, self.dst_len, self.src_len, self.tos]);
        out.extend([self.table, 0, 0, self.action]);
        out.extend(self.flags.to_ne_bytes());
    }
}

/// `struct rtgenmsg`, with the padding before the attributes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GeneralBody {
    pub family: u8,
}

impl Body for GeneralBody {
    const LEN: usize = 1;

    fn parse(bytes: &[u8]) -> GeneralBody {
        GeneralBody { family: bytes[0] }
    }

    fn emit(&self, out: &mut Room) {
        out.extend([self.family, 0, 0, 0]);
    }
}

/// `struct nhmsg`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NexthopBody {
    pub family: u8,
    pub scope: u8,
    pub protocol: u8,
    pub reserved: u8,
    pub flags: u32,
}

impl Body for NexthopBody {
    const LEN: usize = 8;

    fn parse(bytes: &[u8]) -> NexthopBody {
        NexthopBody {
            family: bytes[0],
            scope: bytes[1],
            protocol: bytes[2],
            reserved: bytes[3],
            flags: word(bytes, 4),
        }
    }

    fn emit(&self, out: &mut Room) {
        out.extend([self.family, self.scope, self.protocol, self.reserved]);
        out.extend(self.flags.to_ne_bytes());
    }
}

/// One of the hops of `RTA_MULTIPATH`, `struct rtnexthop`.
pub struct NextHop<'a> {
    pub flags: u8,
    /// Its weight less one.
    pub hops: u8,
    pub index: i32,
    pub attributes: Attributes<'a>,
}

/// The length of a `struct rtnexthop`.
const NEXT_HOP: usize = 8;

/// The hops of an `RTA_MULTIPATH`: `None` when they are broken or none.
pub fn next_hops(mut bytes: &[u8]) -> Option<Vec<NextHop<'_>>> {
    let mut hops = Vec::new();
    while bytes.len() >= NEXT_HOP {
        let length = usize::from(half(bytes, 0));
        if length < NEXT_HOP || length > bytes.len() {
            return None;
        }
        hops.push(NextHop {
            flags: bytes[2],
            hops: bytes[3],
            index: word(bytes, 4) as i32,
            attributes: Attributes::new(&bytes[NEXT_HOP..length]),
        });
        bytes = &bytes[align(length).min(bytes.len())..];
    }
    (!hops.is_empty() && bytes.is_empty()).then_some(hops)
}

/// `struct ndmsg`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NeighborBody {
    pub family: u8,
    pub index: i32,
    pub state: u16,
    pub flags: u8,
    pub kind: u8,
}

impl Body for NeighborBody {
    const LEN: usize = 12;

    fn parse(bytes: &[u8]) -> NeighborBody {
        NeighborBody {
            family: bytes[0],
            index: word(bytes, 4) as i32,
            state: half(bytes, 8),
            flags: bytes[10],
            kind: bytes[11],
        }
    }

    fn emit(&self, out: &mut Room) {
        out.extend([self.family, 0, 0, 0]);
        out.extend(self.index.to_ne_bytes());
        out.extend(self.state.to_ne_bytes());
        out.extend([self.flags, self.kind]);
    }
}

/// Bytes that get no longer than they may: what does not fit any more is left
/// out, with all that comes after it.
#[derive(Debug)]
pub struct Room {
    bytes: Vec<u8>,
    limit: usize,
    is_over: bool,
}

impl Room {
    fn new(bytes: Vec<u8>, limit: usize) -> Room {
        Room {
            bytes,
            limit,
            is_over: false,
        }
    }

    pub fn extend<const N: usize>(&mut self, bytes: [u8; N]) {
        self.extend_from_slice(&bytes);
    }

    pub fn extend_from_slice(&mut self, bytes: &[u8]) {
        self.is_over |= bytes.len() > self.limit.saturating_sub(self.bytes.len());
        if !self.is_over {
            self.bytes.extend_from_slice(bytes);
        }
    }

    /// Ends what is written with zeroes, up to where the next may start.
    fn pad(&mut self) {
        let length = self.bytes.len();
        self.extend_from_slice(&[0; 3][..align(length) - length]);
    }

    /// Writes over what is at `at`, if that much was written.
    fn put(&mut self, at: usize, bytes: &[u8]) {
        if let Some(place) = self.bytes.get_mut(at..at + bytes.len()) {
            place.copy_from_slice(bytes);
        }
    }
}

/// Messages in a buffer of limited length.
pub struct Writer {
    room: Room,
    limit: usize,
    flags: u16,
}

/// Adds what an error says besides its number: words for a person, and
/// where in the request the attribute to blame starts.
fn explain(room: &mut Room, why: Option<&str>, offset: Option<u32>) {
    const MESSAGE: u16 = 1;
    const OFFSET: u16 = 2;
    if let Some(why) = why {
        AttributeWriter(room).string(MESSAGE, why.as_bytes());
    }
    if let Some(offset) = offset {
        AttributeWriter(room).u32(OFFSET, offset);
    }
}

impl Writer {
    pub fn new(limit: usize) -> Writer {
        Writer {
            room: Room::new(Vec::new(), limit),
            limit,
            flags: 0,
        }
    }

    /// One for as many messages as `room`, which is empty, holds without
    /// growing. Only the first may be longer, for which it grows.
    pub fn within(room: Vec<u8>) -> Writer {
        let limit = room.capacity();
        Writer {
            room: Room::new(room, limit),
            limit,
            flags: 0,
        }
    }

    /// Gives every message from now on `flags` besides its own.
    pub fn mark(&mut self, flags: u16) {
        self.flags |= flags;
    }

    pub fn is_empty(&self) -> bool {
        self.room.bytes.is_empty()
    }

    /// How many bytes still fit.
    pub fn room(&self) -> usize {
        self.limit.saturating_sub(self.room.bytes.len())
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.room.bytes
    }

    /// Adds a message of `body` and the attributes `fill` gives it. False,
    /// and nothing added, when it does not fit after those there are; the
    /// first message fits whatever its length.
    pub fn message(
        &mut self,
        header: Header,
        body: &impl Body,
        fill: impl FnOnce(&mut AttributeWriter),
    ) -> bool {
        self.raw(header, |room| {
            body.emit(room);
            fill(&mut AttributeWriter(room));
        })
    }

    /// Adds an acknowledgment of `request` to port `header.port` with
    /// `error`, zero for success. One of a failure quotes the whole request
    /// unless `capped`. `why` says more to a person who reads it, and
    /// `offset` where in the request the attribute to blame starts.
    pub fn acknowledge(
        &mut self,
        port: u32,
        request: &Message,
        error: i32,
        why: Option<&str>,
        offset: Option<u32>,
        capped: bool,
    ) {
        let quote = error != 0 && !capped;
        let mut flags = if quote { 0 } else { flags::CAPPED };
        if why.is_some() || offset.is_some() {
            flags |= flags::ACK_TLVS;
        }
        let header = Header {
            kind: kind::ERROR,
            flags,
            seq: request.header.seq,
            port,
        };
        self.raw(header, |room| {
            room.extend((-error).to_ne_bytes());
            let length = if quote { request.whole.len() } else { HEADER };
            room.extend_from_slice(&request.whole[..length]);
            room.pad();
            explain(room, why, offset);
        });
    }

    /// Ends a dump: `NLMSG_DONE` with `error`, zero unless the dump was
    /// refused or failed, and what `acknowledge` says of one.
    pub fn done(
        &mut self,
        seq: u32,
        port: u32,
        error: i32,
        why: Option<&str>,
        offset: Option<u32>,
    ) -> bool {
        let mut flags = flags::MULTI;
        if why.is_some() || offset.is_some() {
            flags |= flags::ACK_TLVS;
        }
        let header = Header {
            kind: kind::DONE,
            flags,
            seq,
            port,
        };
        self.raw(header, |room| {
            room.extend((-error).to_ne_bytes());
            explain(room, why, offset);
        })
    }

    fn raw(&mut self, header: Header, fill: impl FnOnce(&mut Room)) -> bool {
        let room = &mut self.room;
        let start = room.bytes.len();
        room.limit = match start {
            0 => usize::MAX,
            _ => self.limit,
        };
        room.extend([0; 4]);
        room.extend(header.kind.to_ne_bytes());
        room.extend((header.flags | self.flags).to_ne_bytes());
        room.extend(header.seq.to_ne_bytes());
        room.extend(header.port.to_ne_bytes());
        fill(room);
        let length = room.bytes.len() - start;
        room.pad();
        if core::mem::take(&mut room.is_over) {
            room.bytes.truncate(start);
            return false;
        }
        room.put(start, &(length as u32).to_ne_bytes());
        true
    }
}

/// The attributes that `fill` writes, without a message around them.
pub fn attributes_of(fill: impl FnOnce(&mut AttributeWriter)) -> Vec<u8> {
    let mut room = Room::new(Vec::new(), usize::MAX);
    fill(&mut AttributeWriter(&mut room));
    room.bytes
}

/// Adds attributes to a message.
pub struct AttributeWriter<'a>(&'a mut Room);

impl AttributeWriter<'_> {
    pub fn bytes(&mut self, kind: u16, value: &[u8]) {
        let length = ATTRIBUTE + value.len();
        debug_assert!(length <= usize::from(u16::MAX), "attribute {kind} is long");
        let length = length as u16;
        self.0.extend(length.to_ne_bytes());
        self.0.extend(kind.to_ne_bytes());
        self.0.extend_from_slice(value);
        self.0.pad();
    }

    /// One with a value of `length` bytes that lies in `pieces`.
    pub fn pieces<'a>(&mut self, kind: u16, length: usize, pieces: impl Iterator<Item = &'a [u8]>) {
        let whole = ATTRIBUTE + length;
        debug_assert!(whole <= usize::from(u16::MAX), "attribute {kind} is long");
        self.0.extend((whole as u16).to_ne_bytes());
        self.0.extend(kind.to_ne_bytes());
        pieces.for_each(|piece| self.0.extend_from_slice(piece));
        self.0.pad();
    }

    pub fn u8(&mut self, kind: u16, value: u8) {
        self.bytes(kind, &[value]);
    }

    pub fn u16(&mut self, kind: u16, value: u16) {
        self.bytes(kind, &value.to_ne_bytes());
    }

    pub fn u32(&mut self, kind: u16, value: u32) {
        self.bytes(kind, &value.to_ne_bytes());
    }

    /// Words in a row, such as a `struct ifa_cacheinfo`.
    pub fn words(&mut self, kind: u16, values: &[u32]) {
        self.within(kind, |out| {
            values
                .iter()
                .for_each(|value| out.extend(value.to_ne_bytes()));
        });
    }

    pub fn ip(&mut self, kind: u16, value: IpAddr) {
        match value {
            IpAddr::V4(v4) => self.bytes(kind, &v4.octets()),
            IpAddr::V6(v6) => self.bytes(kind, &v6.octets()),
        }
    }

    /// A `struct rtvia`: an address with its family before it.
    pub fn via(&mut self, kind: u16, value: IpAddr) {
        let (family, v4, v6);
        let octets: &[u8] = match value {
            IpAddr::V4(addr) => {
                (family, v4) = (2u16, addr.octets());
                &v4
            }
            IpAddr::V6(addr) => {
                (family, v6) = (10u16, addr.octets());
                &v6
            }
        };
        self.bytes(kind, &[&family.to_ne_bytes(), octets].concat());
    }

    /// One more hop of `RTA_MULTIPATH`, with the attributes `fill` gives it.
    pub fn next_hop(
        &mut self,
        flags: u8,
        hops: u8,
        index: u32,
        fill: impl FnOnce(&mut AttributeWriter),
    ) {
        let start = self.0.bytes.len();
        self.0.extend([0, 0, flags, hops]);
        self.0.extend(index.to_ne_bytes());
        fill(&mut AttributeWriter(self.0));
        let length = (self.0.bytes.len() - start) as u16;
        self.0.put(start, &length.to_ne_bytes());
    }

    /// Attributes in an attribute.
    pub fn nested(&mut self, kind: u16, fill: impl FnOnce(&mut AttributeWriter)) {
        self.within(kind, |out| fill(&mut AttributeWriter(out)));
    }

    /// A string with the zero that ends it.
    pub fn string(&mut self, kind: u16, value: &[u8]) {
        self.within(kind, |out| {
            out.extend_from_slice(value);
            out.extend([0]);
        });
    }

    /// An attribute with the value that `fill` writes.
    fn within(&mut self, kind: u16, fill: impl FnOnce(&mut Room)) {
        let start = self.0.bytes.len();
        self.0.extend([0; 2]);
        self.0.extend(kind.to_ne_bytes());
        fill(self.0);
        let length = (self.0.bytes.len() - start) as u16;
        self.0.put(start, &length.to_ne_bytes());
        self.0.pad();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_checks() {
        let rules = &[
            Rule::Number(2),
            Rule::Flags(5),
            Rule::Exactly(8),
            Rule::AtLeast(4),
            Rule::String(3),
            Rule::Nested,
        ];
        let check = |kind, value: &[u8]| {
            let bytes = attributes_of(|out| out.bytes(kind, value));
            Attributes::new(&bytes).check(rules)
        };
        let (invalid, range) = (Err(Error::Invalid), Err(Error::Range));
        assert_eq!(check(1, &[1, 2]), Ok(()));
        assert_eq!(check(1, &[1, 2, 3]), invalid);
        assert_eq!(check(1 | NESTED, &[1, 2]), invalid);
        assert_eq!(check(2, &5u32.to_ne_bytes()), Ok(()));
        assert_eq!(check(2, &2u32.to_ne_bytes()), invalid);
        assert_eq!(check(2, &[1]), invalid);
        assert_eq!(check(3, &[0; 8]), Ok(()));
        assert_eq!(check(3, &[0; 7]), range);
        assert_eq!(check(3, &[0; 9]), range);
        assert_eq!(check(4, &[0; 3]), range);
        assert_eq!(check(4, &[0; 9]), Ok(()));
        assert_eq!(check(5, b"abc\0"), Ok(()));
        assert_eq!(check(5, b"abc"), invalid);
        assert_eq!(check(5, b"abcd\0"), invalid);
        assert_eq!(check(5, b"a\0bcd\0"), range);
        assert_eq!(check(5, b""), invalid);
        assert_eq!(check(6 | NESTED, &[]), Ok(()));
        assert_eq!(check(6 | NESTED, &[0; 3]), range);
        assert_eq!(check(6, &[0; 4]), invalid);
        assert_eq!(check(0, &[]), invalid);
        assert_eq!(check(7, &[]), invalid);
        assert_eq!(Attributes::new(&[0; 2]).check(rules), invalid);
    }

    #[test]
    fn lists_are_checked_one_by_one() {
        const RULES: &[Rule] = &[Rule::List(&[Rule::Number(1), Rule::Exactly(4)])];
        let check = |fill: &dyn Fn(&mut AttributeWriter)| {
            let bytes = attributes_of(|out| out.nested(1 | NESTED, |out| fill(out)));
            Attributes::new(&bytes).check(RULES)
        };
        assert_eq!(check(&|_| ()), Ok(()));
        // Neither the types in a list nor its marks matter here.
        let good = |out: &mut AttributeWriter| {
            out.nested(NESTED, |out| out.u8(1, 7));
            out.nested(9, |out| out.u32(2, 7));
            out.nested(0, |_| ());
        };
        assert_eq!(check(&good), Ok(()));
        let with = |kind, value: &[u8]| {
            check(&|out| {
                good(out);
                out.nested(NESTED, |out| out.bytes(kind, value));
            })
        };
        assert_eq!(with(1, &[7]), Ok(()));
        assert_eq!(with(1, &[7, 7]), Err(Error::Invalid));
        assert_eq!(with(2, &[7, 7]), Err(Error::Range));
        assert_eq!(with(3, &[7]), Err(Error::Invalid));
        let short = check(&|out| out.bytes(NESTED, &[0; 3]));
        assert_eq!(short, Err(Error::Range));
        let bytes = attributes_of(|out| out.nested(1, good));
        assert_eq!(Attributes::new(&bytes).check(RULES), Err(Error::Invalid));
    }

    #[test]
    fn attributes_change_in_place() {
        let fill = |byte: u8| {
            attributes_of(|out| {
                out.u8(1, 7);
                out.nested(2 | NESTED, |out| {
                    out.bytes(3, &[byte; 5]);
                    out.u32(4, 8);
                });
                out.bytes(3, &[9; 5]);
            })
        };
        let mut bytes = fill(6);
        let mut kinds = Vec::new();
        change_attributes(&mut bytes, |kind, value| {
            kinds.push((kind, value.len()));
            if kind == 2 {
                change_attributes(value, |kind, value| {
                    if kind == 3 {
                        value.fill(0);
                    }
                });
            }
        });
        assert_eq!(kinds, [(1, 1), (2, 20), (3, 5)]);
        assert_eq!(bytes, fill(0));
        // One whose length is wrong ends it, and nothing is out of bounds.
        for at in 0..bytes.len() {
            for wrong in [0, 3, 5, 255] {
                let mut bytes = fill(6);
                bytes[at] = wrong;
                change_attributes(&mut bytes, |_, value| {
                    change_attributes(value, |_, value| value.fill(1));
                });
                change_attributes(&mut bytes[at..], |_, _| ());
            }
        }
    }

    #[test]
    fn lists_hold_attributes() {
        let bytes = attributes_of(|out| {
            out.nested(NESTED, |out| out.u8(1, 7));
            out.nested(9 | NESTED, |out| out.u8(1, 8));
            out.nested(0, |out| out.u8(1, 9));
        });
        let list: Vec<_> = Attributes::new(&bytes)
            .list()
            .map(|item| item.and_then(|item| item.u8(1)))
            .collect();
        assert_eq!(list, [Ok(Some(7)), Ok(Some(8)), Err(Error::Invalid)]);
    }
    use alloc::vec;

    const REQUEST: Header = Header {
        kind: kind::NEW_ADDRESS,
        flags: flags::REQUEST | flags::ACK,
        seq: 7,
        port: 42,
    };

    fn address(limit: usize, count: usize) -> (Vec<u8>, usize) {
        let mut writer = Writer::new(limit);
        let body = AddressBody {
            family: 2,
            prefix_len: 24,
            flags: 0x80,
            scope: 253,
            index: 2,
        };
        let written = (0..count)
            .take_while(|_| {
                writer.message(REQUEST, &body, |out| {
                    out.ip(ifa::LOCAL, Ipv4Addr::new(10, 0, 2, 15).into());
                    out.string(ifa::LABEL, b"eth0");
                    out.u8(ifa::PROTO, 3);
                    out.words(ifa::CACHEINFO, &[1, 2]);
                })
            })
            .count();
        (writer.into_bytes(), written)
    }

    #[test]
    fn messages_round_trip() {
        let (bytes, written) = address(usize::MAX, 2);
        assert_eq!(written, 2);
        assert_eq!(bytes.len() % 4, 0);
        let parsed: Vec<Message> = messages(&bytes).collect();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0], parsed[1]);
        assert_eq!(parsed[0].header, REQUEST);
        let (body, rest) = parsed[0].parse::<AddressBody>().unwrap();
        assert_eq!((body.prefix_len, body.scope, body.index), (24, 253, 2));
        let attributes = Attributes::new(rest);
        let local = attributes.ip(ifa::LOCAL, false).unwrap();
        assert_eq!(local, Some(Ipv4Addr::new(10, 0, 2, 15).into()));
        assert_eq!(attributes.string(ifa::LABEL), Some(&b"eth0"[..]));
        assert_eq!(attributes.get(ifa::PROTO), Some(&[3][..]));
        assert_eq!(attributes.get(ifa::ADDRESS), None);
        assert_eq!(attributes.u32(ifa::FLAGS), Ok(None));
        assert_eq!(attributes.u32(ifa::CACHEINFO), Ok(Some(1)));
        assert_eq!(attributes.u32(ifa::PROTO), Err(Error::Range));
        assert_eq!(attributes.ip(ifa::LOCAL, true), Err(Error::Range));
    }

    #[test]
    fn bodies_round_trip() {
        fn check<T: Body + PartialEq + core::fmt::Debug>(body: T) {
            let mut room = Room::new(Vec::new(), T::LEN);
            body.emit(&mut room);
            let bytes = room.bytes;
            assert_eq!(bytes.len(), T::LEN);
            assert_eq!(T::parse(&bytes), body);
        }
        let mut general = Room::new(Vec::new(), 4);
        GeneralBody { family: 10 }.emit(&mut general);
        let general = general.bytes;
        assert_eq!(general, [10, 0, 0, 0], "padded to the attributes");
        assert_eq!(GeneralBody::parse(&general), GeneralBody { family: 10 });
        check(LinkBody {
            family: 1,
            hardware: 772,
            index: -3,
            flags: 0x10043,
            change: 0xffff_ffff,
        });
        check(AddressBody {
            family: 10,
            prefix_len: 64,
            flags: 2,
            scope: 253,
            index: 9,
        });
        check(RouteBody {
            family: 2,
            dst_len: 24,
            src_len: 1,
            tos: 8,
            table: 254,
            protocol: 3,
            scope: 253,
            kind: 1,
            flags: 0x200,
        });
        check(NexthopBody {
            family: 2,
            scope: 253,
            protocol: 3,
            reserved: 1,
            flags: 4,
        });
        check(NeighborBody {
            family: 2,
            index: 2,
            state: 0x40,
            flags: 0x80,
            kind: 1,
        });
    }

    #[test]
    fn a_writer_takes_back_what_passes_its_limit() {
        let (one, _) = address(usize::MAX, 1);
        let (bytes, written) = address(one.len() * 3 + 1, 10);
        assert_eq!(written, 3);
        assert_eq!(bytes.len(), one.len() * 3);
        assert_eq!(messages(&bytes).count(), 3);
        // The first goes in however long, or a dump would never end.
        assert_eq!(address(1, 10).1, 1);
    }

    #[test]
    fn a_writer_stays_within_the_room_that_it_got() {
        let (whole, _) = address(usize::MAX, 10);
        for length in [HEADER, 100, whole.len() / 2, whole.len()] {
            let mut writer = Writer::within(Vec::with_capacity(length));
            let (at, capacity) = (writer.room.bytes.as_ptr(), writer.limit);
            let written = messages(&whole).take_while(|message| {
                let (body, rest) = message.parse::<AddressBody>().unwrap();
                writer.message(message.header, &body, |out| {
                    out.nested(1, |out| {
                        let all = attributes(rest);
                        all.for_each(|(kind, value)| out.bytes(kind, value));
                    });
                })
            });
            if written.count() > 1 {
                assert_eq!(writer.room.bytes.as_ptr(), at);
                assert_eq!(writer.room.bytes.capacity(), capacity);
            }
        }
    }

    #[test]
    fn a_marked_writer_marks_the_end_as_well() {
        let mut writer = Writer::new(usize::MAX);
        writer.message(REQUEST, &AddressBody::default(), |_| ());
        writer.mark(flags::DUMP_INTR);
        writer.done(7, 42, 0, None, None);
        let bytes = writer.into_bytes();
        let marks = messages(&bytes).map(|one| one.header.flags & flags::DUMP_INTR != 0);
        assert_eq!(marks.collect::<Vec<_>>(), [false, true]);
    }

    #[test]
    fn acknowledgments() {
        let (bytes, _) = address(usize::MAX, 1);
        let request = messages(&bytes).next().unwrap();
        let ack = |error, capped| {
            let mut writer = Writer::new(usize::MAX);
            writer.acknowledge(42, &request, error, None, None, capped);
            writer.into_bytes()
        };
        for (error, capped, quoted) in [
            (0, false, HEADER),
            (17, false, bytes.len()),
            (17, true, HEADER),
        ] {
            let bytes_out = ack(error, capped);
            let message = messages(&bytes_out).next().unwrap();
            assert_eq!(message.header.kind, kind::ERROR);
            assert_eq!((message.header.seq, message.header.port), (7, 42));
            assert_eq!(message.header.flags & flags::CAPPED != 0, quoted == HEADER);
            assert_eq!(word(message.body(), 0) as i32, -error);
            assert_eq!(&message.body()[4..], &bytes[..quoted]);
        }
    }

    #[test]
    fn ends_of_dumps() {
        let mut writer = Writer::new(usize::MAX);
        writer.done(7, 42, 0, None, None);
        writer.done(8, 42, 22, Some("no"), Some(20));
        let bytes = writer.into_bytes();
        let ends: Vec<_> = messages(&bytes).collect();
        assert!(ends.iter().all(|end| end.header.kind == kind::DONE));
        assert_eq!((ends[0].header.seq, ends[0].header.port), (7, 42));
        assert_eq!(ends[0].header.flags, flags::MULTI);
        assert_eq!(ends[0].body(), [0; 4]);
        assert_eq!(ends[1].header.flags, flags::MULTI | flags::ACK_TLVS);
        assert_eq!(word(ends[1].body(), 0) as i32, -22);
        assert_eq!(ends[1].body()[4..12], *b"\x07\0\x01\0no\0\0");
        assert_eq!(ends[1].body()[12..], *b"\x08\0\x02\0\x14\0\0\0");
    }

    #[test]
    fn walks_end_at_a_bad_length() {
        let (good, _) = address(usize::MAX, 1);
        // Zero, shorter than a header, and past the end.
        for length in [0u32, 15, good.len() as u32 + 1, u32::MAX] {
            let mut bytes = [good.clone(), good.clone()].concat();
            let second = good.len();
            bytes[second..second + 4].copy_from_slice(&length.to_ne_bytes());
            assert_eq!(messages(&bytes).count(), 1, "{length}");
        }
        assert_eq!(messages(&good[..HEADER - 1]).count(), 0);
        for length in [0u16, 3, 9, u16::MAX] {
            let mut bytes = vec![8, 0, 1, 0, 1, 2, 3, 4, 0, 0, 2, 0, 5, 6, 7, 8];
            bytes[8..10].copy_from_slice(&length.to_ne_bytes());
            let found: Vec<_> = attributes(&bytes).collect();
            assert_eq!(found, [(1, &[1u8, 2, 3, 4][..])], "{length}");
        }
        // The last one's padding may be missing, and an empty one is none.
        let last = [5, 0, 1, 0, 9];
        assert_eq!(attributes(&last).collect::<Vec<_>>(), [(1, &[9u8][..])]);
        let empty = [4, 0, 1, 0];
        assert_eq!(attributes(&empty).collect::<Vec<_>>(), [(1, &[][..])]);
        // The flags of nested and big-endian attributes are no part of the
        // type, and the last of two wins.
        let twice = [5, 0, 1, 0xc0, 1, 0, 0, 0, 5, 0, 1, 0, 2, 0, 0, 0];
        assert_eq!(Attributes::new(&twice).get(1), Some(&[2][..]));
        let short = messages(&good).next().unwrap();
        let short = Message {
            whole: &short.whole[..HEADER + 7],
            ..short
        };
        assert_eq!(short.parse::<AddressBody>().err(), Some(Error::Truncated));
    }
}
