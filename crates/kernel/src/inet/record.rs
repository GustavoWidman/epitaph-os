//! The network and the options of its sockets in the record of the programs
//! that the next kernel goes on with.
//!
//! The patterns here name every field and have no `..`: whoever adds an option
//! has to see to it here.

use alloc::vec::Vec;
use core::{
    ffi::CStr,
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    time::Duration,
};

use abi::Errno;
use handover::{
    parts::{
        Address, Attribute, DatagramArrival, HoldMarks, Holder, Host, MulticastOptions, Nameless,
        Network, PortRights, SocketAttributes, SocketOptions, Switches, Tells as Told,
    },
    Bytes, Record, Why,
};
use net::{bytes::Transmit, source::Preferences};
use vfs::{OwnedInode, SetAttr, SocketXattrs};

use super::{
    multicast,
    ports::{Hold, Rights},
    secret, sent_key, Arrival, BufferSize, Common, Discover, Family, Owner, Tells,
};
use crate::{
    fs::nameless::kept_socket_inode,
    kexec::memory::{list_of, push},
    stamp::Stamps,
    time::{nanos, Instant},
};

/// What the network leaves, which is at rest since `quiet_since`.
pub fn recorded(quiet_since: Instant) -> Network {
    Network {
        key: sent_key().0,
        key_of_tables: secret().0,
        quiet_since: quiet_since.as_nanos(),
    }
}

pub fn host(address: IpAddr) -> Host {
    match address {
        IpAddr::V4(v4) => Host::V4(v4.octets()),
        IpAddr::V6(v6) => Host::V6(v6.octets()),
    }
}

pub fn host_again(left: &Host) -> IpAddr {
    match *left {
        Host::V4(host) => IpAddr::V4(host.into()),
        Host::V6(host) => IpAddr::V6(host.into()),
    }
}

pub fn address(address: SocketAddr) -> Address {
    let (flow, scope) = match address {
        SocketAddr::V4(_) => (0, 0),
        SocketAddr::V6(v6) => (v6.flowinfo(), v6.scope_id()),
    };
    Address {
        host: host(address.ip()),
        port: address.port(),
        flow,
        scope,
    }
}

pub fn address_again(left: &Address) -> SocketAddr {
    let Address {
        host,
        port,
        flow,
        scope,
    } = left;
    match *host {
        Host::V4(host) => SocketAddrV4::new(host.into(), *port).into(),
        Host::V6(host) => SocketAddrV6::new(host.into(), *port, *flow, *scope).into(),
    }
}

/// What programs see of the file of a socket.
pub fn file(inode: &OwnedInode) -> Nameless {
    let meta = inode.metadata();
    Nameless {
        inode: inode.ino,
        user: meta.uid,
        group: meta.gid,
        mode: inode.perm(),
    }
}

/// The attributes that programs gave the socket of `inode`.
pub fn attributes(inode: &OwnedInode) -> Result<Vec<Attribute>, Errno> {
    let Some(own) = inode.socket_xattrs() else {
        return Ok(Vec::new());
    };
    let own = own.all()?;
    let mut all = list_of(own.len())?;
    all.extend(own.into_iter().map(|(name, value)| Attribute {
        name: Bytes(name),
        value: Bytes(value),
    }));
    Ok(all)
}

/// Adds them to `record` as those of `holder`, if there are any.
pub fn record_attributes(
    inode: &OwnedInode,
    holder: &Holder,
    record: &mut Record,
) -> Result<(), Errno> {
    let attributes = attributes(inode)?;
    if attributes.is_empty() {
        return Ok(());
    }
    let own = SocketAttributes {
        socket: holder.clone(),
        attributes,
    };
    push(&mut record.socket_attributes, own)
}

/// Whether a socket can have these `attributes`.
pub fn check_attributes(attributes: &[Attribute]) -> Result<(), Why> {
    let all = attributes.iter();
    let all = all.map(|own| (&own.name.0[..], &own.value.0[..]));
    SocketXattrs::check(all).map_err(|_| Why::Value(NO_ATTRIBUTES))
}

const NO_ATTRIBUTES: &str = "attributes that no socket has";

/// The inode of a socket of `protocol` whose file was `left`, with its
/// `attributes`.
pub fn inode_again(
    left: &Nameless,
    protocol: &'static CStr,
    attributes: &[Attribute],
) -> Result<OwnedInode, Why> {
    let Nameless {
        inode,
        user,
        group,
        mode,
    } = *left;
    let inode = kept_socket_inode(inode, protocol);
    let owner = SetAttr {
        uid: Some(user),
        gid: Some(group),
        perm: Some(mode),
        ..SetAttr::default()
    };
    let set = inode.setattr(&owner);
    set.map_err(|_| Why::Value("an owner that no socket has"))?;
    for Attribute { name, value } in attributes {
        let own = inode.socket_xattrs();
        let set = own.map(|own| own.set(&name.0, &value.0, 0));
        set.and_then(Result::ok).ok_or(Why::Value(NO_ATTRIBUTES))?;
    }
    Ok(inode)
}

/// What the socket with `hold` has of its port.
pub fn rights_of(hold: &Hold) -> PortRights {
    let Hold {
        // The socket has these.
        addr: _,
        v6,
        listening: _,
        device,
        uid,
        v6only,
        reuseaddr,
        reuseport,
    } = *hold;
    let rights = Rights {
        family: match v6 {
            true => Family::V6,
            false => Family::V4,
        },
        v6only,
        reuseaddr,
        reuseport,
        device,
    };
    // Only a closed connection is nobody's.
    port_rights(rights, uid.unwrap_or(0))
}

pub fn port_rights(rights: Rights, user: u32) -> PortRights {
    let Rights {
        // That of the socket.
        family: _,
        v6only,
        reuseaddr,
        reuseport,
        device,
    } = rights;
    let mut marks = HoldMarks::default();
    for (is_on, mark) in [
        (v6only, HoldMarks::V6_ONLY),
        (reuseaddr, HoldMarks::REUSE_ADDRESS),
        (reuseport, HoldMarks::REUSE_PORT),
    ] {
        if is_on {
            marks = marks.with(mark);
        }
    }
    PortRights {
        user,
        device,
        marks,
    }
}

/// What a socket of `family` has of its port, and the user whose it is.
pub fn rights_again(left: &PortRights, family: Family) -> (Rights, u32) {
    let PortRights {
        user,
        device,
        marks,
    } = *left;
    let rights = Rights {
        family,
        v6only: marks.contains(HoldMarks::V6_ONLY),
        reuseaddr: marks.contains(HoldMarks::REUSE_ADDRESS),
        reuseport: marks.contains(HoldMarks::REUSE_PORT),
        device,
    };
    (rights, user)
}

/// The switches and where each of them is.
fn switches(options: &mut Common) -> [(Switches, &mut bool); 14] {
    let [errors, errors6] = &mut options.receive_errors;
    [
        (Switches::REUSE_ADDRESS, &mut options.reuseaddr),
        (Switches::REUSE_PORT, &mut options.reuseport),
        (Switches::V6_ONLY, &mut options.v6only),
        (Switches::KEEP_ALIVE, &mut options.keepalive),
        (Switches::BROADCAST, &mut options.broadcast),
        (Switches::NO_CHECK, &mut options.no_check),
        (Switches::DONT_ROUTE, &mut options.dont_route),
        (Switches::URGENT_INLINE, &mut options.oob_inline),
        (Switches::NO_PORT, &mut options.no_port),
        (Switches::FREE_BIND, &mut options.freebind),
        (Switches::TRANSPARENT, &mut options.transparent),
        (Switches::WHOLE6, &mut options.whole6),
        (Switches::ERRORS, errors),
        (Switches::ERRORS6, errors6),
    ]
}

/// The bits of both sets are the same.
const _: () = {
    let pairs = [
        (Tells::INFO, Told::INFO),
        (Tells::TTL, Told::TTL),
        (Tells::TOS, Told::TOS),
        (Tells::INFO6, Told::INFO6),
        (Tells::HOP_LIMIT, Told::HOP_LIMIT),
        (Tells::CLASS, Told::CLASS),
        (Tells::DESTINATION, Told::DESTINATION),
        (Tells::DESTINATION6, Told::DESTINATION6),
        (Tells::MARK, Told::MARK),
        (Tells::PRIORITY, Told::PRIORITY),
        (Tells::DROPS, Told::DROPS),
        (Tells::SELECT_ERROR, Told::SELECT_ERROR),
        (Tells::TCP_INQ, Told::TCP_INQ),
        (Tells::PATH_MTU, Told::PATH_MTU),
        (Tells::FRAGMENT, Told::FRAGMENT),
        (Tells::FRAGMENT6, Told::FRAGMENT6),
        (Tells::OPTIONS, Told::OPTIONS),
        (Tells::RETURN_OPTIONS, Told::RETURN_OPTIONS),
        (Tells::OLD_INFO6, Told::OLD_INFO6),
        (Tells::OLD_HOP_LIMIT, Told::OLD_HOP_LIMIT),
    ];
    let mut at = 0;
    while at < pairs.len() {
        assert!(pairs[at].0 .0 == pairs[at].1 .0);
        at += 1;
    }
};

impl Common {
    pub fn recorded(mut self) -> SocketOptions {
        let mut on = Switches::default();
        for (switch, is_on) in switches(&mut self) {
            if *is_on {
                on = on.with(switch);
            }
        }
        let Self {
            transmit:
                Transmit {
                    rate,
                    // That of one datagram.
                    departure: _,
                    priority,
                    cpu,
                },
            txtime,
            preferences,
            send_buffer,
            receive_buffer,
            receive_timeout,
            send_timeout,
            tos,
            ttl,
            unicast_hops,
            multicast,
            multicast6,
            multicast_address,
            peek_offset,
            low_water,
            port_range,
            unicast_if,
            unicast_if6,
            sticky_if6,
            linger,
            owner: Owner { uid, gid },
            device,
            mark,
            tells: Tells(tells),
            stamps,
            discover,
            discover6,
            fragments6,
            // Those are the switches.
            reuseaddr: _,
            reuseport: _,
            v6only: _,
            oob_inline: _,
            no_port: _,
            dont_route: _,
            keepalive: _,
            broadcast: _,
            no_check: _,
            freebind: _,
            transparent: _,
            whole6: _,
            receive_errors: _,
        } = self;
        SocketOptions {
            user: uid,
            group: gid,
            switches: on,
            priority,
            rate,
            cpu,
            departures: txtime,
            mark,
            device,
            buffers: [send_buffer, receive_buffer].map(|size| size.unwrap_or(0) as u32),
            timeouts: [send_timeout, receive_timeout].map(|time| time.map(nanos)),
            low_water,
            peek_offset,
            linger,
            port_range,
            type_of_service: tos,
            hops: ttl,
            hops6: unicast_hops,
            interfaces: [unicast_if, unicast_if6, sticky_if6],
            discover: [discover as u32, discover6 as u32],
            fragments6,
            preferences: preferences.bits() as u32,
            multicast: multicast.recorded(),
            multicast6: multicast6.recorded(),
            multicast_address: multicast_address.octets(),
            tells: Told(tells),
            stamps: stamps.into(),
        }
    }

    pub fn arrived(left: &SocketOptions) -> Result<Self, Why> {
        let SocketOptions {
            user,
            group,
            switches: on,
            priority,
            rate,
            cpu,
            departures,
            mark,
            device,
            buffers: [send_buffer, receive_buffer],
            timeouts,
            low_water,
            peek_offset,
            linger,
            port_range,
            type_of_service,
            hops,
            hops6,
            interfaces: [unicast_if, unicast_if6, sticky_if6],
            discover: [of_v4, of_v6],
            fragments6,
            preferences,
            multicast,
            multicast6,
            multicast_address,
            tells,
            stamps,
        } = left;
        let [send_timeout, receive_timeout] = timeouts.map(|time| time.map(Duration::from_nanos));
        let discover = |raw: u32| {
            let choice = i32::try_from(raw).ok().and_then(Discover::from_raw);
            choice.ok_or(Why::Value("no such way to mind the MTU"))
        };
        let preferences = Preferences::default().with(*preferences as i32);
        let mut options = Self {
            transmit: Transmit {
                rate: *rate,
                departure: 0,
                priority: *priority,
                cpu: *cpu,
            },
            txtime: *departures,
            preferences: preferences.ok_or(Why::Value("no such preferences"))?,
            send_buffer: BufferSize::of(*send_buffer as usize),
            receive_buffer: BufferSize::of(*receive_buffer as usize),
            receive_timeout,
            send_timeout,
            tos: *type_of_service,
            ttl: *hops,
            unicast_hops: *hops6,
            multicast: multicast::Options::arrived(multicast),
            multicast6: multicast::Options::arrived(multicast6),
            multicast_address: Ipv4Addr::from(*multicast_address),
            peek_offset: *peek_offset,
            low_water: *low_water,
            port_range: *port_range,
            unicast_if: *unicast_if,
            unicast_if6: *unicast_if6,
            sticky_if6: *sticky_if6,
            linger: *linger,
            owner: Owner {
                uid: *user,
                gid: *group,
            },
            device: *device,
            mark: *mark,
            tells: Tells(tells.0),
            stamps: Stamps::try_from(stamps)?,
            discover: discover(*of_v4)?,
            discover6: discover(*of_v6)?,
            fragments6: *fragments6,
            ..Self::default()
        };
        for (switch, is_on) in switches(&mut options) {
            *is_on = on.contains(switch);
        }
        Ok(options)
    }
}

impl Arrival {
    pub fn recorded(&self) -> DatagramArrival {
        let Self {
            to,
            port,
            priority,
            mark,
            drops,
            index,
            ttl,
            tos,
            segment,
            fragment,
            at,
        } = *self;
        DatagramArrival {
            to: host(to),
            port,
            priority,
            mark,
            drops,
            interface: index,
            hops: ttl,
            type_of_service: tos,
            segment,
            fragment,
            at: at.map(nanos),
        }
    }

    pub fn arrived(left: &DatagramArrival) -> Self {
        let DatagramArrival {
            to,
            port,
            priority,
            mark,
            drops,
            interface,
            hops,
            type_of_service,
            segment,
            fragment,
            at,
        } = left;
        Self {
            to: host_again(to),
            port: *port,
            priority: *priority,
            mark: *mark,
            drops: *drops,
            index: *interface,
            ttl: *hops,
            tos: *type_of_service,
            segment: *segment,
            fragment: *fragment,
            at: at.map(Duration::from_nanos),
        }
    }
}

impl multicast::Options {
    fn recorded(self) -> MulticastOptions {
        let Self {
            index,
            hops,
            looping,
            all,
        } = self;
        MulticastOptions {
            interface: index,
            hops,
            is_looped: looping,
            takes_all: all,
        }
    }

    fn arrived(left: &MulticastOptions) -> Self {
        let MulticastOptions {
            interface,
            hops,
            is_looped,
            takes_all,
        } = *left;
        Self {
            index: interface,
            hops,
            looping: is_looped,
            all: takes_all,
        }
    }
}
