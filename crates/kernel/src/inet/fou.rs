//! UDP ports whose datagrams have a packet of another protocol each behind
//! their header, `ip fou`: what comes to one goes on as if it had come in the
//! packet of IP itself. The other way it is the business of a tunnel, see
//! [`tunnel`](crate::netdev::tunnel).

use alloc::{sync::Arc, vec::Vec};
use core::net::{IpAddr, SocketAddr};

use abi::Errno;
use net::{
    icmp::Error,
    ip::{self, Datagram, Route},
    wire::udp::{self, Header},
    Packet, Payload,
};

use super::{
    icmp, outer,
    stats::Stat,
    udp::{
        tunnel::{Bound, Socket, Tunnel},
        Message,
    },
    Family, Meta, Queue,
};
use crate::{namespace::Net, sync::Mutex};

/// A port and what is behind the headers of what comes to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Setting {
    pub family: Family,
    pub bound: Bound,
    pub protocol: u8,
    /// `FOU_ATTR_REMCSUM_NOPARTIAL`, which is only told: it is about a header
    /// that these datagrams do not have.
    pub no_partial: bool,
}

/// The ports of a network namespace.
#[derive(Default)]
pub struct Ports(Mutex<Vec<(Setting, Socket)>>);

impl Ports {
    pub fn is_empty(&self) -> bool {
        self.0.lock().is_empty()
    }

    /// Opens the port of `setting` in `net`, whose ports these are:
    /// `EADDRINUSE` if a socket has it.
    pub fn add(&self, net: &Net, setting: Setting) -> Result<(), Errno> {
        let Setting {
            family,
            mut bound,
            protocol,
            ..
        } = setting;
        let mut ports = self.0.lock();
        let receiver = Arc::new(Receiver {
            net: net.clone(),
            protocol,
        });
        let socket = Socket::bind(net, family, bound, receiver)?;
        bound.local.set_ip(socket.local());
        if ports.iter().any(|(held, _)| is_same(held, family, &bound)) {
            return Err(Errno::EALREADY);
        }
        ports.push((Setting { bound, ..setting }, socket));
        Ok(())
    }

    /// Closes the port of `family` with the ends `bound`: `EINVAL` if there is
    /// none.
    pub fn remove(&self, family: Family, bound: &Bound) -> Result<(), Errno> {
        let mut ports = self.0.lock();
        let mut held = ports.iter();
        let at = held.position(|(held, _)| is_same(held, family, bound));
        ports.remove(at.ok_or(Errno::EINVAL)?);
        Ok(())
    }

    pub fn get(&self, family: Family, bound: &Bound) -> Option<Setting> {
        let ports = self.0.lock();
        let mut held = ports.iter().map(|(held, _)| *held);
        held.find(|held| is_same(held, family, bound))
    }

    pub fn all(&self) -> Vec<Setting> {
        self.0.lock().iter().map(|(held, _)| *held).collect()
    }

    /// Closes all of them.
    pub fn end(&self) {
        self.0.lock().clear();
    }
}

fn is_same(held: &Setting, family: Family, bound: &Bound) -> bool {
    (held.family, &held.bound) == (family, bound)
}

struct Receiver {
    net: Net,
    protocol: u8,
}

impl Tunnel for Receiver {
    fn receive(&self, message: Message) {
        let each = message.arrival.segment.map_or(usize::MAX, usize::from);
        let mut left = message.data.clone();
        while !left.is_empty() {
            let mut one = left.clone();
            one.truncate(each);
            left.advance(one.len());
            let packet = self.packet(&message, self.protocol, &[], one.clone());
            self.take(&message, packet, one);
        }
    }

    fn receive_whole(&self, message: &Message, datagram: &Datagram) -> bool {
        let at = datagram.upper + udp::HEADER;
        let data = message.data.clone();
        let header = self.packet(message, self.protocol, &[], data.clone());
        let mut packet = datagram.packet.take_out(at..datagram.end);
        packet.enclose(header.head());
        self.take(message, packet, data);
        true
    }

    fn takes_unsummed(&self) -> bool {
        true
    }
}

impl Receiver {
    /// Hands `packet`, made of the `data` that one datagram of `message` had,
    /// to the tunnel that it belongs to. Its sender hears if there is none.
    fn take(&self, message: &Message, packet: Packet, data: Payload) {
        let arrival = &message.arrival;
        let Ok(datagram) = ip::parse(packet) else {
            return;
        };
        let meta = Meta {
            mark: arrival.mark,
            priority: arrival.priority,
            ..Meta::default()
        };
        let mut out = Queue::new(&self.net);
        if !outer::input(&datagram, arrival.index, &meta, &out) {
            let stats = &self.net.inet.stats;
            stats.count(arrival.to.is_ipv6(), Stat::InUnknownProtocols);
            let mut header = [0; udp::HEADER];
            Header {
                src_port: message.from.port(),
                dst_port: arrival.port,
                length: udp::HEADER + data.len(),
                checksum: 0,
            }
            .emit(&mut header);
            if let Ok(came) = ip::parse(self.packet(message, ip::UDP, &header, data)) {
                icmp::error(&came, Error::Port, arrival.index, &mut out);
            }
        }
        out.flush();
    }

    /// A packet like the one that brought `message`, but of `protocol` and
    /// with `upper` and `data` in it.
    fn packet(&self, message: &Message, protocol: u8, upper: &[u8], data: Payload) -> Packet {
        let route = Route {
            src: message.from.ip(),
            dst: message.arrival.to,
            ttl: message.arrival.ttl,
            tos: message.arrival.tos,
            dont_fragment: false,
            offload: true,
        };
        ip::build(&route, protocol, upper, 6, data)
    }
}

/// `address` and `port`, or any address of `family`.
pub fn end(family: Family, address: Option<IpAddr>, port: u16) -> SocketAddr {
    SocketAddr::new(address.unwrap_or(family.any()), port)
}
