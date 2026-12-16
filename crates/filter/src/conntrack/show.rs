//! The connections as `/proc/net/nf_conntrack` lists them.

use alloc::string::String;
use core::{
    fmt::Write,
    net::{Ipv4Addr, Ipv6Addr},
    sync::atomic::Ordering::Relaxed,
};

use net::{wire::protocol, Instant};

use super::netlink::seconds;
use super::{
    settings::Setting,
    status, tcp,
    tuple::{self, Tuple},
    Conn, Space,
};

impl Space {
    /// A line for each connection.
    pub fn list(&self, now: Instant) -> String {
        let counted = self.settings.is_on(Setting::Accounting);
        let mut out = String::new();
        for conn in self.all().filter(|conn| !conn.is_expired(now)) {
            let _ = line(&mut out, &conn, now, counted);
        }
        out
    }
}

fn line(out: &mut String, conn: &Conn, now: Instant, counted: bool) -> core::fmt::Result {
    let (family, number) = match conn.original.v6 {
        false => ("ipv4", 2),
        true => ("ipv6", 10),
    };
    let proto = conn.original.protocol;
    write!(out, "{family:<8} {number} {:<8} {proto} ", name(proto))?;
    write!(out, "{} ", seconds(conn.left(now)))?;
    if proto == protocol::TCP {
        write!(out, "{} ", state_name(conn.tcp.lock().state))?;
    }
    for reply in [false, true] {
        ends(out, conn.tuple(reply))?;
        if counted {
            let counter = &conn.counters[usize::from(reply)];
            let (packets, bytes) = (&counter.packets, &counter.bytes);
            let (packets, bytes) = (packets.load(Relaxed), bytes.load(Relaxed));
            write!(out, "packets={packets} bytes={bytes} ")?;
        }
        let flag = match reply {
            false if !conn.has(status::SEEN_REPLY) => "[UNREPLIED] ",
            true if conn.has(status::ASSURED) => "[ASSURED] ",
            _ => "",
        };
        out.push_str(flag);
    }
    writeln!(
        out,
        "mark={} zone={} use=2",
        conn.mark.load(Relaxed),
        conn.zone
    )
}

fn ends(out: &mut String, tuple: &Tuple) -> core::fmt::Result {
    if tuple.v6 {
        for (name, address) in [("src", tuple.src), ("dst", tuple.dst)] {
            write!(out, "{name}=")?;
            for (at, part) in Ipv6Addr::from_bits(address).segments().iter().enumerate() {
                let colon = if at == 0 { "" } else { ":" };
                write!(out, "{colon}{part:04x}")?;
            }
            out.push(' ');
        }
    } else {
        let address = |address| Ipv4Addr::from_bits(address as u32);
        write!(
            out,
            "src={} dst={} ",
            address(tuple.src),
            address(tuple.dst)
        )?;
    }
    if tuple.is_icmp() {
        let [kind, code] = tuple.dport.to_be_bytes();
        write!(out, "type={kind} code={code} id={} ", tuple.sport)?;
    } else if tuple.has_ports() {
        write!(out, "sport={} dport={} ", tuple.sport, tuple.dport)?;
    }
    Ok(())
}

fn name(proto: u8) -> &'static str {
    match proto {
        protocol::TCP => "tcp",
        protocol::UDP => "udp",
        protocol::ICMP => "icmp",
        protocol::ICMPV6 => "icmpv6",
        tuple::SCTP => "sctp",
        tuple::DCCP => "dccp",
        tuple::UDP_LITE => "udplite",
        tuple::GRE => "gre",
        _ => "unknown",
    }
}

fn state_name(state: tcp::State) -> &'static str {
    use tcp::State::*;
    match state {
        None => "NONE",
        SynSent => "SYN_SENT",
        SynReceived => "SYN_RECV",
        Established => "ESTABLISHED",
        FinWait => "FIN_WAIT",
        CloseWait => "CLOSE_WAIT",
        LastAck => "LAST_ACK",
        TimeWait => "TIME_WAIT",
        Close => "CLOSE",
        SynSentBoth => "SYN_SENT2",
    }
}
