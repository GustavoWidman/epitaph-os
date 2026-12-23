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
    status,
    tuple::{self, Tuple},
    Conn, Space,
};

impl Space {
    /// `/proc/net/stat/nf_conntrack`. The namespace count repeats for each CPU.
    /// No expectations, lockless retries or hash chain limits are in use.
    pub fn counters(&self) -> String {
        let mut out = String::from("entries clashres found new invalid ignore delete chainlength insert insert_failed drop early_drop icmp_error expect_new expect_create expect_delete search_restart\n");
        let entries = self.count() as u32;
        for cpu in self.statistics.iter() {
            let _ = write!(out, "{entries:08x}");
            for field in [
                Some(&cpu.clash),
                Some(&cpu.found),
                None,
                Some(&cpu.invalid),
                None,
                None,
                None,
                Some(&cpu.insert),
                Some(&cpu.insert_failed),
                Some(&cpu.dropped),
                Some(&cpu.early_drop),
                Some(&cpu.errors),
                None,
                None,
                None,
                None,
            ] {
                let _ = write!(out, " {:08x}", field.map_or(0, |value| value.load(Relaxed)));
            }
            out.push('\n');
        }
        out
    }

    /// A line for each connection.
    pub fn list(&self, now: Instant, out: &mut impl Write) {
        let counted = self.settings.is_on(Setting::Accounting);
        for conn in self.all().filter(|conn| !conn.is_expired(now)) {
            if line(out, &conn, now, counted).is_err() {
                return;
            }
        }
    }
}

fn line(out: &mut impl Write, conn: &Conn, now: Instant, counted: bool) -> core::fmt::Result {
    let (family, number) = match conn.original.v6 {
        false => ("ipv4", 2),
        true => ("ipv6", 10),
    };
    let proto = conn.original.protocol;
    write!(out, "{family:<8} {number} {:<8} {proto} ", name(proto))?;
    write!(out, "{} ", seconds(conn.left(now)))?;
    if proto == protocol::TCP {
        write!(out, "{} ", conn.tcp.lock().state.name())?;
    }
    for reply in [false, true] {
        ends(out, conn.tuple(reply))?;
        if conn.zone.only == Some(reply) {
            let name = if reply { "zone-reply" } else { "zone-orig" };
            write!(out, "{name}={} ", conn.zone.id)?;
        }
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
        out.write_str(flag)?;
    }
    write!(out, "mark={} ", conn.mark.load(Relaxed))?;
    if conn.zone.only.is_none() {
        write!(out, "zone={} ", conn.zone.id)?;
    }
    writeln!(out, "use=2")
}

fn ends(out: &mut impl Write, tuple: &Tuple) -> core::fmt::Result {
    if tuple.v6 {
        for (name, address) in [("src", tuple.src), ("dst", tuple.dst)] {
            write!(out, "{name}=")?;
            for (at, part) in Ipv6Addr::from_bits(address).segments().iter().enumerate() {
                let colon = if at == 0 { "" } else { ":" };
                write!(out, "{colon}{part:04x}")?;
            }
            out.write_char(' ')?;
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
