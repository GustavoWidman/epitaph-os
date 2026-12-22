//! What a rule that logs writes of a packet, word for word as Linux does.

use alloc::string::String;
use core::{
    fmt::{self, Write},
    net::IpAddr,
};

use net::wire::{icmp, protocol, tcp};

use crate::context::{find_extension, Context, Origin};

/// `NF_LOG_*`
pub mod flag {
    pub const TCP_SEQUENCE: u32 = 1;
    pub const TCP_OPTIONS: u32 = 2;
    pub const IP_OPTIONS: u32 = 4;
    pub const USER: u32 = 8;
    pub const MAC: u32 = 0x20;
    pub const ALL: u32 = 0x2f;
}

/// Writes a packet that starts at `at` of what is in `context`.
struct Header<'a> {
    bytes: &'a [u8],
    /// The length of the whole packet, of which `bytes` is the front.
    length: usize,
    /// The packet is quoted by another one.
    quoted: bool,
    flags: u32,
}

fn be16(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn be32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn hex(out: &mut String, bytes: &[u8]) -> fmt::Result {
    bytes.iter().try_for_each(|byte| write!(out, "{byte:02X}"))
}

fn name(out: &mut String, name: Option<[u8; 16]>) {
    let name = name.unwrap_or_default();
    for &byte in name.iter().take_while(|&&byte| byte != 0) {
        out.push(byte.into());
    }
}

/// The line about the packet of `context`.
pub fn line(context: &Context, prefix: &[u8], flags: u32) -> String {
    let mut out = String::new();
    out.extend(prefix.iter().map(|&byte| char::from(byte)));
    out.push_str("IN=");
    name(&mut out, context.iif.map(|device| device.name()));
    out.push_str(" OUT=");
    name(&mut out, context.oif.map(|device| device.name()));
    for (input, field) in [(true, " PHYSIN="), (false, " PHYSOUT=")] {
        if let Some(port) = context.physical(input) {
            out.push_str(field);
            name(&mut out, Some(port));
        }
    }
    out.push(' ');
    let _ = packet(&mut out, context, flags);
    out
}

fn packet(out: &mut String, context: &Context, flags: u32) -> fmt::Result {
    if let Some(ethernet) = context
        .ethernet
        .as_deref()
        .filter(|_| context.iif.is_some())
    {
        if flags & flag::MAC != 0 && ethernet.len() >= 14 {
            let mac = |out: &mut String, bytes: &[u8]| {
                for (index, byte) in bytes.iter().enumerate() {
                    let colon = if index == 0 { "" } else { ":" };
                    write!(out, "{colon}{byte:02x}")?;
                }
                Ok(())
            };
            out.push_str("MACSRC=");
            mac(out, &ethernet[6..12])?;
            out.push_str(" MACDST=");
            mac(out, &ethernet[..6])?;
            let proto = be16(ethernet, 12).unwrap_or(0);
            write!(out, " MACPROTO={proto:04x} ")?;
        } else {
            out.push_str("MAC=");
            for (index, byte) in ethernet.iter().enumerate() {
                let colon = if index == 0 { "" } else { ":" };
                write!(out, "{colon}{byte:02x}")?;
            }
            out.push(' ');
        }
    } else if context.iif.is_some() {
        out.push_str("MAC= ");
    }
    let header = Header {
        bytes: context.datagram.packet.front(),
        length: context.datagram.packet.len(),
        quoted: false,
        flags,
    };
    match () {
        () if context.is_v4() => header.v4(out)?,
        () if context.is_v6() => header.v6(out)?,
        () => {}
    }
    if flags & flag::USER != 0 {
        // While a connection is in its handshake, Linux looks at that alone,
        // and not at the listener.
        let in_handshake = context.host.sender().is_some_and(|s| s.whole.is_none());
        if let (Origin::Program { user, group }, false) = (context.origin, in_handshake) {
            write!(out, "UID={user} GID={group} ")?;
        }
    }
    if context.meta.mark != 0 && context.is_ip() {
        write!(out, "MARK=0x{:x} ", context.meta.mark)?;
    }
    Ok(())
}

impl Header<'_> {
    fn v4(&self, out: &mut String) -> fmt::Result {
        let bytes = self.bytes;
        if bytes.len() < 20 {
            return out.write_str("TRUNCATED");
        }
        let address =
            |at: usize| be32(bytes, at).map_or(IpAddr::from([0; 4]), |v| v.to_be_bytes().into());
        write!(out, "SRC={} DST={} ", address(12), address(16))?;
        let (tos, id) = (bytes[1], be16(bytes, 4).unwrap_or(0));
        write!(
            out,
            "LEN={} TOS=0x{:02X} PREC=0x{:02X} TTL={} ID={id} ",
            be16(bytes, 2).unwrap_or(0),
            tos & 0x1e,
            tos & 0xe0,
            bytes[8],
        )?;
        let fragment = be16(bytes, 6).unwrap_or(0);
        for (bit, word) in [(0x8000, "CE "), (0x4000, "DF "), (0x2000, "MF ")] {
            if fragment & bit != 0 {
                out.push_str(word);
            }
        }
        let offset = fragment & 0x1fff;
        if offset != 0 {
            write!(out, "FRAG:{offset} ")?;
        }
        let header = usize::from(bytes[0] & 0xf) * 4;
        if self.flags & flag::IP_OPTIONS != 0 && header > 20 {
            out.push_str("OPT (");
            hex(out, bytes.get(20..header).unwrap_or_default())?;
            out.push_str(") ");
        }
        self.upper(out, bytes[9], header, offset != 0, false)
    }

    fn v6(&self, out: &mut String) -> fmt::Result {
        let bytes = self.bytes;
        if bytes.len() < 40 {
            return out.write_str("TRUNCATED");
        }
        for (word, at) in [("SRC=", 8), (" DST=", 24)] {
            out.push_str(word);
            for part in 0..8 {
                let colon = if part == 0 { "" } else { ":" };
                write!(
                    out,
                    "{colon}{:04x}",
                    be16(bytes, at + part * 2).unwrap_or(0)
                )?;
            }
        }
        let first = be32(bytes, 0).unwrap_or(0);
        write!(
            out,
            " LEN={} TC={} HOPLIMIT={} FLOWLBL={} ",
            usize::from(be16(bytes, 4).unwrap_or(0)) + 40,
            (first & 0x0ff0_0000) >> 20,
            bytes[7],
            first & 0xf_ffff,
        )?;
        let fragment = find_extension(bytes, protocol::FRAGMENT);
        let mut later = false;
        if let Some(at) = fragment {
            let field = be16(bytes, at + 2).unwrap_or(0);
            later = field & 0xfff8 != 0;
            write!(out, "FRAG:{} ", field & 0xfff8)?;
            if field & 1 != 0 {
                out.push_str("INCOMPLETE ");
            }
            write!(out, "ID:{:08x} ", be32(bytes, at + 4).unwrap_or(0))?;
        }
        match net::wire::ipv6::Header::parse(bytes, usize::MAX) {
            Ok(header) => self.upper(out, header.protocol, header.upper_offset, later, true),
            Err(_) => out.write_str("TRUNCATED"),
        }
    }

    /// The header at `at` of what the packet carries.
    fn upper(&self, out: &mut String, proto: u8, at: usize, later: bool, v6: bool) -> fmt::Result {
        let bytes = self.bytes.get(at..).unwrap_or_default();
        let left = self.length.saturating_sub(at);
        let cut = |out: &mut String, need: usize| -> Result<bool, fmt::Error> {
            if bytes.len() >= need {
                return Ok(false);
            }
            write!(out, "INCOMPLETE [{left} bytes] ")?;
            Ok(true)
        };
        match proto {
            protocol::TCP => {
                out.push_str("PROTO=TCP ");
                if later || cut(out, tcp::HEADER)? {
                    return Ok(());
                }
                self.tcp(out, bytes)
            }
            protocol::UDP | crate::conntrack::tuple::UDP_LITE => {
                let name = if proto == protocol::UDP {
                    "UDP"
                } else {
                    "UDPLITE"
                };
                write!(out, "PROTO={name} ")?;
                if later || cut(out, 8)? {
                    return Ok(());
                }
                let field = |at| be16(bytes, at).unwrap_or(0);
                write!(out, "SPT={} DPT={} LEN={} ", field(0), field(2), field(4))
            }
            protocol::ICMP if !v6 => {
                out.push_str("PROTO=ICMP ");
                if later || cut(out, icmp::HEADER)? {
                    return Ok(());
                }
                self.icmp(out, bytes, false)
            }
            protocol::ICMPV6 if v6 => {
                out.push_str("PROTO=ICMPv6 ");
                if later || cut(out, icmp::HEADER)? {
                    return Ok(());
                }
                self.icmp(out, bytes, true)
            }
            _ => write!(out, "PROTO={proto} "),
        }
    }

    fn tcp(&self, out: &mut String, bytes: &[u8]) -> fmt::Result {
        let field = |at| be16(bytes, at).unwrap_or(0);
        write!(out, "SPT={} DPT={} ", field(0), field(2))?;
        if self.flags & flag::TCP_SEQUENCE != 0 {
            let [seq, ack] = [4, 8].map(|at| be32(bytes, at).unwrap_or(0));
            write!(out, "SEQ={seq} ACK={ack} ")?;
        }
        write!(
            out,
            "WINDOW={} RES=0x{:02x} ",
            field(14),
            (bytes[12] & 0xf) << 2
        )?;
        let flags = [
            (0x80, "CWR "),
            (0x40, "ECE "),
            (0x20, "URG "),
            (0x10, "ACK "),
            (0x08, "PSH "),
            (0x04, "RST "),
            (0x02, "SYN "),
            (0x01, "FIN "),
        ];
        for (bit, word) in flags {
            if bytes[13] & bit != 0 {
                out.push_str(word);
            }
        }
        write!(out, "URGP={} ", field(18))?;
        let header = usize::from(bytes[12] >> 4) * 4;
        if self.flags & flag::TCP_OPTIONS != 0 && header > tcp::HEADER {
            if let Some(options) = bytes.get(tcp::HEADER..header) {
                out.push_str("OPT (");
                hex(out, options)?;
                out.push_str(") ");
            }
        }
        Ok(())
    }

    fn icmp(&self, out: &mut String, bytes: &[u8], v6: bool) -> fmt::Result {
        let (kind, code) = (bytes[0], bytes[1]);
        write!(out, "TYPE={kind} CODE={code} ")?;
        let field = |at| be16(bytes, at).unwrap_or(0);
        let echo = match v6 {
            true => matches!(kind, icmp::v6::ECHO_REQUEST | icmp::v6::ECHO_REPLY),
            false => matches!(kind, icmp::v4::ECHO_REQUEST | icmp::v4::ECHO_REPLY),
        };
        if echo {
            return write!(out, "ID={} SEQ={} ", field(4), field(6));
        }
        if !crate::conntrack::is_error(kind, v6) {
            return Ok(());
        }
        if !self.quoted {
            out.push('[');
            let inner = Header {
                bytes: &bytes[icmp::HEADER..],
                length: bytes.len() - icmp::HEADER,
                quoted: true,
                flags: self.flags,
            };
            match v6 {
                true => inner.v6(out)?,
                false => inner.v4(out)?,
            }
            out.push_str("] ");
        }
        match (v6, kind, code) {
            (false, icmp::v4::DEST_UNREACHABLE, icmp::v4::FRAGMENTATION_NEEDED) => {
                write!(out, "MTU={} ", field(6))
            }
            (true, icmp::v6::PACKET_TOO_BIG, _) => {
                write!(out, "MTU={} ", be32(bytes, 4).unwrap_or(0))
            }
            _ => Ok(()),
        }
    }
}
