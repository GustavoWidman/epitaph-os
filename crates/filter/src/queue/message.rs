//! What a program gets to know of a packet that waits.

use net::{
    bytes::{Bytes, Checksum},
    netlink::{AttributeWriter, Header, Writer, NESTED},
};

use super::{flag, kind, Settings, SUBSYSTEM};
use crate::{
    conntrack,
    context::{family, Context, Hook, Origin, State},
    listener,
    wire::{message_type, Generic, Put},
};

/// `NFQA_*`
pub(super) mod attribute {
    pub const PACKET_HEADER: u16 = 1;
    pub const VERDICT: u16 = 2;
    pub const MARK: u16 = 3;
    pub const INPUT: u16 = 5;
    pub const OUTPUT: u16 = 6;
    pub const INPUT_PORT: u16 = 7;
    pub const OUTPUT_PORT: u16 = 8;
    pub const ADDRESS: u16 = 9;
    pub const PAYLOAD: u16 = 10;
    pub const CONNTRACK: u16 = 11;
    pub const CONNTRACK_INFO: u16 = 12;
    pub const LENGTH: u16 = 13;
    pub const PACKET_INFO: u16 = 14;
    pub const USER: u16 = 16;
    pub const GROUP: u16 = 17;
    pub const VLAN: u16 = 19;
    pub const LINK_HEADER: u16 = 20;
    pub const PRIORITY: u16 = 21;
}

/// `NFQA_VLAN_*`
pub(super) const VLAN_PROTOCOL: u16 = 1;
pub(super) const VLAN_TAG: u16 = 2;

/// `NFQA_SKB_*`
const CHECKSUM_NOT_READY: u32 = 1;
const IS_LONG: u32 = 2;
const CHECKSUM_NOT_VERIFIED: u32 = 4;

/// The most that all attributes but the bytes of the packet take.
const ABOUT: usize = 640;
/// Where the id is, in the first attribute.
const ID: usize = net::netlink::HEADER + 4 + net::netlink::ATTRIBUTE;

/// The message about the packet of `context` for the program of queue `number`,
/// without its id; none if there is no memory for it.
pub(super) fn write(context: &Context, number: u16, settings: &Settings) -> Option<Bytes> {
    let whole = listener::length(context);
    let length = settings.copies.range().min(whole);
    let mut writer = Writer::within(asked::room(ABOUT + length).ok()?);
    let family = listener::family_of(context);
    let header = Header {
        kind: message_type(SUBSYSTEM, kind::PACKET),
        ..Header::default()
    };
    let body = Generic {
        family,
        version: 0,
        resource: number,
    };
    writer.message(header, &body, |out| {
        let [high, low] = context.ethertype.to_be_bytes();
        let hook = context.hook.number(family) as u8;
        out.bytes(attribute::PACKET_HEADER, &[0, 0, 0, 0, high, low, hook]);
        listener::write_devices(
            out,
            context,
            (attribute::INPUT, attribute::INPUT_PORT),
            (attribute::OUTPUT, attribute::OUTPUT_PORT),
        );
        for (kind, number) in [
            (attribute::MARK, context.meta.mark),
            (attribute::PRIORITY, context.meta.priority),
        ] {
            if number != 0 {
                out.be32(kind, number);
            }
        }
        write_link(out, context, family);
        if let Origin::Program { user, group } = context.origin {
            if settings.has(flag::UID_GID) {
                out.be32(attribute::USER, user);
                out.be32(attribute::GROUP, group);
            }
        }
        if settings.has(flag::CONNTRACK) {
            write_connection(out, context);
        }
        if settings.copies.mode() == 2 && whole > length {
            out.be32(attribute::LENGTH, whole as u32);
        }
        let info = packet_info(context);
        if info != 0 {
            out.be32(attribute::PACKET_INFO, info);
        }
        listener::write_packet(out, context, attribute::PAYLOAD, length);
    });
    Some(Bytes::from_vec(writer.into_bytes()))
}

/// Says which packet a message is about.
pub(super) fn set_id(message: &mut Bytes, id: u32) {
    let own = message.unshared();
    if let Some(place) = own.and_then(|own| own.get_mut(ID..ID + 4)) {
        place.copy_from_slice(&id.to_be_bytes());
    }
}

/// Writes who sent the frame that a packet came in, and in a hook of a bridge
/// its whole header.
fn write_link(out: &mut AttributeWriter, context: &Context, family: u8) {
    /// Of an Ethernet header: up to the type, which is behind a tag.
    const ADDRESSES: usize = 12;
    const TAG: usize = 4;
    /// `ARPHRD_LOOPBACK`, whose frames have headers that say nothing.
    const LOOPBACK: u16 = 772;
    let nothing = [0; ADDRESSES + 2];
    let header = match (context.ethernet.as_deref(), context.iif) {
        (Some(header), _) => header,
        (None, Some(device)) if device.kind() == LOOPBACK => &nothing,
        _ => return,
    };
    let (Some(source), Some(last)) = (header.get(6..ADDRESSES), header.last_chunk::<2>()) else {
        return;
    };
    if context.iif.is_some() {
        // `struct nfqnl_msg_packet_hw`
        let mut address = [0; 12];
        address[1] = source.len() as u8;
        address[4..10].copy_from_slice(source);
        out.bytes(attribute::ADDRESS, &address);
    }
    if family != family::BRIDGE {
        return;
    }
    if let Some(tag) = header.get(ADDRESSES..ADDRESSES + TAG) {
        out.nested(attribute::VLAN | NESTED, |out| {
            out.bytes(VLAN_TAG, &tag[2..]);
            out.bytes(VLAN_PROTOCOL, &tag[..2]);
        });
    }
    let pieces = [&header[..ADDRESSES], last];
    out.pieces(attribute::LINK_HEADER, ADDRESSES + 2, pieces.into_iter());
}

/// Writes the connection of a packet, if it has one, and what the packet is to
/// it.
fn write_connection(out: &mut AttributeWriter, context: &Context) {
    /// `IP_CT_IS_REPLY`
    const REPLY: u32 = 3;
    let track = &context.meta.track;
    let Some(conn) = &track.conn else {
        return;
    };
    let state = match track.state {
        State::Established => 0,
        State::Related => 1,
        _ => 2,
    };
    out.nested(attribute::CONNTRACK | NESTED, |out| {
        conntrack::netlink::describe(out, context.space, conn, context.host.now());
    });
    let reply = if track.reply { REPLY } else { 0 };
    out.be32(attribute::CONNTRACK_INFO, state + reply);
}

/// What the program has to know of a packet that a card would still work on.
fn packet_info(context: &Context) -> u32 {
    let packet = &context.datagram.packet;
    let is_from_outside = match context.hook {
        Hook::Prerouting | Hook::Input | Hook::Forward => true,
        Hook::Postrouting => context.origin == Origin::Nobody,
        _ => false,
    };
    let checksum = match packet.checksum {
        Checksum::Missing => CHECKSUM_NOT_READY,
        Checksum::Unchecked if is_from_outside => CHECKSUM_NOT_VERIFIED,
        _ => 0,
    };
    checksum | if packet.gso.is_some() { IS_LONG } else { 0 }
}
