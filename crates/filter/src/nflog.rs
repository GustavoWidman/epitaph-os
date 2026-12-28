//! nfnetlink_log groups. Each has one listening netlink socket in a
//! namespace, and stops delivering records when that socket closes.

use crate::{
    context::Context,
    listener::{self, Copies, Step, MAX_COPY},
    lock::Lock,
    wire::{message_type, Answer, Attrs, Generic, Put, Result},
};
use abi::Errno;
use alloc::{
    collections::BTreeMap,
    sync::{Arc, Weak},
    vec::Vec,
};
use net::netlink::{Header, Message, Writer};

/// NFNL_SUBSYS_ULOG.
pub const SUBSYSTEM: u8 = 4;

const NFULNL_MSG_PACKET: u8 = 0;
const NFULNL_MSG_CONFIG: u8 = 1;
const NFULA_CFG_CMD: u16 = 1;
const NFULA_CFG_MODE: u16 = 2;
const NFULA_PACKET_HDR: u16 = 1;
const NFULA_MARK: u16 = 2;
const NFULA_IFINDEX_INDEV: u16 = 4;
const NFULA_IFINDEX_OUTDEV: u16 = 5;
const NFULA_IFINDEX_PHYSINDEV: u16 = 6;
const NFULA_IFINDEX_PHYSOUTDEV: u16 = 7;
const NFULA_PAYLOAD: u16 = 9;
const NFULA_PREFIX: u16 = 10;
const NFULA_HWHEADER: u16 = 16;
const NFULA_HWLEN: u16 = 17;

struct Listener<Socket> {
    socket: Weak<Socket>,
    copies: Copies,
}

/// NFLOG subscriptions of one network namespace. A group cannot keep
/// a socket open or follow its port number to a different socket.
pub struct Groups<Socket>(Lock<BTreeMap<u16, Listener<Socket>>>);

impl<Socket> Default for Groups<Socket> {
    fn default() -> Self {
        Self(Lock::default())
    }
}

impl<Socket> Groups<Socket> {
    /// Binds or unbinds a group, or sets the copy limit in bytes.
    pub fn configure(&self, socket: &Arc<Socket>, message: &Message) -> Result<Answer> {
        if message.header.kind as u8 != NFULNL_MSG_CONFIG {
            return Err(Errno::EINVAL.into());
        }
        let (body, rest) = message.parse::<Generic>().map_err(|_| Errno::EINVAL)?;
        let attrs = Attrs::new(rest);
        let mut groups = self.0.lock();
        let bound = groups.get(&body.resource);
        let is_own = bound.map(|listener| core::ptr::eq(listener.socket.as_ptr(), &**socket));
        let mut copies = match Step::of(attrs.u8(NFULA_CFG_CMD)?, is_own)? {
            Step::Nothing => return Ok(Answer::Done),
            Step::Unbind => {
                groups.remove(&body.resource);
                return Ok(Answer::Done);
            }
            Step::Bind => Copies::Packet(MAX_COPY),
            Step::Change => bound.map_or(Copies::Nothing, |listener| listener.copies),
        };
        if let Some(mode) = attrs.get(NFULA_CFG_MODE) {
            copies = Copies::parse(mode)?.ok_or(Errno::EINVAL)?;
        }
        groups.insert(
            body.resource,
            Listener {
                socket: Arc::downgrade(socket),
                copies,
            },
        );
        Ok(Answer::Done)
    }

    /// Whether a group is bound by `socket`.
    pub fn is_bound(&self, socket: &Socket) -> bool {
        let is_it = |listener: &Listener<Socket>| core::ptr::eq(listener.socket.as_ptr(), socket);
        self.0.lock().values().any(is_it)
    }

    /// Releases every group bound by a socket.
    pub fn closed(&self, socket: &Socket) {
        self.0
            .lock()
            .retain(|_, listener| !core::ptr::eq(listener.socket.as_ptr(), socket));
    }

    /// A packet record and its subscriber, with at most `snaplen` bytes
    /// of payload if the rule specified a limit.
    pub fn record(
        &self,
        context: &Context,
        group: u16,
        prefix: &[u8],
        snaplen: Option<u32>,
    ) -> Option<(Arc<Socket>, Vec<u8>)> {
        let (socket, limit) = {
            let groups = self.0.lock();
            let listener = groups.get(&group)?;
            (listener.socket.upgrade()?, listener.copies.range())
        };
        let mut writer = Writer::new(usize::MAX);
        let family = listener::family_of(context);
        let header = Header {
            kind: message_type(SUBSYSTEM, NFULNL_MSG_PACKET),
            ..Header::default()
        };
        let body = Generic {
            family,
            version: 0,
            resource: group,
        };
        writer.message(header, &body, |attrs| {
            let [high, low] = context.ethertype.to_be_bytes();
            attrs.bytes(
                NFULA_PACKET_HDR,
                &[high, low, context.hook.number(family) as u8, 0],
            );
            if !prefix.is_empty() {
                attrs.string(NFULA_PREFIX, prefix);
            }
            listener::write_devices(
                attrs,
                context,
                (NFULA_IFINDEX_INDEV, NFULA_IFINDEX_PHYSINDEV),
                (NFULA_IFINDEX_OUTDEV, NFULA_IFINDEX_PHYSOUTDEV),
            );
            if context.meta.mark != 0 {
                attrs.be32(NFULA_MARK, context.meta.mark);
            }
            if let Some(bytes) = context.ethernet.as_deref() {
                attrs.bytes(NFULA_HWHEADER, bytes);
                attrs.be16(NFULA_HWLEN, bytes.len() as u16);
            }
            let length = limit
                .min(snaplen.unwrap_or(u32::MAX) as usize)
                .min(listener::length(context));
            listener::write_packet(attrs, context, NFULA_PAYLOAD, length);
        });
        Some((socket, writer.into_bytes()))
    }
}
