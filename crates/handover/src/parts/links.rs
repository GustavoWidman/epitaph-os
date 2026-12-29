//! Sockets of the link layer and of netlink, with what waits in them.

use alloc::vec::Vec;

use super::{Holder, KeptOptions, Nameless, Sender, StampOptions};
use crate::wire::{bits, fields, Field};

fields! {
    /// What `setsockopt` set of `SOL_SOCKET`, for both.
    pub struct LinkOptions {
        pub send_buffer: u64,
        pub receive_buffer: u64,
        pub receive_timeout: Option<u64>,
        pub send_timeout: Option<u64>,
        /// `SO_PASSCRED`
        pub passes_credentials: bool,
        pub low_water: i32,
        pub kept: KeptOptions,
        pub stamps: StampOptions,
    }

    /// More of what `setsockopt` set of `SOL_SOCKET` for a packet socket or one
    /// of netlink. One that has nothing of it but what a new socket has, and has
    /// lost no more than its statistics say, has no such section.
    pub struct FurtherOptions {
        pub socket: Holder,
        pub switches: FurtherSwitches,
        /// `SO_MARK`
        pub mark: u32,
        /// `SO_MAX_PACING_RATE`, in bytes for a second.
        pub rate: u64,
        /// The flags of `SO_TXTIME`, whose clock is `CLOCK_MONOTONIC`.
        pub departures: Option<u32>,
        /// `SO_INCOMING_CPU`, below zero for none.
        pub cpu: i32,
        /// `SO_BUSY_POLL`, in microseconds.
        pub polling: u32,
        /// `SO_BUSY_POLL_BUDGET`
        pub budget: u16,
        /// `SO_BUF_LOCK`: whether a program chose the size of the buffer for
        /// what it sends, and of the one for what it gets.
        pub locks: [bool; 2],
        /// How many frames a packet socket had no room for since it is there.
        pub lost: u32,
    }

    /// A socket of `AF_PACKET`.
    pub struct PacketSocket {
        pub number: u32,
        /// The number of its network namespace.
        pub net: u32,
        pub file: Nameless,
        /// The user who made it.
        pub user: u32,
        /// `SOCK_RAW`: its frames have the header of their link.
        pub is_raw: bool,
        pub options: LinkOptions,
        /// Of the frames that it takes, or 0 for none.
        pub protocol: u16,
        /// The number of the interface that it is bound to, or 0 for all.
        pub interface: u32,
        /// Whether that interface was up.
        pub is_running: bool,
        /// `PACKET_IGNORE_OUTGOING`, `PACKET_AUXDATA` and `PACKET_VERSION`.
        pub ignores_outgoing: bool,
        pub tells_more: bool,
        pub version: u32,
        /// `PACKET_VNET_HDR_SZ`: the length of the header of virtio in front of
        /// each frame, or 0 for none.
        pub virtio_header: u32,
        /// `PACKET_STATISTICS`: how many frames came and had no room since a
        /// program asked last.
        pub queued: u32,
        pub dropped: u32,
        /// For `SIOCGSTAMP`: there once a program read a frame, and with the time
        /// on the wall clock when that came, if it had one.
        pub last_read: Option<Option<u64>>,
        /// What `SO_ERROR` takes, or 0.
        pub error: u32,
        pub members: Vec<PacketMember>,
        /// How many bytes its frames have, which are in sections of their own.
        pub waiting: u64,
    }

    /// What an interface is to receive for a socket, `PACKET_ADD_MEMBERSHIP`.
    pub struct PacketMember {
        pub interface: u32,
        /// `PACKET_MR_*`, the length that came with it, and the address.
        pub kind: u16,
        pub len: u16,
        pub address: [u8; 6],
        /// How often a program asked for it.
        pub times: u32,
    }

    /// Frames that wait in a socket, or in a queue of a TUN device. There may be
    /// several of these for one, one after the other, as each has
    /// [so many](Frames::MOST) at the most. The bytes of all frames of one follow
    /// each other in [`Waiting`](super::Waiting).
    pub struct Frames {
        pub socket: Holder,
        pub frames: Vec<WaitingFrame>,
    }

    pub struct WaitingFrame {
        pub len: u32,
        /// How long it was before a filter cut it.
        pub whole: u32,
        /// `struct sockaddr_ll` of who sent it.
        pub from: [u8; 20],
        /// What `tp_status` says of its checksums.
        pub checksums: u32,
        /// Where the packet starts in it.
        pub packet_at: u16,
        /// The control information and the protocol of its VLAN tag.
        pub tag: Option<[u16; 2]>,
        /// `struct virtio_net_hdr` of its offloads.
        pub offloads: [u8; 10],
        /// When it came, on the wall clock.
        pub at: Option<u64>,
    }

    /// What else is told of the frames that wait in a packet socket, for each of
    /// them, in their order. There may be several of these for one, one after the
    /// other, as each has [so many](FrameMarks::MOST) at the most, and there is
    /// none if all of it is 0.
    pub struct FrameMarks {
        pub socket: Holder,
        pub marks: Vec<FrameMark>,
    }

    pub struct FrameMark {
        pub mark: u32,
        pub priority: u32,
        /// How many the socket had lost by then, if it was to tell so.
        pub lost: u32,
    }

    /// A socket of `AF_NETLINK`.
    pub struct NetlinkSocket {
        pub number: u32,
        /// The number of its network namespace.
        pub net: u32,
        pub file: Nameless,
        /// Whether it is of `SOCK_RAW` or of `SOCK_DGRAM`, which do the same.
        pub is_raw: bool,
        /// `NETLINK_*`: which part of the kernel it talks to.
        pub protocol: u32,
        /// The number of the credentials that it was opened with.
        pub opener: u32,
        /// The address that others send to, or 0 for none.
        pub port: u32,
        /// Bit `n - 1` is for group `n`.
        pub groups: u64,
        pub peer: Option<NetlinkPeer>,
        pub options: LinkOptions,
        /// `NETLINK_PKTINFO`, `NETLINK_BROADCAST_ERROR`, `NETLINK_NO_ENOBUFS`,
        /// `NETLINK_CAP_ACK`, `NETLINK_EXT_ACK` and `NETLINK_GET_STRICT_CHK`.
        pub tells_groups: bool,
        pub fails_senders: bool,
        pub hides_losses: bool,
        pub has_short_answers: bool,
        pub explains_errors: bool,
        pub is_strict: bool,
        /// The most room that a program had for a message.
        pub room: u32,
        /// It lost messages, and takes none until those are read that wait.
        pub is_congested: bool,
        /// What `SO_ERROR` takes, or 0.
        pub error: u32,
        /// The number of the last event of a device that the kernel told of.
        pub last_event: u64,
        /// How many bytes its messages have, which are in sections of their own.
        pub waiting: u64,
    }

    /// Whom a socket sends to that names nobody.
    pub struct NetlinkPeer {
        pub port: u32,
        /// 0 for none.
        pub group: u32,
    }

    /// Messages that wait in a socket of netlink. There may be several of these
    /// for one, one after the other, as each has [so many](Notices::MOST) at the
    /// most. The bytes of all messages of a socket follow each other in
    /// [`Waiting`](super::Waiting).
    pub struct Notices {
        pub socket: Holder,
        pub notices: Vec<NetlinkMessage>,
    }

    pub struct NetlinkMessage {
        pub len: u32,
        /// The group that it was sent to, or 0 for an answer.
        pub group: u32,
        /// The port that it is from, and the program. The kernel's own have none.
        pub port: u32,
        pub sender: Option<Sender>,
    }
}

impl Notices {
    /// The most messages that one section has room for.
    pub const MOST: usize = {
        let largest = NetlinkMessage::LEAST + Sender::LEAST;
        (crate::section::MOST_BYTES - Holder::LEAST - u32::LEAST) / largest
    };
}

bits! {
    pub struct FurtherSwitches: u32 {
        /// `SO_RXQ_OVFL`
        LOSSES = 1,
        /// `SO_WIFI_STATUS`
        WIFI_STATUS = 1 << 1,
        /// `SO_NOFCS`
        NO_CHECKSUM = 1 << 2,
        /// `SO_SELECT_ERR_QUEUE`
        SELECT_ERROR = 1 << 3,
        /// `SO_PREFER_BUSY_POLL`
        PREFER_POLLING = 1 << 4,
        /// `SO_RCVMARK`
        MARK = 1 << 5,
        /// `SO_RCVPRIORITY`
        PRIORITY = 1 << 6,
    }
}

impl FrameMarks {
    /// The most frames that one section has room for.
    pub const MOST: usize =
        (crate::section::MOST_BYTES - Holder::LEAST - u32::LEAST) / FrameMark::LEAST;
}

impl Frames {
    /// The most frames that one section has room for.
    pub const MOST: usize = {
        let largest = WaitingFrame::LEAST + <[u16; 2]>::LEAST + u64::LEAST;
        (crate::section::MOST_BYTES - Holder::LEAST - u32::LEAST) / largest
    };
}
