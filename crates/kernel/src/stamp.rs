//! `SO_TIMESTAMP` and its relatives, with which a socket tells when each
//! message came to it.

use core::time::Duration;

use abi::{Errno, SocketOption};

use crate::{netdev::socket::Control, time};

const SO_TIMESTAMP: u32 = 29;
const SO_TIMESTAMPNS: u32 = 35;
/// Those whose times have 64 bits in 32-bit programs too.
const SO_TIMESTAMP_NEW: u32 = 63;
const SO_TIMESTAMPNS_NEW: u32 = 64;

const TIMESTAMPING: u32 = 37;
const TIMESTAMPING_NEW: u32 = 65;
const TX_SOFTWARE: u32 = 2;
const OPT_ID: u32 = 128;
const OPT_TSONLY: u32 = 2048;
const RX_SOFTWARE: u32 = 8;
const SOFTWARE: u32 = 16;

/// One legacy timestamp and an independent SO_TIMESTAMPING request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stamps {
    legacy: Option<u32>,
    flags: u32,
    new: bool,
}

/// Socket ioctls for the last received datagram. Both ABIs use two
/// 64-bit words on the supported architectures.
pub fn is_ioctl(cmd: u32) -> bool {
    matches!(cmd, 0x8906 | 0x8907 | 0x80108906 | 0x80108907)
}

pub fn ioctl(cmd: u32, arg: u64, at: Option<Duration>) -> Result<u64, Errno> {
    let at = at.ok_or(Errno::ENOENT)?;
    let part = if cmd & 1 == 0 {
        at.subsec_micros()
    } else {
        at.subsec_nanos()
    };
    crate::uaccess::write(arg, &[at.as_secs(), u64::from(part)])?;
    Ok(0)
}

impl Stamps {
    pub fn timestamping(name: u32) -> bool {
        matches!(name, TIMESTAMPING | TIMESTAMPING_NEW)
    }

    pub fn request(name: u32, flags: i32, udp: bool) -> Result<Self, Errno> {
        let flags = flags as u32;
        if flags >= 1 << 19 {
            return Err(Errno::EINVAL);
        }
        let tx = if udp {
            TX_SOFTWARE | OPT_ID | OPT_TSONLY
        } else {
            0
        };
        if flags & !(SOFTWARE | RX_SOFTWARE | tx) != 0 {
            return Err(Errno::EOPNOTSUPP);
        }
        Ok(Self {
            flags,
            new: name == TIMESTAMPING_NEW,
            ..Self::default()
        })
    }

    pub fn configure(&mut self, request: Self) {
        self.flags = request.flags;
        self.new = request.new;
    }

    pub fn transmit(self) -> bool {
        self.flags & (TX_SOFTWARE | SOFTWARE) == TX_SOFTWARE | SOFTWARE
    }
    pub fn id(self) -> bool {
        self.flags & OPT_ID != 0
    }
    pub fn only_time(self) -> bool {
        self.flags & OPT_TSONLY != 0
    }

    pub fn flags(self) -> [u8; 8] {
        u64::from(self.flags).to_ne_bytes()
    }

    pub fn software(self, came: Option<Duration>) -> Option<Control> {
        if self.flags & SOFTWARE == 0 {
            return None;
        }
        let time = came?;
        let data =
            [time.as_secs(), u64::from(time.subsec_nanos()), 0, 0, 0, 0].map(u64::to_ne_bytes);
        Some(Control {
            level: SocketOption::SOL_SOCKET.0,
            kind: if self.new {
                TIMESTAMPING_NEW
            } else {
                TIMESTAMPING
            },
            data: data.concat(),
        })
    }

    /// Whether the option `name` is one of these.
    pub fn have(name: u32) -> bool {
        matches!(
            name,
            SO_TIMESTAMP | SO_TIMESTAMPNS | SO_TIMESTAMP_NEW | SO_TIMESTAMPNS_NEW
        )
    }

    pub fn is_on(self, name: u32) -> bool {
        self.legacy == Some(name)
    }

    /// Turns the option `name` on in place of any other, or them all off.
    pub fn set(&mut self, name: u32, on: bool) {
        self.legacy = on.then_some(name);
    }

    /// The time of a message that comes now, if the socket is to tell it.
    pub fn now(self) -> Option<Duration> {
        (self.legacy.is_some() || self.flags & RX_SOFTWARE != 0).then(time::realtime)
    }

    /// What a receive tells of a message that came at `came`. One from
    /// before the option was on counts as just here.
    pub fn told(self, came: Option<Duration>) -> Option<Control> {
        let kind = self.legacy?;
        let time = came.unwrap_or_else(time::realtime);
        let part = match kind {
            SO_TIMESTAMPNS | SO_TIMESTAMPNS_NEW => time.subsec_nanos(),
            _ => time.subsec_micros(),
        };
        let data = [time.as_secs(), part.into()].map(u64::to_ne_bytes);
        Some(Control {
            level: SocketOption::SOL_SOCKET.0,
            kind,
            data: data.concat(),
        })
    }
}
