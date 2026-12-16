//! `SO_TIMESTAMP` and its relatives, with which a socket tells when each
//! message came to it.

use core::time::Duration;

use abi::SocketOption;

use crate::{netdev::socket::Control, time};

const SO_TIMESTAMP: u32 = 29;
const SO_TIMESTAMPNS: u32 = 35;
/// Those whose times have 64 bits in 32-bit programs too.
const SO_TIMESTAMP_NEW: u32 = 63;
const SO_TIMESTAMPNS_NEW: u32 = 64;

/// Which of the options a socket has on: one at most. Its number is also
/// the type of the control messages.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stamps(Option<u32>);

impl Stamps {
    /// Whether the option `name` is one of these.
    pub fn have(name: u32) -> bool {
        matches!(
            name,
            SO_TIMESTAMP | SO_TIMESTAMPNS | SO_TIMESTAMP_NEW | SO_TIMESTAMPNS_NEW
        )
    }

    pub fn is_on(self, name: u32) -> bool {
        self.0 == Some(name)
    }

    /// Turns the option `name` on in place of any other, or them all off.
    pub fn set(&mut self, name: u32, on: bool) {
        self.0 = on.then_some(name);
    }

    /// The time of a message that comes now, if the socket is to tell it.
    pub fn now(self) -> Option<Duration> {
        self.0.map(|_| time::realtime())
    }

    /// What a receive tells of a message that came at `came`. One from
    /// before the option was on counts as just here.
    pub fn told(self, came: Option<Duration>) -> Option<Control> {
        let kind = self.0?;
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
