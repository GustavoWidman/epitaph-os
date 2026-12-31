//! `SO_TIMESTAMP` and its relatives, with which a socket tells when each
//! message came to it.

use core::time::Duration;

use abi::{Errno, Ioctl, SocketOption};
use handover::{parts::StampOptions, Why};

use crate::{netdev::socket::Control, time};

const SO_TIMESTAMP: u32 = 29;
const SO_TIMESTAMPNS: u32 = 35;
/// Those whose times have 64 bits in 32-bit programs too.
const SO_TIMESTAMP_NEW: u32 = 63;
const SO_TIMESTAMPNS_NEW: u32 = 64;

const SO_TIMESTAMPING: u32 = 37;
const SO_TIMESTAMPING_NEW: u32 = 65;

/// The flags of `SO_TIMESTAMPING`, `SOF_TIMESTAMPING_*`.
const TX_SOFTWARE: u32 = 1 << 1;
const RX_SOFTWARE: u32 = 1 << 3;
/// The software's times are told at all.
const SOFTWARE: u32 = 1 << 4;
/// A time of sending comes with the number of its send.
const OPT_ID: u32 = 1 << 7;
/// It comes without the packet.
const OPT_TSONLY: u32 = 1 << 11;
/// One past the last flag Linux knows.
const FLAGS_END: u32 = 1 << 19;

/// The times a socket was asked to tell.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stamps {
    /// The option of `SO_TIMESTAMP` and its relatives that is on.
    legacy: Option<u32>,
    /// What `SO_TIMESTAMPING` asks for, and whether by its newer number.
    flags: u32,
    new: bool,
    /// `SIOCGSTAMP` asked before.
    asked: bool,
}

impl From<Stamps> for StampOptions {
    fn from(own: Stamps) -> Self {
        // Without `..`, as whoever adds a field has to see to it here.
        let Stamps {
            legacy,
            flags,
            new,
            asked,
        } = own;
        Self {
            legacy,
            flags,
            is_new: new,
            was_asked: asked,
        }
    }
}

impl TryFrom<&StampOptions> for Stamps {
    type Error = Why;

    fn try_from(left: &StampOptions) -> Result<Self, Why> {
        // Without `..`, as whoever adds a field has to see to it here.
        let StampOptions {
            legacy,
            flags,
            is_new,
            was_asked,
        } = *left;
        if flags >= FLAGS_END || !legacy.is_none_or(Self::have) {
            return Err(Why::Value("no such option"));
        }
        Ok(Self {
            legacy,
            flags,
            new: is_new,
            asked: was_asked,
        })
    }
}

/// When the last message read came, for `SIOCGSTAMP`. No message is stamped
/// for it until a program asks, so an unstamped one counts as of the time of
/// the question, as on Linux.
#[derive(Clone, Copy, Debug, Default)]
pub struct Last(Option<Option<Duration>>);

impl Last {
    /// The time in nanoseconds.
    pub fn recorded(self) -> Option<Option<u64>> {
        let Self(last) = self;
        last.map(|came| came.map(time::nanos))
    }

    pub fn arrived(left: Option<Option<u64>>) -> Self {
        Self(left.map(|came| came.map(Duration::from_nanos)))
    }
}

/// Whether the `SOF_TIMESTAMPING_*` in `flags` ask for the software's times.
pub fn is_of_software(flags: u32) -> bool {
    flags & SOFTWARE != 0
}

/// Whether `cmd` is `SIOCGSTAMP` or a relative. The old and the new ones
/// both give two 64-bit words.
pub fn is_ioctl(cmd: u32) -> bool {
    matches!(
        Ioctl(cmd),
        Ioctl::SIOCGSTAMP_OLD
            | Ioctl::SIOCGSTAMPNS_OLD
            | Ioctl::SIOCGSTAMP_NEW
            | Ioctl::SIOCGSTAMPNS_NEW
    )
}

/// Writes the time `at` where `cmd` wants it: `ENOENT` without one.
pub fn ioctl(cmd: u32, arg: u64, at: Option<Duration>) -> Result<u64, Errno> {
    let at = at.ok_or(Errno::ENOENT)?;
    let part = match Ioctl(cmd) {
        Ioctl::SIOCGSTAMP_OLD | Ioctl::SIOCGSTAMP_NEW => at.subsec_micros(),
        _ => at.subsec_nanos(),
    };
    crate::uaccess::write(arg, &[at.as_secs(), u64::from(part)])?;
    Ok(0)
}

impl Stamps {
    /// Keeps that a message which came at `came` was read. One whose time
    /// goes with it as a control message does not count.
    pub fn read(self, last: &mut Last, came: Option<Duration>) {
        if self.legacy.is_none() && self.flags & RX_SOFTWARE == 0 {
            last.0 = Some(came);
        }
    }

    /// What `SIOCGSTAMP` tells. Messages are stamped from then on.
    pub fn last(&mut self, last: &mut Last) -> Option<Duration> {
        self.asked = true;
        let came = last.0.as_mut()?;
        Some(*came.get_or_insert_with(time::realtime))
    }

    /// Whether the option `name` is `SO_TIMESTAMPING`.
    pub fn timestamping(name: u32) -> bool {
        matches!(name, SO_TIMESTAMPING | SO_TIMESTAMPING_NEW)
    }

    /// What `flags` of the option `name` ask for. Only a `udp` socket tells
    /// when its messages left.
    pub fn request(name: u32, flags: i32, udp: bool) -> Result<Self, Errno> {
        let flags = flags as u32;
        if flags >= FLAGS_END {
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
            new: name == SO_TIMESTAMPING_NEW,
            ..Self::default()
        })
    }

    /// Takes over what `request` asks for.
    pub fn configure(&mut self, request: Self) {
        self.flags = request.flags;
        self.new = request.new;
    }

    /// Whether the socket tells when its messages left.
    pub fn transmit(self) -> bool {
        self.flags & (TX_SOFTWARE | SOFTWARE) == TX_SOFTWARE | SOFTWARE
    }

    /// Whether it numbers them.
    pub fn id(self) -> bool {
        self.flags & OPT_ID != 0
    }

    /// Whether it tells that without the packet.
    pub fn only_time(self) -> bool {
        self.flags & OPT_TSONLY != 0
    }

    /// What reading `SO_TIMESTAMPING` gives: the flags, and no hardware
    /// clock.
    pub fn flags(self) -> [u8; 8] {
        u64::from(self.flags).to_ne_bytes()
    }

    /// The `SO_TIMESTAMPING` message of a time the software took.
    pub fn software(self, came: Option<Duration>) -> Option<Control> {
        if self.flags & SOFTWARE == 0 {
            return None;
        }
        let time = came?;
        let data =
            [time.as_secs(), u64::from(time.subsec_nanos()), 0, 0, 0, 0].map(u64::to_ne_bytes);
        Some(Control {
            level: SocketOption::SOL_SOCKET.0,
            kind: match self.new {
                true => SO_TIMESTAMPING_NEW,
                false => SO_TIMESTAMPING,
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
        let wanted = self.legacy.is_some() || self.flags & RX_SOFTWARE != 0 || self.asked;
        wanted.then(time::realtime)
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
