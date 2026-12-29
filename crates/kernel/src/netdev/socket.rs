//! The sockets of the link layer: packet sockets and netlink. Their
//! addresses, options and control messages are bytes the socket reads and
//! writes itself, so the socket calls handle both as one [`LinkSocket`].

use alloc::vec::Vec;
use core::time::Duration;

use abi::{Errno, SocketOption};
use buffer::Bytes;
use handover::{
    parts::{FurtherOptions, FurtherSwitches, Holder, KeptOptions, LinkOptions},
    Why,
};
use vfs::{FileOps, PollEvents};

use crate::{
    inet::{
        buffers::{RECEIVE_BUFFER, SEND_BUFFER},
        filter::Filter,
    },
    namespace::Net,
    poll::Head,
    process::signal::Restart,
    stamp::Stamps,
    time::nanos,
};

/// What a queued message costs besides its bytes, about what Linux charges
/// a socket for an `sk_buff`, so that a flood of short ones fills the
/// queue too.
pub const OVERHEAD: usize = 576;

pub const READABLE: PollEvents = PollEvents(PollEvents::IN.0 | PollEvents::RDNORM.0);
pub const WRITABLE: PollEvents = PollEvents(PollEvents::OUT.0 | PollEvents::WRNORM.0);

/// Options of `SOL_SOCKET` that mean something to the protocols of the
/// Internet alone. Sockets of any other family keep them and tell them back.
#[derive(Clone, Copy, Debug, Default)]
pub struct Kept {
    /// A bit for each option that is on, by its number.
    on: u32,
    /// `SO_LINGER`, as it was set.
    linger: [i32; 2],
    pub priority: u32,
    /// The index of the interface that `SO_BINDTODEVICE` names, or zero. A
    /// packet socket gets its frames from the one its address names.
    pub device: u32,
}

impl Kept {
    /// Whether `option` is one of these and an `int` that is on or off.
    pub fn is_switch(option: SocketOption) -> bool {
        matches!(
            option,
            SocketOption::SO_DEBUG
                | SocketOption::SO_REUSEADDR
                | SocketOption::SO_DONTROUTE
                | SocketOption::SO_BROADCAST
                | SocketOption::SO_KEEPALIVE
                | SocketOption::SO_OOBINLINE
                | SocketOption::SO_NO_CHECK
        )
    }

    pub fn switch(&mut self, option: SocketOption, on: bool) {
        let bit = 1 << option.0;
        self.on = self.on & !bit | if on { bit } else { 0 };
    }

    /// Linux leaves the time as it was when lingering is turned off.
    pub fn set_linger(&mut self, [on, seconds]: [i32; 2]) {
        match on {
            0 => self.linger[0] = 0,
            _ => self.linger = [1, seconds],
        }
    }

    /// What reading `option` gives, if it is one of these.
    pub fn get(&self, option: SocketOption) -> Option<Vec<u8>> {
        let int = |value: i32| value.to_ne_bytes().to_vec();
        match option {
            SocketOption::SO_LINGER => Some(self.linger.map(i32::to_ne_bytes).concat()),
            SocketOption::SO_PRIORITY => Some(int(self.priority as i32)),
            SocketOption::SO_REUSEPORT => Some(int(0)),
            _ if Kept::is_switch(option) => Some(int((self.on >> option.0 & 1) as i32)),
            _ => None,
        }
    }
}

impl From<Kept> for KeptOptions {
    fn from(own: Kept) -> Self {
        // Without `..`, as whoever adds a field has to see to it here.
        let Kept {
            on,
            linger,
            priority,
            device,
        } = own;
        Self {
            on,
            linger,
            priority,
            device,
        }
    }
}

impl From<&KeptOptions> for Kept {
    fn from(left: &KeptOptions) -> Self {
        // Without `..`, as whoever adds a field has to see to it here.
        let KeptOptions {
            on,
            linger,
            priority,
            device,
        } = *left;
        Self {
            on,
            linger,
            priority,
            device,
        }
    }
}

/// More options of `SOL_SOCKET` that Linux takes on a socket of any family.
/// Those that say how a packet leaves, or what is told of one that came, are
/// for packet sockets. Nothing follows the others: they are kept and told back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Extra {
    /// A bit for each option that is on, by its number.
    on: u128,
    /// `SO_MARK`, for the rules on the way of a packet.
    pub mark: u32,
    /// `SO_MAX_PACING_RATE`, in bytes per second.
    pub rate: u64,
    /// The flags of `SO_TXTIME`, once a packet may say when it leaves.
    pub departures: Option<u32>,
    /// `SO_INCOMING_CPU`, below zero for none.
    cpu: i32,
    /// `SO_BUSY_POLL`, in microseconds.
    polling: i32,
    /// `SO_BUSY_POLL_BUDGET`
    budget: i32,
    /// `SO_BUF_LOCK`: which buffers have a size that a program chose.
    locks: i32,
}

impl Default for Extra {
    fn default() -> Extra {
        Extra {
            on: 0,
            mark: 0,
            rate: u64::MAX,
            departures: None,
            cpu: -1,
            polling: 0,
            budget: 0,
            locks: 0,
        }
    }
}

impl Extra {
    pub const SEND_LOCK: i32 = 1;
    pub const RECEIVE_LOCK: i32 = 2;

    /// Those that are on or off, as the record names them.
    const SWITCHES: [(SocketOption, FurtherSwitches); 7] = [
        (SocketOption::SO_RXQ_OVFL, FurtherSwitches::LOSSES),
        (SocketOption::SO_WIFI_STATUS, FurtherSwitches::WIFI_STATUS),
        (SocketOption::SO_NOFCS, FurtherSwitches::NO_CHECKSUM),
        (
            SocketOption::SO_SELECT_ERR_QUEUE,
            FurtherSwitches::SELECT_ERROR,
        ),
        (
            SocketOption::SO_PREFER_BUSY_POLL,
            FurtherSwitches::PREFER_POLLING,
        ),
        (SocketOption::SO_RCVMARK, FurtherSwitches::MARK),
        (SocketOption::SO_RCVPRIORITY, FurtherSwitches::PRIORITY),
    ];

    fn is_switch(option: SocketOption) -> bool {
        Extra::SWITCHES.iter().any(|(own, _)| *own == option)
    }

    /// Whether `option`, one of those that are on or off, is on.
    pub fn is_on(&self, option: SocketOption) -> bool {
        self.on >> option.0 & 1 != 0
    }

    /// Sets the one of these options that has an `int`. Who may do so is for
    /// the caller to check.
    pub fn set(&mut self, option: SocketOption, value: i32) -> Result<(), Errno> {
        match option {
            SocketOption::SO_MARK => self.mark = value as u32,
            SocketOption::SO_INCOMING_CPU => self.cpu = value,
            SocketOption::SO_BUSY_POLL if value >= 0 => self.polling = value,
            SocketOption::SO_BUSY_POLL_BUDGET if u16::try_from(value).is_ok() => {
                self.budget = value
            }
            SocketOption::SO_BUF_LOCK if value & !(Extra::SEND_LOCK | Extra::RECEIVE_LOCK) == 0 => {
                self.locks = value
            }
            SocketOption::SO_BUSY_POLL
            | SocketOption::SO_BUSY_POLL_BUDGET
            | SocketOption::SO_BUF_LOCK => return Err(Errno::EINVAL),
            _ if Extra::is_switch(option) => {
                let bit = 1 << option.0;
                self.on = self.on & !bit | if value != 0 { bit } else { 0 };
            }
            _ => return Err(Errno::ENOPROTOOPT),
        }
        Ok(())
    }

    /// What reading `option` gives, if it is one of these with an `int`.
    pub fn get(&self, option: SocketOption) -> Option<i32> {
        Some(match option {
            SocketOption::SO_MARK => self.mark as i32,
            SocketOption::SO_INCOMING_CPU => self.cpu,
            SocketOption::SO_BUSY_POLL => self.polling,
            SocketOption::SO_BUF_LOCK => self.locks,
            _ if Extra::is_switch(option) => self.is_on(option).into(),
            _ => return None,
        })
    }

    /// `SO_BUSY_POLL_BUDGET`, which no program can read.
    pub fn budget(&self) -> i32 {
        self.budget
    }

    /// Notes that a program chose the size of the buffer with this lock.
    pub fn lock(&mut self, lock: i32) {
        self.locks |= lock;
    }

    /// What the record has of them for `socket`, which had no room for `lost`
    /// frames.
    pub fn recorded(&self, socket: Holder, lost: u32) -> FurtherOptions {
        // Without `..`, as whoever adds a field has to see to it here.
        let Self {
            on: _,
            mark,
            rate,
            departures,
            cpu,
            polling,
            budget,
            locks,
        } = *self;
        let switches = Extra::SWITCHES.iter();
        let switches = switches.filter(|(option, _)| self.is_on(*option));
        FurtherOptions {
            socket,
            switches: switches.fold(FurtherSwitches::default(), |all, (_, one)| all.with(*one)),
            mark,
            rate,
            departures,
            cpu,
            // Neither is below zero.
            polling: polling as u32,
            budget: budget as u16,
            locks: [Extra::SEND_LOCK, Extra::RECEIVE_LOCK].map(|lock| locks & lock != 0),
            lost,
        }
    }

    pub fn arrived(left: &FurtherOptions) -> Result<Self, Why> {
        // Without `..`, as whoever adds a field has to see to it here.
        let FurtherOptions {
            socket: _,
            switches,
            mark,
            rate,
            departures,
            cpu,
            polling,
            budget,
            locks: [send, receive],
            lost: _,
        } = *left;
        if departures.is_some_and(|flags| flags & !3 != 0) {
            return Err(Why::Value("no such flags of SO_TXTIME"));
        }
        let on = Extra::SWITCHES.iter();
        let on = on.filter(|(_, one)| switches.contains(*one));
        let lock = |lock, is_on| if is_on { lock } else { 0 };
        Ok(Self {
            on: on.fold(0, |all, (option, _)| all | 1 << option.0),
            mark,
            rate,
            departures,
            cpu,
            polling: i32::try_from(polling).map_err(|_| Why::Value("so long a poll"))?,
            budget: budget.into(),
            locks: lock(Extra::SEND_LOCK, send) | lock(Extra::RECEIVE_LOCK, receive),
        })
    }
}

/// The `SOL_SOCKET` options of these sockets.
#[derive(Clone, Copy, Debug)]
pub struct Settings {
    /// `SO_SNDBUF` and `SO_RCVBUF`, doubled as Linux does.
    pub send_buffer: usize,
    pub receive_buffer: usize,
    pub receive_timeout: Option<Duration>,
    pub send_timeout: Option<Duration>,
    /// `SO_PASSCRED`: messages come with their sender's credentials.
    pub pass_cred: bool,
    /// `SO_RCVLOWAT`, which messages that come whole make nothing of.
    pub low_water: i32,
    pub kept: Kept,
    pub extra: Extra,
    pub stamps: Stamps,
}

impl Default for Settings {
    fn default() -> Settings {
        Settings {
            send_buffer: SEND_BUFFER.of_new() as usize,
            receive_buffer: RECEIVE_BUFFER.of_new() as usize,
            receive_timeout: None,
            send_timeout: None,
            pass_cred: false,
            low_water: 1,
            kept: Kept::default(),
            extra: Extra::default(),
            stamps: Stamps::default(),
        }
    }
}

impl Settings {
    pub fn recorded(&self) -> LinkOptions {
        // Without `..`, as whoever adds a field has to see to it here.
        let Self {
            send_buffer,
            receive_buffer,
            receive_timeout,
            send_timeout,
            pass_cred,
            low_water,
            kept,
            // In a section of its own, see `Extra::recorded`.
            extra: _,
            stamps,
        } = *self;
        LinkOptions {
            send_buffer: send_buffer as u64,
            receive_buffer: receive_buffer as u64,
            receive_timeout: receive_timeout.map(nanos),
            send_timeout: send_timeout.map(nanos),
            passes_credentials: pass_cred,
            low_water,
            kept: kept.into(),
            stamps: stamps.into(),
        }
    }

    /// Those of a socket with these `further` options, if it has some.
    pub fn arrived(left: &LinkOptions, further: Option<&FurtherOptions>) -> Result<Self, Why> {
        // Without `..`, as whoever adds a field has to see to it here.
        let LinkOptions {
            send_buffer,
            receive_buffer,
            receive_timeout,
            send_timeout,
            passes_credentials,
            low_water,
            kept,
            stamps,
        } = left;
        Ok(Self {
            send_buffer: *send_buffer as usize,
            receive_buffer: *receive_buffer as usize,
            receive_timeout: receive_timeout.map(Duration::from_nanos),
            send_timeout: send_timeout.map(Duration::from_nanos),
            pass_cred: *passes_credentials,
            low_water: *low_water,
            kept: kept.into(),
            extra: further.map_or_else(|| Ok(Extra::default()), Extra::arrived)?,
            stamps: stamps.try_into()?,
        })
    }
}

/// `SK_MEMINFO_*` of a socket: what waits to be read, both buffers, what
/// waits to be sent and what was dropped.
pub fn memory(received: usize, buffers: (usize, usize), sent: usize, drops: u32) -> [u32; 9] {
    let (receive, send) = buffers;
    [
        received as u32,
        receive as u32,
        sent as u32,
        send as u32,
        0,
        sent as u32,
        0,
        0,
        drops,
    ]
}

/// A control message to hand a receiver.
pub struct Control {
    pub level: u32,
    pub kind: u32,
    pub data: Vec<u8>,
}

/// What `SO_RXQ_OVFL`, `SO_RCVMARK` and `SO_RCVPRIORITY` tell of a packet, for
/// a socket that has them on: how many were lost before it, if any were, its
/// mark and its priority.
pub fn told(
    lost: Option<u32>,
    mark: Option<u32>,
    priority: Option<u32>,
) -> impl Iterator<Item = Control> {
    let all = [
        (SocketOption::SO_RXQ_OVFL, lost.filter(|&lost| lost != 0)),
        (SocketOption::SO_MARK, mark),
        (SocketOption::SO_PRIORITY, priority),
    ];
    all.into_iter().filter_map(|(kind, value)| {
        Some(Control {
            level: SocketOption::SOL_SOCKET.0,
            kind: kind.0,
            data: value?.to_ne_bytes().to_vec(),
        })
    })
}

/// What the control messages of `SOL_SOCKET` ask of one packet, in place of
/// what its socket has.
#[derive(Clone, Copy, Debug, Default)]
pub struct Wishes {
    /// `SCM_TXTIME`, in nanoseconds on `CLOCK_MONOTONIC`.
    pub departure: Option<u64>,
    pub mark: Option<u32>,
    pub priority: Option<u32>,
}

/// What a receive got besides the bytes it copied.
pub struct Received {
    /// The sender's address.
    pub from: Vec<u8>,
    pub copied: usize,
    /// The whole message's length.
    pub length: usize,
    pub control: Vec<Control>,
}

/// Takes the bytes of a received message: how many it could.
pub type Sink<'a> = &'a mut dyn FnMut(&[u8]) -> Result<usize, Errno>;

/// What the socket calls ask of a packet or netlink socket. Addresses are
/// whole `struct sockaddr`s.
pub trait LinkSocket: FileOps {
    fn net(&self) -> &Net;

    /// `SO_DOMAIN`, `SO_TYPE` and `SO_PROTOCOL`.
    fn domain(&self) -> u32;
    fn kind(&self) -> u32;
    fn protocol(&self) -> u32;

    fn settings(&self) -> Settings;
    fn set_settings(&self, change: &mut dyn FnMut(&mut Settings));
    fn take_error(&self) -> Option<Errno>;
    /// `SO_MEMINFO`
    fn memory(&self) -> [u32; 9];

    fn filter(&self) -> Filter;
    fn change_filter(
        &self,
        change: &mut dyn FnMut(&mut Filter) -> Result<(), Errno>,
    ) -> Result<(), Errno>;

    fn bind(&self, address: &[u8]) -> Result<(), Errno>;
    fn connect(&self, address: &[u8]) -> Result<(), Errno>;
    fn local_address(&self) -> Vec<u8>;
    fn peer_address(&self) -> Result<Vec<u8>, Errno>;

    /// Sends the `length` bytes `read` gives to `to`, or where the socket
    /// is bound or connected, as `wishes` say if it has packets.
    fn send(
        &self,
        length: usize,
        read: &mut dyn FnMut() -> Result<Bytes, Errno>,
        to: Option<&[u8]>,
        wishes: Wishes,
        flags: u32,
    ) -> Result<(), Errno>;

    /// Receives one message, at most `max` bytes of it, with the `MSG_*`
    /// flags of the call.
    fn recv(
        &self,
        max: usize,
        flags: u32,
        nonblocking: bool,
        sink: Sink,
    ) -> Result<Received, Errno>;

    /// An option of the socket's own level, for a caller with room for
    /// `room` bytes: its value and the length to report.
    fn option(&self, level: u32, name: u32, room: usize) -> Result<(Vec<u8>, usize), Errno>;
    fn set_option(&self, level: u32, name: u32, value: &[u8]) -> Result<(), Errno>;
}

/// Waits until `take` gives a message or an error, for no longer than
/// `timeout`, which a `nonblocking` caller does not wait at all.
pub fn wait<T>(
    head: &Head,
    timeout: Option<Duration>,
    nonblocking: bool,
    take: impl FnMut() -> Option<Result<T, Errno>>,
) -> Result<T, Errno> {
    wait_for(head, READABLE, timeout, nonblocking, take)
}

/// [`wait`], which looks again whenever `head` tells of `events`.
pub fn wait_for<T>(
    head: &Head,
    events: PollEvents,
    timeout: Option<Duration>,
    nonblocking: bool,
    mut take: impl FnMut() -> Option<Result<T, Errno>>,
) -> Result<T, Errno> {
    if let Some(result) = take() {
        return result;
    }
    if nonblocking {
        return Err(Errno::EAGAIN);
    }
    let deadline = timeout.map(|timeout| crate::time::now() + timeout);
    head.wait(events, deadline, Restart::unless_timed(deadline), take)?
        .ok_or(Errno::EAGAIN)?
}

/// The `int` an option's value starts with.
pub fn read_int(value: &[u8]) -> Result<i32, Errno> {
    let bytes = value.first_chunk().ok_or(Errno::EINVAL)?;
    Ok(i32::from_ne_bytes(*bytes))
}
