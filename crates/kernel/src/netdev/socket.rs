//! The sockets of the link layer: packet sockets and netlink. Their
//! addresses, options and control messages are bytes the socket reads and
//! writes itself, so the socket calls handle both as one [`LinkSocket`].

use alloc::vec::Vec;
use core::time::Duration;

use abi::Errno;
use buffer::Bytes;
use vfs::{FileOps, PollEvents};

use crate::{
    inet::{filter::Filter, udp::DEFAULT_BUFFER},
    namespace::Net,
    poll::Head,
    process::signal::Restart,
    stamp::Stamps,
};

/// What a queued message costs besides its bytes, about what Linux charges
/// a socket for an `sk_buff`, so that a flood of short ones fills the
/// queue too.
pub const OVERHEAD: usize = 576;

pub const READABLE: PollEvents = PollEvents(PollEvents::IN.0 | PollEvents::RDNORM.0);
pub const WRITABLE: PollEvents = PollEvents(PollEvents::OUT.0 | PollEvents::WRNORM.0);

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
    pub priority: u32,
    pub stamps: Stamps,
}

impl Default for Settings {
    fn default() -> Settings {
        Settings {
            send_buffer: DEFAULT_BUFFER,
            receive_buffer: DEFAULT_BUFFER,
            receive_timeout: None,
            send_timeout: None,
            pass_cred: false,
            priority: 0,
            stamps: Stamps::default(),
        }
    }
}

/// A control message to hand a receiver.
pub struct Control {
    pub level: u32,
    pub kind: u32,
    pub data: Vec<u8>,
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
    /// is bound or connected.
    fn send(
        &self,
        length: usize,
        read: &mut dyn FnMut() -> Result<Bytes, Errno>,
        to: Option<&[u8]>,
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
