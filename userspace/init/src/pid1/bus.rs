//! Direct D-Bus connections to the system manager. Each peer owns its
//! authentication, one incoming frame and a bounded queue of outgoing bytes.

use std::collections::{HashSet, VecDeque};
use std::io::{self, Write};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::rc::Rc;

use dbus::auth::{Server, Status};
use dbus::{field, Header, Kind, Limits, Message, Value};
use unit::bus::{self, Caller, Dispatch};
use unit::manager::{Action, Event, JobId, Pid, Refusal};

use super::{sockets, unit_behind, Init, Source};
use crate::sys;

const SOCKET: &str = "/run/systemd/private";
const CONNECTIONS_MAX: usize = 4096;
const INPUT_MAX: usize = 64 * 1024;
const OUTPUT_MAX: usize = 4 * 1024 * 1024;
const FDS_MAX: u32 = 64;

pub(super) fn listen() -> io::Result<OwnedFd> {
    sys::private_listener(|| sockets::unix(SOCKET, libc::SOCK_STREAM))
}

#[derive(Default)]
pub(super) struct Bus {
    peers: HashSet<u64>,
    serial: u32,
}

impl Bus {
    /// All peers see the same sender. Encode a broadcast only once.
    fn encode(&mut self, mut message: Message) -> Result<Rc<[u8]>, dbus::Error> {
        self.serial = self.serial.wrapping_add(1).max(1);
        message.header.serial = self.serial;
        message.header.fields.push((
            field::SENDER,
            Value::String("org.freedesktop.systemd1".into()),
        ));
        message
            .encode(Limits {
                max_message: OUTPUT_MAX,
                max_fds: 0,
            })
            .map(Rc::from)
    }
}

pub(super) struct Peer {
    pub socket: UnixStream,
    pid: Pid,
    auth: Server,
    status: Status,
    frame: Vec<u8>,
    length: Option<usize>,
    descriptors: Vec<OwnedFd>,
    output: VecDeque<Rc<[u8]>>,
    offset: usize,
    queued: usize,
    /// The manager answers a request in the same turn, even when the job
    /// itself will take longer. Only one call per peer is in flight.
    pending: Option<u32>,
}

impl Peer {
    fn queue(&mut self, bytes: Rc<[u8]>) -> Result<(), ()> {
        if bytes.len() > OUTPUT_MAX - self.queued {
            return Err(());
        }
        if !bytes.is_empty() {
            self.queued += bytes.len();
            self.output.push_back(bytes);
        }
        Ok(())
    }

    fn write(&mut self) -> Result<(), ()> {
        // Bound the work per turn even when the peer keeps draining.
        for _ in 0..64 {
            let Some(bytes) = self.output.front() else {
                break;
            };
            match self.socket.write(&bytes[self.offset..]) {
                Ok(0) => return Err(()),
                Ok(count) => {
                    self.queued -= count;
                    self.offset += count;
                    if self.offset == bytes.len() {
                        self.output.pop_front();
                        self.offset = 0;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return Err(()),
            }
        }
        Ok(())
    }

    fn read(&mut self) -> Result<Option<Message>, ()> {
        let mut buffer = [0u8; 8192];
        for _ in 0..32 {
            // Stop exactly at a frame boundary so SCM_RIGHTS can never be
            // attributed to the next call. A read containing BEGIN can also
            // contain at most the first 15 bytes of the fixed header.
            let left = self.length.unwrap_or(16) - self.frame.len();
            let size = buffer.len().min(left);
            let packet = match sys::receive(&self.socket, &mut buffer[..size]) {
                Ok(packet) if packet.length > 0 && !packet.truncated => packet,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                _ => return Err(()),
            };
            let mut bytes = &buffer[..packet.length];
            if self.status == Status::Pending {
                let step = self.auth.feed(bytes).map_err(|_| ())?;
                self.queue(step.send.into())?;
                self.status = step.status;
                bytes = &bytes[step.consumed..];
            }
            let limits = Limits {
                max_message: INPUT_MAX,
                max_fds: if self.status == (Status::Ready { unix_fd: true }) {
                    FDS_MAX
                } else {
                    0
                },
            };
            if !packet.descriptors.is_empty() && bytes.is_empty() {
                return Err(());
            }
            self.descriptors.extend(packet.descriptors);
            if self.descriptors.len() > limits.max_fds as usize {
                return Err(());
            }
            self.frame.extend_from_slice(bytes);
            if self.length.is_none() && self.frame.len() == 16 {
                let (_, length) = Header::lengths(&self.frame, limits).map_err(|_| ())?;
                self.length = Some(length);
            }
            if self.length == Some(self.frame.len()) {
                let call = Message::parse(&self.frame, limits).map_err(|_| ())?;
                if call.header.unix_fds() as usize != self.descriptors.len() {
                    return Err(());
                }
                self.frame.clear();
                self.length = None;
                return Ok(Some(call));
            }
        }
        Ok(None)
    }
}

impl Init {
    pub(super) fn accept_bus(&mut self, listener: &OwnedFd) {
        let Ok(socket) = sys::accept(listener, libc::SOCK_NONBLOCK) else {
            return;
        };
        if self.bus.peers.len() >= CONNECTIONS_MAX {
            return;
        }
        let Ok(sender) = sys::peer(&socket) else {
            return;
        };
        if sender.uid != 0 {
            return;
        }
        let guid = u128::from_str_radix(&self.host.boot_id, 16)
            .unwrap_or_default()
            .to_be_bytes();
        let peer = Peer {
            socket: socket.into(),
            pid: sender.pid,
            auth: Server::new(sender.uid, guid, true),
            status: Status::Pending,
            frame: Vec::new(),
            length: None,
            descriptors: Vec::new(),
            output: VecDeque::new(),
            offset: 0,
            queued: 0,
            pending: None,
        };
        if let Some(token) = self.add_or_say(Source::BusPeer(Box::new(peer))) {
            self.bus.peers.insert(token);
        }
    }

    fn disconnect(&mut self, token: u64) {
        if self.bus.peers.remove(&token) {
            self.sources.remove(&token);
            self.manager.disconnect(token);
            // Dropping the last reference can make a unit collectable.
            // Disconnect may itself be inside a broadcast.
            self.events.push_back(Event::Tick);
        }
    }

    pub(super) fn serve_bus(&mut self, token: u64, events: u32) {
        let Some(Source::BusPeer(peer)) = self.sources.get_mut(&token) else {
            return;
        };
        if events & libc::EPOLLIN as u32 == 0
            && events & (libc::EPOLLERR | libc::EPOLLHUP) as u32 != 0
        {
            return self.disconnect(token);
        }
        let call = match peer.read() {
            Ok(call) => call,
            Err(()) => return self.disconnect(token),
        };
        if let Some(call) = call.as_ref().filter(|m| m.header.kind == Kind::MethodCall) {
            let pid = peer.pid;
            let descriptors = std::mem::take(&mut peer.descriptors)
                .into_iter()
                .map(Rc::new)
                .collect::<Vec<_>>();
            self.bus_call(token, pid, call, &descriptors);
        }
        // A reply or a signal may already have overflowed the peer's queue.
        let Some(Source::BusPeer(peer)) = self.sources.get_mut(&token) else {
            return;
        };
        if call.is_some() {
            peer.descriptors.clear();
        }
        if peer.write().is_err() {
            return self.disconnect(token);
        }
        let out = if peer.output.is_empty() {
            0
        } else {
            libc::EPOLLOUT
        };
        if self
            .epoll
            .modify(&peer.socket, libc::EPOLLIN | out, token)
            .is_err()
        {
            self.disconnect(token);
        }
    }

    fn bus_call(&mut self, client: u64, pid: Pid, call: &Message, descriptors: &[Rc<OwnedFd>]) {
        self.catch_up();
        let caller = Caller {
            client,
            pid,
            resolve: &|id| super::cgroups::resolve(id, descriptors),
            unit_of: &|manager, pid| unit_behind(&self.children, manager, pid),
            environment: self.programs.environment(),
            measure: &|name| {
                (
                    self.cgroups.usage(name),
                    self.stored.get(name).map_or(0, Vec::len),
                )
            },
        };
        let wants_reply = call.header.flags & 1 == 0;
        let event = match self.manager.dispatch(call, &caller) {
            Dispatch::Reply(message) => {
                // A lookup can load units and leave changes to announce.
                self.handle(Event::Tick);
                if wants_reply {
                    self.send_bus(client, message);
                }
                return;
            }
            Dispatch::Event(event) => event,
        };
        if let Some(Source::BusPeer(peer)) = self.sources.get_mut(&client) {
            peer.pending = wants_reply.then_some(call.header.serial);
        }
        match event {
            Event::DaemonReload => {
                self.reload();
                self.catch_up();
                self.bus_reply(client, Ok(None));
            }
            Event::ResetFailed(_) => {
                self.handle(event);
                self.bus_reply(client, Ok(None));
            }
            _ => self.handle(event),
        }
    }

    pub(super) fn bus_reply(&mut self, token: u64, result: Result<Option<JobId>, Refusal>) {
        if let Some(Source::BusPeer(peer)) = self.sources.get_mut(&token) {
            if let Some(serial) = peer.pending.take() {
                self.send_bus(token, bus::reply(serial, result));
            }
        }
    }

    fn send_bus(&mut self, token: u64, message: Message) {
        match self.bus.encode(message) {
            Ok(bytes) => self.enqueue_bus(token, bytes),
            Err(_) => self.disconnect(token),
        }
    }

    fn enqueue_bus(&mut self, token: u64, bytes: Rc<[u8]>) {
        let Some(Source::BusPeer(peer)) = self.sources.get_mut(&token) else {
            return;
        };
        let idle = peer.output.is_empty();
        if peer.queue(bytes).is_err()
            || idle
                && self
                    .epoll
                    .modify(&peer.socket, libc::EPOLLIN | libc::EPOLLOUT, token)
                    .is_err()
        {
            self.disconnect(token);
        }
    }

    pub(super) fn broadcast(&mut self, action: &Action) {
        if self.bus.peers.is_empty() {
            return;
        }
        let ready: Vec<_> = self.bus.peers.iter().copied().filter(|token| {
            matches!(self.sources.get(token), Some(Source::BusPeer(peer)) if peer.status != Status::Pending)
        }).collect();
        if ready.is_empty() {
            return;
        }
        for signal in self.manager.bus_signals(action) {
            if let Ok(bytes) = self.bus.encode(signal) {
                for &token in &ready {
                    self.enqueue_bus(token, bytes.clone());
                }
            }
        }
    }
}
