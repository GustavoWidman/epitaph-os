//! The private socket and the connection to the system bus. Each peer owns its
//! authentication, one incoming frame and a bounded queue of outgoing bytes.

use std::collections::{HashSet, VecDeque};
use std::io::{self, Write};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::rc::Rc;

use dbus::auth::{Client, Server, Status};
use dbus::{field, Header, Kind, Limits, Message, Value};
use unit::bus::system::{activation_failure, Delivery, SystemBus, TIMEOUT};
use unit::bus::{self, Caller, Dispatch};
use unit::manager::{Action, Event, JobId, Pid, Refusal, UnitId};
use unit::value::Usec;

use super::cgroups::Headroom;
use super::file_calls::{Held, Return};
use super::generators::Asker;
use super::{owner_of, sockets, unit_behind, Init, Source};
use crate::sys;

const SOCKET: &str = "/run/systemd/private";
const CONNECTIONS_MAX: usize = 4096;
const INPUT_MAX: usize = 64 * 1024;
pub(super) const OUTPUT_MAX: usize = 4 * 1024 * 1024;
const FDS_MAX: u32 = 64;

pub(super) fn listen() -> io::Result<OwnedFd> {
    sys::private_listener(|| sockets::unix(SOCKET, libc::SOCK_STREAM))
}

#[derive(Default)]
pub(super) struct Bus {
    peers: HashSet<u64>,
    serial: u32,
    system: Option<System>,
}

struct System {
    token: u64,
    protocol: SystemBus,
    blocked: Option<Usec>,
}

enum Auth {
    Connecting,
    Private(Server),
    System(Client),
}

enum Pending {
    Call {
        client: u64,
        serial: u32,
        destination: Option<String>,
    },
    Activation(String),
}

impl Bus {
    pub(super) fn deadline(&self) -> Option<Usec> {
        let system = self.system.as_ref()?;
        system
            .protocol
            .deadline()
            .into_iter()
            .chain(system.blocked)
            .min()
    }

    /// All private peers see the same sender. Encode a broadcast only once.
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
    auth: Auth,
    status: Status,
    frame: Vec<u8>,
    length: Option<usize>,
    descriptors: Vec<OwnedFd>,
    output: VecDeque<Rc<[u8]>>,
    offset: usize,
    queued: usize,
    /// The manager answers a request in the same turn, even when the job
    /// itself will take longer. Only one call per peer is in flight.
    pending: Option<Pending>,
}

impl Peer {
    fn new(socket: UnixStream, pid: Pid, auth: Auth) -> Self {
        Self {
            socket,
            pid,
            auth,
            status: Status::Pending,
            frame: Vec::new(),
            length: None,
            descriptors: Vec::new(),
            output: VecDeque::new(),
            offset: 0,
            queued: 0,
            pending: None,
        }
    }

    pub(super) fn interest(&self) -> i32 {
        if matches!(self.auth, Auth::Connecting) {
            libc::EPOLLOUT
        } else if self.output.is_empty() {
            libc::EPOLLIN
        } else {
            libc::EPOLLIN | libc::EPOLLOUT
        }
    }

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
        if matches!(self.auth, Auth::Connecting) {
            // Writability reports both successful and failed connects.
            if self.socket.take_error().map_err(|_| ())?.is_some() {
                return Err(());
            }
            let mut auth = SystemBus::authentication();
            self.queue(auth.feed(&[]).map_err(|_| ())?.send.into())?;
            self.auth = Auth::System(auth);
            return Ok(None);
        }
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
                let step = match &mut self.auth {
                    Auth::Connecting => return Err(()),
                    Auth::Private(server) => server.feed(bytes),
                    Auth::System(client) => client.feed(bytes),
                }
                .map_err(|_| ())?;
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
    pub(super) fn accept_bus(&mut self, listening: u64, listener: &OwnedFd) {
        let Some(socket) = self.accept(listening, listener) else {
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
        let peer = Peer::new(
            socket.into(),
            sender.pid,
            Auth::Private(Server::new(sender.uid, guid, true)),
        );
        if let Some(token) = self.add_or_say(Source::BusPeer(Box::new(peer))) {
            self.bus.peers.insert(token);
        }
    }

    fn recheck_bus(&mut self) {
        if !self.manager.bus_running() {
            if let Some(system) = &self.bus.system {
                self.disconnect(system.token);
            }
        } else if self.bus.system.is_none() {
            if let Err(error) = self.join_bus() {
                self.say(
                    None,
                    4,
                    format!("cannot connect to the system bus: {error}"),
                );
            }
        }
    }

    fn join_bus(&mut self) -> io::Result<()> {
        let peer = Peer::new(sys::system_bus()?, 0, Auth::Connecting);
        let token = self.add(Source::BusPeer(Box::new(peer)))?;
        let now = sys::clock().monotonic;
        let mut protocol = SystemBus::new(now);
        for (unit, name) in self.manager.bus_names() {
            protocol.watch(now, unit, Some(name.into()));
        }
        self.bus.system = Some(System {
            token,
            protocol,
            blocked: None,
        });
        Ok(())
    }

    pub(super) fn watch_bus_name(&mut self, unit: UnitId, name: Option<String>) {
        let Some(system) = &mut self.bus.system else {
            return;
        };
        let token = system.token;
        for message in system.protocol.watch(sys::clock().monotonic, unit, name) {
            self.send_bus(token, message);
        }
    }

    pub(super) fn tell_controller(&mut self, request: &Action) {
        let Some(system) = &self.bus.system else {
            return;
        };
        let token = system.token;
        for signal in self.manager.bus_signals(request) {
            self.send_bus(token, signal);
        }
    }

    pub(super) fn bus_name_pid(&mut self, unit: UnitId, owner: &str) {
        if let Some(system) = &mut self.bus.system {
            let token = system.token;
            let message = system
                .protocol
                .owner_pid(sys::clock().monotonic, unit, owner);
            self.send_bus(token, message);
        }
    }

    /// The number of the question, or `None` without a bus to ask on.
    pub(super) fn ask_polkit(&mut self, call: &Message) -> Option<u32> {
        let system = self.bus.system.as_mut()?;
        let token = system.token;
        let (question, message) = system.protocol.ask_polkit(call);
        self.send_bus(token, message);
        Some(question)
    }

    pub(super) fn expire_bus(&mut self) {
        if self
            .bus
            .deadline()
            .is_some_and(|at| at <= sys::clock().monotonic)
        {
            if let Some(system) = &self.bus.system {
                self.disconnect(system.token);
                self.say(None, 4, "system bus timed out");
            }
        }
    }

    fn disconnect(&mut self, token: u64) {
        if self.bus.system.as_ref().is_some_and(|s| s.token == token) {
            if let Some(system) = self.bus.system.take() {
                for client in system.protocol.clients() {
                    self.manager.disconnect(client);
                    self.file_calls.forget(client);
                }
                self.manager.lost_bus();
            }
        } else if !self.bus.peers.remove(&token) {
            return;
        }
        self.sources.remove(&token);
        self.manager.disconnect(token);
        self.file_calls.forget(token);
        // Dropping the last reference can make a unit collectable.
        // Disconnect may itself be inside a broadcast.
        self.events.push_back(Event::Tick);
    }

    pub(super) fn serve_bus(&mut self, token: u64, events: u32) {
        self.catch_up();
        let Some(Source::BusPeer(peer)) = self.sources.get_mut(&token) else {
            return;
        };
        if events & libc::EPOLLIN as u32 == 0
            && events & (libc::EPOLLERR | libc::EPOLLHUP) as u32 != 0
        {
            return self.disconnect(token);
        }
        let authenticating = peer.status == Status::Pending;
        let message = match peer.read() {
            Ok(message) => message,
            Err(()) => return self.disconnect(token),
        };
        let pid = peer.pid;
        let descriptors = if message.is_some() {
            std::mem::take(&mut peer.descriptors)
        } else {
            vec![]
        };
        if matches!(peer.auth, Auth::System(_)) {
            if authenticating && peer.status != Status::Pending {
                if let Some(system) = &self.bus.system {
                    self.send_bus(token, system.protocol.hello());
                }
            }
            if let Some(message) = message {
                self.system_message(token, message, descriptors);
            }
        } else if let Some(call) = message.filter(|m| m.header.kind == Kind::MethodCall) {
            self.bus_call(Held {
                token,
                client: token,
                uid: Some(0),
                pid,
                call,
                descriptors,
            });
        }
        self.write_bus(token);
    }

    /// Sends what waits for a peer, as far as it takes that.
    fn write_bus(&mut self, token: u64) {
        // A reply or a signal may already have overflowed the peer's queue.
        let Some(Source::BusPeer(peer)) = self.sources.get_mut(&token) else {
            return;
        };
        let queued = peer.queued;
        if peer.write().is_err() {
            return self.disconnect(token);
        }
        if let Some(system) = self.bus.system.as_mut().filter(|s| s.token == token) {
            if peer.queued == 0 {
                system.blocked = None;
            } else if queued != peer.queued || system.blocked.is_none() {
                system.blocked = Some(sys::clock().monotonic.saturating_add(TIMEOUT));
            }
        }
        if self
            .epoll
            .modify(&peer.socket, peer.interest(), token)
            .is_err()
        {
            self.disconnect(token);
        }
    }

    fn system_message(&mut self, token: u64, message: Message, descriptors: Vec<OwnedFd>) {
        let Some(system) = self.bus.system.as_mut() else {
            return;
        };
        let Ok(deliveries) = system.protocol.receive(
            sys::clock().monotonic,
            &mut self.last_token,
            message,
            descriptors,
        ) else {
            return self.disconnect(token);
        };
        for delivery in deliveries {
            if !self.sources.contains_key(&token) {
                break;
            }
            match delivery {
                Delivery::Send(message) => self.send_bus(token, message),
                Delivery::Call {
                    client,
                    uid,
                    pid,
                    message,
                    descriptors,
                } => self.bus_call(Held {
                    token,
                    client,
                    uid,
                    pid,
                    call: message,
                    descriptors,
                }),
                Delivery::Verdict { question, refusal } => self.polkit_says(question, refusal),
                Delivery::Owner {
                    unit,
                    owner,
                    from_signal,
                } => {
                    self.handle(Event::BusName {
                        unit,
                        owner,
                        from_signal,
                    });
                }
                Delivery::OwnerPid { unit, pid } => {
                    if let Some(pid) = self.daemon_pid(unit, pid) {
                        self.handle(Event::BusNamePid { unit, pid });
                    }
                }
                Delivery::Left(client) => {
                    self.manager.disconnect(client);
                    self.file_calls.forget(client);
                    self.events.push_back(Event::Tick);
                }
                Delivery::Activate(name) => match self.manager.activation(token, &name) {
                    Ok(event) => {
                        if let Some(Source::BusPeer(peer)) = self.sources.get_mut(&token) {
                            peer.pending = Some(Pending::Activation(name));
                        }
                        self.handle(event);
                    }
                    Err(error) => self.send_bus(token, activation_failure(&name, error)),
                },
            }
        }
    }

    /// Serves a call, or keeps it until the client's calls about unit files
    /// have their answers.
    pub(super) fn bus_call(&mut self, call: Held) {
        let holds = self.file_calls.holds(&call);
        if holds == Some(true) {
            return self.file_calls.hold(call);
        }
        let Held {
            token,
            client,
            uid,
            pid,
            call,
            descriptors,
        } = call;
        let descriptors = descriptors.into_iter().map(Rc::new).collect::<Vec<_>>();
        let caller = Caller {
            client,
            pid,
            stream: &|index, write| {
                descriptors
                    .get(index as usize)
                    .filter(|fd| sys::stream_access(fd, write))
                    .cloned()
            },
            resolve: &|id| super::cgroups::resolve(id, &descriptors),
            uid,
            owner: &|name| owner_of(&self.owners, name),
            owns: &|pid, uid| {
                super::cgroups::owned_by(pid, uid).map_err(|error| {
                    (
                        bus::Error::Failed,
                        format!("Cannot check owner of process {pid}: {error}"),
                    )
                })
            },
            unit_of: &|manager, pid| unit_behind(&self.children, manager, pid),
            environment: &self.environment,
            measure: &|name| {
                (
                    self.cgroups.usage(name, &mut Headroom::default()),
                    self.stored.get(name).map_or(0, Vec::len),
                )
            },
        };
        // Private callers can supply arbitrary SENDER headers. Route only
        // on the connection on which the driver stamped that field.
        let destination = match call.header.field(field::SENDER) {
            Some(Value::String(name)) if token != client => Some(name.clone()),
            _ => None,
        };
        let wants_reply = call.header.flags & 1 == 0;
        if holds.is_none() {
            if wants_reply {
                self.send_reply(token, destination, bus::busy(call.header.serial));
            }
            return;
        }
        let event = match self.manager.dispatch(&call, &caller) {
            Dispatch::Reply(message) => {
                if let Some(system) = self.bus.system.as_mut().filter(|s| s.token == token) {
                    system.protocol.answered(client, &call, &message);
                }
                self.handle(Event::Tick);
                if wants_reply {
                    self.send_reply(token, destination, message);
                }
                return;
            }
            Dispatch::Event(event) => event,
            Dispatch::Files(files) => {
                let to = Return {
                    token,
                    client,
                    destination,
                    wanted: wants_reply,
                };
                return self.file_call(to, uid, files, &call);
            }
        };
        if let Some(Source::BusPeer(peer)) = self.sources.get_mut(&token) {
            peer.pending = wants_reply.then_some(Pending::Call {
                client,
                serial: call.header.serial,
                destination,
            });
        }
        match event {
            Event::DaemonReload => {
                if self.reload() {
                    self.catch_up();
                    self.bus_reply(client, Ok(None));
                } else {
                    self.defer_reload_reply(token);
                }
            }
            Event::ResetFailed(_) => {
                self.handle(event);
                self.bus_reply(client, Ok(None));
            }
            _ => self.handle(event),
        }
    }

    /// Keeps what the reply to a reload needs until generators have run: the
    /// peer may make other calls meanwhile.
    fn defer_reload_reply(&mut self, token: u64) {
        let Some(Source::BusPeer(peer)) = self.sources.get_mut(&token) else {
            return;
        };
        match peer.pending.take() {
            Some(Pending::Call {
                serial,
                destination,
                ..
            }) => self.await_reload(Asker::Bus {
                token,
                destination,
                serial,
            }),
            other => peer.pending = other,
        }
    }

    pub(super) fn bus_reply(&mut self, client: u64, result: Result<Option<JobId>, Refusal>) {
        let token = if self.bus.peers.contains(&client) {
            client
        } else if let Some(system) = &self.bus.system {
            system.token
        } else {
            return;
        };
        let Some(Source::BusPeer(peer)) = self.sources.get_mut(&token) else {
            return;
        };
        match peer.pending.take() {
            Some(Pending::Call {
                client: owner,
                serial,
                destination,
            }) if owner == client => {
                let is_job = matches!(result, Ok(Some(_)));
                self.send_reply(token, destination, bus::reply(serial, result));
                // The job only runs after this, and starts processes.
                if is_job {
                    self.write_bus(token);
                }
            }
            Some(Pending::Activation(name)) if token == client => {
                if let Err(error) = result {
                    self.send_bus(token, activation_failure(&name, error));
                }
            }
            other => peer.pending = other,
        }
    }

    pub(super) fn send_reply(
        &mut self,
        token: u64,
        destination: Option<String>,
        mut message: Message,
    ) {
        if let Some(name) = destination {
            message = message.destination(&name);
        }
        self.send_bus(token, message);
    }

    fn send_bus(&mut self, token: u64, mut message: Message) {
        let encoded = if let Some(system) = self.bus.system.as_mut().filter(|s| s.token == token) {
            if message.header.kind != Kind::MethodCall {
                message = system.protocol.outgoing(message);
            }
            message
                .encode(Limits {
                    max_message: OUTPUT_MAX,
                    max_fds: 0,
                })
                .map(Rc::from)
        } else {
            self.bus.encode(message)
        };
        match encoded {
            Ok(bytes) => self.enqueue_bus(token, bytes),
            Err(_) => self.disconnect(token),
        }
    }

    fn enqueue_bus(&mut self, token: u64, bytes: Rc<[u8]>) {
        let Some(Source::BusPeer(peer)) = self.sources.get_mut(&token) else {
            return;
        };
        let idle = peer.output.is_empty();
        if idle {
            if let Some(system) = self.bus.system.as_mut().filter(|s| s.token == token) {
                system.blocked = Some(sys::clock().monotonic.saturating_add(TIMEOUT));
            }
        }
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

    pub(super) fn broadcast(&mut self, action: &Action, requester: Option<u64>) {
        if matches!(action, Action::UnitChanged(_)) {
            self.recheck_bus();
        }
        let system = self
            .bus
            .system
            .as_ref()
            .filter(|s| {
                s.protocol.wants(action, requester) || s.protocol.tracks(&self.manager, action)
            })
            .map(|s| s.token);
        if self.bus.peers.is_empty() && system.is_none() {
            return;
        }
        let ready: Vec<_> = self.bus.peers.iter().copied().filter(|token| {
            matches!(self.sources.get(token), Some(Source::BusPeer(peer)) if peer.status != Status::Pending)
        }).collect();
        if ready.is_empty() && system.is_none() {
            return;
        }
        for signal in self.manager.bus_signals(action) {
            if let Some(token) = system {
                self.send_bus(token, signal.clone());
            }
            if !ready.is_empty() {
                let Ok(bytes) = self.bus.encode(signal) else {
                    continue;
                };
                for &token in &ready {
                    self.enqueue_bus(token, bytes.clone());
                }
            }
        }
    }
}
