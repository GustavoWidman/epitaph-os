//! The Varlink server in PID 1.
//!
//! Accepts non-blocking connections on the main `epoll` loop with bounded
//! per-connection buffers and a cap on simultaneous peers. The interfaces are
//! the same on all of its sockets, each of which is where the callers of one
//! look for it: `io.systemd.ManagedOOM`, to whose cgroup updates only
//! `systemd-oomd.service` may subscribe, `io.systemd.UserDatabase`, and
//! `io.systemd.Manager`.

use std::collections::{HashSet, VecDeque};
use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::Path;

use unit::entries;
use unit::manager::{Pid, UnitId};
use unit::quota::{Limits, Place, Quota};
use unit::varlink::{describe, users, Decoder, Dispatch, Request, INPUT_MAX, OUTPUT_MAX, SOCKET};

use super::{sockets, unit_behind, Init, Source, ACCEPTS};
use crate::sys;

const CONNECTIONS: Limits = Limits {
    total: 128,
    others: 96,
    each: 32,
};

pub(super) const SOCKETS: [&str; 3] = [SOCKET, describe::SOCKET, users::SOCKET];

pub(super) fn listen(path: &str) -> io::Result<OwnedFd> {
    if let Some(parent) = Path::new(path).parent() {
        super::directories::make_directories(&parent.to_string_lossy())?;
    }
    let listener = sys::public_listener(|| sockets::unix(path, libc::SOCK_STREAM))?;
    fs::set_permissions(path, PermissionsExt::from_mode(0o666))?;
    Ok(listener)
}

pub(super) struct Varlink {
    peers: HashSet<u64>,
    places: Quota,
    subscriber: Option<u64>,
}

impl Default for Varlink {
    fn default() -> Varlink {
        Varlink {
            peers: HashSet::new(),
            places: Quota::new(CONNECTIONS),
            subscriber: None,
        }
    }
}

pub(super) struct Peer {
    pub socket: UnixStream,
    pid: Pid,
    decoder: Decoder,
    output: VecDeque<Vec<u8>>,
    offset: usize,
    queued: usize,
    eof: bool,
    subscribed: bool,
    _place: Place,
}

impl Peer {
    fn queue(&mut self, bytes: Vec<u8>) -> Result<(), ()> {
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

    fn drain_requests(&mut self, requests: &mut Vec<Request>) -> Result<(), ()> {
        loop {
            match self.decoder.next_message() {
                Ok(Some(request)) => requests.push(request),
                Ok(None) => return Ok(()),
                Err(_) => return Err(()),
            }
        }
    }

    fn read(&mut self) -> Result<Vec<Request>, ()> {
        let mut requests = Vec::new();
        if self.eof {
            return Ok(requests);
        }
        let mut buffer = [0u8; 8192];
        for _ in 0..32 {
            let room = self.decoder.remaining_capacity();
            if room == 0 {
                return Err(());
            }
            let size = buffer.len().min(room);
            match self.socket.read(&mut buffer[..size]) {
                Ok(0) => {
                    self.eof = true;
                    break;
                }
                Ok(count) => {
                    if self.subscribed {
                        return Err(());
                    }
                    self.decoder.feed(&buffer[..count]).map_err(|_| ())?;
                    self.drain_requests(&mut requests)?;
                    if !requests.is_empty() {
                        break;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return Err(()),
            }
        }
        if self.eof && self.decoder.finish().is_err() {
            return Err(());
        }
        Ok(requests)
    }
}

/// Whether another kernel started the one that runs. That may change while this
/// process goes on.
fn is_from_a_kernel() -> bool {
    let line = fs::read_to_string("/proc/cmdline").unwrap_or_default();
    entries::is_from_a_kernel(&line)
}

impl Init {
    pub(super) fn accept_varlink(&mut self, listening: u64, listener: &OwnedFd) {
        for _ in 0..ACCEPTS {
            let Some(socket) = self.accept(listening, listener) else {
                break;
            };
            let Ok(sender) = sys::peer(&socket) else {
                continue;
            };
            let Some(place) = self.varlink.places.take(sender.uid) else {
                continue;
            };
            let peer = Peer {
                socket: socket.into(),
                pid: sender.pid,
                decoder: Decoder::new(INPUT_MAX),
                output: VecDeque::new(),
                offset: 0,
                queued: 0,
                eof: false,
                subscribed: false,
                _place: place,
            };
            if let Some(token) = self.add_or_say(Source::VarlinkPeer(Box::new(peer))) {
                self.varlink.peers.insert(token);
            }
        }
    }

    fn disconnect_varlink(&mut self, token: u64) {
        if self.varlink.subscriber == Some(token) {
            self.varlink.subscriber = None;
        }
        if self.varlink.peers.remove(&token) {
            self.sources.remove(&token);
        }
    }

    pub(super) fn serve_varlink(&mut self, token: u64, events: u32) {
        let (pid, requests) = {
            let Some(Source::VarlinkPeer(peer)) = self.sources.get_mut(&token) else {
                return;
            };
            if events & libc::EPOLLIN as u32 == 0
                && events & (libc::EPOLLERR | libc::EPOLLHUP) as u32 != 0
            {
                return self.disconnect_varlink(token);
            }
            let requests = match peer.read() {
                Ok(requests) => requests,
                Err(()) => return self.disconnect_varlink(token),
            };
            (peer.pid, requests)
        };

        if !requests.is_empty() {
            self.catch_up();
        }

        let mut iter = requests.into_iter();
        while let Some(request) = iter.next() {
            if self.varlink.subscriber == Some(token) {
                return self.disconnect_varlink(token);
            }
            let caller = unit_behind(&self.children, &self.manager, pid);
            let has_subscriber = self.varlink.subscriber.is_some();
            let answer = users::dispatch(&request, &self.dynamic_users)
                .or_else(|| describe::dispatch(&request, is_from_a_kernel()))
                .unwrap_or_else(|| {
                    self.manager
                        .dispatch_varlink(&request, caller.as_ref(), has_subscriber)
                });
            match answer {
                Dispatch::Reply(reply) => {
                    if reply.subscribe {
                        let extra_input = iter.next().is_some()
                            || matches!(
                                self.sources.get(&token),
                                Some(Source::VarlinkPeer(peer)) if peer.decoder.buffered() > 0
                            );
                        if extra_input {
                            return self.disconnect_varlink(token);
                        }
                        self.varlink.subscriber = Some(token);
                        if let Some(Source::VarlinkPeer(peer)) = self.sources.get_mut(&token) {
                            peer.subscribed = true;
                        }
                    }
                    let queued = match self.sources.get_mut(&token) {
                        Some(Source::VarlinkPeer(peer)) => peer.queue(reply.bytes).is_ok(),
                        _ => false,
                    };
                    if !queued {
                        return self.disconnect_varlink(token);
                    }
                }
                Dispatch::NoReply => {}
                Dispatch::Close => return self.disconnect_varlink(token),
            }
        }

        let Some(Source::VarlinkPeer(peer)) = self.sources.get_mut(&token) else {
            return;
        };
        if peer.write().is_err() {
            return self.disconnect_varlink(token);
        }
        if peer.eof && peer.output.is_empty() {
            return self.disconnect_varlink(token);
        }
        let read_event = if peer.eof { 0 } else { libc::EPOLLIN };
        let write_event = if peer.output.is_empty() {
            0
        } else {
            libc::EPOLLOUT
        };
        if self
            .epoll
            .modify(&peer.socket, read_event | write_event, token)
            .is_err()
        {
            self.disconnect_varlink(token);
        }
    }

    pub(super) fn notify_managed_oom(&mut self, unit: UnitId) {
        let Some(token) = self.varlink.subscriber else {
            return;
        };
        let Some(bytes) = self.manager.managed_oom_update_message(unit) else {
            return;
        };
        let Some(Source::VarlinkPeer(peer)) = self.sources.get_mut(&token) else {
            self.varlink.subscriber = None;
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
            self.disconnect_varlink(token);
        }
    }
}
