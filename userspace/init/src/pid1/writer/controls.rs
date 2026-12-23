//! Drain each source up to the request, then place one ordered fence on
//! the writer link. No client is allowed to block the manager's event loop.
use journal::handoff::{Control, Operation};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use unit::manager::Clock;
use unit::value::SEC;

use super::{send, Init, Source, Supervisor};
use crate::pid1::client::{Client, State};
use crate::pid1::log::KernelEnd;
use crate::sys;

const LIMIT: usize = 32;
const RESERVED: usize = 8;

fn timeout(op: Operation) -> u64 {
    match op {
        Operation::Flush | Operation::Relinquish => 60 * SEC,
        _ => 45 * SEC,
    }
}

struct Request {
    id: u64,
    op: Operation,
    deadline: u64,
    clients: Vec<u64>,
    drain: Option<Snapshot>,
    sent: bool,
}

#[derive(Default)]
pub(super) struct Requests {
    pending: VecDeque<Request>,
    replies: Vec<(u64, i32)>,
    acknowledged_loss: u64,
    pub failure: i32,
    retry: Option<u64>,
    delay: u64,
    pub transition: u64,
    pub persistent: bool,
    pub stats: journal::handoff::RotationStats,
}

struct Snapshot {
    at: Clock,
    accepting: bool,
    streams: HashMap<u64, u64>,
    sources: Vec<u64>,
    /// Without it the kernel's log is read until nothing is left.
    kernel: Option<KernelEnd>,
}

fn readable(fd: &impl AsRawFd) -> bool {
    let mut p = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one live pollfd, no wait.
    unsafe { libc::poll(&mut p, 1, 0) != 0 }
}

impl Snapshot {
    fn new(at: Clock) -> Self {
        Self {
            at,
            accepting: true,
            streams: HashMap::new(),
            sources: Vec::new(),
            kernel: KernelEnd::new(),
        }
    }

    fn drained(&mut self, sources: &HashMap<u64, Source>, log: &crate::pid1::log::Log) -> bool {
        if self.accepting {
            // The regular epoll handler accepts one connection per turn.
            if sources
                .values()
                .any(|s| matches!(s, Source::Streams(fd) if readable(fd)))
            {
                return false;
            }
            self.accepting = false;
            for (&token, source) in sources {
                match source {
                    Source::Stream(s) => {
                        let mut bytes = 0i32;
                        // SAFETY: FIONREAD writes one integer on success.
                        let rc = unsafe {
                            libc::ioctl(s.socket.as_raw_fd(), libc::FIONREAD, &mut bytes)
                        };
                        if rc < 0 || bytes > 0 || s.unhandled() > 0 {
                            self.streams.insert(
                                token,
                                if rc < 0 {
                                    u64::MAX
                                } else {
                                    s.handled + s.unhandled() + bytes as u64
                                },
                            );
                        }
                    }
                    Source::Kernel(_) | Source::Syslog(_) | Source::Native(_) => {
                        self.sources.push(token)
                    }
                    _ => {}
                }
            }
        }
        self.streams.retain(|token, limit| {
            matches!(sources.get(token), Some(Source::Stream(s))
                if s.handled < *limit && (s.unhandled() > 0 || readable(&s.socket)))
        });
        self.sources.retain(|token| match sources.get(token) {
            Some(Source::Kernel(fd)) => {
                readable(fd) && !self.kernel.as_mut().is_some_and(|end| log.is_past(end))
            }
            Some(Source::Syslog(fd)) => log.syslog_time <= self.at.realtime && readable(fd),
            Some(Source::Native(fd)) => {
                log.native_time <= self.at.realtime && (log.pending() || readable(fd))
            }
            _ => false,
        });
        self.streams.is_empty() && self.sources.is_empty()
    }
}

impl Supervisor {
    pub(super) fn control_deadline(&self) -> Option<u64> {
        if !self.controls.replies.is_empty() {
            return Some(0);
        }
        self.controls
            .pending
            .iter()
            .map(|r| r.deadline)
            .min()
            .or(self.controls.retry)
    }

    pub(super) fn fence_pending(&self) -> bool {
        self.queue.through.is_some() && self.controls.pending.front().is_some_and(|r| !r.sent)
    }

    pub(super) fn send_fence(&mut self, fd: &OwnedFd) -> io::Result<()> {
        let r = self.controls.pending.front_mut().unwrap();
        send(
            fd,
            &Control {
                stats: Default::default(),
                id: r.id,
                op: r.op,
                persistent: false,
                error: 0,
            }
            .encode(),
        )?;
        r.sent = true;
        Ok(())
    }

    pub(super) fn complete(&mut self, mut error: i32) {
        let Some(request) = self.controls.pending.pop_front() else {
            return;
        };
        self.queue.through = None;
        if error == 0 && request.op == Operation::Sync {
            error = std::mem::take(&mut self.controls.failure);
            let lost = self.queue.loss.records + self.inputs.lost;
            if lost != self.controls.acknowledged_loss {
                error = libc::ENOBUFS
            }
            self.controls.acknowledged_loss = lost;
        }
        if error != 0 {
            self.queue.last_errno = error
        }
        for token in request.clients {
            self.controls.replies.push((token, error))
        }
    }

    pub(super) fn fail_controls(&mut self) {
        while !self.controls.pending.is_empty() {
            self.complete(libc::EPIPE)
        }
        self.controls.transition = 0;
    }

    fn storage_result(&mut self, reply: Control) {
        let previous = self.controls.persistent;
        self.controls.persistent = reply.persistent;
        self.controls.stats = reply.stats;
        if reply.error == 0 {
            if reply.persistent || reply.op == Operation::Relinquish {
                self.controls.retry = None;
                self.controls.delay = 0;
            }
        } else if previous || self.controls.delay != 0 {
            // Only retry a store that was previously in use. Configuration
            // conflicts on an initial flush require a fresh explicit request.
            self.controls.delay = (self.controls.delay * 2).clamp(SEC, 30 * SEC);
            self.controls.retry = Some(sys::clock().monotonic + self.controls.delay);
        }
    }

    pub(super) fn control_reply(&mut self, reply: Control) -> io::Result<()> {
        use Operation::*;
        self.storage_result(reply);
        if reply.op == Opened && reply.id == 0 {
            if reply.error != 0 {
                self.controls.failure = reply.error;
                self.queue.last_errno = reply.error
            }
            return Ok(());
        }
        let Some(r) = self
            .controls
            .pending
            .front()
            .filter(|r| r.id == reply.id && r.sent)
        else {
            // A timed-out caller may no longer be waiting for this result.
            return Ok(());
        };
        if r.op == Flush && reply.op == Switch && reply.error == 0 {
            self.controls.transition = reply.id;
            self.ready = false;
            self.token = None;
            return Ok(());
        }
        if r.op != reply.op && !(r.op == Flush && matches!(reply.op, Opened | Switch)) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if reply.error == 0 && r.op != Publish {
            self.queue.synced = self.queue.published
        }
        self.complete(reply.error);
        Ok(())
    }

    pub(in crate::pid1) fn request(&mut self, token: u64, client: &mut Client, op: Operation) {
        if op != Operation::Publish && !client.is_root {
            return client.journal_result(libc::EACCES);
        }
        let pending = &mut self.controls.pending;
        // Count clients even when compatible barriers share a fence.
        let limit = if client.is_root {
            LIMIT
        } else {
            LIMIT - RESERVED
        };
        if pending.iter().map(|r| r.clients.len()).sum::<usize>() >= limit {
            return client.journal_result(libc::EBUSY);
        }
        let at = sys::clock();
        client.state = State::Journal;
        if let Some(r) = pending.back_mut().filter(|r| {
            r.op == op && matches!(op, Operation::Sync | Operation::Publish) && r.drain.is_some()
        }) {
            r.drain = Some(Snapshot::new(at));
            r.clients.push(token);
        } else {
            pending.push_back(Request {
                id: token,
                op,
                deadline: at.monotonic + timeout(op),
                clients: vec![token],
                drain: Some(Snapshot::new(at)),
                sent: false,
            })
        }
    }
}

impl Init {
    pub(in crate::pid1) fn drive_controls(&mut self) {
        let Some(writer) = self.log.writer.as_mut() else {
            return;
        };
        let at = sys::clock();
        let now = at.monotonic;
        if writer.controls.pending.is_empty() && writer.controls.retry.is_some_and(|d| d <= now) {
            writer.controls.retry = None;
            writer.controls.pending.push_back(Request {
                id: u64::MAX,
                op: Operation::Flush,
                deadline: now + timeout(Operation::Flush),
                clients: Vec::new(),
                drain: Some(Snapshot::new(at)),
                sent: false,
            });
        }
        while writer
            .controls
            .pending
            .front()
            .is_some_and(|r| r.deadline <= now)
        {
            writer.complete(libc::ETIMEDOUT)
        }
        // A shorter request can expire behind a long-running flush.
        // Only the front request can own the fence on the writer link.
        let controls = &mut writer.controls;
        controls.pending.retain(|r| {
            if r.deadline > now {
                return true;
            }
            controls
                .replies
                .extend(r.clients.iter().map(|&token| (token, libc::ETIMEDOUT)));
            writer.queue.last_errno = libc::ETIMEDOUT;
            false
        });
        let replies = std::mem::take(&mut controls.replies);
        for (token, error) in replies {
            if let Some(Source::Client(c)) = self.sources.get_mut(&token) {
                c.journal_result(error);
                self.write_again(token)
            }
        }
        let Some(writer) = self.log.writer.as_mut() else {
            return;
        };
        if writer.has_inputs() {
            return;
        }
        let Some(r) = writer.controls.pending.front_mut() else {
            return;
        };
        let Some(mut drain) = r.drain.take() else {
            return;
        };
        let done = drain.drained(&self.sources, &self.log);
        let writer = self.log.writer.as_mut().unwrap();
        if done {
            writer.queue.through = Some(self.log.journal.range().end)
        } else {
            writer.controls.pending.front_mut().unwrap().drain = Some(drain)
        }
    }
}
