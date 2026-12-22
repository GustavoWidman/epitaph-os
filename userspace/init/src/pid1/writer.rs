//! Supervision of the optional journal process. Unit dispatch never waits
//! for a send, an acknowledgement, startup or the death of this process.
mod controls;
mod input;
mod process;
mod room;
mod storage;

use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::time::{Duration, Instant};

use journal::handoff::{stop, Admission, Gate, Notice, Passed, Queue, Response, FRAME};
use unit::journal::{Identity, Record};
use unit::manager::Pid;
use unit::value::{Exit, MSEC, SEC};

use super::{Init, Source};
use crate::sys::{self, Epoll};
use crate::wire::WRITER_FAILED;

const FIRST_DELAY: u64 = 100 * MSEC;
const LAST_DELAY: u64 = 30 * SEC;
const SEND_PACKETS: usize = 4;
const RECEIVE_PACKETS: usize = 16;

fn send(fd: &OwnedFd, bytes: &[u8]) -> io::Result<()> {
    // SAFETY: the kernel reads the live packet for this call only.
    let n = unsafe {
        libc::send(
            fd.as_raw_fd(),
            bytes.as_ptr().cast(),
            bytes.len(),
            libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    if n as usize != bytes.len() {
        return Err(io::ErrorKind::WriteZero.into());
    }
    Ok(())
}

fn receive<'a>(fd: &OwnedFd, buf: &'a mut [u8]) -> io::Result<Option<&'a [u8]>> {
    // SAFETY: buf is writable over the given length. MSG_TRUNC reports
    // the full datagram length if the peer violated the frame limit.
    let n = unsafe {
        libc::recv(
            fd.as_raw_fd(),
            buf.as_mut_ptr().cast(),
            buf.len(),
            libc::MSG_DONTWAIT | libc::MSG_TRUNC,
        )
    };
    if n < 0 {
        let e = io::Error::last_os_error();
        return if e.kind() == io::ErrorKind::WouldBlock {
            Ok(None)
        } else {
            Err(e)
        };
    }
    if n == 0 {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    buf.get(..n as usize)
        .map(Some)
        .ok_or_else(|| io::ErrorKind::InvalidData.into())
}

fn wait(fd: &OwnedFd, events: i16, timeout: i32) -> io::Result<()> {
    let mut poll = libc::pollfd {
        fd: fd.as_raw_fd(),
        events,
        revents: 0,
    };
    // SAFETY: poll receives one live pollfd.
    sys::check(unsafe { libc::poll(&mut poll, 1, timeout) }).map(drop)
}

#[derive(Default)]
struct Updates {
    config: Option<Admission>,
    warnings: Vec<String>,
    passed: Option<Passed>,
    room: Option<u64>,
    closed: bool,
}

pub(super) struct Supervisor {
    queue: Queue,
    gate: Gate,
    pub enabled: bool,
    inputs: input::Inputs,
    controls: controls::Requests,
    pid: Option<Pid>,
    token: Option<u64>,
    ready: bool,
    /// The last writer failed and none has been ready since.
    pub failed: bool,
    /// Whether [`WRITER_FAILED`] says so.
    marked: bool,
    writable: bool,
    watching: bool,
    policy: Option<Admission>,
    started: u64,
    restart: u64,
    delay: u64,
    starts: u64,
    last_exit: i32,
    notice: Notice,
    room: u64,
}

impl Supervisor {
    pub fn new(enabled: bool) -> Self {
        Self {
            queue: Queue::default(),
            gate: Gate::default(),
            enabled,
            inputs: Default::default(),
            controls: Default::default(),
            pid: None,
            token: None,
            ready: false,
            failed: false,
            marked: false,
            writable: false,
            watching: false,
            policy: None,
            started: 0,
            restart: 0,
            delay: FIRST_DELAY,
            starts: 0,
            last_exit: 0,
            notice: Notice::default(),
            room: 0,
        }
    }

    /// Tells the tools, which cannot ask, when the writer has failed.
    fn mark_failure(&mut self) {
        if self.failed != self.marked {
            // A later turn tries again to write what could not be written.
            self.marked = match self.failed {
                true => std::fs::File::create(WRITER_FAILED).is_ok(),
                false => {
                    let _ = std::fs::remove_file(WRITER_FAILED);
                    false
                }
            };
        }
    }

    pub fn policy(&self) -> Option<Admission> {
        self.policy
    }

    pub fn enqueue(&mut self, sequence: u64, record: &Record<'_>, identity: &Identity) {
        if !self.accept_input(sequence, &record.entry) && self.enabled {
            self.queue.push(sequence, record, identity);
        }
    }

    fn notice_due(&self) -> Option<u64> {
        self.notice.due(&self.queue).filter(|_| self.ready)
    }

    fn pending(&self) -> bool {
        self.queue.pending()
            || self.fence_pending()
            || (self.queue.through.is_none() && self.can_send_input())
    }
    pub fn deadline(&self) -> Option<u64> {
        self.wakeup()
            .into_iter()
            .chain(self.input_deadline())
            .chain(self.control_deadline())
            .chain(self.gate.deadline())
            .min()
    }
    fn wakeup(&self) -> Option<u64> {
        if self.pid.is_none() {
            Some(self.restart)
        } else if self.ready && self.pending() && !self.watching {
            Some(0)
        } else {
            self.notice_due()
        }
    }

    fn backoff(&mut self, now: u64) {
        self.fail_controls();
        self.cancel_inputs();
        self.queue.disconnect();
        self.pid = None;
        self.ready = false;
        self.failed = true;
        self.restart = now.saturating_add(self.delay);
        self.delay = (self.delay * 2).min(LAST_DELAY);
    }

    fn lost_link(&mut self, error: io::Error) {
        self.queue.last_errno = error.raw_os_error().unwrap_or(libc::EPIPE);
        self.fail_controls();
        self.cancel_inputs();
        self.queue.disconnect();
        self.ready = false;
        self.failed = true;
        self.token = None;
        // Keep the PID until waitpid confirms exit. In particular a
        // stuck filesystem must never acquire a second live writer.
        if let Some(pid) = self.pid {
            let _ = sys::kill(pid, libc::SIGKILL);
        }
    }

    fn read(&mut self, fd: &OwnedFd, updates: &mut Updates) -> io::Result<()> {
        let mut buf = [0u8; FRAME];
        for _ in 0..RECEIVE_PACKETS {
            let Some(bytes) = receive(fd, &mut buf)? else {
                break;
            };
            if let Some(reply) = journal::handoff::Control::parse(bytes)? {
                self.control_reply(reply)?;
                if self.controls.transition != 0 {
                    break;
                }
                continue;
            }
            if let Some(passed) = Passed::parse(bytes)? {
                updates.passed = Some(passed);
                break;
            }
            match Response::parse(bytes)? {
                Response::Ready(policy) if !self.ready => {
                    self.ready = true;
                    self.failed = false;
                    self.queue.configure(policy);
                    self.policy = Some(policy);
                    updates.config = Some(policy);
                }
                Response::Warning(text) if self.ready => updates.warnings.push(text),
                Response::Closed(0) => {
                    updates.closed = true;
                    break;
                }
                Response::Unstored(errno) if errno > 0 => {
                    self.queue.rewind();
                    return Err(io::Error::from_raw_os_error(errno));
                }
                Response::Closed(errno) if errno > 0 => {
                    return Err(io::Error::from_raw_os_error(errno))
                }
                Response::Batch { acks, sync, room } if self.ready => {
                    updates.room = Some(room);
                    self.room = room;
                    for ack in acks {
                        if ack.published && ack.errno != 0 {
                            self.controls.failure = ack.errno;
                        }
                        self.queue.acknowledge(ack)?
                    }
                    // Apply all publication errors and losses before the
                    // barrier can complete or advance the synced sequence.
                    if let Some(reply) = sync {
                        self.control_reply(reply)?;
                    }
                }
                _ => return Err(io::ErrorKind::InvalidData.into()),
            }
        }
        Ok(())
    }

    fn flush(&mut self, fd: &OwnedFd) -> io::Result<()> {
        for _ in 0..SEND_PACKETS {
            let result = if self.queue.through.is_none() && self.can_send_input() {
                self.send_input(fd)
            } else if self.queue.pending() {
                self.queue.transmit(|bytes| send(fd, bytes))
            } else if self.fence_pending() {
                self.send_fence(fd)
            } else {
                break;
            };
            if let Err(e) = result {
                if e.kind() == io::ErrorKind::WouldBlock {
                    self.writable = false;
                    break;
                }
                return Err(e);
            }
        }
        Ok(())
    }

    fn drive(&mut self, fd: &OwnedFd, epoll: &Epoll, token: u64) -> io::Result<()> {
        if self.ready && self.writable {
            self.flush(fd)?
        }
        let watch = self.ready && self.pending();
        if self.watching != watch {
            let events = libc::EPOLLIN | if watch { libc::EPOLLOUT } else { 0 };
            epoll.modify(fd, events, token)?;
            self.watching = watch;
        }
        Ok(())
    }

    pub fn status(&self, ring: usize) -> String {
        let q = &self.queue;
        let loss = q.loss;
        let stats = self.controls.stats;
        let storage = match self.policy {
            None => "starting",
            Some(p) if !p.store => "none",
            Some(_) if self.controls.persistent => "persistent",
            Some(_) => "runtime",
        };
        format!(
            concat!(
                "pid={} ready={} starts={} exit={} storage={} queued={} bytes={} flight={} ring={} ",
                "lost={} lost_bytes={} urgent={} uncertain={} first={} last={} published={} ",
                "synced={} errno={} warnings={} rejected={} room={} ",
                "rotations={} spare_hits={} spare_misses={} archive_joins={} join_ns={}\n"
            ),
            self.pid.unwrap_or(0),
            u8::from(self.ready),
            self.starts,
            self.last_exit,
            storage,
            q.count(),
            q.charged(),
            q.in_flight(),
            ring,
            loss.records,
            loss.bytes,
            loss.urgent,
            loss.uncertain,
            loss.first,
            loss.last,
            q.published,
            q.synced,
            q.last_errno,
            self.policy.map_or(0, |p| p.warnings), self.inputs.rejected, self.room,
            stats.rotations, stats.spare_hits, stats.spare_misses, stats.archive_joins, stats.join_ns
        )
    }
}

impl Init {
    pub(super) fn drive_writer(&mut self) {
        self.step_writer();
        if let Some(writer) = &mut self.log.writer {
            writer.mark_failure();
        }
    }

    fn step_writer(&mut self) {
        let Some(writer) = self.log.writer.as_mut() else {
            return;
        };
        let now = sys::clock().monotonic;
        if writer.input_deadline().is_some_and(|d| now >= d) {
            if let Some(token) = writer.token {
                self.sources.remove(&token);
            }
            writer.lost_link(io::Error::from_raw_os_error(libc::ETIMEDOUT));
        }
        if writer.pid.is_none() && now >= writer.restart {
            let (pid, fd) = match process::spawn(
                &self.log.identity,
                writer.enabled,
                writer.controls.transition,
            ) {
                Ok(pair) => pair,
                Err(e) => {
                    writer.queue.last_errno = e.raw_os_error().unwrap_or(libc::EIO);
                    writer.backoff(now);
                    return;
                }
            };
            writer.controls.transition = 0;
            writer.pid = Some(pid);
            writer.started = now;
            writer.starts += 1;
            writer.writable = true;
            writer.watching = false;
            let token = self.add(Source::JournalWriter(fd));
            let writer = self.log.writer.as_mut().unwrap();
            match token {
                Ok(token) => writer.token = Some(token),
                Err(e) => writer.lost_link(e),
            }
            return;
        }
        let Some(token) = writer.token else { return };
        let Some(Source::JournalWriter(fd)) = self.sources.get(&token) else {
            return;
        };
        if let Err(e) = writer.drive(fd, &self.epoll, token) {
            self.sources.remove(&token);
            writer.lost_link(e);
            return;
        }
        if writer.notice_due().is_some_and(|due| now >= due) {
            let text = writer.notice.tell(&writer.queue, now);
            self.log.say(&self.manager, None, 4, text);
        }
    }

    pub(super) fn writer_ready(&mut self, fd: &OwnedFd, events: u32) -> bool {
        let writer = self.log.writer.as_mut().unwrap();
        if events & libc::EPOLLOUT as u32 != 0 {
            writer.writable = true
        }
        let first = writer.policy.is_none();
        let mut updates = Updates::default();
        // Startup and a store-open error may arrive in the same turn.
        // Preserve the policy and all warnings preceding the error.
        let result = writer.read(fd, &mut updates).and_then(|()| {
            if updates.closed {
                Err(io::ErrorKind::UnexpectedEof.into())
            } else {
                Ok(())
            }
        });
        let keep = result.is_ok() && writer.controls.transition == 0;
        if let Err(error) = result {
            writer.lost_link(error);
        }
        if let Some(policy) = updates.config {
            self.log.configure(policy, first);
        }
        if let Some(room) = updates.room {
            self.log.journal.set_room(room);
        }
        for warning in updates.warnings {
            self.log.writer_notice(&self.manager, warning);
        }
        if let Some(passed) = updates.passed {
            if let Err(e) = self.log.projected(&self.manager, passed) {
                self.log.writer.as_mut().unwrap().lost_link(e);
                return false;
            }
        }
        keep
    }

    pub(super) fn writer_reaped(&mut self, pid: Pid, exit: Exit) -> bool {
        let Some(writer) = self.log.writer.as_mut().filter(|w| w.pid == Some(pid)) else {
            return false;
        };
        if let Some(token) = writer.token.take() {
            self.sources.remove(&token);
        }
        writer.last_exit = match exit {
            Exit::Status(status) => status,
            Exit::Signal { signal, .. } => -signal,
        };
        let now = sys::clock().monotonic;
        if writer.controls.transition != 0 && writer.last_exit == 0 {
            writer.pid = None;
            writer.restart = now;
            return true;
        }
        if now.saturating_sub(writer.started) >= LAST_DELAY {
            writer.delay = FIRST_DELAY
        }
        writer.backoff(now);
        true
    }

    /// Unit jobs have finished. Resolve pending descriptor admissions and
    /// wait for the final offline acknowledgement under one shared deadline.
    pub(super) fn drain_writer(&mut self) {
        let Some(writer) = self.log.writer.as_mut() else {
            return;
        };
        let Some(Source::JournalWriter(fd)) = writer.token.and_then(|t| self.sources.remove(&t))
        else {
            return;
        };
        writer.fail_controls();
        let _ = self.finish_writer(&fd);
    }

    fn finish_writer(&mut self, fd: &OwnedFd) -> io::Result<()> {
        let until = Instant::now() + Duration::from_secs(2);
        let mut sent = false;
        while Instant::now() < until {
            let writer = self.log.writer.as_mut().unwrap();
            let mut updates = Updates::default();
            writer.read(fd, &mut updates)?;
            if updates.closed {
                return if sent && writer.queue.count() == 0 {
                    Ok(())
                } else {
                    Err(io::ErrorKind::InvalidData.into())
                };
            }
            if let Some(passed) = updates.passed {
                self.log.projected(&self.manager, passed)?;
            }
            self.read_held();
            let writer = self.log.writer.as_mut().unwrap();
            let mut events = libc::POLLIN;
            if writer.ready && !sent {
                writer.flush(fd)?;
                if !writer.queue.pending() && !writer.has_inputs() && self.held.is_empty() {
                    match send(fd, &stop()) {
                        Ok(()) => sent = true,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                        Err(e) => return Err(e),
                    }
                }
                if !sent && (writer.pending() || !writer.has_inputs()) {
                    events |= libc::POLLOUT;
                }
            }
            wait(fd, events, 10)?;
        }
        Err(io::ErrorKind::TimedOut.into())
    }
}
