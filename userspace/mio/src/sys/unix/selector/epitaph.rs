//! A Poll is the only consumer of a queue. Registry clones share its table.
//! A waiter holds no table lock in turn. Changes publish a full, generation-
//! tagged handle under the lock. CLOSE and WAKE use turns with no event slots,
//! so a worker can make progress even when the poller sleeps indefinitely.
//! The ready list holds handles until delivery, including when Events has one
//! slot. Changing interest samples readiness again and invalidates old tokens.
//!
//! WATCH leaves accept, connect, peek, reads (including short, vectored and
//! zero-length reads), writes, errors, shutdown and linger on the descriptor.
//! That is essential when a program can switch to recv/splice or into_std at
//! any point. CLOSE cannot put DATA or ACCEPTED back. A fork inherits a queue
//! but not a shared registration table. Start a fresh Poll in the child.
//!
//! With exclusive TCP ownership, the poller can instead accept and receive
//! for the worker. Unread bytes belong to the socket across deregistration,
//! moves and Poll drop. Release loans promptly so a slow reader cannot pin
//! the pool. Drain all available pieces before a short read (Tokio compiles
//! its Linux readiness optimization) and report EOF/errors after those bytes.
//! SEND can fail asynchronously, even with no event slots. For synchronous
//! Write use the descriptor and watch for room after a short write or EAGAIN.
//! This preserves the exact accepted prefix on exit and SO_ERROR/EPIPE.

#[path = "tcp_queue.rs"]
mod tcp_queue;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Condvar,
};
use tcp_queue::Shared;

#[path = "epoll.rs"]
mod epoll;
pub use epoll::{event, Event, Events};

use super::waker;
use crate::{Interest, Token};
use ::epitaph::{Event as Notice, Op, Queue, CLOSE, READY, WAKE, WOKEN};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, RawFd};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn os(error: ::epitaph::Error) -> io::Error {
    io::Error::from_raw_os_error(error.0)
}

#[derive(Debug)]
pub(crate) enum Selector {
    Epoll(epoll::Selector),
    Native(Arc<Native>),
}

#[derive(Debug)]
pub(crate) struct Native {
    queue: Arc<Queue>,
    exclusive: bool,
    dispatched: Condvar,
    wake_requested: AtomicBool,
    owner: u32,
    table: Mutex<Table>,
}

#[derive(Debug, Default)]
struct Table {
    handles: HashMap<RawFd, u32>,
    sources: HashMap<u32, Source>,
    ready: VecDeque<u32>,
    waker: Option<Token>,
    woken: bool,
    // Temporary watches for streams whose send buffer filled.
    writers: HashMap<u32, u32>,
    waiting: bool,
    stopped: bool,
    retiring: HashMap<u32, Shared>,
    dirty: Vec<u32>,
    ops: Vec<Op>,
}

#[derive(Debug)]
struct Source {
    inbox: Option<Shared>,
    attached: bool,
    writer: Option<u32>,
    token: Token,
    mask: u32,
    pending: u32,
}

impl Selector {
    pub fn new() -> io::Result<Self> {
        match Queue::new(16 << 20) {
            Ok(queue) => Ok(Self::Native(Arc::new(Native {
                queue: Arc::new(queue),
                exclusive: std::env::var_os("MIO_EPITAPH_TCP").is_some_and(|v| v == "1"),
                dispatched: Condvar::new(),
                wake_requested: AtomicBool::new(false),
                owner: std::process::id(),
                table: Mutex::default(),
            }))),
            Err(::epitaph::Error(libc::ENOSYS | libc::ENOMEM)) => {
                epoll::Selector::new().map(Self::Epoll)
            }
            Err(err) => Err(os(err)),
        }
    }

    pub fn try_clone(&self) -> io::Result<Self> {
        match self {
            Self::Epoll(ep) => ep.try_clone().map(Self::Epoll),
            Self::Native(native) => Ok(Self::Native(native.clone())),
        }
    }

    pub fn select(&self, events: &mut Events, timeout: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Epoll(ep) => ep.select(events, timeout),
            Self::Native(native) => native.select(events, timeout),
        }
    }

    #[cfg(all(debug_assertions, any(feature = "net", feature = "os-ext")))]
    pub fn id(&self) -> usize {
        match self {
            Self::Epoll(ep) => ep.id(),
            Self::Native(native) => Arc::as_ptr(native) as usize,
        }
    }

    pub fn register(&self, fd: RawFd, token: Token, interests: Interest) -> io::Result<()> {
        match self {
            Self::Epoll(ep) => ep.register(fd, token, interests),
            Self::Native(native) => native.watch(fd, token, interests, false, None),
        }
    }

    cfg_any_os_ext! {
        pub fn reregister(&self, fd: RawFd, token: Token, interests: Interest) -> io::Result<()> {
            match self {
                Self::Epoll(ep) => ep.reregister(fd, token, interests),
                Self::Native(native) => native.watch(fd, token, interests, true, None),
            }
        }

        pub fn deregister(&self, fd: RawFd) -> io::Result<()> {
            match self {
                Self::Epoll(ep) => ep.deregister(fd),
                Self::Native(native) => native.remove(fd, true),
            }
        }
    }
}

impl AsFd for Selector {
    fn as_fd(&self) -> BorrowedFd<'_> {
        match self {
            Self::Epoll(ep) => ep.as_fd(),
            // SAFETY: the queue owns this descriptor for its lifetime.
            Self::Native(native) => unsafe { BorrowedFd::borrow_raw(native.queue.fd()) },
        }
    }
}

impl AsRawFd for Selector {
    fn as_raw_fd(&self) -> RawFd {
        self.as_fd().as_raw_fd()
    }
}

impl Native {
    fn check_owner(&self) -> io::Result<()> {
        if self.owner != std::process::id() {
            return Err(io::Error::from_raw_os_error(libc::ECHILD));
        }
        Ok(())
    }

    fn submit(&self, op: Op) -> io::Result<()> {
        // SAFETY: only CLOSE and WAKE, neither names user memory.
        unsafe { self.queue.turn(&[op], &mut [], None) }
            .map(|_| ())
            .map_err(os)
    }

    fn watch(
        &self,
        fd: RawFd,
        token: Token,
        interests: Interest,
        replace: bool,
        mut inbox: Option<Shared>,
    ) -> io::Result<()> {
        self.check_owner()?;
        if let Some(input) = &inbox {
            input.lock().unwrap().check_owner()?;
        }
        let mut table = self.table.lock().unwrap();
        if table.stopped {
            return Err(io::Error::from_raw_os_error(libc::EBADF));
        }
        let mask = epoll::interests_to_epoll(interests) | (libc::EPOLLERR | libc::EPOLLHUP) as u32;
        let old = table.handles.get(&fd).copied();
        if replace {
            let previous = old.ok_or_else(|| io::Error::from_raw_os_error(libc::ENOENT))?;
            let source = table.sources.get_mut(&previous).unwrap();
            inbox = source.inbox.clone();
            if source.attached {
                source.token = token;
                source.mask = mask;
                let mut bits = inbox.as_ref().unwrap().lock().unwrap().ready();
                if source.writer.is_some() {
                    bits &= !(libc::EPOLLOUT as u32);
                }
                let queued = source.pending != 0;
                source.pending &= mask;
                if queued && source.pending == 0 {
                    table.ready.retain(|&h| h != previous);
                }
                return self.publish(&mut table, previous, bits);
            }
        } else if old.is_some_and(|h| table.sources[&h].inbox.is_some()) {
            return Err(io::ErrorKind::AlreadyExists.into());
        }

        // Until the first mio read a stream may use raw recv exclusively.
        // WATCH also covers SYN_SENT and failed connects without consuming
        // the pending socket error.
        let served = inbox
            .as_ref()
            .filter(|input| input.lock().unwrap().listener)
            .and_then(|_| self.queue.attach(fd).ok());
        let handle = match served {
            Some(handle) => handle,
            None => self.queue.watch(fd).map_err(os)?,
        };
        if let Some(old) = table.handles.insert(fd, handle) {
            table.sources.remove(&old);
            self.submit(close(old))?;
        }
        let buffered = inbox.as_ref().map_or(0, |input| {
            let mut input = input.lock().unwrap();
            input.handle = served;
            input.ready()
        });
        table.sources.insert(
            handle,
            Source {
                token,
                mask,
                pending: 0,
                attached: served.is_some(),
                writer: None,
                inbox,
            },
        );
        self.publish(&mut table, handle, buffered)
    }

    fn publish(&self, table: &mut Table, handle: u32, bits: u32) -> io::Result<()> {
        if bits != 0 {
            table.ready(handle, bits);
            if table.waiting && !table.ready.is_empty() {
                self.submit(Op {
                    code: WAKE,
                    ..Op::default()
                })?;
            }
        }
        Ok(())
    }

    #[cfg(feature = "net")]
    fn start_reading(&self, fd: RawFd, input: &mut tcp_queue::Inbox) {
        // Never wait for the table while holding the inbox. If another
        // thread is dispatching, use the descriptor and retry next read.
        let Ok(mut table) = self.table.try_lock() else {
            return;
        };
        let Some(&watch) = table.handles.get(&fd) else {
            return;
        };
        let Ok(served) = self.queue.attach(fd) else {
            return;
        };
        let mut source = table.sources.remove(&watch).unwrap();
        source.attached = true;
        input.handle = Some(served);
        if source.pending != 0 {
            for h in &mut table.ready {
                if *h == watch {
                    *h = served;
                }
            }
        }
        table.handles.insert(fd, served);
        table.sources.insert(served, source);
        let _ = self.submit(close(watch));
        // The replaced watch may have had a writable event in flight.
        let _ = self.publish(&mut table, served, libc::EPOLLOUT as u32);
    }

    #[cfg(feature = "net")]
    fn blocked(&self, fd: RawFd) -> io::Result<()> {
        let mut table = self.table.lock().unwrap();
        let Some(&handle) = table.handles.get(&fd) else {
            return Ok(());
        };
        let source = table.sources.get_mut(&handle).unwrap();
        if source.attached && source.writer.is_none() {
            // The initial WATCH samples writability, including a transition
            // between the write and the watch.
            let watch = self.queue.watch(fd).map_err(os)?;
            source.writer = Some(watch);
            table.writers.insert(watch, handle);
        }
        Ok(())
    }

    #[cfg(any(feature = "net", feature = "os-ext"))]
    fn remove(&self, fd: RawFd, handoff: bool) -> io::Result<()> {
        self.check_owner()?;
        let mut table = self.table.lock().unwrap();
        let handle = table
            .handles
            .remove(&fd)
            .ok_or_else(|| io::Error::from_raw_os_error(libc::ENOENT))?;
        let source = table.sources.remove(&handle).unwrap();
        self.submit(close(handle))?;
        if let Some(watch) = source.writer {
            table.writers.remove(&watch);
            self.submit(close(watch))?;
        }
        if source.attached {
            let served = handle;
            let inbox = source.inbox.unwrap();
            // CLOSE excludes future events, but a turn can have returned to
            // user space without dispatching its final bytes yet.
            if handoff && table.waiting {
                table.retiring.insert(served, inbox.clone());
                self.submit(Op {
                    code: WAKE,
                    ..Op::default()
                })?;
                table = self
                    .dispatched
                    .wait_while(table, |t| t.retiring.contains_key(&served))
                    .unwrap();
            }
            inbox.lock().unwrap().detach(&mut table.ops);
            self.flush(&mut table.ops)?;
        }
        Ok(())
    }

    fn flush(&self, ops: &mut Vec<Op>) -> io::Result<()> {
        if !ops.is_empty() {
            // SAFETY: only CLOSE and RELEASE after the last borrow of a piece.
            let result = unsafe { self.queue.turn(ops, &mut [], None) };
            ops.clear();
            result.map_err(os)?;
        }
        Ok(())
    }

    fn select(&self, events: &mut Events, timeout: Option<Duration>) -> io::Result<()> {
        self.check_owner()?;
        events.clear();
        if events.capacity() == 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let start = timeout.filter(|t| !t.is_zero()).map(|_| Instant::now());
        let mut notices = [Notice::default(); 256];
        let mut table = self.table.lock().unwrap();
        loop {
            if table.woken {
                table.woken = false;
                if let Some(token) = table.waker {
                    events.push(Event {
                        events: libc::EPOLLIN as u32,
                        u64: token.0 as u64,
                    });
                }
            }
            while events.len() < events.capacity() {
                let Some(handle) = table.ready.pop_front() else {
                    break;
                };
                if let Some(source) = table.sources.get_mut(&handle) {
                    events.push(Event {
                        events: std::mem::take(&mut source.pending),
                        u64: source.token.0 as u64,
                    });
                }
            }
            if !events.is_empty() {
                return Ok(());
            }
            // A deregistered socket may already have loans from a different
            // queue. Only spill handles still owned by this table.
            let Table {
                dirty,
                ops,
                sources,
                ..
            } = &mut *table;
            for served in dirty.drain(..) {
                if let Some(input) = sources
                    .get(&served)
                    .and_then(|source| source.inbox.as_ref())
                {
                    input.lock().unwrap().spill(ops);
                }
            }
            let mut ops = std::mem::take(ops);
            table.waiting = true;
            drop(table);
            let wait =
                timeout.map(|limit| start.map_or(limit, |at| limit.saturating_sub(at.elapsed())));
            // SAFETY: every RELEASE consumes a Piece or an ACCEPTED address.
            // No reference to either remains. No op borrows other memory.
            let result = unsafe { self.queue.turn(&ops, &mut notices, wait) }.map_err(os);
            table = self.table.lock().unwrap();
            table.waiting = false;
            // Even an interrupted or failed wait can have applied ops.
            // Replaying RELEASE could free a block containing a live loan.
            ops.clear();
            table.ops = ops;
            let n = result.as_ref().copied().unwrap_or(0);
            for i in 0..n {
                let notice = notices[i];
                // WATCH needs no separate readiness queue when this batch
                // fits. Each READY carries the full poll mask for its fd.
                if !self.exclusive && notice.kind == READY && n <= events.capacity() {
                    if let Some(source) = table.sources.get(&notice.handle) {
                        let ready = notice.value & source.mask;
                        if ready != 0 {
                            events.push(Event {
                                events: ready,
                                u64: source.token.0 as u64,
                            });
                        }
                    }
                } else {
                    table.receive(self, notice, &mut notices[i + 1..n]);
                }
            }
            if !table.retiring.is_empty() {
                table.retiring.clear();
                self.dispatched.notify_all();
            }
            // An accepted connection must be detached before its fd can be
            // returned by accept and registered on a different selector.
            if table.ops.iter().any(|op| op.code == CLOSE) {
                self.flush(&mut table.ops)?;
            }
            if result? == 0 {
                return Ok(());
            }
            if !table.woken && table.ready.is_empty() && wait == Some(Duration::ZERO) {
                return Ok(());
            }
        }
    }
}

fn close(handle: u32) -> Op {
    Op {
        code: CLOSE,
        handle,
        ..Op::default()
    }
}

impl Table {
    fn ready(&mut self, handle: u32, bits: u32) {
        let Some(source) = self.sources.get_mut(&handle) else {
            return;
        };
        let ready = bits & source.mask;
        if ready != 0 {
            if source.pending == 0 {
                self.ready.push_back(handle);
            }
            source.pending |= ready;
        }
    }

    fn receive(&mut self, native: &Native, notice: Notice, rest: &mut [Notice]) {
        let handle = notice.handle;
        match notice.kind {
            WOKEN => self.woken |= native.wake_requested.swap(false, Ordering::Acquire),
            READY => {
                if let Some(&stream) = self.writers.get(&handle) {
                    let bits =
                        notice.value & (libc::EPOLLOUT | libc::EPOLLERR | libc::EPOLLHUP) as u32;
                    if bits != 0 {
                        self.writers.remove(&handle);
                        self.sources.get_mut(&stream).unwrap().writer = None;
                        self.ops.push(close(handle));
                        self.ready(stream, bits);
                    }
                    return;
                }
                self.ready(handle, notice.value);
            }
            _ => {
                let inbox = self
                    .sources
                    .get(&handle)
                    .and_then(|s| s.inbox.as_ref())
                    .or_else(|| self.retiring.get(&handle));
                if let Some(inbox) = inbox {
                    let mut input = inbox.lock().unwrap();
                    let had_loans = input.has_loans();
                    let bits = input.receive(&native.queue, notice, rest, &mut self.ops);
                    if !had_loans && input.has_loans() {
                        self.dirty.push(handle);
                    }
                    drop(input);
                    self.ready(handle, bits);
                } else if matches!(notice.kind, ::epitaph::DATA | ::epitaph::ACCEPTED) {
                    // A stream was dropped while Poll was returning from turn.
                    self.ops.push(Op {
                        code: ::epitaph::RELEASE,
                        lent: native.queue.address(&notice),
                        ..Op::default()
                    });
                    if notice.kind == ::epitaph::ACCEPTED {
                        self.ops.push(Op {
                            code: CLOSE,
                            handle: notice.value,
                            ..Op::default()
                        });
                    }
                }
            }
        }
    }
}

impl Selector {
    // A cloned Registry or a Waker can outlive the Poll. Nobody will take
    // another turn, so detach sockets even if the queue fd stays open.
    pub(crate) fn stop(&self) {
        let Selector::Native(native) = self else {
            return;
        };
        if !native.exclusive || native.check_owner().is_err() {
            return;
        }
        let mut table = native.table.lock().unwrap();
        let Table { sources, ops, .. } = &mut *table;
        for (&handle, source) in sources.iter() {
            if source.attached {
                source.inbox.as_ref().unwrap().lock().unwrap().detach(ops);
            }
            ops.push(close(handle));
            if let Some(watch) = source.writer {
                ops.push(close(watch));
            }
        }
        for batch in ops.chunks(::epitaph::MOST_OPS as usize) {
            // SAFETY: all remaining borrows ended before detach. The poller
            // owns its Poll exclusively here and no other thread takes loans.
            let _ = unsafe { native.queue.turn(batch, &mut [], None) };
        }
        ops.clear();
        *table = Table {
            stopped: true,
            ..Table::default()
        };
    }
}

#[derive(Debug)]
pub(crate) enum Waker {
    Epoll(waker::Waker),
    Native(Arc<Native>),
}

impl Waker {
    pub(crate) fn new(selector: &Selector, token: Token) -> io::Result<Self> {
        match selector {
            Selector::Epoll(_) => waker::Waker::new(selector, token).map(Self::Epoll),
            Selector::Native(native) => {
                native.check_owner()?;
                native.table.lock().unwrap().waker = Some(token);
                Ok(Self::Native(native.clone()))
            }
        }
    }

    pub(crate) fn wake(&self) -> io::Result<()> {
        match self {
            Self::Epoll(waker) => waker.wake(),
            Self::Native(native) => {
                native.wake_requested.store(true, Ordering::Release);
                native.submit(Op {
                    code: WAKE,
                    ..Op::default()
                })
            }
        }
    }
}

#[cfg(any(feature = "net", feature = "os-ext"))]
use crate::Registry;
#[cfg(any(feature = "net", feature = "os-ext"))]
use std::sync::Weak;

#[cfg(any(feature = "net", feature = "os-ext"))]
pub(crate) struct IoSourceState {
    registered: Option<(Weak<Native>, RawFd)>,
    pub(crate) inbox: Option<Shared>,
}

#[cfg(any(feature = "net", feature = "os-ext"))]
impl IoSourceState {
    pub(crate) fn new() -> Self {
        Self {
            registered: None,
            inbox: None,
        }
    }

    pub(crate) fn do_io<T, F, R>(&self, f: F, io: &T) -> io::Result<R>
    where
        F: FnOnce(&T) -> io::Result<R>,
    {
        f(io)
    }

    pub(crate) fn register(
        &mut self,
        registry: &Registry,
        token: Token,
        interests: Interest,
        fd: RawFd,
    ) -> io::Result<()> {
        let selector = registry.selector();
        if let Selector::Native(native) = selector {
            native.watch(fd, token, interests, false, self.inbox.clone())?;
            self.registered = Some((Arc::downgrade(native), fd));
        } else {
            selector.register(fd, token, interests)?;
        }
        Ok(())
    }

    pub(crate) fn reregister(
        &mut self,
        registry: &Registry,
        token: Token,
        interests: Interest,
        fd: RawFd,
    ) -> io::Result<()> {
        registry.selector().reregister(fd, token, interests)
    }

    pub(crate) fn deregister(&mut self, registry: &Registry, fd: RawFd) -> io::Result<()> {
        registry.selector().deregister(fd)?;
        self.registered = None;
        Ok(())
    }
}

#[cfg(any(feature = "net", feature = "os-ext"))]
impl Drop for IoSourceState {
    fn drop(&mut self) {
        if let Some((weak, fd)) = self.registered.take() {
            if let Some(native) = weak.upgrade() {
                let _ = native.remove(fd, false);
            }
        }
    }
}
#[cfg(feature = "net")]
impl IoSourceState {
    pub(crate) fn tcp(&mut self, registry: &Registry, listener: bool) {
        if matches!(registry.selector(), Selector::Native(native) if native.exclusive) {
            self.inbox
                .get_or_insert_with(|| Arc::new(Mutex::new(tcp_queue::Inbox::new(listener))));
        }
    }

    pub(crate) fn shutdown(&self, how: std::net::Shutdown) {
        let Some(input) = &self.inbox else { return };
        // END only describes the read half. If both halves are shut,
        // include the descriptor's hangup even if END was delivered first.
        let bits = input.lock().unwrap().shutdown(how);
        if bits == 0 {
            return;
        }
        if let Some((weak, fd)) = &self.registered {
            if let Some(owner) = weak.upgrade() {
                let mut table = owner.table.lock().unwrap();
                if let Some(&handle) = table.handles.get(fd) {
                    let _ = owner.publish(&mut table, handle, bits);
                }
            }
        }
    }

    pub(crate) fn write(
        &self,
        len: usize,
        send: impl FnOnce() -> io::Result<usize>,
    ) -> io::Result<usize> {
        let Some(input) = &self.inbox else {
            return send();
        };
        if let Some(error) = input.lock().unwrap().error() {
            return Err(error);
        }
        let sent = send();
        let blocked = match &sent {
            Ok(n) => *n < len,
            Err(e) => e.kind() == io::ErrorKind::WouldBlock,
        };
        if blocked {
            if let Some((weak, fd)) = &self.registered {
                if let Some(native) = weak.upgrade() {
                    if let Err(error) = native.blocked(*fd) {
                        if sent.is_err() {
                            return Err(error);
                        }
                    }
                }
            }
        }
        sent
    }

    // Reads, peeks and accepts are legal before the next poll. Never
    // overtake a turn that took earlier bytes but has yet to dispatch
    // them. With the inbox held, never wait for the table lock.
    pub(crate) fn while_idle<T>(&self, f: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        let blocked = || io::Error::from(io::ErrorKind::WouldBlock);
        let owner = self
            .registered
            .as_ref()
            .and_then(|(w, _)| w.upgrade())
            .ok_or_else(blocked)?;
        let table = owner.table.try_lock().map_err(|_| blocked())?;
        if table.waiting {
            return Err(blocked());
        }
        f()
    }

    pub(crate) fn read(
        &self,
        mut socket: &std::net::TcpStream,
        bufs: &mut [io::IoSliceMut<'_>],
        peek: bool,
    ) -> Option<io::Result<usize>> {
        let input = self.inbox.as_ref()?;
        // Only a previously stalled reader needs a credit turn.
        let mut input = input.lock().unwrap();
        if input.handle.is_none() {
            if let Some((weak, fd)) = &self.registered {
                if let Some(owner) = weak.upgrade() {
                    if let Err(error) = input.check_owner() {
                        return Some(Err(error));
                    }
                    owner.start_reading(*fd, &mut input);
                }
            }
        }
        let native = if input.owes_credit() {
            self.registered
                .as_ref()
                .and_then(|(weak, _)| weak.upgrade())
        } else {
            None
        };
        let result = input.read(native.as_deref(), bufs, peek);
        let mut direct = || {
            use std::io::Read;
            if peek {
                socket.peek(&mut bufs[0])
            } else {
                socket.read_vectored(bufs)
            }
        };
        match result {
            // Keep the inbox locked until a descriptor read completes so
            // a second reader cannot attach and take an earlier prefix.
            None => Some(direct()),
            Some(Err(e)) if e.kind() == io::ErrorKind::WouldBlock => Some(self.while_idle(direct)),
            other => other,
        }
    }
}
