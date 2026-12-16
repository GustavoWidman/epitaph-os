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
    queue: Queue,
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
}

#[derive(Debug)]
struct Source {
    token: Token,
    mask: u32,
    pending: u32,
}

impl Selector {
    pub fn new() -> io::Result<Self> {
        match Queue::new(16 << 20) {
            Ok(queue) => Ok(Self::Native(Arc::new(Native {
                queue,
                owner: std::process::id(),
                table: Mutex::default(),
            }))),
            Err(::epitaph::Error(libc::ENOSYS | libc::ENOMEM)) => epoll::Selector::new().map(Self::Epoll),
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
            Self::Native(native) => native.watch(fd, token, interests, false),
        }
    }

    cfg_any_os_ext! {
        pub fn reregister(&self, fd: RawFd, token: Token, interests: Interest) -> io::Result<()> {
            match self {
                Self::Epoll(ep) => ep.reregister(fd, token, interests),
                Self::Native(native) => native.watch(fd, token, interests, true),
            }
        }

        pub fn deregister(&self, fd: RawFd) -> io::Result<()> {
            match self {
                Self::Epoll(ep) => ep.deregister(fd),
                Self::Native(native) => native.remove(fd),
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
        unsafe { self.queue.turn(&[op], &mut [], None) }.map(|_| ()).map_err(os)
    }

    fn watch(&self, fd: RawFd, token: Token, interests: Interest, replace: bool) -> io::Result<()> {
        self.check_owner()?;
        let mut table = self.table.lock().unwrap();
        if replace && !table.handles.contains_key(&fd) {
            return Err(io::Error::from_raw_os_error(libc::ENOENT));
        }
        // Installing a new watch samples readiness even without a new edge.
        // A SourceFd may also reuse the number of a file closed without DEL.
        let handle = self.queue.watch(fd).map_err(os)?;
        if let Some(old) = table.handles.insert(fd, handle) {
            table.sources.remove(&old);
            self.submit(Op { code: CLOSE, handle: old, ..Op::default() })?;
        }
        let mask = epoll::interests_to_epoll(interests) | (libc::EPOLLERR | libc::EPOLLHUP) as u32;
        table.sources.insert(handle, Source { token, mask, pending: 0 });
        Ok(())
    }

    #[cfg(any(feature = "net", feature = "os-ext"))]
    fn remove(&self, fd: RawFd) -> io::Result<()> {
        self.check_owner()?;
        let mut table = self.table.lock().unwrap();
        let handle = table.handles.remove(&fd).ok_or_else(|| io::Error::from_raw_os_error(libc::ENOENT))?;
        table.sources.remove(&handle);
        self.submit(Op { code: CLOSE, handle, ..Op::default() })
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
                    events.push(Event { events: libc::EPOLLIN as u32, u64: token.0 as u64 });
                }
            }
            while events.len() < events.capacity() {
                let Some(handle) = table.ready.pop_front() else { break };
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
            drop(table);
            let wait = timeout.map(|limit| start.map_or(limit, |at| limit.saturating_sub(at.elapsed())));
            // SAFETY: there are no ops. Only the Poll receives events.
            let n = unsafe { self.queue.turn(&[], &mut notices, wait) }.map_err(os)?;
            if n == 0 {
                return Ok(());
            }
            table = self.table.lock().unwrap();
            for notice in &notices[..n] {
                if notice.kind == WOKEN {
                    table.woken = true;
                } else if notice.kind == READY {
                    let Some(source) = table.sources.get_mut(&notice.handle) else { continue };
                    let ready = notice.value & source.mask;
                    if ready != 0 {
                        let first = source.pending == 0;
                        source.pending |= ready;
                        if first {
                            table.ready.push_back(notice.handle);
                        }
                    }
                }
            }
            if !table.woken && table.ready.is_empty() && wait == Some(Duration::ZERO) {
                return Ok(());
            }
        }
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
            Self::Native(native) => native.submit(Op { code: WAKE, ..Op::default() }),
        }
    }
}

cfg_io_source! {
    use crate::Registry;
    use std::sync::Weak;

    pub(crate) struct IoSourceState(Option<(Weak<Native>, RawFd)>);

    impl IoSourceState {
        pub(crate) fn new() -> Self { Self(None) }

        pub(crate) fn do_io<T, F, R>(&self, f: F, io: &T) -> io::Result<R>
        where F: FnOnce(&T) -> io::Result<R> {
            f(io)
        }

        pub(crate) fn register(&mut self, registry: &Registry, token: Token, interests: Interest, fd: RawFd) -> io::Result<()> {
            let selector = registry.selector();
            selector.register(fd, token, interests)?;
            if let Selector::Native(native) = selector {
                self.0 = Some((Arc::downgrade(native), fd));
            }
            Ok(())
        }

        pub(crate) fn reregister(&mut self, registry: &Registry, token: Token, interests: Interest, fd: RawFd) -> io::Result<()> {
            registry.selector().reregister(fd, token, interests)
        }

        pub(crate) fn deregister(&mut self, registry: &Registry, fd: RawFd) -> io::Result<()> {
            registry.selector().deregister(fd)?;
            self.0 = None;
            Ok(())
        }
    }

    impl Drop for IoSourceState {
        fn drop(&mut self) {
            if let Some((weak, fd)) = self.0.take() {
                if let Some(native) = weak.upgrade() {
                    let _ = native.remove(fd);
                }
            }
        }
    }
}
