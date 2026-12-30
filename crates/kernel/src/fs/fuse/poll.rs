//! Which events servers' files are ready for. The server is asked each time,
//! and says when it is worth asking again.

use alloc::{
    boxed::Box,
    collections::BTreeMap,
    sync::{Arc, Weak},
};
use core::sync::atomic::{AtomicU64, Ordering};

use ::fuse::{
    answer,
    proto::{Opcode, PollIn, POLL_SCHEDULE_NOTIFY},
    queue::Failure,
    request::Request,
};
use abi::Errno;
use vfs::PollEvents;

use super::{
    connection::{Connection, Reply, Then},
    open::View,
    READABLE, WRITABLE,
};
use crate::{poll::Head, sync::SpinLock};

/// Every event that a server can tell of.
const ANY: PollEvents = PollEvents(0x27ff);
/// Those of a file whose server knows nothing of them.
const ALWAYS_READY: PollEvents = PollEvents(READABLE.0 | WRITABLE.0);

/// Who watches one open file.
pub struct Watch {
    /// What the server knows it by.
    number: u64,
    pub head: Arc<Head>,
    /// The last answer that came for somebody who could not wait for it.
    known: SpinLock<Option<PollEvents>>,
}

/// The open files that somebody watches.
pub struct Watches {
    last: AtomicU64,
    all: SpinLock<BTreeMap<u64, Weak<Watch>>>,
}

impl Watches {
    pub fn new() -> Watches {
        Watches {
            last: AtomicU64::new(0),
            all: SpinLock::new(BTreeMap::new()),
        }
    }

    /// The server says that the events of the open file `number` may be
    /// others than it said last.
    pub fn call(&self, number: u64) {
        let watch = self.all.lock().get(&number).and_then(Weak::upgrade);
        if let Some(watch) = watch {
            watch.head.notify(ANY);
        }
    }

    /// The number of the last one that anybody watched.
    pub fn last(&self) -> u64 {
        self.last.load(Ordering::Relaxed)
    }

    /// Has no other get a number up to `last`.
    pub fn go_on_after(&self, last: u64) {
        self.last.fetch_max(last, Ordering::Relaxed);
    }

    fn add(&self) -> Arc<Watch> {
        self.add_as(self.last.fetch_add(1, Ordering::Relaxed) + 1)
    }

    /// The open file that the server knows as `number`.
    pub fn add_as(&self, number: u64) -> Arc<Watch> {
        let watch = Arc::new(Watch {
            number,
            head: Arc::new(Head::new()),
            known: SpinLock::new(None),
        });
        self.all.lock().insert(number, Arc::downgrade(&watch));
        watch
    }

    pub fn remove(&self, watch: &Watch) {
        self.all.lock().remove(&watch.number);
    }
}

impl View {
    pub fn watch(&self) -> &Arc<Watch> {
        self.watch.call_once(|| self.node.connection.watches.add())
    }

    /// The events that the open file is ready for.
    pub fn events(&self) -> PollEvents {
        let connection = &self.node.connection;
        if connection.lacks(Opcode::Poll) {
            return ALWAYS_READY;
        }
        let watch = self.watch();
        let may_wait = connection.may_wait();
        let calls = !may_wait || watch.head.is_watched();
        let request = Request::poll(
            self.node.id,
            PollIn {
                fh: self.handle(),
                kh: watch.number,
                flags: if calls { POLL_SCHEDULE_NOTIFY } else { 0 },
                events: ANY.0,
            },
        );
        // Nor does it wait with memory that it owes: it hears of them later.
        if !may_wait || connection.prepare() == Err(Errno::ENOMEM) {
            return watch.events_later(connection, request);
        }
        match connection.ask_for(request, answer::events) {
            Ok(events) => PollEvents(events),
            Err(Errno::ENOSYS) => ALWAYS_READY,
            Err(_) => PollEvents::ERR,
        }
    }
}

impl Watch {
    pub fn number(&self) -> u64 {
        self.number
    }

    /// What the server said to who asked before and could not wait. If there
    /// is nothing, asks with `request`, and calls those who watch once there
    /// is.
    fn events_later(
        self: &Arc<Self>,
        connection: &Arc<Connection>,
        request: Request,
    ) -> PollEvents {
        if let Some(events) = self.known.lock().take() {
            return events;
        }
        let watch = self.clone();
        let then = move |connection: &Arc<Connection>, answer: Reply| {
            let events = match answer
                .map_err(Failure::errno)
                .and_then(|answer| answer::events(&answer))
            {
                Ok(events) => PollEvents(events),
                Err(Errno::ENOSYS) => {
                    connection.does_without(Opcode::Poll);
                    ALWAYS_READY
                }
                Err(_) => PollEvents::ERR,
            };
            if events.0 != 0 {
                *watch.known.lock() = Some(events);
                watch.head.notify(events);
            }
        };
        let then: Then = Box::new(then);
        match connection.send_ahead(request, then) {
            Ok(()) => PollEvents(0),
            Err(_) => PollEvents::ERR,
        }
    }
}
