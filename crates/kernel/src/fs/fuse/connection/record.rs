//! Connections on their way to the next kernel, which has the same server.
//! Neither has anything to do for the other when the record is made.

use alloc::{collections::BTreeMap, sync::Arc};
use core::sync::atomic::Ordering;

use ::fuse::{
    init::Session,
    queue::{AtRest, Life, Queue},
};
use abi::Errno;
use cred::UserNs;
use handover::parts::{FuseConnection, FuseLife, FuseSession};

use super::{worker, Connection, Node, Rules};
use crate::{
    block::BlockFile,
    kexec::{memory::bytes_of, programs::refused},
    namespace::PidNs,
    sync::Mutex,
};

impl Connection {
    /// The namespace whose numbers of processes the server hears.
    pub fn pids(&self) -> &PidNs {
        &self.pids
    }

    /// The connection with this `number`, whose namespaces have the numbers
    /// `users` and `pids`. Whoever has the filesystems adds that.
    pub fn recorded(&self, number: u64, users: u32, pids: u32) -> Result<FuseConnection, Errno> {
        let left = self.with(|queue| queue.at_rest());
        let left = left.ok_or_else(|| refused(&"a server of FUSE that has something to do"))?;
        let AtRest {
            life,
            session,
            last,
            next_device,
            interrupting,
        } = left;
        let subtype = self.rules.options.subtype.as_deref();
        Ok(FuseConnection {
            number,
            filesystem: 0,
            life: match life {
                Life::Serves => FuseLife::Serves,
                Life::Refused => FuseLife::Refused,
                Life::Over { told } => FuseLife::Over(told),
            },
            session: self.session.get().map(|_| session_of(&session)),
            users,
            pids,
            subtype: subtype
                .map(|subtype| bytes_of(subtype.as_bytes()))
                .transpose()?,
            lacks: self.lacks.load(Ordering::Relaxed),
            is_interruptible: interrupting,
            last_request: last,
            last_watch: self.watches.last(),
            next_device,
            // By the old one an owner there could get the name of one from here.
            key: super::new_key(),
        })
    }

    /// The connection that the last kernel `left`, whose server reads through
    /// `devices` and whose filesystem may be on a `disk`. Nobody may wait for
    /// that server before [`Connection::begin`].
    pub fn arrived(
        left: &FuseConnection,
        rules: Rules,
        owner: UserNs,
        pids: PidNs,
        devices: impl Iterator<Item = u32>,
        disk: Option<BlockFile>,
    ) -> Arc<Connection> {
        // Without `..`, as whoever adds a field has to see to it here.
        let FuseConnection {
            number: _,
            filesystem,
            life,
            session,
            users: _,
            pids: _,
            // Among the options.
            subtype: _,
            lacks,
            is_interruptible,
            last_request,
            last_watch,
            next_device,
            key,
        } = left;
        let session = session.as_ref().map(session_from);
        let at_rest = AtRest {
            life: match life {
                FuseLife::Serves => Life::Serves,
                FuseLife::Refused => Life::Refused,
                FuseLife::Over(told) => Life::Over { told: *told },
            },
            session: session.unwrap_or_default(),
            last: *last_request,
            next_device: *next_device,
            interrupting: *is_interruptible,
        };
        let queue = Queue::go_on(&at_rest, devices);
        let connection = Connection {
            disk: Mutex::new(disk),
            ..Connection::with_queue(rules, owner, pids, queue, *key)
        };
        if let Some(session) = session {
            connection.session.call_once(|| session);
        }
        connection.lacks.store(*lacks, Ordering::Relaxed);
        connection.watches.go_on_after(*last_watch);
        connection
            .is_unmounted
            .store(*filesystem == 0, Ordering::Relaxed);
        connection.is_arriving.store(true, Ordering::Relaxed);
        Arc::new(connection)
    }

    /// The names that the server has for owners of locks, by what stands for
    /// them here.
    pub fn know_owners(&self, names: BTreeMap<u64, u64>) {
        self.known_owners.call_once(|| names);
    }

    /// Has lookups find `node`, which comes from the last kernel, unless the
    /// server has another file under its number.
    pub fn keep(&self, node: &Arc<Node>) {
        self.next_place
            .fetch_max(node.place() + 1, Ordering::Relaxed);
        if !node.is_bad() {
            self.nodes.lock().insert(node.id, Arc::downgrade(node));
        }
    }

    /// The programs of the last kernel are there, and the server among them.
    pub fn begin(&self) {
        self.is_arriving.store(false, Ordering::Release);
        if self.session.get().is_some_and(|own| own.timeout != 0) {
            worker::wake();
        }
    }
}

fn session_of(session: &Session) -> FuseSession {
    // Without `..`, as whoever adds a field has to see to it here.
    let Session {
        minor,
        flags,
        readahead,
        max_write,
        max_pages,
        max_background,
        congestion_threshold,
        time_step,
        timeout,
    } = *session;
    FuseSession {
        minor,
        flags,
        readahead,
        max_write,
        max_pages,
        max_background,
        congestion_threshold,
        time_step,
        timeout,
    }
}

fn session_from(left: &FuseSession) -> Session {
    // Without `..`, as whoever adds a field has to see to it here.
    let FuseSession {
        minor,
        flags,
        readahead,
        max_write,
        max_pages,
        max_background,
        congestion_threshold,
        time_step,
        timeout,
    } = *left;
    Session {
        minor,
        flags,
        readahead,
        max_write,
        max_pages,
        max_background,
        congestion_threshold,
        time_step,
        timeout,
    }
}
