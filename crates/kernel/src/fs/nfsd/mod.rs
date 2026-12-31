//! The NFS server: files of this machine for clients of NFS 4.1 and 4.2.
//!
//! What requests mean and what clients have is in the crate `nfsd`, which knows
//! of no file and no socket. Here are its [files](files), its
//! [connections](connection) and the [threads](server) that carry requests out.
//! Each network namespace has a server of its own.
//!
//! The programs of `nfs-utils` run it as they run that of Linux. They start it
//! over the filesystem [`nfsd`](control), and `rpc.mountd` says over the
//! [files](rpc) in `/proc/net/rpc` which clients see what.
//!
//! Most of this works for whoever can reach the port. So whatever a client can
//! have the server keep is bounded by the machine's memory: see
//! [`Limits`](nfsd::limits::Limits) and [`traffic`].

mod caches;
mod changes;
mod channel;
mod connection;
pub mod control;
mod counts;
mod files;
mod identity;
pub mod left;
pub(super) mod list;
mod losses;
pub(super) mod nodes;
mod patience;
pub mod rest;
pub mod rpc;
mod server;
mod traffic;

use alloc::{
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    mem,
    net::SocketAddr,
    sync::atomic::{AtomicBool, Ordering},
};

use ::nfsd::limits::{bit, Limits, MINORS};
use abi::Errno;
use vfs::Result;

pub use self::server::PLACE_BYTES;
use self::{
    caches::Caches,
    connection::prepare,
    control::Control,
    counts::Counts,
    server::{Listener, Server, BACKLOG},
};
use crate::{
    inet::{tcp::TcpSocket, Family, Owner},
    mm,
    namespace::{self, Net, NetNs, UtsNs},
    sched::WaitQueue,
    sync::Mutex,
};

/// Where clients look for a server.
const PORT: u16 = 2049;
/// Bytes of memory for each worker that there may be. One has a stack, and holds
/// what a request reads.
const WORKER: u64 = 64 << 20;
const MOST_WORKERS: u64 = 1024;
const LEAST_WORKERS: u64 = 8;

/// How a server is to be, and the one there is.
struct Settings {
    /// Clients may use version 4 at all.
    has_version: bool,
    /// Its minor versions, as [`Limits::minors`] has them.
    minors: u32,
    /// In seconds.
    lease: u32,
    grace: u32,
    listeners: Vec<Arc<Listener>>,
    server: Option<Arc<Server>>,
}

/// The server of a network namespace, whether it runs or not.
pub struct Nfsd {
    caches: Caches,
    counts: Counts,
    settings: Mutex<Settings>,
    /// Held by who has a server start or end.
    running: Mutex<()>,
    /// Those who wait for a server to be gone.
    ended: WaitQueue,
    /// The filesystem that it is run by.
    control: Mutex<Weak<Control>>,
}

/// The one of `net`.
pub fn of(net: &Net) -> Arc<Nfsd> {
    net.nfsd.call_once(|| Arc::new(Nfsd::new())).clone()
}

/// What is left when nobody has the namespace any more.
pub fn end(net: &Net) {
    if let Some(nfsd) = net.nfsd.get() {
        nfsd.caches.forget_exports();
    }
}

/// Why the machine cannot go on under another kernel.
pub fn in_the_way() -> Option<&'static str> {
    let is_any = match namespace::net::all() {
        Ok(all) => all.iter().any(|net| {
            let nfsd = net.nfsd.get();
            nfsd.is_some_and(|nfsd| nfsd.settings.lock().server.is_some())
        }),
        // Then it is not known.
        Err(_) => true,
    };
    is_any.then_some("the NFS server serves clients")
}

/// Whether any server ever ran.
static HAS_SERVED: AtomicBool = AtomicBool::new(false);

pub fn has_served() -> bool {
    HAS_SERVED.load(Ordering::Relaxed)
}

/// Whether the owner of a lock with this number at a client of the server at
/// `address` is gone, so that a program can have the lock.
pub fn makes_way(address: usize, number: u64) -> bool {
    let servers = namespace::net::all().into_iter().flatten();
    let mut servers = servers.filter_map(|net| net.nfsd.get()?.server());
    let server = servers.find(|server| server.is_at(address));
    server.is_some_and(|server| server.makes_way(number))
}

impl Settings {
    fn new() -> Settings {
        let lease = u32::try_from(Limits::LEASE / 1_000_000_000).unwrap_or(u32::MAX);
        Settings {
            has_version: true,
            minors: MINORS.fold(0, |all, minor| all | bit(minor)),
            lease,
            grace: lease,
            listeners: Vec::new(),
            server: None,
        }
    }

    /// `EBUSY` if a server runs, which would hear nothing of a change.
    fn check_change(&self) -> Result<()> {
        match self.server {
            Some(_) => Err(Errno::EBUSY),
            None => Ok(()),
        }
    }

    fn limits(&self) -> Limits {
        Limits {
            minors: self.minors,
            lease: u64::from(self.lease) * 1_000_000_000,
            grace: u64::from(self.grace) * 1_000_000_000,
            ..Limits::of(mm::stats().total_bytes)
        }
    }
}

impl Nfsd {
    fn new() -> Nfsd {
        Nfsd {
            caches: Caches::new(),
            counts: Counts::new(),
            settings: Mutex::new(Settings::new()),
            running: Mutex::new(()),
            ended: WaitQueue::new(),
            control: Mutex::new(Weak::new()),
        }
    }

    fn server(&self) -> Option<Arc<Server>> {
        self.settings.lock().server.clone()
    }

    /// Has a server with `workers` threads run in `net`, or none at all. It is
    /// gone when this returns.
    fn run(self: &Arc<Self>, net: &NetNs, workers: usize) -> Result<()> {
        let most = (mm::stats().total_bytes / WORKER).clamp(LEAST_WORKERS, MOST_WORKERS);
        let workers = workers.min(most as usize);
        let _running = self.running.lock();
        let server = loop {
            if let Some(server) = self.server() {
                if workers > 0 && !server.is_over() {
                    return server.resize(workers);
                }
                server.stop();
                self.wait_for_end_of(&server);
                continue;
            }
            if workers == 0 {
                self.close();
                return Ok(());
            }
            if let Some(server) = self.make(net)? {
                break server;
            }
        };
        let begun = server.begin(workers);
        if begun.is_err() {
            self.wait_for_end_of(&server);
        }
        begun
    }

    fn wait_for_end_of(&self, server: &Arc<Server>) {
        self.ended.wait_until(|| {
            let running = self.server();
            let is_there = running.is_some_and(|running| Arc::ptr_eq(&running, server));
            (!is_there).then_some(())
        });
    }

    /// Makes a server, which has no threads yet. `None` if there is one.
    fn make(self: &Arc<Self>, net: &NetNs) -> Result<Option<Arc<Server>>> {
        let settings = &mut *self.settings.lock();
        if settings.server.is_some() {
            return Ok(None);
        }
        if !settings.has_version || settings.minors == 0 {
            return Err(Errno::EPROTONOSUPPORT);
        }
        let limits = settings.limits();
        if settings.listeners.is_empty() {
            settings.listeners = listen(net, PORT, &limits)?;
        }
        // It stays the same when the server is started again, which clients
        // take for the same one then.
        let name = UtsNs::current().host.get();
        let listeners = settings.listeners.clone();
        let server = Server::new(self.clone(), net.clone(), name, limits, listeners);
        settings.server = Some(server.clone());
        HAS_SERVED.store(true, Ordering::Relaxed);
        Ok(Some(server))
    }

    /// The last thread of the server is about to end.
    fn ended(&self) {
        let (server, listeners) = {
            let settings = &mut *self.settings.lock();
            (settings.server.take(), mem::take(&mut settings.listeners))
        };
        drop((server, listeners));
        // Whoever starts it says anew what is exported.
        self.caches.forget_exports();
        self.ended.wake_all();
    }

    /// Lets go of ports that no server listens on.
    fn close(&self) {
        let listeners = {
            let settings = &mut *self.settings.lock();
            match settings.server {
                Some(_) => return,
                None => mem::take(&mut settings.listeners),
            }
        };
        drop(listeners);
        self.caches.forget_exports();
    }

    /// Nobody can run the server any more: it ends by itself.
    fn abandon(&self) {
        match self.server() {
            Some(server) => server.stop(),
            None => self.close(),
        }
    }

    /// Adds sockets to those that the next server accepts connections from.
    fn listen_on(&self, new: impl FnOnce(&Limits) -> Result<Vec<Arc<Listener>>>) -> Result<()> {
        let settings = &mut *self.settings.lock();
        settings.check_change()?;
        let new = new(&settings.limits())?;
        let all = &mut settings.listeners;
        all.try_reserve(new.len()).map_err(|_| Errno::ENOMEM)?;
        all.extend(new);
        Ok(())
    }
}

/// Sockets for all addresses of a namespace.
fn listen(net: &NetNs, port: u16, limits: &Limits) -> Result<Vec<Arc<Listener>>> {
    let first = listen_in(Family::V4, net, port, limits)?;
    let mut all = alloc::vec![Arc::new(first)];
    match listen_in(Family::V6, net, port, limits) {
        Ok(second) => all.push(Arc::new(second)),
        // The namespace has no IPv6.
        Err(Errno::EADDRNOTAVAIL | Errno::EAFNOSUPPORT) => {}
        Err(error) => return Err(error),
    }
    Ok(all)
}

fn listen_in(family: Family, net: &NetNs, port: u16, limits: &Limits) -> Result<Listener> {
    let listener = Listener {
        socket: TcpSocket::new(family, Owner::default(), net.clone()),
        file: None,
    };
    let socket = &listener.socket;
    socket.set_options(|options| {
        options.common.reuseaddr = true;
        options.common.v6only = family == Family::V6;
    });
    prepare(socket, limits);
    socket.bind(SocketAddr::new(family.any(), port))?;
    socket.listen(BACKLOG)?;
    Ok(listener)
}
