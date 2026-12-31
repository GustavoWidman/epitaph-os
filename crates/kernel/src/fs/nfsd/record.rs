//! Servers in the record of the programs that the next kernel goes on with.
//! Each goes on there with all that its clients have. These hear of nothing but
//! a pause: what they call their sessions, opens and locks by is the same, and
//! so is what they were told that they can ask for again.
//!
//! What `rpc.mountd` said is not there. The server asks it anew.
//!
//! The patterns here name every field and have no `..`: whoever adds one has to
//! say whether it goes on.

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::Ordering;

use abi::Errno;
use handover::{
    parts::{NfsServer, NfsServerListener},
    sort_by_key, Record, Why,
};
use vfs::OpenFile;

use super::{
    control::LEASES,
    of,
    server::{at_least_as, Listener, Server},
    Nfsd, Settings, HAS_SERVED, MOST_WORKERS,
};
use crate::{
    inet::tcp::TcpSocket,
    kexec::memory::{list_of, push},
    namespace::{net, NetNs},
    process::leave::shared::Shared,
};

/// Who has a number in a record.
pub struct Numbers<'a> {
    pub files: &'a Shared<OpenFile>,
    pub sockets: &'a Shared<TcpSocket>,
}

/// Where the things are that a record names by a number.
pub struct Things<N, F, S> {
    pub net: N,
    pub file: F,
    pub socket: S,
}

/// The open files that servers have, for their clients and to listen.
pub fn files() -> Result<Vec<Arc<OpenFile>>, Errno> {
    let mut all = Vec::new();
    for net in net::all()? {
        let Some(nfsd) = net.nfsd.get() else {
            continue;
        };
        let settings = nfsd.settings.lock();
        for file in settings
            .listeners
            .iter()
            .filter_map(|own| own.file.as_ref())
        {
            push(&mut all, file.clone())?;
        }
        if let Some(server) = &settings.server {
            server.add_files(&mut all)?;
        }
    }
    Ok(all)
}

/// The sockets that servers have without a file.
pub fn sockets() -> Result<Vec<Arc<TcpSocket>>, Errno> {
    let mut all = Vec::new();
    for net in net::all()? {
        let Some(nfsd) = net.nfsd.get() else {
            continue;
        };
        let settings = nfsd.settings.lock();
        for own in settings.listeners.iter().filter(|own| own.file.is_none()) {
            push(&mut all, own.socket.clone())?;
        }
        if let Some(server) = &settings.server {
            server.add_sockets(&mut all)?;
        }
    }
    Ok(all)
}

/// Adds the servers of all `nets` to `record`, each with its number. They are at
/// rest.
pub fn leave<'a>(
    nets: impl Iterator<Item = (u32, &'a NetNs)>,
    numbers: &Numbers<'_>,
    record: &mut Record,
) -> Result<(), Errno> {
    for (number, net) in nets {
        if let Some(nfsd) = net.nfsd.get() {
            nfsd.leave(number, numbers, record)?;
        }
    }
    sort_by_key(&mut record.nfs_server_connections, |own| own.socket);
    Ok(())
}

/// Whether this kernel can have a server like `left`. This takes no memory.
pub fn check(left: &NfsServer) -> Result<(), Why> {
    let is_right = [left.lease, left.grace]
        .iter()
        .all(|time| LEASES.contains(time));
    is_right
        .then_some(())
        .ok_or(Why::Value("a time that no server has"))
}

/// Sets the servers of `record` up, before any file is open, as some files are
/// about one. They have no clients yet.
pub fn arrive(record: &Record, net: impl Fn(u32) -> Result<NetNs, Why>) -> Result<(), Why> {
    for left in &record.nfs_servers {
        let net = net(left.net)?;
        of(&net).arrive(left, &net, record)?;
    }
    Ok(())
}

/// Gives them their clients, once the files of `record` are open.
pub fn go_on_with_clients<N, F, S>(record: &Record, things: &Things<N, F, S>) -> Result<(), Why>
where
    N: Fn(u32) -> Result<NetNs, Why>,
    F: Fn(u32) -> Result<Arc<OpenFile>, Why>,
    S: Fn(u32) -> Result<Arc<TcpSocket>, Why>,
{
    for left in &record.nfs_servers {
        let net = (things.net)(left.net)?;
        let nfsd = of(&net);
        let mut listeners = list_of(left.listeners.len()).map_err(|_| Why::NoMemory)?;
        for NfsServerListener { socket, file } in &left.listeners {
            listeners.push(Arc::new(Listener {
                socket: (things.socket)(*socket)?,
                file: match *file {
                    0 => None,
                    number => Some((things.file)(number)?),
                },
            }));
        }
        let server = {
            let settings = &mut *nfsd.settings.lock();
            settings.listeners = listeners.clone();
            settings.server.clone()
        };
        if let (Some(server), Some(running)) = (server, &left.running) {
            server.listen_on(listeners);
            server.go_on_with(left.net, running, record, things)?;
        }
    }
    Ok(())
}

/// Has them work, now that the network is there.
pub fn go_on(record: &Record, net: impl Fn(u32) -> Result<NetNs, Why>) -> Result<(), Why> {
    for left in &record.nfs_servers {
        let net = net(left.net)?;
        let server = of(&net).server();
        if let (Some(server), Some(running)) = (server, &left.running) {
            let workers = u64::from(running.workers).min(MOST_WORKERS);
            let begun = server.go_on(workers as usize);
            begun.map_err(|_| Why::NoMemory)?;
        }
    }
    Ok(())
}

impl Nfsd {
    fn leave(&self, net: u32, numbers: &Numbers<'_>, record: &mut Record) -> Result<(), Errno> {
        let Nfsd {
            caches,
            counts,
            settings,
            // Nobody starts or ends one while programs rest.
            running: _,
            ended: _,
            // Belongs to its mounts.
            control: _,
        } = self;
        let settings = settings.lock();
        let Settings {
            has_version,
            minors,
            lease,
            grace,
            listeners,
            server,
        } = &*settings;
        let mut own = NfsServer {
            net,
            has_version: *has_version,
            minors: *minors,
            lease: *lease,
            grace: *grace,
            listeners: list_of(listeners.len())?,
            answered: 0,
            counts: counts.all(),
            operations: counts.operations()?,
            running: None,
        };
        for Listener { socket, file } in listeners.iter().map(|own| &**own) {
            let file = file.as_ref().map(|file| numbers.files.number_of(file));
            own.listeners.push(NfsServerListener {
                socket: numbers.sockets.number_of(socket)?,
                file: file.transpose()?.unwrap_or(0),
            });
        }
        if let Some(server) = server {
            own.running = Some(server.leave(net, numbers, record)?);
        }
        // What nobody ever used or set up is the same in the next kernel, which
        // may be an older one that knows of no servers.
        let new = Settings::new();
        let is_new = (own.has_version, own.minors, own.lease, own.grace)
            == (new.has_version, new.minors, new.lease, new.grace);
        if is_new
            && own.listeners.is_empty()
            && own.running.is_none()
            && own
                .counts
                .iter()
                .chain(&own.operations)
                .all(|&count| count == 0)
        {
            return Ok(());
        }
        for (kind, one) in caches.all().iter().enumerate() {
            own.answered |= u32::from(one.had_listener()) << kind;
        }
        push(&mut record.nfs_servers, own)
    }

    fn arrive(self: &Arc<Self>, left: &NfsServer, net: &NetNs, record: &Record) -> Result<(), Why> {
        let NfsServer {
            net: number,
            has_version,
            minors,
            lease,
            grace,
            // Need their files.
            listeners: _,
            answered,
            counts,
            operations,
            running,
        } = left;
        self.counts.go_on_from(counts, operations);
        for (kind, one) in self.caches.all().iter().enumerate() {
            if answered >> kind & 1 != 0 {
                one.has_answered();
            }
        }
        let settings = &mut *self.settings.lock();
        settings.has_version = *has_version;
        settings.minors = *minors;
        settings.lease = *lease;
        settings.grace = *grace;
        if let Some(running) = running {
            let limits = at_least_as(settings.limits(), *number, record);
            settings.server = Some(Server::arrived(self.clone(), net.clone(), limits, running)?);
            HAS_SERVED.store(true, Ordering::Relaxed);
        }
        Ok(())
    }
}
