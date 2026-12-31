//! Whether servers of NFS are whole: whatever names a client, a session, an open
//! or an owner of locks finds it, and no two things have one place or one name.
//! How many there are is no matter: a kernel that would let clients have fewer
//! goes on with all.

use alloc::vec::Vec;

use super::{
    each,
    files::LAST_BYTE,
    find, list_of, nets,
    nfs::{in_order, is_once, joined, place_of},
    rising, Checked, NO_FILE,
};
use crate::{
    order::sort_by_key,
    parts::{
        NfsServer, NfsServerChannel, NfsServerClient, NfsServerClients, NfsServerGrace,
        NfsServerListener, NfsServerLock, NfsServerLockOwner, NfsServerName, NfsServerOpen,
        NfsServerOpens, NfsServerSession, To,
    },
    section::Section,
    Error, Record, Why,
};

/// `O_ACCMODE` and `O_PATH`.
const ACCESS: u32 = 0o3;
const PATH: u32 = 0o10_000_000;
/// The flags of a file that is open to read, and of one to write, each or both.
const TO_READ: [u32; 2] = [0, 2];
const TO_WRITE: [u32; 2] = [1, 2];

const NO_SERVER: &str = "no such server";
const NO_CLIENT: &str = "no such client";
const NO_OPEN: &str = "no such open";
const NO_OWNER: &str = "no such owner of locks";
const NO_SOCKET: &str = "no such socket";
const NO_NAME: &str = "no such name";
const NO_PLACE: &str = "no such place";

pub fn check(record: &Record) -> Result<(), Error> {
    // The first network namespace has the number 0.
    let servers = &record.nfs_servers;
    if !servers.is_sorted_by(|one, next| one.net < next.net) {
        return Err(Why::Value("numbers out of order").of(NfsServer::NAME));
    }
    each(&record.nfs_servers, |own| check_server(record, own))?;
    let all = All::of(record)?;
    all.check_clients()
        .map_err(|why| why.of(NfsServerClients::NAME))?;
    all.check_sessions()?;
    all.check_opens()
        .map_err(|why| why.of(NfsServerOpens::NAME))?;
    all.check_connections()
}

fn check_server(record: &Record, own: &NfsServer) -> Checked {
    nets::exists(record, own.net)?;
    let mut listeners = own.listeners.iter();
    listeners.try_for_each(|own| check_listener(record, own))?;
    if own.answered >> NfsServer::QUESTIONS != 0 {
        return Err("a question that nobody asks");
    }
    match &own.running {
        Some(running) if running.workers == 0 => Err("a server that nobody works for"),
        _ => Ok(()),
    }
}

fn check_listener(record: &Record, own: &NfsServerListener) -> Checked {
    find(&record.tcp_sockets, |at| at.number, own.socket).ok_or(NO_SOCKET)?;
    if own.file == 0 {
        return Ok(());
    }
    let file = find(&record.files, |at| at.number, own.file).ok_or(NO_FILE)?;
    match file.to == To::TcpSocket(own.socket) {
        true => Ok(()),
        false => Err("a file of another socket"),
    }
}

/// Whether there is a server that runs.
fn is_running(record: &Record, net: u32) -> Checked {
    let server = find(&record.nfs_servers, |own| own.net, net);
    match server.is_some_and(|own| own.running.is_some()) {
        true => Ok(()),
        false => Err(NO_SERVER),
    }
}

fn is_name(name: &[u8]) -> bool {
    name.len() <= NfsServer::LONGEST_NAME
}

/// What all servers have, each behind the number of the namespace.
struct All<'a> {
    record: &'a Record,
    clients: Vec<(u32, &'a NfsServerClient)>,
    before: Vec<(u32, &'a NfsServerName)>,
    opens: Vec<(u32, &'a NfsServerOpen)>,
    owners: Vec<(u32, &'a NfsServerLockOwner)>,
    locks: Vec<(u32, &'a NfsServerLock)>,
}

/// Who an owner is, whichever number it has: its server and client, its name,
/// and the handle of the file.
type Identity<'a> = (u32, u32, &'a [u8], &'a [u8]);

impl<'a> All<'a> {
    fn of(record: &'a Record) -> Result<Self, Error> {
        let clients = &record.nfs_server_clients[..];
        let opens = &record.nfs_server_opens[..];
        Ok(Self {
            record,
            clients: joined(clients, |own| (own.net, &own.clients))?,
            before: joined(clients, |own| (own.net, &own.before))?,
            opens: joined(opens, |own| (own.net, &own.opens))?,
            owners: joined(opens, |own| (own.net, &own.owners))?,
            locks: joined(opens, |own| (own.net, &own.locks))?,
        })
    }

    fn has_client(&self, net: u32, place: u32) -> Checked {
        let client = place_of(&self.clients, NfsServerClient::place, net, place);
        client.map(|_| ()).ok_or(NO_CLIENT)
    }

    fn open(&self, net: u32, place: u32) -> Result<&'a NfsServerOpen, &'static str> {
        let at = place_of(&self.opens, |open| open.place, net, place);
        at.map(|at| self.opens[at].1).ok_or(NO_OPEN)
    }

    fn check_clients(&self) -> Result<(), Why> {
        for own in &self.record.nfs_server_clients {
            is_running(self.record, own.net).map_err(Why::Value)?;
            if !own.leaving.iter().all(|name| is_name(&name.0)) {
                return Err(Why::Value(NO_NAME));
            }
        }
        if !in_order(&self.clients, NfsServerClient::place) {
            return Err(Why::Value("clients out of order"));
        }
        let mut before = self.before.iter().map(|(_, one)| &one.name.0);
        let is_sorted = self.before.is_sorted_by(|(net, one), (next_net, next)| {
            (net, &one.name.0) < (next_net, &next.name.0)
        });
        if !is_sorted || !before.all(|name| is_name(name)) {
            return Err(Why::Value("names out of order"));
        }
        for (net, _) in &self.before {
            let server = find(&self.record.nfs_servers, |own| own.net, *net);
            let grace = server.and_then(|own| Some(&own.running.as_ref()?.grace));
            if !matches!(grace, Some(NfsServerGrace::Open(_))) {
                return Err(Why::Value("one that may take nothing back"));
            }
        }
        let mut names = list_of(self.clients.len())?;
        for (net, client) in &self.clients {
            if client.place() >= NfsServer::PLACES {
                return Err(Why::Value(NO_PLACE));
            }
            if !is_name(&client.name.0) {
                return Err(Why::Value(NO_NAME));
            }
            names.push((*net, &client.name.0[..]));
        }
        match is_once(&mut names) {
            true => Ok(()),
            false => Err(Why::Value("two clients with one name")),
        }
    }

    fn check_sessions(&self) -> Result<(), Error> {
        let all = &self.record.nfs_server_sessions;
        if !all.is_sorted_by(|one, next| (one.net, one.place()) < (next.net, next.place())) {
            return Err(Why::Value("places out of order").of(NfsServerSession::NAME));
        }
        each(all, |own| {
            self.has_client(own.net, own.client)?;
            if own.place() >= NfsServer::PLACES {
                return Err(NO_PLACE);
            }
            let NfsServerChannel { slots, .. } = own.fore;
            match slots != 0 && own.slots.len() == slots as usize {
                true => Ok(()),
                false => Err("no such slots"),
            }
        })
    }

    fn check_opens(&self) -> Result<(), Why> {
        let is_in_order = in_order(&self.opens, |open| open.place)
            && in_order(&self.owners, |owner| owner.place)
            && in_order(&self.locks, |lock| (lock.number, lock.first));
        if !is_in_order {
            return Err(Why::Value("places out of order"));
        }
        let mut names = list_of(self.opens.len())?;
        for (net, open) in &self.opens {
            self.check_open(*net, open).map_err(Why::Value)?;
            names.push((*net, open.client, &open.owner.0[..], &open.handle.0[..]));
        }
        if !is_once(&mut names) {
            return Err(Why::Value("two opens of one owner"));
        }
        self.check_owners()?;
        for own in &self.record.nfs_server_opens {
            is_running(self.record, own.net).map_err(Why::Value)?;
            let mut revoked = own.revoked.iter();
            revoked
                .try_for_each(|one| self.has_client(own.net, one.client))
                .map_err(Why::Value)?;
        }
        Ok(())
    }

    fn check_open(&self, net: u32, open: &NfsServerOpen) -> Checked {
        self.has_client(net, open.client)?;
        if open.place >= NfsServer::PLACES {
            return Err(NO_PLACE);
        }
        if !is_name(&open.owner.0) {
            return Err(NO_NAME);
        }
        if !(1..=NfsServerOpen::HANDLE).contains(&open.handle.0.len()) {
            return Err("no such handle");
        }
        let access = open.access();
        // Each kind is for something.
        let for_nothing = open.kinds & 0x1111 != 0;
        if access == 0 || for_nothing || open.kinds >> 16 != 0 {
            return Err("no such kind of open");
        }
        let [to_read, to_write] = open.files;
        self.check_file(to_read, access & 1 != 0, TO_READ)?;
        self.check_file(to_write, access & 2 != 0, TO_WRITE)
    }

    /// Whether `number` is that of a file with one of these modes if there `is`
    /// to be one, and none if not.
    fn check_file(&self, number: u32, is: bool, modes: [u32; 2]) -> Checked {
        if !is {
            return match number {
                0 => Ok(()),
                _ => Err("a file for what it is not open for"),
            };
        }
        let file = find(&self.record.files, |at| at.number, number).ok_or(NO_FILE)?;
        let is_right = matches!(file.to, To::Node(_))
            && file.flags & PATH == 0
            && modes.contains(&(file.flags & ACCESS));
        match is_right {
            true => Ok(()),
            false => Err("a file that is open for something else"),
        }
    }

    fn check_owners(&self) -> Result<(), Why> {
        let mut by_name: Vec<(Identity<'_>, u32, u64)> = list_of(self.owners.len())?;
        for (net, owner) in &self.owners {
            let open = self.open(*net, owner.open).map_err(Why::Value)?;
            if owner.place >= NfsServer::PLACES {
                return Err(Why::Value(NO_PLACE));
            }
            if !is_name(&owner.owner.0) {
                return Err(Why::Value(NO_NAME));
            }
            let server = find(&self.record.nfs_servers, |own| own.net, *net);
            let running = server.and_then(|own| own.running.as_ref());
            let last = running.map_or(0, |running| running.number);
            if !(1..=last).contains(&owner.number) {
                return Err(Why::Value("a number that is still free"));
            }
            let identity = (*net, open.client, &owner.owner.0[..], &open.handle.0[..]);
            by_name.push((identity, owner.open, owner.number));
        }
        sort_by_key(&mut by_name, |(identity, open, _)| (*identity, *open));
        let is_right = by_name.is_sorted_by(|one, next| {
            let is_same = one.0 == next.0;
            !is_same || one.1 < next.1 && one.2 == next.2
        });
        if !is_right {
            return Err(Why::Value("two numbers of one owner"));
        }
        let of_number = |(identity, _, number): &(Identity<'_>, u32, u64)| (identity.0, *number);
        sort_by_key(&mut by_name, of_number);
        let is_of_one = |one, next| of_number(one) != of_number(next) || one.0 == next.0;
        if !by_name.is_sorted_by(is_of_one) {
            return Err(Why::Value("one number of two owners"));
        }
        for (net, lock) in &self.locks {
            let known = by_name.binary_search_by_key(&(*net, lock.number), of_number);
            known.map_err(|_| Why::Value(NO_OWNER))?;
            if lock.first > lock.last || lock.last > LAST_BYTE {
                return Err(Why::Value("bytes out of order"));
            }
        }
        let is_after = |one: &NfsServerLock, next: &NfsServerLock| {
            one.number != next.number || one.last < next.first
        };
        let in_order = self
            .locks
            .is_sorted_by(|one, next| one.0 != next.0 || is_after(one.1, next.1));
        match in_order {
            true => Ok(()),
            false => Err(Why::Value("bytes out of order")),
        }
    }

    fn check_connections(&self) -> Result<(), Error> {
        let all = &self.record.nfs_server_connections;
        rising(all, |own| own.socket)?;
        each(all, |own| {
            is_running(self.record, own.net)?;
            find(&self.record.tcp_sockets, |at| at.number, own.socket).ok_or(NO_SOCKET)?;
            let sessions = &self.record.nfs_server_sessions;
            let is_there = |place| {
                let wanted = (own.net, place);
                find(sessions, |at| (at.net, at.place()), wanted).is_some()
            };
            if !own.sessions.iter().all(|bound| is_there(bound.session)) {
                return Err("no such session");
            }
            let in_order = (own.sessions).is_sorted_by(|one, next| one.session < next.session);
            match in_order && !own.sessions.is_empty() {
                true => Ok(()),
                false => Err("sessions out of order"),
            }
        })
    }
}

/// The bytes that clients of servers have locked, each with a number of an open
/// file that leads to where they are. The servers have passed their checks.
pub(super) fn locks(record: &Record) -> Result<Vec<(u32, &NfsServerLock)>, Why> {
    let all = All::of(record).map_err(|error| error.why)?;
    let mut opens = list_of(all.owners.len())?;
    let numbers = all.owners.iter();
    opens.extend(numbers.map(|(net, owner)| ((*net, owner.number), owner.open)));
    sort_by_key(&mut opens, |(number, _)| *number);
    let mut locks = list_of(all.locks.len())?;
    for (net, lock) in &all.locks {
        let owner = (*net, lock.number);
        let at = opens.binary_search_by_key(&owner, |(number, _)| *number);
        let (_, open) = opens[at.map_err(|_| Why::Value(NO_OWNER))?];
        let [to_read, to_write] = all.open(*net, open).map_err(Why::Value)?.files;
        locks.push((to_read.max(to_write), *lock));
    }
    Ok(locks)
}

impl Record {
    /// The sockets that are open for a server alone.
    pub(crate) fn sockets_of_nfs_servers(&self) -> impl Iterator<Item = u32> + Clone + '_ {
        let listeners = self.nfs_servers.iter().flat_map(|own| &own.listeners);
        let own = listeners.filter(|listener| listener.file == 0);
        let connections = self.nfs_server_connections.iter().map(|own| own.socket);
        own.map(|listener| listener.socket).chain(connections)
    }
}
