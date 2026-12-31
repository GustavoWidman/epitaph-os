//! A server that runs, in the record: its clients with their sessions, what
//! those have open and locked, and its connections.

use alloc::{sync::Arc, vec::Vec};

use abi::Errno;
use handover::{
    parts::{
        Holder, NfsRunningServer, NfsServerAnswer, NfsServerBinding, NfsServerChannel,
        NfsServerClient, NfsServerClients, NfsServerConnection, NfsServerGrace, NfsServerGraceTime,
        NfsServerLock, NfsServerLockOwner, NfsServerName, NfsServerOpen, NfsServerOpened,
        NfsServerOpens, NfsServerRevoked, NfsServerSession, NfsServerSlot,
    },
    sort_by_key,
    waiting::Writer,
    Record, Why,
};
use nfs::{handle::Handle, ops::Channel};
use nfsd::{
    address::Address,
    limits::{Limits, OVERHEAD},
    serve::{let_go, Home},
    state::{
        Arrival, Known, KnownBinding, KnownClient, KnownGrace, KnownLocker, KnownOpen,
        KnownRevoked, KnownSession, KnownSlot, OpenedSession, Peer,
    },
    Outcome, Status,
};
use vfs::{LockKind, OpenFile, Span};

use super::{now, Listener, Server, Table};
use crate::{
    fs::nfsd::{
        connection::Connection,
        list::ClientList,
        record::{Numbers, Things},
        Nfsd,
    },
    inet::tcp::TcpSocket,
    kexec::{
        memory::{bytes_of, list_of, push},
        programs::refused,
    },
    locks::clients,
    namespace::NetNs,
    sched::reschedule_if_needed,
};

/// Something of a record that does not belong to the rest of it.
const ODD: &str = "something that no server has";

fn why(status: Status) -> Why {
    match status {
        Status::DELAY => Why::NoMemory,
        _ => Why::Value(ODD),
    }
}

fn no_memory(_: Errno) -> Why {
    Why::NoMemory
}

/// The sections of one server for its clients, or for what they have open. There
/// is another one whenever the last is full.
struct Sections<'a, T> {
    net: u32,
    all: &'a mut Vec<T>,
}

impl Sections<'_, NfsServerClients> {
    fn next(&mut self) -> Result<&mut NfsServerClients, Errno> {
        let has_room = |last: &NfsServerClients| {
            let count = last.clients.len() + last.before.len() + last.leaving.len();
            last.net == self.net && count < NfsServerClients::MOST
        };
        if !self.all.last().is_some_and(has_room) {
            let new = NfsServerClients {
                net: self.net,
                clients: Vec::new(),
                before: Vec::new(),
                leaving: Vec::new(),
            };
            push(self.all, new)?;
        }
        Ok(self.all.last_mut().expect("one was added"))
    }
}

impl Sections<'_, NfsServerOpens> {
    fn next(&mut self) -> Result<&mut NfsServerOpens, Errno> {
        let has_room = |last: &NfsServerOpens| {
            let count =
                last.opens.len() + last.owners.len() + last.locks.len() + last.revoked.len();
            last.net == self.net && count < NfsServerOpens::MOST
        };
        if !self.all.last().is_some_and(has_room) {
            let new = NfsServerOpens {
                net: self.net,
                opens: Vec::new(),
                owners: Vec::new(),
                locks: Vec::new(),
                revoked: Vec::new(),
            };
            push(self.all, new)?;
        }
        Ok(self.all.last_mut().expect("one was added"))
    }
}

impl Server {
    /// Gets a server at rest ready for the next kernel: nothing is left to be
    /// closed, and only connections are left that belong to a session. The
    /// client of any other one has nothing yet, and begins again.
    pub fn settle(&self) -> Result<(), Errno> {
        let_go(self);
        let bindings = self.bindings()?;
        for connection in self.connections() {
            if bound_to(&bindings, &connection).next().is_none() {
                self.end(&connection);
            }
        }
        Ok(())
    }

    /// Which sessions each connection belongs to, in the order of these.
    fn bindings(&self) -> Result<Vec<KnownBinding>, Errno> {
        let mut all = Vec::new();
        self.with_state(|state| {
            let mut known = state.known_bindings();
            known.try_for_each(|one| push(&mut all, one))
        })?;
        sort_by_key(&mut all, |one| (one.connection, one.session));
        Ok(all)
    }

    /// Adds the files that its clients have open to `all`.
    pub fn add_files(&self, all: &mut Vec<Arc<OpenFile>>) -> Result<(), Errno> {
        self.with_state(|state| {
            let mut files = state.known_opens().flat_map(|open| open.files);
            files.try_for_each(|file| file.map_or(Ok(()), |file| push(all, file.clone())))
        })
    }

    /// Adds the sockets of its connections to `all`.
    pub fn add_sockets(&self, all: &mut Vec<Arc<TcpSocket>>) -> Result<(), Errno> {
        let mut connections = self.connections();
        connections.try_for_each(|one| push(all, one.socket().clone()))
    }

    /// Adds what its clients have to `record`, and returns the rest. It is at
    /// rest, and in the namespace with the number `net`.
    #[inline(never)]
    pub fn leave(
        &self,
        net: u32,
        numbers: &Numbers<'_>,
        record: &mut Record,
    ) -> Result<NfsRunningServer, Errno> {
        let Server {
            // The settings and counts are that of the namespace.
            nfsd: _,
            _net: _,
            // Follow from the settings and the memory that there is.
            limits: _,
            name,
            state,
            losses,
            table: _,
            // Everybody looks at all connections once more.
            row: _,
            traffic: _,
            // Are those of the settings.
            listeners: _,
            keeper: _,
            clerk: _,
            rounds: _,
            listed: _,
            list,
            seats: _,
            halt: _,
            running: _,
            wanted: _,
            threads: _,
            is_over: _,
        } = self;
        if self.is_over() {
            return Err(refused(&"an NFS server that is about to end"));
        }
        self.leave_connections(net, numbers, record)?;
        let state = state.lock();
        if let Some(owed) = state.owed() {
            return Err(refused(&format_args!("an NFS server that owes {owed}")));
        }
        let Known {
            secret,
            instance,
            serial,
            number,
            grace,
        } = state.known(now());
        let mut clients = Sections {
            net,
            all: &mut record.nfs_server_clients,
        };
        for known in state.known_clients() {
            push(&mut clients.next()?.clients, client_of(&known)?)?;
            reschedule_if_needed();
        }
        for (name, is_done) in state.known_before() {
            let name = bytes_of(name)?;
            push(&mut clients.next()?.before, NfsServerName { name, is_done })?;
        }
        for name in state.known_leaving() {
            push(&mut clients.next()?.leaving, bytes_of(name)?)?;
        }
        for (known, slots) in state.known_sessions() {
            push(
                &mut record.nfs_server_sessions,
                session_of(net, &known, slots)?,
            )?;
            reschedule_if_needed();
        }
        let mut opens = Sections {
            net,
            all: &mut record.nfs_server_opens,
        };
        for known in state.known_opens() {
            push(&mut opens.next()?.opens, open_of(&known, numbers)?)?;
            reschedule_if_needed();
        }
        for known in state.known_lockers() {
            push(&mut opens.next()?.owners, owner_of(&known)?)?;
            reschedule_if_needed();
        }
        for (number, kind, span) in clients::all_of(self.remote(0).server)? {
            let lock = NfsServerLock {
                number,
                first: span.first,
                last: span.last,
                is_exclusive: kind == LockKind::Exclusive,
            };
            push(&mut opens.next()?.locks, lock)?;
        }
        for known in state.known_revoked() {
            let KnownRevoked {
                client,
                place,
                serial,
            } = known;
            let one = NfsServerRevoked {
                client,
                place,
                serial,
            };
            push(&mut opens.next()?.revoked, one)?;
        }
        Ok(NfsRunningServer {
            workers: u32::try_from(self.workers()).unwrap_or(u32::MAX),
            name: bytes_of(name)?,
            secret,
            instance,
            serial,
            number,
            verifier: losses.last(),
            grace: match grace {
                KnownGrace::Open { ends, most } => {
                    NfsServerGrace::Open(NfsServerGraceTime { left: ends, most })
                }
                KnownGrace::Ending => NfsServerGrace::Ending,
                KnownGrace::Over => NfsServerGrace::Over,
            },
            list: list.leave(),
        })
    }

    #[inline(never)]
    fn leave_connections(
        &self,
        net: u32,
        numbers: &Numbers<'_>,
        record: &mut Record,
    ) -> Result<(), Errno> {
        let bindings = self.bindings()?;
        for connection in self.connections() {
            let mut sessions = Vec::new();
            for bound in bound_to(&bindings, &connection) {
                let KnownBinding {
                    connection: _,
                    session,
                    calls_back,
                } = *bound;
                let binding = NfsServerBinding {
                    session,
                    calls_back,
                };
                push(&mut sessions, binding)?;
            }
            let socket = numbers.sockets.number_of(connection.socket())?;
            let mut writer = Writer::new(&mut record.waiting, Holder::nfs_requests(socket));
            let left = connection.leave_requests(&mut writer);
            left.map_err(|_| Errno::ENOMEM)?;
            let waiting = u32::try_from(writer.len()).map_err(|_| Errno::EFBIG)?;
            let own = NfsServerConnection {
                net,
                socket,
                sessions,
                waiting,
            };
            push(&mut record.nfs_server_connections, own)?;
            reschedule_if_needed();
        }
        Ok(())
    }

    /// The server that was `left`, still without its clients and without any
    /// thread.
    pub fn arrived(
        nfsd: Arc<Nfsd>,
        net: NetNs,
        limits: Limits,
        left: &NfsRunningServer,
    ) -> Result<Arc<Server>, Why> {
        let name = bytes_of(&left.name.0).map_err(no_memory)?.0;
        let list = match &left.list {
            Some(left) => ClientList::go_on(left),
            None => ClientList::gone(),
        };
        let server = Server::new(nfsd, net, name, limits, Vec::new(), list);
        server.losses.go_on_from(left.verifier);
        Ok(server)
    }

    pub fn listen_on(&self, listeners: Vec<Arc<Listener>>) {
        *self.listeners.lock() = listeners;
    }

    /// Gives it all that its clients had in `record`, where its namespace has
    /// the number `net`.
    #[inline(never)]
    pub fn go_on_with<N, F, S>(
        self: &Arc<Self>,
        net: u32,
        left: &NfsRunningServer,
        record: &Record,
        things: &Things<N, F, S>,
    ) -> Result<(), Why>
    where
        F: Fn(u32) -> Result<Arc<OpenFile>, Why>,
        S: Fn(u32) -> Result<Arc<TcpSocket>, Why>,
    {
        let NfsRunningServer {
            workers: _,
            name: _,
            secret,
            instance,
            serial,
            number,
            verifier: _,
            grace,
            list: _,
        } = left;
        let known = Known {
            secret: *secret,
            instance: *instance,
            serial: *serial,
            number: *number,
            grace: match grace {
                NfsServerGrace::Open(NfsServerGraceTime { left, most }) => KnownGrace::Open {
                    ends: *left,
                    most: *most,
                },
                NfsServerGrace::Ending => KnownGrace::Ending,
                NfsServerGrace::Over => KnownGrace::Over,
            },
        };
        let mut arrival = Arrival::new(self.limits, now(), &known);
        add_clients(&mut arrival, net, record)?;
        self.add_opens(&mut arrival, net, record, &things.file)?;
        *self.state.lock() = arrival.finish().map_err(why)?;
        for own in &record.nfs_server_connections {
            if own.net == net {
                self.go_on_at(own, (things.socket)(own.socket)?, record)?;
                reschedule_if_needed();
            }
        }
        Ok(())
    }

    /// Adds what clients have open and locked. The locks take their places among
    /// those of programs.
    #[inline(never)]
    fn add_opens(
        &self,
        arrival: &mut Arrival<Arc<OpenFile>>,
        net: u32,
        record: &Record,
        file: &impl Fn(u32) -> Result<Arc<OpenFile>, Why>,
    ) -> Result<(), Why> {
        let own = || record.nfs_server_opens.iter().filter(|own| own.net == net);
        let mut files: Vec<(u32, u32)> = Vec::new();
        for left in own().flat_map(|own| &own.opens) {
            arrival.open(open_again(left, file)?).map_err(why)?;
            let [to_read, to_write] = left.files;
            push(&mut files, (left.place, to_read.max(to_write))).map_err(no_memory)?;
            reschedule_if_needed();
        }
        let mut locks: Vec<&NfsServerLock> = Vec::new();
        for lock in own().flat_map(|own| &own.locks) {
            push(&mut locks, lock).map_err(no_memory)?;
        }
        // The file of each owner, by the number of that.
        let mut owners: Vec<(u64, u32)> = Vec::new();
        for left in own().flat_map(|own| &own.owners) {
            let first = locks.partition_point(|lock| lock.number < left.number);
            let runs = locks[first..].partition_point(|lock| lock.number == left.number);
            arrival.locker(&owner_again(left, runs)).map_err(why)?;
            let at = files.binary_search_by_key(&left.open, |(place, _)| *place);
            let (_, file) = files[at.map_err(|_| Why::Value(ODD))?];
            push(&mut owners, (left.number, file)).map_err(no_memory)?;
            reschedule_if_needed();
        }
        sort_by_key(&mut owners, |(number, _)| *number);
        for lock in locks {
            let NfsServerLock {
                number,
                first,
                last,
                is_exclusive,
            } = *lock;
            let at = owners.binary_search_by_key(&number, |(number, _)| *number);
            let (_, at) = owners[at.map_err(|_| Why::Value(ODD))?];
            let kind = match is_exclusive {
                true => LockKind::Exclusive,
                false => LockKind::Shared,
            };
            let file = file(at)?;
            let taken = clients::lock(&file, self.remote(number), kind, Span { first, last });
            if !taken.is_ok_and(|taken| taken.is_ok()) {
                return Err(Why::Value("two locks that exclude each other"));
            }
            reschedule_if_needed();
        }
        for left in own().flat_map(|own| &own.revoked) {
            let NfsServerRevoked {
                client,
                place,
                serial,
            } = *left;
            let known = KnownRevoked {
                client,
                place,
                serial,
            };
            arrival.revoked(&known).map_err(why)?;
        }
        Ok(())
    }

    /// Takes in the connection that was `left` over `socket`.
    fn go_on_at(
        self: &Arc<Self>,
        left: &NfsServerConnection,
        socket: Arc<TcpSocket>,
        record: &Record,
    ) -> Result<(), Why> {
        let NfsServerConnection {
            net: _,
            socket: number,
            sessions,
            waiting,
        } = left;
        let Ok(peer) = socket.peer_address() else {
            // It ended while the server was at rest.
            socket.release();
            return Ok(());
        };
        let connection = Connection::new(socket, peer, &self.row, &self.traffic, now());
        let connection = connection.map_err(no_memory)?;
        let mut requests = record.waiting_in(&Holder::nfs_requests(*number));
        connection.go_on_with(&mut requests, *waiting as usize)?;
        connection.set_has_session(true);
        let id = {
            let Table { known, .. } = &mut *self.table.lock();
            known.go_on(connection.address, now()).map_err(why)?
        };
        connection.set_id(id);
        self.table.lock().put(id, connection).map_err(no_memory)?;
        self.with_state(|state| {
            let mut sessions = sessions.iter();
            sessions.try_for_each(|bound| {
                let NfsServerBinding {
                    session,
                    calls_back,
                } = *bound;
                state.bind_again(id, session, calls_back).map_err(why)
            })
        })
    }
}

/// Those of `bindings` that are of `connection`.
fn bound_to<'a>(
    bindings: &'a [KnownBinding],
    connection: &Connection,
) -> impl Iterator<Item = &'a KnownBinding> {
    let id = connection.id();
    let first = bindings.partition_point(|own| Some(own.connection) < id);
    let own = bindings[first..].iter();
    own.take_while(move |own| Some(own.connection) == id)
}

/// The limits with which this kernel takes any request that a client was told it
/// may send, even if that has a little less memory.
pub fn at_least_as(limits: Limits, net: u32, record: &Record) -> Limits {
    let own = record.nfs_server_sessions.iter();
    let own = own.filter(|session| session.net == net);
    let largest = own.map(|session| session.fore.most_request).max();
    let data = largest.unwrap_or(0).saturating_sub(OVERHEAD as u32);
    let most = Limits::of(u64::MAX).data;
    Limits {
        data: limits.data.max(data.next_multiple_of(4096).min(most)),
        ..limits
    }
}

/// Adds the clients of a server and their sessions.
#[inline(never)]
fn add_clients(arrival: &mut Arrival<Arc<OpenFile>>, net: u32, record: &Record) -> Result<(), Why> {
    for own in record
        .nfs_server_clients
        .iter()
        .filter(|own| own.net == net)
    {
        for NfsServerName { name, is_done } in &own.before {
            arrival.before(&name.0, *is_done).map_err(why)?;
        }
        for name in &own.leaving {
            arrival.leaving(&name.0).map_err(why)?;
        }
        for left in &own.clients {
            arrival.client(&client_again(left)).map_err(why)?;
            reschedule_if_needed();
        }
    }
    let sessions = record.nfs_server_sessions.iter();
    for left in sessions.filter(|own| own.net == net) {
        let NfsServerSession {
            net: _,
            id,
            client,
            fore,
            program,
            slots,
        } = left;
        let known = KnownSession {
            id: *id,
            client: *client,
            fore: channel_again(fore),
            program: *program,
        };
        let slots = slots.iter().map(slot_again);
        arrival.session(&known, slots).map_err(why)?;
        reschedule_if_needed();
    }
    Ok(())
}

fn channel_of(known: &Channel) -> NfsServerChannel {
    let Channel {
        most_request,
        most_reply,
        most_kept,
        most_operations,
        slots,
    } = *known;
    NfsServerChannel {
        most_request,
        most_reply,
        most_kept,
        most_operations,
        slots,
    }
}

fn channel_again(left: &NfsServerChannel) -> Channel {
    let NfsServerChannel {
        most_request,
        most_reply,
        most_kept,
        most_operations,
        slots,
    } = *left;
    Channel {
        most_request,
        most_reply,
        most_kept,
        most_operations,
        slots,
    }
}

fn answer_of(created: &Outcome<OpenedSession>) -> NfsServerAnswer {
    let opened = match created {
        Ok(opened) => opened,
        Err(Status(status)) => return NfsServerAnswer::Failed(*status),
    };
    let OpenedSession {
        id,
        sequence,
        flags,
        fore,
        back,
    } = opened;
    NfsServerAnswer::Session(NfsServerOpened {
        id: *id,
        sequence: *sequence,
        flags: *flags,
        fore: channel_of(fore),
        back: channel_of(back),
    })
}

fn answer_again(left: &NfsServerAnswer) -> Outcome<OpenedSession> {
    let opened = match left {
        NfsServerAnswer::Session(opened) => opened,
        NfsServerAnswer::Failed(status) => return Err(Status(*status)),
    };
    let NfsServerOpened {
        id,
        sequence,
        flags,
        fore,
        back,
    } = opened;
    Ok(OpenedSession {
        id: *id,
        sequence: *sequence,
        flags: *flags,
        fore: channel_again(fore),
        back: channel_again(back),
    })
}

fn client_of(known: &KnownClient<'_>) -> Result<NfsServerClient, Errno> {
    let KnownClient {
        id,
        name,
        verifier,
        peer: Peer { address, who },
        has_reclaimed,
        may_be_listed,
        creation,
        created,
    } = known;
    Ok(NfsServerClient {
        id: *id,
        name: bytes_of(name)?,
        verifier: *verifier,
        address: address.0,
        user: who.map(|(user, group)| [user, group]),
        has_reclaimed: *has_reclaimed,
        may_be_listed: *may_be_listed,
        sequence: *creation,
        answer: created.as_ref().map(answer_of),
    })
}

fn client_again(left: &NfsServerClient) -> KnownClient<'_> {
    let NfsServerClient {
        id,
        name,
        verifier,
        address,
        user,
        has_reclaimed,
        may_be_listed,
        sequence,
        answer,
    } = left;
    KnownClient {
        id: *id,
        name: &name.0,
        verifier: *verifier,
        peer: Peer {
            address: Address(*address),
            who: user.map(|[user, group]| (user, group)),
        },
        has_reclaimed: *has_reclaimed,
        may_be_listed: *may_be_listed,
        creation: *sequence,
        created: answer.as_ref().map(answer_again),
    }
}

fn session_of<'a>(
    net: u32,
    known: &KnownSession,
    all: impl Iterator<Item = KnownSlot<'a>>,
) -> Result<NfsServerSession, Errno> {
    let KnownSession {
        id,
        client,
        fore,
        program,
    } = known;
    let mut slots = list_of(fore.slots as usize)?;
    for slot in all {
        let KnownSlot {
            sequence,
            was_used,
            request,
            kept,
        } = slot;
        let slot = NfsServerSlot {
            sequence,
            was_used,
            request,
            kept: kept.map(bytes_of).transpose()?,
        };
        push(&mut slots, slot)?;
    }
    Ok(NfsServerSession {
        net,
        id: *id,
        client: *client,
        fore: channel_of(fore),
        program: *program,
        slots,
    })
}

fn slot_again(left: &NfsServerSlot) -> KnownSlot<'_> {
    let NfsServerSlot {
        sequence,
        was_used,
        request,
        kept,
    } = left;
    KnownSlot {
        sequence: *sequence,
        was_used: *was_used,
        request: *request,
        kept: kept.as_ref().map(|kept| &kept.0[..]),
    }
}

fn open_of(
    known: &KnownOpen<'_, &Arc<OpenFile>>,
    numbers: &Numbers<'_>,
) -> Result<NfsServerOpen, Errno> {
    let KnownOpen {
        place,
        client,
        serial,
        sequence,
        owner,
        handle,
        files: [to_read, to_write],
        kinds,
    } = known;
    let number_of =
        |file: &Option<&Arc<OpenFile>>| file.map_or(Ok(0), |file| numbers.files.number_of(file));
    Ok(NfsServerOpen {
        place: *place,
        client: *client,
        serial: *serial,
        sequence: *sequence,
        owner: bytes_of(owner)?,
        handle: bytes_of(handle.as_slice())?,
        files: [number_of(to_read)?, number_of(to_write)?],
        kinds: *kinds,
    })
}

fn open_again<'a>(
    left: &'a NfsServerOpen,
    file: impl Fn(u32) -> Result<Arc<OpenFile>, Why>,
) -> Result<KnownOpen<'a, Arc<OpenFile>>, Why> {
    let NfsServerOpen {
        place,
        client,
        serial,
        sequence,
        owner,
        handle,
        files: [to_read, to_write],
        kinds,
    } = left;
    let file = |number: u32| match number {
        0 => Ok(None),
        number => file(number).map(Some),
    };
    Ok(KnownOpen {
        place: *place,
        client: *client,
        serial: *serial,
        sequence: *sequence,
        owner: &owner.0,
        handle: Handle::new(&handle.0).ok_or(Why::Value(ODD))?,
        files: [file(*to_read)?, file(*to_write)?],
        kinds: *kinds,
    })
}

fn owner_of(known: &KnownLocker<'_>) -> Result<NfsServerLockOwner, Errno> {
    let KnownLocker {
        place,
        open,
        serial,
        sequence,
        owner,
        number,
        // Follows from the locks.
        runs: _,
    } = known;
    Ok(NfsServerLockOwner {
        place: *place,
        open: *open,
        serial: *serial,
        sequence: *sequence,
        owner: bytes_of(owner)?,
        number: *number,
    })
}

fn owner_again(left: &NfsServerLockOwner, runs: usize) -> KnownLocker<'_> {
    let NfsServerLockOwner {
        place,
        open,
        serial,
        sequence,
        owner,
        number,
    } = left;
    KnownLocker {
        place: *place,
        open: *open,
        serial: *serial,
        sequence: *sequence,
        owner: &owner.0,
        number: *number,
        runs: u32::try_from(runs).unwrap_or(u32::MAX),
    }
}
