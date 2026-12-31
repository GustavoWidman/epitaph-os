//! A server that runs: its threads, its connections, and what it knows of its
//! clients.
//!
//! The workers take turns at the connections. Whoever finds a request leaves
//! the connection to the next one before it carries that out, so that the
//! requests of a client are carried out side by side. Two more threads are the
//! keeper, which accepts connections and ends those that are of no use, and the
//! clerk, which has the list of clients follow what becomes of them.

mod record;

use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::{
    pin::Pin,
    sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    time::Duration,
};

use abi::Errno;
use nfs::{
    locks::Span,
    ops::Range,
    record::Record,
    rpc::{denied, Refusal},
};
use nfsd::{
    answer,
    call::{self, Call},
    connections::{Admission, ConnectionId, Connections},
    limits::Limits,
    serve::{let_go, serve, write_list, Home, Served},
    state::{Gone, Held, Peer, Random, State},
};
use vfs::{Dev, FileOps, OpenFile, PollEvents, PollHead, Result, WatchPlace};

pub use self::record::at_least_as;
use super::{
    connection::{prepare, Arrived, Connection, Row},
    files::Files,
    list::ClientList,
    losses::Losses,
    patience::{Patience, Seats},
    rest::{Halt, Work},
    traffic::{Bell, Load, Traffic},
    Nfsd,
};
use crate::{
    inet::tcp::TcpSocket,
    kprintln,
    locks::clients::{self, Found, Remote},
    log,
    namespace::NetNs,
    random,
    sched::{self, WaitQueue},
    sync::Mutex,
    time,
};

/// Connections that wait to be accepted, as on Linux.
pub const BACKLOG: usize = 64;
/// How often the keeper looks at everything without a reason, unless a lease is
/// so short that it looks four times in one.
const ROUND: Duration = Duration::from_secs(10);
/// How often it looks whether those that wait for less traffic can go on.
const PAUSE: Duration = Duration::from_millis(20);
/// How long a request waits for the programs that know the exports and the
/// clients.
const PATIENCE: Duration = Duration::from_secs(1);

/// The bytes that a place in the tables of its state takes at most.
pub const PLACE_BYTES: usize = nfsd::state::place_bytes::<Arc<OpenFile>>();

/// A socket that the server accepts connections from.
pub struct Listener {
    pub socket: Arc<TcpSocket>,
    /// The file of the program that made it. Without one it goes with this.
    pub file: Option<Arc<OpenFile>>,
}

impl Home for Server {
    type Open = Arc<OpenFile>;

    fn with_state<T>(&self, work: impl FnOnce(&mut State<Arc<OpenFile>>) -> T) -> T {
        work(&mut self.state.lock())
    }

    fn unlock_all(&self, file: &Arc<OpenFile>, owner: u64) {
        clients::unlock(file, self.remote(owner), vfs::Span::FILE);
    }

    fn update_list(&self) {
        self.clerk.ring();
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        if self.file.is_none() {
            self.socket.release();
        }
    }
}

/// The connections by their places.
struct Table {
    known: Connections,
    all: Vec<Option<Arc<Connection>>>,
}

impl Table {
    /// Has a connection at its place, or forgets it without memory.
    fn put(&mut self, id: ConnectionId, connection: Arc<Connection>) -> Result<()> {
        let more = (id.place() + 1).saturating_sub(self.all.len());
        if self.all.try_reserve(more).is_err() {
            self.known.remove(id);
            return Err(Errno::ENOMEM);
        }
        self.all.extend((0..more).map(|_| None));
        self.all[id.place()] = Some(connection);
        Ok(())
    }
}

pub struct Server {
    pub nfsd: Arc<Nfsd>,
    /// Holds the namespace for as long as there are threads.
    _net: NetNs,
    pub limits: Limits,
    /// Clients know it by this, also after it was started again.
    pub name: Vec<u8>,
    state: Mutex<State<Arc<OpenFile>>>,
    pub losses: Losses,
    table: Mutex<Table>,
    row: Arc<Row>,
    pub traffic: Arc<Traffic>,
    listeners: Mutex<Vec<Arc<Listener>>>,
    keeper: Arc<Bell>,
    clerk: Bell,
    /// How often the clerk was done, and those who wait for that.
    rounds: AtomicU64,
    listed: WaitQueue,
    /// Those of before, for the next server.
    pub list: Arc<ClientList>,
    seats: Arc<Seats>,
    /// For all threads.
    pub halt: Halt,
    /// How many workers there are, and how many there should be.
    running: AtomicUsize,
    wanted: AtomicUsize,
    /// How many threads there are, with the keeper and the clerk.
    threads: AtomicUsize,
    is_over: AtomicBool,
}

pub fn now() -> u64 {
    time::now().as_nanos()
}

pub fn random() -> Random {
    let mut parts = [[0; 8]; 2];
    parts.iter_mut().for_each(|part| random::fill(part));
    Random(parts.map(u64::from_ne_bytes))
}

impl Server {
    /// One that is ready to [begin](Self::begin).
    pub fn new(
        nfsd: Arc<Nfsd>,
        net: NetNs,
        name: Vec<u8>,
        limits: Limits,
        listeners: Vec<Arc<Listener>>,
        list: Arc<ClientList>,
    ) -> Arc<Server> {
        let Random([instance, _]) = random();
        let keeper = Arc::new(Bell::default());
        Arc::new(Server {
            nfsd,
            _net: net,
            limits,
            name,
            state: Mutex::new(State::new(limits, instance as u32, random())),
            losses: Losses::new(),
            table: Mutex::new(Table {
                known: Connections::new(limits.connections),
                all: Vec::new(),
            }),
            row: Arc::new(Row::new()),
            traffic: Arc::new(Traffic::new(limits.traffic, keeper.clone())),
            listeners: Mutex::new(listeners),
            keeper,
            clerk: Bell::default(),
            rounds: AtomicU64::new(0),
            listed: WaitQueue::new(),
            list,
            seats: Arc::default(),
            halt: Halt::default(),
            running: AtomicUsize::new(0),
            wanted: AtomicUsize::new(0),
            threads: AtomicUsize::new(0),
            is_over: AtomicBool::new(false),
        })
    }

    /// Somebody at a client, for those who have locks on files here.
    pub fn remote(&self, number: u64) -> Remote {
        Remote {
            server: (&raw const *self).addr(),
            number,
        }
    }

    /// A lock that is in the way. That of a client of another server is as good
    /// as one of a program here.
    pub fn held(&self, found: &Found) -> Held {
        let vfs::Span { first, last } = found.span;
        let own = found.owner.filter(|owner| self.is_at(owner.server));
        Held {
            span: Span {
                range: Range {
                    start: first,
                    len: match last {
                        vfs::LAST_BYTE => Range::TO_END,
                        last => last - first + 1,
                    },
                },
                is_write: found.kind == vfs::LockKind::Exclusive,
            },
            owner: own.map(|owner| owner.number),
        }
    }

    /// Whether it is the one at this address.
    pub fn is_at(&self, address: usize) -> bool {
        (&raw const *self).addr() == address
    }

    /// A program wants what the owner with this number has locked. Returns
    /// whether its client was gone and that is free.
    pub fn makes_way(&self, number: u64) -> bool {
        let goes = self.with_state(|state| state.makes_way(now(), number));
        if goes {
            let_go(self);
        }
        goes
    }

    /// Finds out who may have something back, and starts its threads, `workers`
    /// besides the keeper and the clerk. After an error it ends.
    pub fn begin(self: &Arc<Self>, workers: usize) -> Result<()> {
        self.start(workers, Self::begin_grace)
    }

    /// [`Self::begin`] for one that goes on with the clients of another kernel.
    pub fn go_on(self: &Arc<Self>, workers: usize) -> Result<()> {
        self.start(workers, |own| {
            own.connections().for_each(|one| one.begin());
        })
    }

    fn start(self: &Arc<Self>, workers: usize, prepare: impl FnOnce(&Self)) -> Result<()> {
        // It is not over before this one is, whoever ends it.
        self.threads.fetch_add(1, Ordering::AcqRel);
        prepare(self);
        let begun = self
            .spawn(Self::keep)
            .and_then(|()| self.spawn(Self::write_down))
            .and_then(|()| self.resize(workers));
        if begun.is_err() {
            self.stop();
        }
        self.clone().end_thread();
        begun
    }

    fn spawn(self: &Arc<Self>, work: fn(&Arc<Self>)) -> Result<()> {
        self.threads.fetch_add(1, Ordering::AcqRel);
        let own = self.clone();
        let thread = sched::spawn("nfsd", move || {
            work(&own);
            own.end_thread();
        });
        if thread.is_err() {
            self.threads.fetch_sub(1, Ordering::AcqRel);
            return Err(Errno::ENOMEM);
        }
        Ok(())
    }

    /// Clients may have back what they had before the last restart, if somebody
    /// knows them.
    fn begin_grace(&self) {
        let names = match self.list.begin() {
            Ok(names) => names,
            Err(error) => {
                log!(
                    Warning,
                    "nfsd: no list of clients ({error:?}): none has anything back after a restart"
                );
                return;
            }
        };
        let count = names.len();
        let begun = self.with_state(|state| state.begin_grace(now(), names));
        match (begun, count) {
            (Err(_), _) => log!(Warning, "nfsd: no memory for the names of {count} clients"),
            (Ok(()), 1..) => kprintln!(
                "nfsd: {count} clients may have back what they had, for {} s",
                self.limits.grace / 1_000_000_000
            ),
            _ => {}
        }
        // Without any there is no reason to have the first one wait.
        write_list(self, &*self.list);
    }

    /// What the clerk does.
    fn write_down(self: &Arc<Self>) {
        loop {
            let work = self.halt.wait_to_work();
            write_list(&**self, &*self.list);
            drop(work);
            self.rounds.fetch_add(1, Ordering::AcqRel);
            self.listed.wake_all();
            if self.is_over() {
                return;
            }
            self.clerk.wait(time::now() + ROUND);
        }
    }

    /// Has the clerk write what is new for the list, and waits for that if the
    /// request may.
    pub fn wait_for_list(&self, patience: &Patience) {
        self.clerk.ring();
        let Ok(_seat) = patience.sit() else {
            return;
        };
        loop {
            let rounds = self.rounds.load(Ordering::Acquire);
            if self.with_state(|state| state.is_listed()) {
                return;
            }
            let is_done = || self.rounds.load(Ordering::Acquire) != rounds;
            if !patience.wait(&self.listed, is_done) {
                return;
            }
        }
    }

    /// Takes away what clients have open of a filesystem, for an administrator.
    pub fn revoke(&self, filesystem: Dev) {
        let mut from = Some(0);
        while let Some(place) = from {
            let is_one = |file: &Arc<OpenFile>| {
                let path = file.path();
                path.is_some_and(|path| path.dev() == filesystem)
            };
            from = self.with_state(|state| state.revoke(place, is_one));
            let_go(self);
            sched::reschedule_if_needed();
        }
    }

    /// Has it have as many workers.
    pub fn resize(self: &Arc<Self>, workers: usize) -> Result<()> {
        self.wanted.store(workers, Ordering::Release);
        self.seats.resize(workers);
        self.row.workers.wake_all();
        while self.running.load(Ordering::Acquire) < workers {
            self.running.fetch_add(1, Ordering::AcqRel);
            self.threads.fetch_add(1, Ordering::AcqRel);
            let own = self.clone();
            let worker = sched::spawn_large("nfsd", move || {
                own.work();
                own.end_thread();
            });
            if worker.is_err() {
                self.running.fetch_sub(1, Ordering::AcqRel);
                self.threads.fetch_sub(1, Ordering::AcqRel);
                self.wanted
                    .store(self.running.load(Ordering::Acquire), Ordering::Release);
                return Err(Errno::ENOMEM);
            }
        }
        Ok(())
    }

    pub fn workers(&self) -> usize {
        self.wanted.load(Ordering::Acquire)
    }

    /// Has all threads end once they are done with what they do.
    pub fn stop(&self) {
        self.is_over.store(true, Ordering::Release);
        self.row.workers.wake_all();
        self.keeper.ring();
        self.clerk.ring();
    }

    pub fn is_over(&self) -> bool {
        self.is_over.load(Ordering::Acquire)
    }

    /// The last thread leaves nothing behind.
    fn end_thread(self: Arc<Self>) {
        if self.threads.fetch_sub(1, Ordering::AcqRel) != 1 {
            return;
        }
        let all = core::mem::take(&mut self.table.lock().all);
        all.iter().flatten().for_each(|one| one.close());
        while self.row.pop().is_some() {}
        // Files and ports are free before anybody hears that it is over.
        self.drop_all();
        self.list.end();
        drop(core::mem::take(&mut *self.listeners.lock()));
        self.nfsd.ended();
    }

    /// Has all clients go. They stay on the list of those who may have something
    /// back from the next server.
    fn drop_all(&self) {
        let first = |state: &mut State<_>| {
            let key = state.clients(now()).next()?.key;
            state.drop_client(key);
            Some(())
        };
        while self.with_state(first).is_some() {
            while let Some(gone) = self.with_state(State::take_gone) {
                if let Gone::Locks(file, owner) = gone {
                    self.unlock_all(&file, owner);
                }
            }
            sched::reschedule_if_needed();
        }
        let state = State::new(self.limits, 1, random());
        drop(core::mem::replace(&mut *self.state.lock(), state));
    }

    /// The next connection to look at. `None` for a worker that is to end.
    fn next(&self) -> Option<(Arc<Connection>, Work<'_>)> {
        self.row.workers.wait_until(|| {
            if self.is_over() || self.is_one_too_many() {
                return Some(None);
            }
            let work = self.halt.work()?;
            let connection = self.row.pop()?;
            Some(Some((connection, work)))
        })
    }

    /// Has all threads stand still once they are done with what they do. They
    /// wait for no program any more.
    pub fn call_halt(&self) {
        self.halt.call();
        self.seats.close();
        self.nfsd.caches.wake_waiting();
        self.list.set_rests(true);
        self.listed.wake_all();
    }

    pub fn end_halt(&self) {
        self.list.set_rests(false);
        self.seats.open();
        self.halt.end();
        // What came meanwhile has woken nobody who could do it.
        self.row.workers.wake_all();
    }

    /// Whether any connection has yet to take an answer.
    pub fn has_answers_left(&self) -> bool {
        let mut all = self.connections();
        all.any(|one| one.flush(now()).is_ok() && one.has_answers_left())
    }

    /// Ends the connections that have yet to take an answer.
    pub fn end_the_slow(&self) {
        let slow = self.connections().filter(|one| one.has_answers_left());
        slow.for_each(|one| self.end(&one));
    }

    /// The programs that have yet to answer something.
    pub fn asks(&self) -> impl Iterator<Item = &'static str> {
        let mountd = self.nfsd.caches.are_asked().then_some("rpc.mountd");
        let nfsdcld = self.list.is_asked().then_some("nfsdcld");
        mountd.into_iter().chain(nfsdcld)
    }

    /// Whether the calling worker is, who does not count from then on.
    fn is_one_too_many(&self) -> bool {
        let wanted = self.wanted.load(Ordering::Acquire);
        let less = |running: usize| (running > wanted).then(|| running - 1);
        let running = &self.running;
        running
            .try_update(Ordering::AcqRel, Ordering::Acquire, less)
            .is_ok()
    }

    fn work(self: &Arc<Self>) {
        while let Some((connection, work)) = self.next() {
            if self.look_at(&connection).is_err() {
                self.end(&connection);
            }
            drop(work);
            sched::reschedule_if_needed();
        }
        // What woke this one may have been for another.
        self.row.workers.wake_one();
    }

    /// Carries out a request of the connection, if there is one. An error means
    /// that it has to end.
    fn look_at(self: &Arc<Self>, connection: &Arc<Connection>) -> Result<()> {
        let id = connection.id().ok_or(Errno::EIO)?;
        if connection.is_closed() {
            return Ok(());
        }
        connection.flush(now())?;
        match connection.receive(self.limits.message()) {
            Arrived::End => Err(Errno::ECONNRESET),
            Arrived::Nothing { is_amid } => {
                self.table.lock().known.heard(id, now(), is_amid);
                Ok(())
            }
            Arrived::Request(record, load) => {
                {
                    let known = &mut self.table.lock().known;
                    known.heard(id, now(), false);
                    known.begin(id);
                }
                // There may be more.
                connection.ring();
                let outcome = self.answer(connection, id, &record, load);
                let has_session = connection.has_session();
                self.table.lock().known.end(id, now(), has_session);
                // Whoever closed it meanwhile may not have known of the session
                // that it had only just got.
                if connection.is_closed() {
                    self.forget(connection);
                }
                outcome
            }
        }
    }

    fn answer(
        self: &Arc<Self>,
        connection: &Arc<Connection>,
        id: ConnectionId,
        record: &Record,
        load: Load,
    ) -> Result<()> {
        let counts = &self.nfsd.counts;
        counts.records.add(1);
        let answer = match call::read(record.reader()).map_err(|_| Errno::EIO)? {
            call::Record::Ping(answer) => {
                counts.pings.add(1);
                answer.ok()
            }
            call::Record::Refused(answer) => {
                counts.refused.add(1);
                answer.ok()
            }
            // It is asked nothing.
            call::Record::Reply(_) => return Ok(()),
            call::Record::Call(call) => {
                counts.requests.add(1);
                self.carry_out(connection, id, call)
            }
        };
        drop(load);
        connection.send(answer.ok_or(Errno::ENOMEM)?, now())
    }

    fn carry_out(
        self: &Arc<Self>,
        connection: &Arc<Connection>,
        id: ConnectionId,
        call: Call<'_>,
    ) -> Option<Vec<buffer::Bytes>> {
        let patience = Patience::new(time::now() + PATIENCE, &self.seats);
        let files = Files::new(self, connection, call.caller, patience);
        if files.is_unknown() {
            self.nfsd.counts.unknown.add(1);
            let refusal = Refusal::Auth(denied::BAD_CREDENTIAL);
            return answer::short(call.xid, Some(refusal)).ok();
        }
        let peer = Peer {
            address: connection.address,
            who: call.caller.map(|caller| (caller.uid, caller.gid)),
        };
        let Served { reply, has_session } = serve(&files, &peer, id, call);
        connection.set_has_session(has_session);
        reply
    }

    /// Ends a connection and forgets it.
    fn end(&self, connection: &Arc<Connection>) {
        connection.close();
        let Some(id) = connection.id() else {
            return;
        };
        let gone = {
            let mut table = self.table.lock();
            table.known.remove(id);
            let place = table.all.get_mut(id.place());
            place
                .filter(|one| one.as_ref().is_some_and(|one| Arc::ptr_eq(one, connection)))
                .and_then(Option::take)
        };
        if gone.is_some() {
            self.forget(connection);
        }
    }

    /// No session belongs to a connection any more that is closed.
    fn forget(&self, connection: &Connection) {
        if let Some(id) = connection.id().filter(|_| connection.had_session()) {
            self.with_state(|state| state.disconnected(id));
        }
    }

    /// What the keeper does.
    fn keep(self: &Arc<Self>) {
        let listeners = self.listeners.lock().clone();
        let watches: Vec<_> = listeners
            .iter()
            .filter_map(|listener| Watch::new(&listener.socket, &self.keeper))
            .collect();
        let every = ROUND.min(Duration::from_nanos(self.limits.lease / 4));
        let mut round = time::now();
        // When those that wait for less traffic have their turn.
        let mut pause = None;
        while !self.is_over() {
            let work = self.halt.wait_to_work();
            for listener in &listeners {
                self.accept(&listener.socket);
            }
            if time::now() >= round {
                self.clear();
                round = time::now() + every;
            }
            if pause.is_none() && self.traffic.is_awaited() {
                pause = Some(time::now() + PAUSE);
            }
            if pause.is_some_and(|end| time::now() >= end) {
                pause = None;
                self.traffic.was_awaited();
                self.look_after_waiting();
            }
            drop(work);
            self.keeper.wait(pause.map_or(round, |end| end.min(round)));
        }
        drop(watches);
    }

    fn accept(self: &Arc<Self>, listener: &TcpSocket) {
        for _ in 0..BACKLOG {
            let Ok(socket) = listener.accept_for_kernel() else {
                return;
            };
            prepare(&socket, &self.limits);
            if self.admit(&socket).is_err() {
                socket.release();
            }
            sched::reschedule_if_needed();
        }
        self.keeper.ring();
    }

    /// Takes in a connection, for which another one may have to go.
    fn admit(self: &Arc<Self>, socket: &Arc<TcpSocket>) -> Result<()> {
        let peer = socket.peer_address()?;
        let now = now();
        let connection = Connection::new(socket.clone(), peer, &self.row, &self.traffic, now)?;
        let (put, gone) = {
            let table = &mut *self.table.lock();
            let admission = table.known.admit(connection.address, now);
            let Admission::Admitted(id, gone) = admission else {
                return Err(Errno::ENOBUFS);
            };
            let gone = gone.and_then(|gone| table.all.get_mut(gone.place())?.take());
            connection.set_id(id);
            (table.put(id, connection.clone()), gone)
        };
        if let Some(gone) = gone {
            gone.close();
            self.forget(&gone);
        }
        put?;
        connection.begin();
        self.nfsd.counts.connections.add(1);
        Ok(())
    }

    /// The connections, one after the other. Nobody has to wait for the table
    /// while the caller looks at one of them.
    fn connections(&self) -> impl Iterator<Item = Arc<Connection>> + '_ {
        let places = self.table.lock().all.len();
        (0..places).filter_map(|place| self.table.lock().all.get(place)?.clone())
    }

    /// Lets those go on that wait for less traffic. If there is still too much
    /// they wait again.
    fn look_after_waiting(&self) {
        for connection in self.connections() {
            connection.silence(now());
            connection.go_on();
        }
    }

    /// Ends what is of no use to anybody.
    fn clear(&self) {
        loop {
            let gone = {
                let Table { known, all } = &mut *self.table.lock();
                let Some(id) = known.expire(now()) else {
                    break;
                };
                all.get_mut(id.place()).and_then(Option::take)
            };
            if let Some(gone) = gone {
                gone.close();
                self.forget(&gone);
            }
        }
        // Whoever takes no answers does not hear of what it is told.
        for connection in self.connections() {
            if connection.silence(now()) > self.limits.lease {
                self.end(&connection);
            }
        }
        while self.with_state(|state| state.expire(now())) {
            sched::reschedule_if_needed();
        }
        let_go(self);
    }
}

/// Has the keeper look at a listener whenever something happens to it.
struct Watch {
    head: Arc<dyn PollHead>,
    place: Pin<Box<WatchPlace>>,
}

impl Watch {
    fn new(socket: &TcpSocket, bell: &Arc<Bell>) -> Option<Watch> {
        let head = FileOps::poll_head(socket)?;
        let place = Box::pin(WatchPlace::new());
        head.watch(place.as_ref(), bell.clone(), PollEvents::IN);
        Some(Watch { head, place })
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        self.head.unwatch(self.place.as_ref());
    }
}
