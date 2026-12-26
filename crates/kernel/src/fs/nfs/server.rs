//! A server, the connection to it, and the requests that are on their way.
//!
//! One thread for each server connects, receives and does what the client has
//! to do for itself. Whoever wants something of the server sends its request
//! and waits, and nobody else waits with it: neither the thread nor any other
//! filesystem.

use alloc::{boxed::Box, collections::VecDeque, sync::Arc, vec::Vec};
use core::{
    cell::Cell,
    mem,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::Duration,
};

use abi::Errno;
use buffer::Bytes;
use nfs::{
    callback,
    client::{Ask, Begun, Client, Do, Introduction, Opening, Received},
    handle::StateId,
    opens::{OpenId, Room},
    ops::{Channel, ClientOwner, Request, Turn},
    record::{Record, Records},
    rpc::{Credential, Identity, Message},
    slots::Sending,
    status::Status,
};
use vfs::{FileOps, PollEvents, PollHead, WatchPlace, Watcher};

use crate::{
    cgroup::memory,
    fs::served::{
        turns::{wait_killably, wait_looking},
        WRITABLE,
    },
    inet::{
        tcp::{Data, SendFlags, TcpSocket},
        Family, Owner,
    },
    namespace::NetNs,
    poll::Head,
    sched::{self, WaitQueue},
    sync::{Mutex, SpinLock},
    time,
};

type Result<T> = core::result::Result<T, Errno>;

/// The most data in one read or write, as on Linux.
pub const MOST_DATA: u32 = 1 << 20;
/// What a message has beside that data, at most.
const OVERHEAD: u32 = 4096;
const SLOTS: u32 = 64;
/// The ports that only a privileged program can have, from the last one down
/// to the first that Linux takes for this.
const RESERVED: core::ops::RangeInclusive<u16> = 665..=1023;
/// How long a server has to hear that the client goes.
const LEAVING: Duration = Duration::from_secs(5);
/// How much of what arrived the thread takes at a time.
const ARRIVED: usize = 1 << 18;
const EVENTS: PollEvents =
    PollEvents(PollEvents::IN.0 | PollEvents::OUT.0 | PollEvents::ERR.0 | PollEvents::HUP.0);

/// What tells one server from another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Place {
    pub address: SocketAddr,
    pub minor: u32,
    /// Connects from a port that only a privileged program can have.
    pub is_reserved: bool,
}

/// How long callers wait for an answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Patience {
    /// See [`Ask::limit`].
    pub limit: Option<u64>,
    /// What they are told then.
    pub error: Errno,
    /// They want no second attempt if there is no way to the server.
    pub is_first: bool,
}

/// What became of a request.
pub enum End {
    /// The server's answer to all of it, and what that opened.
    Answer(Record, Option<OpenId>),
    /// It was not carried out, or nobody can know. It is to be put together
    /// anew.
    Again,
    Refused(Status),
    Late,
}

/// Somebody who waits for the end of a request.
struct Waiting {
    head: Head,
    news: SpinLock<News>,
}

enum News {
    NoneYet,
    End(End),
    /// Nobody waits any more.
    Unwanted,
}

/// What is done at the end of a request that nobody waits for. It runs on the
/// thread of the server, so it waits for nothing.
pub type Then = Box<dyn FnOnce(End) + Send>;

/// Who hears of the end of a request.
enum Whom {
    Caller(Arc<Waiting>),
    Then(Then),
}

/// A request that has a slot.
struct Call {
    request: Request,
    /// `None` once the caller is gone.
    whom: Option<Whom>,
    /// The access that it asks for, if it is to open a file.
    opens: Option<u32>,
}

struct State {
    client: Client,
    calls: Vec<Option<Call>>,
    /// How many of them there are.
    count: usize,
    /// Why the last attempt to connect failed, if it did.
    no_way: Option<Errno>,
}

/// What goes out. Records follow each other whole, whoever sends them.
#[derive(Default)]
struct Out {
    socket: Option<Arc<TcpSocket>>,
    /// What the socket had no room for.
    left: VecDeque<Bytes>,
}

pub struct Server {
    pub place: Place,
    net: NetNs,
    /// What the server knows this client by.
    name: Vec<u8>,
    verifier: [u8; 8],
    /// Taken before `state`.
    out: Mutex<Out>,
    state: SpinLock<State>,
    /// Announces that a request may go that could not before.
    room: Head,
    bell: Arc<Bell>,
    /// The thread ends then, whatever the server says. Nobody asks for anything
    /// once this is set.
    ends_at: AtomicU64,
    /// Counts the calls of [`Server::end_waits`].
    ended_waits: AtomicU64,
}

/// Wakes the thread of a server.
struct Bell {
    waits: WaitQueue,
    has_rung: AtomicBool,
}

impl Bell {
    fn ring(&self) {
        self.has_rung.store(true, Ordering::Release);
        self.waits.wake_all();
    }
}

impl Watcher for Bell {
    fn wake(self: Arc<Self>, _events: PollEvents) {
        self.ring();
    }
}

fn now() -> u64 {
    time::now().as_nanos()
}

impl Server {
    /// A server that nobody has asked for anything, with its thread.
    pub fn start(place: Place, net: NetNs, name: Vec<u8>) -> Result<Arc<Server>> {
        let mut calls = Vec::new();
        calls
            .try_reserve_exact(SLOTS as usize)
            .map_err(|_| Errno::ENOMEM)?;
        calls.resize_with(SLOTS as usize, || None);
        let server = Arc::new(Server {
            place,
            net,
            name,
            // It is another one after each boot, which tells the server that
            // what it has for this name is of nobody.
            verifier: (time::timestamp().as_nanos() as u64).to_ne_bytes(),
            out: Mutex::new(Out::default()),
            state: SpinLock::new(State {
                client: Client::new(now()).map_err(|_| Errno::ENOMEM)?,
                calls,
                count: 0,
                no_way: None,
            }),
            room: Head::new(),
            bell: Arc::new(Bell {
                waits: WaitQueue::new(),
                has_rung: AtomicBool::new(false),
            }),
            ends_at: AtomicU64::new(u64::MAX),
            ended_waits: AtomicU64::new(0),
        });
        let own = server.clone();
        sched::spawn("nfs", move || own.serve()).map_err(|_| Errno::ENOMEM)?;
        Ok(server)
    }

    /// Lets go of what the server has for this client, if the server is there
    /// to be told, and ends the thread.
    pub fn leave(&self) {
        let end = time::now() + LEAVING;
        self.ends_at.fetch_min(end.as_nanos(), Ordering::Release);
        self.state.lock().client.leave();
        self.room.notify_all(WRITABLE);
        self.bell.ring();
    }

    /// Ends the waits of all callers with `EIO`. What they asked for may be
    /// carried out all the same.
    pub fn end_waits(&self) {
        self.ended_waits.fetch_add(1, Ordering::AcqRel);
        self.room.notify_all(WRITABLE);
        for slot in 0..SLOTS {
            let whom = {
                let mut state = self.state.lock();
                let State { client, calls, .. } = &mut *state;
                let call = calls[slot as usize].as_mut();
                let whom = call.and_then(|call| call.whom.take());
                if whom.is_some() {
                    client.give_up(slot);
                }
                whom
            };
            if let Some(whom) = whom {
                whom.tell(End::Refused(Status::IO));
            }
        }
    }

    /// Has the server carry out what `make` puts together, and waits for the
    /// answer. A signal that ends the caller ends the wait with `EINTR`; the
    /// request may be carried out all the same. What it opened then is closed
    /// again.
    pub fn ask(
        &self,
        patience: &Patience,
        opening: Option<Opening>,
        make: &dyn Fn() -> nfs::Result<Request>,
    ) -> Result<(Record, Option<OpenId>)> {
        loop {
            let request = make().map_err(|_| Errno::ENOMEM)?;
            let waiting = Arc::new(Waiting {
                head: Head::new(),
                news: SpinLock::new(News::NoneYet),
            });
            let whom = Whom::Caller(waiting.clone());
            let slot = self.send(patience, opening, request, whom)?;
            let end = wait_killably(&waiting.head, || waiting.take());
            match end {
                Ok(End::Answer(record, open)) => return Ok((record, open)),
                Ok(End::Again | End::Refused(Status::DELAY)) => {}
                Ok(End::Refused(status)) => return Err(status.errno()),
                Ok(End::Late) => return Err(patience.error),
                Err(error) => {
                    self.give_up(slot, &waiting);
                    if let (Some(end), Some(opening)) = (waiting.leave(), opening) {
                        self.undo(end, opening.access);
                    }
                    return Err(error);
                }
            }
        }
    }

    /// Has the server carry out `request`, and `then` called at its end. Waits
    /// for nothing but a place for it. If it cannot be sent, `then` is dropped.
    pub fn order(&self, patience: &Patience, request: Request, then: Then) -> Result<()> {
        self.send(patience, None, request, Whom::Then(then))
            .map(drop)
    }

    /// Whether so much is under way that nobody should ask for what is not
    /// needed yet.
    pub fn is_busy(&self) -> bool {
        let state = self.state.lock();
        state.count >= SLOTS as usize / 2 || !state.client.is_ready()
    }

    /// What names `open` in a request. An error if the server took the file
    /// away for good.
    pub fn state(&self, open: OpenId) -> Result<StateId> {
        let state = self.state.lock().client.state(open);
        state.map_err(|_| Errno::EIO)
    }

    /// The server does not know `state`, which named `open`. Returns whether
    /// another attempt may do better.
    pub fn doubt(&self, open: OpenId, state: StateId) -> bool {
        let is_worth_it = self.state.lock().client.doubt(open, state);
        self.bell.ring();
        is_worth_it
    }

    /// One who had `open` for `access` is done with it. Waits for nothing.
    pub fn close(&self, open: OpenId, access: u32) {
        self.state.lock().client.close(open, access);
        self.bell.ring();
    }

    /// Nobody wants what the request came to.
    fn undo(&self, end: End, access: u32) {
        if let End::Answer(_, Some(open)) = end {
            self.close(open, access);
        }
    }

    /// Sends `request` as soon as there is a place for it, and returns its slot.
    fn send(
        &self,
        patience: &Patience,
        opening: Option<Opening>,
        request: Request,
        whom: Whom,
    ) -> Result<u32> {
        let ask = Ask {
            changes_state: request.changes_state(),
            limit: patience.limit,
            opening,
        };
        let mut call = Some(Call {
            request,
            whom: Some(whom),
            opens: opening.map(|opening| opening.access),
        });
        if let Some(done) = self.try_send(&ask, &mut call).transpose() {
            return done;
        }
        if sched::may_wait() {
            memory::settle_holding()?;
        }
        let ended_waits = self.ended_waits.load(Ordering::Acquire);
        let look = Cell::new(patience.limit.map(|limit| now().saturating_add(limit)));
        let next_look = || look.get().map(time::Instant::from_nanos);
        wait_looking(&self.room, next_look, || {
            if self.ended_waits.load(Ordering::Acquire) != ended_waits {
                return Some(Err(Errno::EIO));
            }
            let done = self.try_send(&ask, &mut call).transpose();
            done.or_else(|| self.hopeless(patience, &look).map(Err))
        })?
    }

    /// Why somebody with this patience, who looks again at `look`, does not wait
    /// for a place any longer.
    fn hopeless(&self, patience: &Patience, look: &Cell<Option<u64>>) -> Option<Errno> {
        let state = self.state.lock();
        if let Some(error) = state.no_way.filter(|_| patience.is_first) {
            return Some(error);
        }
        let (at, limit) = look.get().zip(patience.limit)?;
        let now = now();
        if now < at {
            return None;
        }
        look.set(Some(now.saturating_add(limit)));
        state.client.is_away().then_some(patience.error)
    }

    /// `None` if there is no place for it now.
    fn try_send(&self, ask: &Ask, call: &mut Option<Call>) -> Result<Option<u32>> {
        if self.ends_at.load(Ordering::Acquire) != u64::MAX {
            return Err(Errno::EIO);
        }
        loop {
            let wanted = {
                let mut out = self.out.lock();
                let mut state = self.state.lock();
                match state.client.begin(now(), ask) {
                    Begun::Go(sending) => {
                        let call = call.take().expect("it is sent once");
                        let message = state.keep(call, &sending);
                        drop(state);
                        self.push(&mut out, message);
                        return Ok(Some(sending.slot));
                    }
                    Begun::Wait => return Ok(None),
                    Begun::Failed(status) => return Err(status.errno()),
                    Begun::NeedsRoom => state.client.room_wanted(),
                }
            };
            // Neither made nor freed under the lock.
            let room = Room::new(wanted).map_err(|_| Errno::ENOMEM)?;
            let old = self.state.lock().client.grow(room);
            drop(old);
        }
    }

    /// The caller of the request in `slot` does not wait any more.
    fn give_up(&self, slot: u32, waiting: &Arc<Waiting>) {
        let mut state = self.state.lock();
        let State { client, calls, .. } = &mut *state;
        let Some(call) = &mut calls[slot as usize] else {
            return;
        };
        // The slot may be somebody else's by now.
        let is_own = matches!(&call.whom, Some(Whom::Caller(other)) if Arc::ptr_eq(other, waiting));
        if is_own {
            call.whom = None;
            client.give_up(slot);
        }
    }

    /// Puts a record behind those that go out, and as many as there is room for
    /// into the socket. The thread sees to the rest.
    fn push(&self, out: &mut Out, message: Bytes) {
        out.left.push_back(message);
        if !out.flush() {
            self.bell.ring();
        }
    }

    fn serve(self: Arc<Server>) {
        let mut link = None;
        loop {
            let ends_at = self.ends_at.load(Ordering::Acquire);
            if now() >= ends_at {
                break;
            }
            self.receive(&mut link);
            if self.poll(&mut link) {
                break;
            }
            let next = self.state.lock().client.next_time();
            let deadline = next.into_iter().chain([ends_at]).min();
            let deadline = deadline.filter(|&at| at != u64::MAX);
            let deadline = deadline.map(time::Instant::from_nanos);
            let bell = &self.bell;
            let has_rung = || bell.has_rung.swap(false, Ordering::AcqRel).then_some(());
            bell.waits.wait_until_deadline(deadline, has_rung);
        }
        self.disconnect(&mut link);
        self.end_all();
    }

    /// Does what the client wants done. Returns whether that was the last.
    fn poll(&self, link: &mut Option<Link>) -> bool {
        loop {
            let mut out = self.out.lock();
            let mut state = self.state.lock();
            let Some(what) = state.client.poll(now()) else {
                drop(state);
                let is_there = out.flush();
                drop(out);
                self.room.notify_all(WRITABLE);
                if !is_there {
                    self.disconnect(link);
                    continue;
                }
                return false;
            };
            match what {
                Do::Connect => {
                    drop((state, out));
                    *link = self.connect();
                }
                Do::Send(sending, errand) => {
                    drop(state);
                    // Without memory it is as if it was lost on the way.
                    match self.message(&sending, &errand) {
                        Some(message) => self.push(&mut out, message),
                        None => self.state.lock().client.unsent(now(), &sending),
                    }
                }
                Do::Resend(sending) => {
                    let message = state.again(&sending);
                    drop(state);
                    self.push(&mut out, message);
                }
                Do::Return { slot } => {
                    let call = state.end(slot);
                    drop((state, out));
                    self.tell(call, End::Again);
                }
                Do::Expire { slot } => {
                    let whom = state.calls[slot as usize]
                        .as_mut()
                        .and_then(|call| call.whom.take());
                    drop((state, out));
                    if let Some(whom) = whom {
                        whom.tell(End::Late);
                    }
                }
                Do::Finished => return true,
            }
        }
    }

    fn message(&self, sending: &Sending, errand: &nfs::client::Errand) -> Option<Bytes> {
        let who = Introduction {
            owner: ClientOwner {
                verifier: self.verifier,
                id: &self.name,
            },
            minor: self.place.minor,
            channel: Channel {
                most_request: MOST_DATA + OVERHEAD,
                most_reply: MOST_DATA + OVERHEAD,
                most_kept: OVERHEAD,
                most_operations: 16,
                slots: SLOTS,
            },
        };
        let machine = Credential::Sys(Identity {
            stamp: 0,
            machine: &self.name,
            uid: 0,
            gid: 0,
            groups: &[],
        });
        let mut request = errand.request(machine, &who).ok()?;
        Some(addressed(&mut request, sending.xid, sending.turn))
    }

    /// Begins a connection. How it ends the socket tells.
    fn connect(&self) -> Option<Link> {
        match self.open() {
            Ok(link) => {
                self.out.lock().socket = Some(link.socket.clone());
                Some(link)
            }
            Err(error) => {
                self.state.lock().client.disconnected(now());
                self.found_no_way(error);
                None
            }
        }
    }

    fn found_no_way(&self, error: Errno) {
        self.state.lock().no_way = Some(error);
        self.room.notify_all(WRITABLE);
    }

    fn open(&self) -> Result<Link> {
        let remote = self.place.address;
        let family = match remote.is_ipv4() {
            true => Family::V4,
            false => Family::V6,
        };
        let socket = self.bound(family)?;
        let link = Link::watch(socket, &self.bell)?;
        link.socket.set_options(|options| {
            options.nodelay = true;
            options.common.keepalive = true;
            options.keep_idle = Some(Duration::from_secs(60));
            options.keep_interval = Some(Duration::from_secs(60));
            options.keep_count = Some(2);
            options.user_timeout = 180_000;
        });
        match link.socket.connect(remote, true) {
            Ok(()) | Err(Errno::EINPROGRESS) => Ok(link),
            Err(error) => Err(error),
        }
    }

    /// A socket with a port that the server takes for a privileged one's.
    fn bound(&self, family: Family) -> Result<Arc<TcpSocket>> {
        let new = || {
            let owner = Owner::default();
            TcpSocket::opened(family, owner, self.net.clone(), Arc::default(), None)
        };
        let any = match family {
            Family::V4 => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            Family::V6 => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        };
        if !self.place.is_reserved {
            return Ok(new());
        }
        let socket = new();
        for port in RESERVED.rev() {
            match socket.bind(SocketAddr::new(any, port)) {
                Ok(()) => return Ok(socket),
                Err(Errno::EADDRINUSE) => {}
                Err(error) => return Err(error),
            }
        }
        Err(Errno::EADDRINUSE)
    }

    fn disconnect(&self, link: &mut Option<Link>) {
        let mut out = self.out.lock();
        *out = Out::default();
        if link.take().is_some() {
            self.state.lock().client.disconnected(now());
        }
    }

    /// Takes what has arrived.
    fn receive(&self, link: &mut Option<Link>) {
        let Some(open) = link else { return };
        if !open.is_up {
            match open.socket.go_on_connecting(true) {
                Some(Err(Errno::EALREADY)) => return,
                Some(Err(error)) => {
                    self.disconnect(link);
                    return self.found_no_way(error);
                }
                Some(Ok(())) | None => {
                    open.is_up = true;
                    let mut state = self.state.lock();
                    state.no_way = None;
                    state.client.connected(now());
                }
            }
        }
        if self.hear(open).is_err() {
            self.disconnect(link);
        }
    }

    /// An error means that the connection is over, or has to be.
    fn hear(&self, link: &mut Link) -> Result<()> {
        let most = (MOST_DATA + OVERHEAD) as usize;
        loop {
            let mut pieces = VecDeque::new();
            match link
                .socket
                .take_arrived(ARRIVED, &mut |piece| pieces.push_back(piece))
            {
                Ok(0) => return Err(Errno::ECONNRESET),
                Ok(_) => {}
                Err(Errno::EAGAIN) => return Ok(()),
                Err(error) => return Err(error),
            }
            while let Some(mut piece) = pieces.pop_front() {
                let records = &mut link.records;
                while let Some(record) = records.take(&mut piece, most).map_err(|_| Errno::EIO)? {
                    self.take(record)?;
                }
            }
        }
    }

    fn take(&self, record: Record) -> Result<()> {
        let mut state = self.state.lock();
        let received = state.client.received(now(), record.reader());
        let (slot, end) = match received.map_err(|_| Errno::EIO)? {
            Received::Nothing => return Ok(()),
            Received::Call => {
                drop(state);
                return self.called(&record);
            }
            Received::Answer { slot, open } => (slot, End::Answer(record, open)),
            Received::Refused { slot, status } => (slot, End::Refused(status)),
            Received::Again { slot } => (slot, End::Again),
        };
        let call = state.end(slot);
        drop(state);
        self.tell(call, end);
        Ok(())
    }

    /// The server asks something of the client.
    fn called(&self, record: &Record) -> Result<()> {
        let Ok(Message::Call(call)) = Message::read(record.reader()) else {
            return Err(Errno::EIO);
        };
        let reply = match callback::read(&call, self.place.minor) {
            Ok(callback) => self.state.lock().client.called(callback).write(call.xid),
            Err(refused) => refused.write(call.xid),
        };
        let reply = reply.map_err(|_| Errno::ENOMEM)?;
        self.push(&mut self.out.lock(), Bytes::from_vec(reply.bytes));
        Ok(())
    }

    /// Nobody answers any more.
    fn end_all(&self) {
        for slot in 0..SLOTS {
            let call = self.state.lock().end(slot);
            self.tell(call, End::Refused(Status::IO));
        }
    }

    /// The caller holds none of the locks here.
    fn tell(&self, call: Option<Call>, end: End) {
        // Of a caller that gave up before, the client counts no open.
        let Some((whom, opens)) = call.and_then(|call| Some((call.whom?, call.opens))) else {
            return;
        };
        if let (Some(end), Some(access)) = (whom.tell(end), opens) {
            self.undo(end, access);
        }
    }
}

impl State {
    /// Keeps `call` in its slot, and returns what goes to the server.
    fn keep(&mut self, mut call: Call, sending: &Sending) -> Bytes {
        let message = addressed(&mut call.request, sending.xid, sending.turn);
        self.calls[sending.slot as usize] = Some(call);
        self.count += 1;
        message
    }

    /// The request in `slot` is over.
    fn end(&mut self, slot: u32) -> Option<Call> {
        let call = self.calls[slot as usize].take();
        self.count -= usize::from(call.is_some());
        call
    }

    fn again(&mut self, sending: &Sending) -> Bytes {
        let call = self.calls[sending.slot as usize].as_mut();
        let call = call.expect("the client names slots with a request");
        addressed(&mut call.request, sending.xid, sending.turn)
    }
}

fn addressed(request: &mut Request, xid: u32, turn: Option<Turn>) -> Bytes {
    request.address(xid, turn);
    Bytes::from_vec(request.message().bytes.clone())
}

impl Whom {
    /// Returns the end if nobody wants to hear of it.
    fn tell(self, end: End) -> Option<End> {
        match self {
            Whom::Then(then) => {
                then(end);
                None
            }
            Whom::Caller(waiting) => {
                let mut news = waiting.news.lock();
                if matches!(*news, News::Unwanted) {
                    return Some(end);
                }
                *news = News::End(end);
                drop(news);
                waiting.head.notify_all(WRITABLE);
                None
            }
        }
    }
}

impl Waiting {
    fn take(&self) -> Option<End> {
        let mut news = self.news.lock();
        match mem::replace(&mut *news, News::NoneYet) {
            News::End(end) => Some(end),
            other => {
                *news = other;
                None
            }
        }
    }

    /// Nobody waits from here on. Returns the end if it came already.
    fn leave(&self) -> Option<End> {
        match mem::replace(&mut *self.news.lock(), News::Unwanted) {
            News::End(end) => Some(end),
            _ => None,
        }
    }
}

impl Out {
    /// Returns whether the connection takes what there is, now or later.
    fn flush(&mut self) -> bool {
        let Some(socket) = &self.socket else {
            return true;
        };
        while let Some(next) = self.left.front_mut() {
            match socket.send(Data::Owned(next.clone()), SendFlags::default(), true) {
                Ok(count) if count < next.len() => next.advance(count),
                Ok(_) => _ = self.left.pop_front(),
                Err(Errno::EAGAIN) => return true,
                Err(_) => return false,
            }
        }
        true
    }
}

/// A connection, or one that begins.
struct Link {
    socket: Arc<TcpSocket>,
    head: Arc<dyn PollHead>,
    place: Pin<Box<WatchPlace>>,
    records: Records,
    is_up: bool,
}

impl Link {
    /// Has `bell` ring whenever something happens to `socket`.
    fn watch(socket: Arc<TcpSocket>, bell: &Arc<Bell>) -> Result<Link> {
        let head = FileOps::poll_head(&*socket).ok_or(Errno::EIO)?;
        let place = Box::pin(WatchPlace::new());
        head.watch(place.as_ref(), bell.clone(), EVENTS);
        Ok(Link {
            socket,
            head,
            place,
            records: Records::new(),
            is_up: false,
        })
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        self.head.unwatch(self.place.as_ref());
        self.socket.release();
    }
}
