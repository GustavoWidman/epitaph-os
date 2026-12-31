//! A server, the connection to it, and the requests that are on their way.
//!
//! One thread for each server connects, receives and does what the client has
//! to do for itself. Whoever wants something of the server sends its request
//! and waits, and nobody else waits with it: neither the thread nor any other
//! filesystem.

pub mod record;

use alloc::{
    boxed::Box,
    collections::{BTreeMap, LinkedList, VecDeque},
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    any::Any,
    iter, mem,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    ops::Bound,
    pin::Pin,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::Duration,
};

use abi::Errno;
use buffer::{Buffer, Bytes};
use nfs::{
    callback,
    client::{Ask, Begun, Client, Do, Introduction, Opening, Received, Standing, LAST_TRY},
    handle::StateId,
    locks::{LockId, LockRoom, Locking, Word},
    opens::{OpenId, Room},
    ops::{Channel, ClientOwner, Request},
    options::Silence,
    record::{Record, Records},
    rpc::{self, Credential, Identity},
    slots::Sending,
    status::Status,
};
use vfs::{FileOps, Page, PollEvents, PollHead, WatchPlace, Watcher, PAGE_SIZE};

use super::lock::Held;
use crate::{
    block::Completion,
    fs::served::{
        turns::{wait_killably, wait_or_rest},
        WRITABLE,
    },
    inet::{
        tcp::{Data, SendFlags, TcpSocket},
        Family, Owner,
    },
    mm::contents,
    namespace::NetNs,
    poll::Head,
    process::{self, way, Pid, Thread},
    sched::{self, Task, WaitQueue},
    sync::{Mutex, SpinLock},
    time::{self, Instant},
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
/// How much of what arrived the thread takes at a time, and how often before it
/// looks after everything else.
const ARRIVED: usize = 1 << 18;
const TAKES: usize = 16;
/// What of its stack a caller has to find free to send a request itself. With
/// debug assertions one takes up to 13,120 bytes on `x86_64` and 13,024 on
/// `aarch64`, by a card or a tunnel with a queueing discipline. Up to 540 of
/// that are of what measured it. An interrupt on the way leaves [`SPARE`] at
/// least, as it saves the registers there, 304 bytes, and goes on on a stack of
/// its own.
const SENDING: usize = 14 << 10;
/// What a request leaves of the stack at least.
const SPARE: usize = 1 << 10;
/// How many messages wait for the connection at most when the server calls
/// back. Requests alone are never as many, so it calls and does not listen.
const MOST_LEFT: usize = 4 * SLOTS as usize;
/// How many bytes wait for the connection at most before orders wait for them.
const MOST_WAITING: usize = 1 << 20;
/// How the bytes of pages are copied: so many together.
const PIECE: usize = 1 << 16;
const EVENTS: PollEvents =
    PollEvents(PollEvents::IN.0 | PollEvents::OUT.0 | PollEvents::ERR.0 | PollEvents::HUP.0);

/// What tells one server from another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Place {
    pub address: SocketAddr,
    pub minor: u32,
    /// Connects from a port that only a privileged program can have.
    pub is_reserved: bool,
    /// After what the connection counts as dead.
    pub silence: Silence,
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

/// What a request leaves at the server that has to go if nobody waits for its
/// answer.
#[derive(Clone, Copy)]
pub enum Leaves {
    Nothing,
    Open(Opening),
    /// Who asks says what becomes of it, with [`Client::finish_lock`], whatever
    /// the end is.
    Lock(Locking),
}

impl Leaves {
    pub fn opening(self) -> Option<Opening> {
        match self {
            Leaves::Open(opening) => Some(opening),
            _ => None,
        }
    }

    fn locking(self) -> Option<Locking> {
        match self {
            Leaves::Lock(locking) => Some(locking),
            _ => None,
        }
    }
}

/// What became of a request.
pub enum End {
    /// The server's answer to all of it, and what that opened.
    Answer(Record, Option<OpenId>),
    /// It was not carried out, or nobody can know. It is to be put together
    /// anew.
    Again,
    Refused(Status),
    /// It was not sent, for this.
    Unsent(Errno),
    Late,
}

/// Somebody who waits for the end of a request.
struct Waiting {
    head: Head,
    news: SpinLock<News>,
    /// The number of the thread, 0 for one of the kernel.
    tid: Pid,
}

enum News {
    NoneYet,
    End(End),
    /// Nobody waits any more.
    Unwanted,
}

/// Who waits for what a request brings.
enum Who {
    /// A thread by its number.
    Caller(Pid),
    Watchers(Arc<Completion>),
}

/// What is done at the end of a request that nobody waits for. It runs on the
/// thread of the server, so it waits for nothing.
pub type Then = Box<dyn FnOnce(End) + Send>;

/// Who hears of the end of a request.
enum Whom {
    Caller(Arc<Waiting>),
    Then(Then),
}

/// Bytes in the pages of a file, which a request takes along.
pub struct Body {
    pub pages: Vec<Arc<Page>>,
    /// Where they begin in the first page.
    pub start: usize,
    pub len: usize,
}

/// What there may be to a request that nobody waits for.
#[derive(Default)]
pub struct Aside {
    pub body: Option<Arc<Body>>,
    /// It does not go out before.
    pub not_before: u64,
    /// Where others wait for what it brings.
    pub brings: Option<Arc<Completion>>,
}

/// A request that goes out once there is a place for it.
struct Order {
    call: Call,
    ask: Ask,
    /// It does not go out before.
    not_before: u64,
    /// When somebody looks whether the server is away, if the request may fail
    /// for that, and whether that was done before.
    look: Option<u64>,
    is_overdue: bool,
    /// See [`Patience::is_first`].
    is_first: bool,
}

struct Call {
    request: Request,
    /// Room for a copy of it: no memory is taken under a lock.
    copy: Vec<u8>,
    body: Option<Arc<Body>>,
    /// `None` once the caller is gone.
    whom: Option<Whom>,
    /// The access that it asks for, if it is to open a file.
    opens: Option<u32>,
    /// Where others wait for what it brings, if it has no caller.
    brings: Option<Arc<Completion>>,
}

struct State {
    client: Client,
    calls: Vec<Option<Call>>,
    /// How many of them there are.
    count: usize,
    /// Why the last attempt to connect failed, if it did.
    no_way: Option<Errno>,
    /// What waits for a place, the first in front. Everybody who sees that
    /// there is one sends for all.
    orders: LinkedList<Order>,
    /// Nobody has to [look](Order::look) before.
    next_look: u64,
    /// None of the orders that may not go out yet may do so before.
    next_due: u64,
    /// The client leaves once nothing is under way.
    is_leaving: bool,
    /// Nobody sends orders any more.
    is_over: bool,
    pause: Pause,
}

/// The way to another kernel, which is to go on with all that the server has.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Pause {
    /// There is no thread yet, so nobody may wait for the server.
    Before,
    /// Nobody is on it.
    No,
    /// Nothing goes out any more, and the thread is to end the connection.
    Asked,
    /// It has, and sleeps.
    Reached,
}

/// What comes of the order whose turn it is.
enum Next {
    /// It is on its way.
    Goes,
    /// There is none, or no place for it yet.
    Waits,
    /// The server does not want this client.
    Fails(Status),
    /// It opens a file, and the client needs room for so many first.
    NeedsRoom(usize),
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
    bell: Arc<Bell>,
    /// Whose locks the server knows by a name, by that.
    locks: SpinLock<BTreeMap<u64, Arc<Held>>>,
    next_name: AtomicU64,
    /// The thread ends then, whatever the server says.
    ends_at: AtomicU64,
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

/// Those with a thread, in the order in which they began.
static ALL: SpinLock<BTreeMap<u64, Weak<Server>>> = SpinLock::new(BTreeMap::new());

/// Every server that something may be on its way to. Holds no lock from one to
/// the next.
pub fn all() -> impl Iterator<Item = Arc<Server>> {
    let mut last = 0;
    iter::from_fn(move || {
        let all = ALL.lock();
        let mut later = all.range((Bound::Excluded(last), Bound::Unbounded));
        let (place, server) = later.find_map(|(&place, known)| Some((place, known.upgrade()?)))?;
        last = place;
        Some(server)
    })
}

/// Has [`all`] find `server`.
fn remember(server: &Arc<Server>) {
    let mut all = ALL.lock();
    all.retain(|_, known| known.strong_count() > 0);
    let last = all.last_key_value().map_or(0, |(&last, _)| last);
    all.insert(last + 1, Arc::downgrade(server));
}

impl Server {
    /// A server that nobody has asked for anything, with its thread.
    pub fn start(place: Place, net: NetNs, name: Vec<u8>) -> Result<Arc<Server>> {
        let client = Client::new(now()).map_err(|_| Errno::ENOMEM)?;
        // It is another one after each boot, which tells the server that what
        // it has for this name is of nobody.
        let verifier = (time::timestamp().as_nanos() as u64).to_ne_bytes();
        let server = Server::with(client, place, net, name, verifier, 0)?;
        server.begin()?;
        Ok(server)
    }

    /// One that `client` stands for, still without its thread.
    fn with(
        client: Client,
        place: Place,
        net: NetNs,
        name: Vec<u8>,
        verifier: [u8; 8],
        next_name: u64,
    ) -> Result<Arc<Server>> {
        let mut calls = Vec::new();
        calls
            .try_reserve_exact(SLOTS as usize)
            .map_err(|_| Errno::ENOMEM)?;
        calls.resize_with(SLOTS as usize, || None);
        let server = Arc::new(Server {
            place,
            net,
            name,
            verifier,
            out: Mutex::new(Out::default()),
            state: SpinLock::new(State {
                client,
                calls,
                count: 0,
                no_way: None,
                orders: LinkedList::new(),
                next_look: u64::MAX,
                next_due: u64::MAX,
                is_leaving: false,
                is_over: false,
                pause: Pause::Before,
            }),
            bell: Arc::new(Bell {
                waits: WaitQueue::new(),
                has_rung: AtomicBool::new(false),
            }),
            locks: SpinLock::new(BTreeMap::new()),
            next_name: AtomicU64::new(next_name),
            ends_at: AtomicU64::new(u64::MAX),
        });
        remember(&server);
        Ok(server)
    }

    /// Has its thread run, once.
    pub fn begin(self: &Arc<Self>) -> Result<()> {
        self.state.lock().pause = Pause::No;
        let own = self.clone();
        sched::spawn("nfs", move || own.serve()).map_err(|_| Errno::ENOMEM)?;
        Ok(())
    }

    /// What the server has yet to answer, or to be asked for, that must not get
    /// lost on the way to another kernel.
    pub fn owes(&self) -> Option<&'static str> {
        let state = self.state.lock();
        let orders = state.orders.iter().map(|order| &order.call);
        let mut under_way = state.calls.iter().flatten().chain(orders);
        let first = under_way.find_map(Call::changes);
        // Of one that is unmounted nobody has anything any more.
        let owed = first.or_else(|| state.client.owed().filter(|_| !state.is_leaving));
        drop(state);
        owed.or_else(|| self.is_needed().then_some("a question"))
    }

    /// Whether somebody waits for an answer who cannot give way to a rest.
    fn is_needed(&self) -> bool {
        let count = {
            let state = self.state.lock();
            state.count + state.orders.len()
        };
        let mut waiting = Vec::new();
        if waiting.try_reserve_exact(count).is_err() {
            return true;
        }
        {
            let state = self.state.lock();
            let orders = state.orders.iter().map(|order| &order.call);
            let calls = state.calls.iter().flatten().chain(orders);
            let those = calls.filter_map(|call| match (&call.whom, &call.brings) {
                (Some(Whom::Caller(waiting)), _) => Some(Who::Caller(waiting.tid)),
                (_, Some(done)) => Some(Who::Watchers(done.clone())),
                _ => None,
            });
            // Whoever has come since is seen the next time.
            waiting.extend(those.take(waiting.capacity()));
        }
        // What is no task is a request of a ring.
        let has_to_stay = |watcher: Arc<dyn Watcher>| {
            let watcher: Arc<dyn Any + Send + Sync> = watcher;
            !(watcher.downcast::<Task>()).is_ok_and(|task| way::may_give_way(&task))
        };
        waiting.iter().any(|who| match who {
            Who::Caller(0) => true,
            // One that is gone waits for nothing.
            Who::Caller(tid) => {
                process::find_thread(*tid).is_some_and(|task| !way::may_give_way(&task))
            }
            Who::Watchers(done) => done.any_watcher(has_to_stay),
        })
    }

    /// Whether it took a file away that somebody still has open, or a lock that
    /// he relies on.
    pub fn has_losses(&self) -> bool {
        self.state.lock().client.standing() == Standing::Lost
    }

    /// Whether nobody uses it any more.
    pub fn is_leaving(&self) -> bool {
        self.state.lock().is_leaving
    }

    /// Whether another client could have the same session. Without a connection
    /// there is no use in waiting for that.
    pub fn is_idle(&self) -> bool {
        let state = self.state.lock();
        let has_session = || state.client.known().is_some_and(|it| it.session.is_some());
        state.client.is_away() || state.count == 0 && has_session()
    }

    /// When the server last said anything.
    pub fn heard(&self) -> u64 {
        self.state.lock().client.heard()
    }

    /// Lets nothing go to the server any more, until [`Server::go_on`], and has
    /// the thread end the connection.
    pub fn pause(&self) {
        self.state.lock().pause = Pause::Asked;
        self.bell.ring();
    }

    /// Whether the thread has done that, or there is none any more.
    pub fn is_paused(&self) -> bool {
        let state = self.state.lock();
        state.is_over || state.pause == Pause::Reached
    }

    /// Goes on after [`Server::pause`], with a new connection.
    pub fn go_on(&self) {
        {
            let mut state = self.state.lock();
            state.pause = Pause::No;
            state.client.hurry(now());
        }
        self.bell.ring();
    }

    /// Lets go of what the server has for this client, if the server is there
    /// to be told, and ends the thread.
    pub fn leave(&self) {
        let end = time::now() + LEAVING;
        self.ends_at.fetch_min(end.as_nanos(), Ordering::Release);
        self.state.lock().is_leaving = true;
        self.bell.ring();
    }

    /// Ends the waits of all callers with `EIO`. What they asked for may be
    /// carried out all the same.
    pub fn end_waits(&self) {
        self.end_orders(End::io, |_| true);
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
                whom.tell(End::io());
            }
        }
        // What the end of some had others ask for.
        self.end_orders(End::io, |_| true);
    }

    /// Has the server carry out what `make` puts together, and waits for the
    /// answer. A signal that ends the caller ends the wait with `EINTR`; the
    /// request may be carried out all the same. What it opened then is closed
    /// again. The request takes `body` along.
    pub fn ask(
        &self,
        patience: &Patience,
        leaves: Leaves,
        body: Option<&Arc<Body>>,
        make: &dyn Fn() -> nfs::Result<Request>,
    ) -> Result<(Record, Option<OpenId>)> {
        debug_assert!(self.state.lock().pause != Pause::Before);
        // One who gave way to a rest has waited since then.
        let mut since = patience.limit.map(|_| way::asked_since());
        loop {
            let request = make().map_err(|_| Errno::ENOMEM)?;
            let only_reads = body.is_none() && request.only_reads();
            let waiting = Arc::new(Waiting {
                head: Head::new(),
                news: SpinLock::new(News::NoneYet),
                tid: sched::with_current(|task| task.user().map_or(0, Thread::asks_as)),
            });
            self.submit_for(&waiting, request, leaves, body, patience, since)?;
            // It may be anywhere in a call, even in another socket that copies
            // from a mapped file of the server.
            if sched::has_room(SENDING) {
                self.start_here();
            } else {
                self.bell.ring();
            }
            let end = match only_reads {
                true => wait_or_rest(&waiting.head, || waiting.take()),
                false => wait_killably(&waiting.head, || waiting.take()),
            };
            if end.is_ok() && since.take().is_some() {
                way::is_answered();
            }
            match end {
                Ok(End::Answer(record, open)) => return Ok((record, open)),
                Ok(End::Again | End::Refused(Status::DELAY)) => {}
                Ok(End::Refused(status)) => return Err(status.errno()),
                Ok(End::Unsent(error)) => return Err(error),
                Ok(End::Late) => return Err(patience.error),
                Err(error) => {
                    self.give_up(&waiting);
                    if let Some(since) = since {
                        way::waits_since(since);
                    }
                    if let (Some(end), Some(opening)) = (waiting.leave(), leaves.opening()) {
                        self.undo(end, opening.access);
                    }
                    return Err(error);
                }
            }
        }
    }

    /// Has `request` of a caller who has waited `since` then go out in its turn.
    /// Apart from [`Server::ask`], which sends with what is left of the stack.
    #[inline(never)]
    fn submit_for(
        &self,
        waiting: &Arc<Waiting>,
        request: Request,
        leaves: Leaves,
        body: Option<&Arc<Body>>,
        patience: &Patience,
        since: Option<Instant>,
    ) -> Result<()> {
        let whom = Whom::Caller(waiting.clone());
        let mut order = Order::new(request, leaves, body.cloned(), patience, whom)?;
        if let Some((since, limit)) = since.zip(patience.limit) {
            order.look = Some(first_look(since, limit));
        }
        self.submit(order);
        Ok(())
    }

    /// Has the server carry out `request`, not before the time `not_before`,
    /// and `then` called at its end, maybe before this returns. Waits for
    /// nothing. The thread sends it: callers may be deep in their stack, and a
    /// socket takes most of one.
    pub fn order(&self, patience: &Patience, request: Request, aside: Aside, then: Then) {
        match copy_of(&request) {
            Ok(copy) => {
                let whom = Whom::Then(then);
                let body = aside.body;
                let mut order = Order::with(copy, request, Leaves::Nothing, body, patience, whom);
                order.not_before = aside.not_before;
                order.call.brings = aside.brings;
                self.submit(order);
                self.bell.ring();
            }
            Err(error) => then(End::Unsent(error)),
        }
    }

    /// Has `order` go out in its turn, once somebody starts the orders.
    fn submit(&self, order: Order) {
        // With its place in the list, which takes memory.
        let mut order = LinkedList::from([order]);
        let mut is_sooner = false;
        let refusal = {
            let mut state = self.state.lock();
            let first = order.front().expect("the order");
            if state.is_over {
                Some(Errno::EIO)
            } else if let Some(error) = state.no_way.filter(|_| first.is_first) {
                Some(error)
            } else {
                let (look, due) = (first.look.unwrap_or(u64::MAX), first.not_before);
                let next = state.next_look.min(state.next_due);
                state.next_look = state.next_look.min(look);
                if due > now() {
                    state.next_due = state.next_due.min(due);
                }
                is_sooner = state.next_look.min(state.next_due) < next;
                state.orders.append(&mut order);
                None
            }
        };
        if is_sooner {
            // The thread sleeps until later.
            self.bell.ring();
        }
        if let Some(error) = refusal {
            for order in order {
                self.tell(Some(order.call), End::Unsent(error));
            }
        }
    }

    /// [`Server::start_orders`] on the stack of a call, which has [`SENDING`]
    /// left. With debug assertions the kernel stops if that was too little.
    fn start_here(&self) {
        let left = || sched::with_current(Task::stack_left);
        let before = cfg!(debug_assertions).then(left).flatten();
        self.start_orders();
        let after = before.and_then(|_| left());
        debug_assert!(
            after == before || after >= Some(SPARE),
            "a request left {after:?} bytes of a stack"
        );
    }

    /// Sends as many of the orders as there is a place for, in their turn. It
    /// is deep in the stack while the connection takes what they come to, so
    /// all else is done by functions that are over by then.
    fn start_orders(&self) {
        loop {
            let next = {
                let mut out = self.out.lock();
                // The thread goes on once the connection took that.
                if out.waiting() > MOST_WAITING && (!out.flush() || out.waiting() > MOST_WAITING) {
                    return;
                }
                let next = self.begin_next(&mut out);
                if matches!(next, Next::Goes) {
                    self.flush(&mut out);
                    continue;
                }
                next
            };
            if !self.is_made_ready(next) {
                return;
            }
        }
    }

    /// Puts the first order whose time has come in `out`, if there is a place
    /// for it.
    #[inline(never)]
    fn begin_next(&self, out: &mut Out) -> Next {
        let mut state = self.state.lock();
        if state.pause != Pause::No {
            return Next::Waits;
        }
        let now = now();
        let is_due = |order: &Order| order.not_before <= now;
        let Some(at) = state.orders.iter().position(is_due) else {
            return Next::Waits;
        };
        let ask = state.orders.iter().nth(at).expect("the order").ask;
        match state.client.begin(now, &ask) {
            Begun::Go(sending) => {
                let mut taken = take_at(&mut state.orders, at);
                let order = taken.pop_front().expect("the order");
                let message = state.keep(order.call, &sending);
                drop(state);
                self.put(out, &sending, message);
                Next::Goes
            }
            Begun::Wait => Next::Waits,
            Begun::Failed(status) => Next::Fails(status),
            Begun::NeedsRoom => Next::NeedsRoom(state.client.room_wanted()),
        }
    }

    /// Does what `next` asks for, without the locks that it was found under.
    /// Returns whether another order may go out then.
    #[inline(never)]
    fn is_made_ready(&self, next: Next) -> bool {
        match next {
            Next::Goes => true,
            Next::Waits => false,
            Next::Fails(status) => {
                self.end_orders(|| End::Refused(status), |_| true);
                false
            }
            Next::NeedsRoom(wanted) => {
                // Neither made nor freed under the lock.
                let Ok(room) = Room::new(wanted) else {
                    let opens = |order: &mut Order| order.ask.opening.is_some();
                    self.end_orders(|| End::Unsent(Errno::ENOMEM), opens);
                    return false;
                };
                let old = self.state.lock().client.grow(room);
                drop(old);
                true
            }
        }
    }

    /// Ends those orders that are `meant` with `end`.
    fn end_orders(&self, end: impl Fn() -> End, mut meant: impl FnMut(&mut Order) -> bool) {
        loop {
            let ended = {
                let mut state = self.state.lock();
                let at = state.orders.iter_mut().position(&mut meant);
                at.map(|at| take_at(&mut state.orders, at))
            };
            let Some(ended) = ended else { return };
            for order in ended {
                self.tell(Some(order.call), end());
            }
        }
    }

    /// Ends the orders that may fail without a server and waited for long
    /// enough.
    fn expire_orders(&self) {
        let now = now();
        let is_away = {
            let mut state = self.state.lock();
            if now < state.next_look {
                return;
            }
            state.next_look = u64::MAX;
            state.client.is_away()
        };
        let mut next_look = u64::MAX;
        self.end_orders(
            || End::Late,
            |order| {
                let Some((look, limit)) = order.look.as_mut().zip(order.ask.limit) else {
                    return false;
                };
                if *look <= now {
                    if is_away {
                        return true;
                    }
                    (*look, order.is_overdue) = (now.saturating_add(limit), true);
                }
                next_look = next_look.min(*look);
                false
            },
        );
        let mut state = self.state.lock();
        state.next_look = state.next_look.min(next_look);
    }

    /// Has the thread come back for the orders that may not go out yet.
    fn look_for_due(&self) {
        let now = now();
        let mut state = self.state.lock();
        if now >= state.next_due {
            let times = state.orders.iter().map(|order| order.not_before);
            state.next_due = times.filter(|&at| at > now).min().unwrap_or(u64::MAX);
        }
    }

    /// Whether so much is under way that nobody should ask for what is not
    /// needed yet.
    pub fn is_busy(&self) -> bool {
        let state = self.state.lock();
        let is_full = state.count >= SLOTS as usize / 2 || !state.orders.is_empty();
        is_full || !state.client.is_ready()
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

    /// A name for an owner of locks that nobody had before.
    pub fn new_name(&self) -> u64 {
        self.next_name.fetch_add(1, Ordering::Relaxed)
    }

    /// A place for what `make` stands for: all that one owner locks of the file
    /// that is `open`.
    pub fn add_locks(&self, open: OpenId, make: impl Fn(LockId) -> Held) -> Result<Arc<Held>> {
        let name = self.new_name();
        loop {
            let wanted = {
                let mut state = self.state.lock();
                if state.is_over {
                    return Err(Errno::EIO);
                }
                match state.client.add_locks(open, name) {
                    Some(id) => {
                        drop(state);
                        let held = Arc::new(make(id));
                        self.locks.lock().insert(name, held.clone());
                        return Ok(held);
                    }
                    None => state.client.lock_room_wanted(),
                }
            };
            // Neither made nor freed under the lock.
            let room = LockRoom::new(wanted).map_err(|_| Errno::ENOMEM)?;
            let old = self.state.lock().client.grow_locks(room);
            drop(old);
        }
    }

    /// What names the open, the owner and his locks in a request that asks for
    /// one more. `None` while they are in doubt, or if they are lost.
    pub fn lock_state(&self, id: LockId) -> Option<(StateId, u64, Option<StateId>)> {
        self.state.lock().client.lock_state(id)
    }

    /// Has `change` tell the client something about `held`.
    pub fn change_locks(&self, held: &Held, change: impl FnOnce(&mut Client, LockId)) {
        {
            let mut state = self.state.lock();
            change(&mut state.client, held.id);
            // Under the lock, so that the word of the end comes after this.
            held.owes(state.client.owes_locks(held.id));
        }
        self.bell.ring();
    }

    /// Nobody wants what the request came to.
    fn undo(&self, end: End, access: u32) {
        if let End::Answer(_, Some(open)) = end {
            self.close(open, access);
        }
    }

    /// The caller `waiting` does not wait any more.
    fn give_up(&self, waiting: &Arc<Waiting>) {
        let is_own = |call: &Call| {
            let whom = call.whom.as_ref();
            whom.is_some_and(
                |whom| matches!(whom, Whom::Caller(other) if Arc::ptr_eq(other, waiting)),
            )
        };
        let mut state = self.state.lock();
        let State {
            client,
            calls,
            orders,
            ..
        } = &mut *state;
        let mut slots = calls.iter_mut().enumerate();
        let own =
            slots.find_map(|(slot, call)| Some((slot, call.as_mut().filter(|call| is_own(call))?)));
        if let Some((slot, call)) = own {
            call.whom = None;
            client.give_up(slot as u32);
            return;
        }
        let at = orders.iter().position(|order| is_own(&order.call));
        let gone = at.map(|at| take_at(orders, at));
        drop(state);
        drop(gone);
    }

    /// Puts a request behind what goes out, and as much of that as there is room
    /// for into the socket. The thread sees to the rest.
    fn push(&self, out: &mut Out, sending: &Sending, message: Message) {
        self.put(out, sending, message);
        self.flush(out);
    }

    /// Puts `message` behind what waits for the connection.
    #[inline(never)]
    fn put(&self, out: &mut Out, sending: &Sending, message: Message) {
        match message.pieces() {
            Some(pieces) => out.left.extend(pieces),
            // Without memory it is as if it was lost on the way.
            None => self.state.lock().client.unsent(now(), sending),
        }
    }

    /// Gives the connection what waits for it, as much as it takes.
    fn flush(&self, out: &mut Out) {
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
            self.wait_out_pause(&mut link);
            let has_more = self.receive(&mut link);
            if self.poll(&mut link) {
                break;
            }
            if has_more {
                sched::reschedule_if_needed();
                continue;
            }
            let next = {
                let state = self.state.lock();
                [
                    state.client.next_time(),
                    Some(state.next_look),
                    Some(state.next_due),
                ]
            };
            let deadline = next.into_iter().flatten().chain([ends_at]).min();
            let deadline = deadline.filter(|&at| at != u64::MAX);
            let deadline = deadline.map(time::Instant::from_nanos);
            let bell = &self.bell;
            let has_rung = || bell.has_rung.swap(false, Ordering::AcqRel).then_some(());
            bell.waits.wait_until_deadline(deadline, has_rung);
        }
        self.disconnect(&mut link);
        self.end_all();
    }

    /// Sleeps for as long as there is a [`Pause`], without a connection.
    fn wait_out_pause(&self, link: &mut Option<Link>) {
        if self.state.lock().pause == Pause::No {
            return;
        }
        if let Some(open) = link {
            // The server is told at once: it would not know the next connection
            // from this one if that has the same port.
            open.socket
                .set_options(|options| options.common.linger = Some(0));
        }
        self.disconnect(link);
        self.bell.waits.wait_until(|| {
            let mut state = self.state.lock();
            if state.pause == Pause::No {
                return Some(());
            }
            state.pause = Pause::Reached;
            None
        });
    }

    /// Does what the client wants done. Returns whether that was the last.
    fn poll(&self, link: &mut Option<Link>) -> bool {
        self.expire_orders();
        self.look_for_due();
        loop {
            self.start_orders();
            let mut out = self.out.lock();
            let mut state = self.state.lock();
            if state.is_leaving && state.orders.is_empty() && state.count == 0 {
                state.client.leave();
            }
            let Some(what) = state.client.poll(now()) else {
                drop(state);
                let is_there = out.flush();
                drop(out);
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
                    match self.message(&sending, &errand) {
                        Some(message) => self.push(&mut out, &sending, message),
                        None => self.state.lock().client.unsent(now(), &sending),
                    }
                }
                Do::Resend(sending) => {
                    drop(state);
                    let message = self.again(&sending);
                    self.push(&mut out, &sending, message);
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
                Do::Locks { id, name, word } => {
                    let held = match word {
                        Word::Gone => self.locks.lock().remove(&name),
                        _ => self.locks.lock().get(&name).cloned(),
                    };
                    // Before the client lets others go on who have to know.
                    match &held {
                        Some(held) => held.hear(word, &mut state.client),
                        None => Held::hear_for_nobody(word, &mut state.client, id),
                    }
                    drop((state, out));
                    if let Some(held) = held {
                        held.follow(word);
                    }
                }
                Do::Finished => return true,
            }
        }
    }

    /// The request of the caller in a slot once more.
    fn again(&self, sending: &Sending) -> Message {
        let slot = sending.slot as usize;
        let len = {
            let state = self.state.lock();
            state.calls[slot]
                .as_ref()
                .map(|call| call.request.message().len())
        };
        // Nobody but this thread ends a request that has a slot.
        let copy = Vec::with_capacity(len.expect("the client names slots with a request"));
        let mut state = self.state.lock();
        let call = state.calls[slot].as_mut().expect("the request in the slot");
        call.copy = copy;
        call.message(sending)
    }

    fn message(&self, sending: &Sending, errand: &nfs::client::Errand) -> Option<Message> {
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
        request.address(sending.xid, sending.turn);
        Some(Message {
            bytes: request.into_message().bytes,
            body: None,
        })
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
        self.end_orders(|| End::Unsent(error), |order| order.is_first);
    }

    fn open(&self) -> Result<Link> {
        let remote = self.place.address;
        let family = match remote.is_ipv4() {
            true => Family::V4,
            false => Family::V6,
        };
        let socket = self.bound(family)?;
        let link = Link::watch(socket, &self.bell)?;
        let Silence { probe, times } = self.place.silence;
        let probe = Duration::from_millis(probe.into());
        link.socket.set_options(|options| {
            options.nodelay = true;
            options.common.keepalive = true;
            options.keep_idle = Some(probe);
            options.keep_interval = Some(probe);
            options.keep_count = Some(times.min(u8::MAX.into()) as u8);
            options.user_timeout = self.place.silence.whole();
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
        if link.take().is_none() {
            return;
        }
        let now = now();
        let mut state = self.state.lock();
        state.client.disconnected(now);
        // Who waited for longer than it would without a server waits for one
        // more attempt.
        let last = now.saturating_add(LAST_TRY);
        let overdue = state.orders.iter_mut().filter(|order| order.is_overdue);
        overdue.for_each(|order| order.look = order.look.map(|look| look.min(last)));
        state.next_look = state.next_look.min(last);
    }

    /// Takes what has arrived. Returns whether there may be more.
    fn receive(&self, link: &mut Option<Link>) -> bool {
        let Some(open) = link else { return false };
        if !open.is_up {
            match open.socket.go_on_connecting(true) {
                Some(Err(Errno::EALREADY)) => return false,
                Some(Err(error)) => {
                    self.disconnect(link);
                    self.found_no_way(error);
                    return false;
                }
                Some(Ok(())) | None => {
                    open.is_up = true;
                    let mut state = self.state.lock();
                    state.no_way = None;
                    state.client.connected(now());
                }
            }
        }
        self.hear(open).unwrap_or_else(|_| {
            self.disconnect(link);
            false
        })
    }

    /// An error means that the connection is over, or has to be.
    fn hear(&self, link: &mut Link) -> Result<bool> {
        let most = (MOST_DATA + OVERHEAD) as usize;
        for _ in 0..TAKES {
            let mut pieces = VecDeque::new();
            match link
                .socket
                .take_arrived(ARRIVED, &mut |piece| pieces.push_back(piece))
            {
                Ok(0) => return Err(Errno::ECONNRESET),
                Ok(_) => {}
                Err(Errno::EAGAIN) => return Ok(false),
                Err(error) => return Err(error),
            }
            while let Some(mut piece) = pieces.pop_front() {
                let records = &mut link.records;
                while let Some(record) = records.take(&mut piece, most).map_err(|_| Errno::EIO)? {
                    self.take(record)?;
                }
            }
        }
        Ok(true)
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
        let Ok(rpc::Message::Call(call)) = rpc::Message::read(record.reader()) else {
            return Err(Errno::EIO);
        };
        let reply = match callback::read(&call, self.place.minor) {
            Ok(callback) => self.state.lock().client.called(callback).write(call.xid),
            Err(refused) => refused.write(call.xid),
        };
        let reply = reply.map_err(|_| Errno::ENOMEM)?;
        let mut out = self.out.lock();
        if out.left.len() >= MOST_LEFT {
            return Err(Errno::ENOBUFS);
        }
        out.left.push_back(Bytes::from_vec(reply.bytes));
        self.flush(&mut out);
        Ok(())
    }

    /// Nobody answers any more.
    fn end_all(&self) {
        self.state.lock().is_over = true;
        for slot in 0..SLOTS {
            let call = self.state.lock().end(slot);
            self.tell(call, End::io());
        }
        self.end_orders(End::io, |_| true);
        let locks = mem::take(&mut *self.locks.lock());
        for held in locks.into_values() {
            held.owes(false);
            held.follow(Word::Gone);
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
    fn keep(&mut self, mut call: Call, sending: &Sending) -> Message {
        let message = call.message(sending);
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
}

/// Room for a copy of `request`.
fn copy_of(request: &Request) -> Result<Vec<u8>> {
    let mut copy = Vec::new();
    copy.try_reserve_exact(request.message().len())
        .map_err(|_| Errno::ENOMEM)?;
    Ok(copy)
}

impl Order {
    fn new(
        request: Request,
        leaves: Leaves,
        body: Option<Arc<Body>>,
        patience: &Patience,
        whom: Whom,
    ) -> Result<Order> {
        let copy = copy_of(&request)?;
        Ok(Order::with(copy, request, leaves, body, patience, whom))
    }

    fn with(
        copy: Vec<u8>,
        request: Request,
        leaves: Leaves,
        body: Option<Arc<Body>>,
        patience: &Patience,
        whom: Whom,
    ) -> Order {
        let opening = leaves.opening();
        Order {
            ask: Ask {
                changes_state: request.changes_state(),
                only_reads: body.is_none() && request.only_reads(),
                limit: patience.limit,
                opening,
                locking: leaves.locking(),
            },
            call: Call {
                request,
                copy,
                body,
                whom: Some(whom),
                opens: opening.map(|opening| opening.access),
                brings: None,
            },
            not_before: 0,
            look: patience.limit.map(|limit| now().saturating_add(limit)),
            is_overdue: false,
            is_first: patience.is_first,
        }
    }
}

/// When to look first whether the server is away for somebody who has waited
/// `since` then and does so for as long as `limit`. If that is over already,
/// the server has as long as for a last attempt.
fn first_look(since: Instant, limit: u64) -> u64 {
    let last = now().saturating_add(LAST_TRY);
    since
        .as_nanos()
        .saturating_add(limit)
        .max(last.min(now().saturating_add(limit)))
}

/// Takes the order at `at` out, without memory for that.
fn take_at(orders: &mut LinkedList<Order>, at: usize) -> LinkedList<Order> {
    let mut taken = orders.split_off(at);
    let mut rest = taken.split_off(1);
    orders.append(&mut rest);
    taken
}

impl Call {
    /// What it would leave undone if it was lost.
    fn changes(&self) -> Option<&'static str> {
        if self.body.is_some() {
            Some("a write")
        } else if self.opens.is_some() {
            Some("an open")
        } else {
            let request = &self.request;
            (request.changes_state() || request.is_once()).then_some("a change")
        }
    }

    /// What goes to the server, in the room for a copy.
    fn message(&mut self, sending: &Sending) -> Message {
        self.request.address(sending.xid, sending.turn);
        let (before, after) = self.request.message().around();
        let mut bytes = mem::take(&mut self.copy);
        bytes.extend_from_slice(before);
        bytes.extend_from_slice(after);
        let body = self.body.clone().map(|body| (body, before.len()));
        Message { bytes, body }
    }
}

/// A request as it goes out.
struct Message {
    bytes: Vec<u8>,
    /// Goes between these, after so many of them.
    body: Option<(Arc<Body>, usize)>,
}

impl Message {
    /// What it has for the connection. The bytes of pages are copied, as
    /// programs may change them before the server has them. `None` if there is
    /// no memory for that.
    fn pieces(self) -> Option<Vec<Bytes>> {
        let bytes = Bytes::from_vec(self.bytes);
        let Some((body, at)) = self.body else {
            return Some(Vec::from([bytes]));
        };
        let mut pieces = Vec::new();
        pieces.push(bytes.slice(0..at));
        let (mut left, mut start) = (body.len, body.start);
        for pages in body.pages.chunks(PIECE / PAGE_SIZE) {
            let mut piece = Buffer::try_new((pages.len() * PAGE_SIZE - start).min(left))?;
            for page in pages {
                let len = left.min(PAGE_SIZE - start);
                piece.extend(contents::bytes(page, start..start + len));
                (left, start) = (left - len, 0);
            }
            pieces.push(piece.freeze());
        }
        if at < bytes.len() {
            pieces.push(bytes.slice(at..bytes.len()));
        }
        Some(pieces)
    }
}

impl End {
    pub fn io() -> End {
        End::Refused(Status::IO)
    }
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
    /// How many bytes the connection has yet to take.
    fn waiting(&self) -> usize {
        self.left.iter().map(Bytes::len).sum()
    }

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
