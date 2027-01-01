//! Connections and sockets of datagrams that a program serves in turns. A turn
//! sends what the program has for any of them, hands it what arrived for any of
//! them and waits if that is nothing, all in one call.
//!
//! What arrives lies in memory of the queue that the program sees. The program
//! has it until it says that it is done with it, and may send it on from
//! there: then nobody copies it.

pub mod record;

#[cfg(feature = "ktest")]
use alloc::sync::Weak;
use alloc::{collections::VecDeque, sync::Arc, vec::Vec};
use core::{
    net::SocketAddr,
    ops::{Deref, Range, RangeInclusive},
    time::Duration,
};

use abi::{native::*, socket::SHUT_WR, Errno, OpenFlags, Pod};
use buffer::{Buffer, Share, Tail};
use net::{run::Run, Bytes, Payload};
use vfs::{FileOps, OpenFile, PollEvents, PollHead};

use super::{
    pool::Pool,
    served::{Connection, Datagrams, Gate, Served, What, READABLE},
};
use crate::{
    epoll::Epoll,
    inet::{
        tcp::{Take, TcpSocket, PIECES},
        udp::UdpSocket,
        Asked,
    },
    mm::user::{Backing, Placement, Protection, Sharing, VmaName},
    netdev::doorbell,
    process::{self, rest, signal::Restart, RLIMIT_NOFILE},
    sched::{
        self,
        timer::{self, TimerKey},
    },
    sync::Mutex,
    syscall::inet::send_from_queue,
    uaccess,
};

/// How many blocks a queue may have.
const BLOCKS: RangeInclusive<u64> = 16..=1 << 14;
/// How many bytes of one handle a program may have at a time. The last run of
/// datagrams may go past that.
const CREDIT: usize = 512 << 10;
/// Lent bytes up to this many are copied behind the others, as a share of
/// their block would keep all of that.
const COPIED: usize = 2048;
/// Who sent a `WAKE` that any call may take.
const SOMEBODY: u64 = u64::MAX;
/// How many handles are free before one is used again, so that it takes long
/// until an old one names something else.
const RESTING: usize = 64;
/// How many ops and events go over at a time.
const OPS: usize = 32;
const EVENTS: usize = 64;
/// The most events that looking at one handle gives.
const MOST_EVENTS: usize = PIECES + 2;
const _: () = assert!(MOST_EVENTS as u64 <= FEWEST_EVENTS);
/// What the last events of a look at a socket of datagrams may be: how many were
/// lost, a run, and an error.
const LAST_EVENTS: usize = 3;
/// How many connections a look at a listener takes.
const ACCEPTS: usize = 16;
/// A handle has the place in these bits, and how often that was used in those
/// above.
const INDEX_BITS: u32 = INDEX.count_ones();
/// When to try again after there was no memory for what arrived.
const PAUSE: Duration = Duration::from_millis(1);
/// How often to look for memory that is not needed.
const TRIM_EVERY: Duration = Duration::from_secs(2);

/// The program's shares of a block.
#[derive(Default)]
struct Lent {
    share: Option<Share>,
    count: u32,
}

/// A place for something to serve.
struct Slot {
    /// How often there was something, so that a handle names one of them.
    uses: u32,
    served: Option<Served>,
}

/// The bytes that a place takes.
pub const PLACE_BYTES: usize = size_of::<Slot>();

#[derive(Default)]
struct State {
    slots: Vec<Slot>,
    /// Places that nothing has, the one that was last in use at the end.
    free: VecDeque<u32>,
    /// What there may be something to say of.
    ready: VecDeque<u32>,
    /// Those for which there was no memory.
    starved: Vec<u32>,
    /// Listeners whose connections found no free handle.
    crowded: Vec<u32>,
    /// By block, up to the last that the program had something of.
    lent: Vec<Lent>,
    /// The block that the queue fills.
    tail: Option<Tail>,
    /// What ops have to say.
    events: VecDeque<Event>,
    /// Events that could not be written, which come before all others.
    unsaid: VecDeque<Event>,
    /// Who sent the `WAKE`s that nobody took, each once: calls that may go on
    /// to wait, which their own are not for, or [`SOMEBODY`].
    wakers: Vec<u64>,
    /// The last number that a call in `wakers` got.
    last_waker: u64,
    /// Empty, for what an op sends.
    pieces: Vec<Bytes>,
    /// The next look at those that are starved.
    pause: Option<TimerKey>,
    /// The next look at memory that is not needed.
    trim: Option<TimerKey>,
}

pub struct Queue {
    pool: Arc<Pool>,
    base: u64,
    gate: Arc<Gate>,
    state: Mutex<State>,
}

pub fn make(bytes: u64, place: u64) -> Result<u64, Errno> {
    let blocks = (bytes / BLOCK as u64).clamp(*BLOCKS.start(), *BLOCKS.end()) as usize;
    let pool = Pool::new(blocks);
    if !pool.grow() {
        return Err(Errno::ENOMEM);
    }
    let base = process::with_mm(|mm| {
        mm.with(|space| {
            space.map(
                Placement::Anywhere,
                pool.len(),
                Protection::READ,
                Sharing::Shared,
                Backing::Object {
                    object: pool.clone(),
                    first_page: 0,
                },
                VmaName::Path((&b"[queue]"[..]).into()),
            )
        })
    })?;
    let len = pool.len();
    let shown = Place {
        base: base.as_u64(),
        len: len as u64,
    };
    let queue = Queue::new(pool, shown.base);
    let made = uaccess::write(place, &shown).and_then(|()| {
        let file = OpenFile::anonymous(Arc::new(queue), OpenFlags::O_RDWR)?;
        process::install(file, true)
    });
    if made.is_err() {
        let _ = process::with_mm(|mm| mm.with(|space| space.unmap(base, len)));
    }
    Ok(made? as u64)
}

/// A queue that does not end while a call is at work in it.
struct Held {
    queue: Arc<Queue>,
    _file: Arc<OpenFile>,
}

impl Deref for Held {
    type Target = Queue;

    fn deref(&self) -> &Queue {
        &self.queue
    }
}

fn find(fd: i32) -> Result<Held, Errno> {
    let file = process::file(fd)?;
    let queue = file.ops_as::<Queue>().ok_or(Errno::EINVAL)?;
    Ok(Held { queue, _file: file })
}

pub fn attach(queue_fd: i32, fd: i32, how: u32) -> Result<u64, Errno> {
    let queue = find(queue_fd)?;
    let file = process::file(fd)?;
    let what = match how {
        0 => {
            let socket = file.ops_as::<TcpSocket>().ok_or(Errno::ENOTSOCK)?;
            if !socket.can_be_served() {
                return Err(Errno::ENOTCONN);
            }
            match socket.listening() {
                true => What::Listener {
                    socket,
                    _file: file,
                },
                false => What::Connection(Connection::new(socket, Some(file))),
            }
        }
        DATAGRAMS => {
            let socket = file.ops_as::<UdpSocket>().ok_or(Errno::ENOTSOCK)?;
            What::Datagrams(Datagrams::new(socket, file))
        }
        WATCH => {
            // One that may lead back here would never go away.
            if file.is_ops::<Queue>() || file.is_ops::<Epoll>() {
                return Err(Errno::EINVAL);
            }
            What::Watched {
                head: file.poll_head().ok_or(Errno::EPERM)?,
                file: Arc::downgrade(&file),
            }
        }
        _ => return Err(Errno::EINVAL),
    };
    let handle = queue.serve(&mut queue.state.lock(), what)?;
    Ok(handle.into())
}

pub fn descriptor(queue_fd: i32, handle: u32) -> Result<u64, Errno> {
    let queue = find(queue_fd)?;
    let mut state = queue.state.lock();
    let file = match &mut state.served(handle)?.what {
        What::Connection(Connection { socket, file, .. }) => match file {
            Some(file) => file.clone(),
            None => {
                let new = crate::syscall::event::open(socket.clone(), true)?;
                file.insert(new).clone()
            }
        },
        What::Listener { _file: file, .. } => file.clone(),
        What::Datagrams(Datagrams { file, .. }) => file.clone(),
        What::Watched { file, .. } => file.upgrade().ok_or(Errno::EBADF)?,
    };
    drop(state);
    Ok(process::install(file, true)? as u64)
}

pub fn turn(
    fd: i32,
    (ops, op_count): (u64, u64),
    (events, event_count): (u64, u64),
    patience: i64,
) -> Result<u64, Errno> {
    let most = event_count.min(1 << 16) as usize;
    if most != 0 && (most as u64) < FEWEST_EVENTS {
        return Err(Errno::EINVAL);
    }
    let queue = find(fd)?;
    let deadline =
        (patience > 0).then(|| crate::time::now() + Duration::from_nanos(patience as u64));
    let mut call = Call {
        events,
        most,
        waker: 0,
    };
    let mut result = queue.step(&mut call, ops, op_count);
    while result == Ok(0) && patience != 0 && most != 0 {
        let has_some = || queue.gate.has_some(call.waker).then_some(());
        let head = &queue.gate.head;
        match head.wait(READABLE, deadline, Restart::Never, has_some) {
            Ok(Some(())) => result = queue.step(&mut call, 0, 0),
            // What it carried out must not happen twice, so its call returns
            // under another kernel.
            Err(Errno::EINTR) if rest::stand_here(process::current().thread(), 0) => {}
            Ok(None) | Err(Errno::EINTR) => break,
            Err(error) => result = Err(error),
        }
    }
    queue.leave(&call);
    result.map(|count| count as u64)
}

/// A call of `turn`.
struct Call {
    /// Where its events go.
    events: u64,
    /// How many there is room for.
    most: usize,
    /// What `State::wakers` has if it sent `WAKE`, or 0.
    waker: u64,
}

impl State {
    /// Whether there is something to serve for as many handles as the calling
    /// process may have descriptors, which most of them would be elsewhere.
    fn is_full(&self) -> bool {
        let most = process::current()
            .thread()
            .process()
            .soft_limit(RLIMIT_NOFILE);
        (self.slots.len() - self.free.len()) as u64 >= most.min(1 << INDEX_BITS)
    }

    /// A place for something to serve, if it is not full.
    fn place(&mut self) -> u32 {
        let may_grow = self.slots.len() < 1 << INDEX_BITS;
        let free = match self.free.len() {
            0..=RESTING if may_grow => None,
            _ => self.free.pop_front(),
        };
        free.unwrap_or_else(|| {
            self.slots.push(Slot {
                uses: 0,
                served: None,
            });
            self.slots.len() as u32 - 1
        })
    }

    /// What is at `index`, if that is still there.
    fn at(&mut self, index: u32) -> Option<&mut Served> {
        self.slots.get_mut(index as usize)?.served.as_mut()
    }

    fn served(&mut self, handle: u32) -> Result<&mut Served, Errno> {
        let index = handle & INDEX;
        let slot = self.slots.get_mut(index as usize).ok_or(Errno::EBADF)?;
        if slot.uses << INDEX_BITS != handle & !INDEX {
            return Err(Errno::EBADF);
        }
        slot.served.as_mut().ok_or(Errno::EBADF)
    }

    /// The handle of the connection `handle`, which the program may send to.
    fn connection(&mut self, handle: u32) -> Result<&mut Connection, Errno> {
        match &mut self.served(handle)?.what {
            What::Connection(connection) => Ok(connection),
            _ => Err(Errno::ENOTCONN),
        }
    }

    /// The same for a socket of datagrams.
    fn datagrams(&mut self, handle: u32) -> Option<&mut Datagrams> {
        match &mut self.served(handle).ok()?.what {
            What::Datagrams(datagrams) => Some(datagrams),
            _ => None,
        }
    }

    /// The handle that what is at `index` has.
    fn handle(&self, index: u32) -> u32 {
        self.slots[index as usize].uses << INDEX_BITS | index
    }

    /// Looks at `index` before the turn ends, or in the next one.
    fn look_soon(&mut self, index: u32) {
        if let Some(served) = self.at(index) {
            if !served.is_ready {
                served.is_ready = true;
                self.ready.push_back(index);
            }
        }
    }

    /// Looks at `index` once there may be memory.
    fn look_later(&mut self, index: u32) {
        if let Some(served) = self.at(index) {
            if !served.is_starved {
                served.is_starved = true;
                self.starved.push(index);
            }
        }
    }

    /// There may be memory.
    fn look_at_starved(&mut self) {
        for index in core::mem::take(&mut self.starved) {
            if let Some(served) = self.at(index) {
                served.is_starved = false;
                self.look_soon(index);
            }
        }
    }

    /// Says nothing more of `handle`, other than which ops were refused and
    /// who connected, as the program has to know the new handle.
    fn forget(&mut self, handle: u32) {
        let is_kept =
            |event: &Event| event.handle != handle || matches!(event.kind, REFUSED | ACCEPTED);
        self.events.retain(is_kept);
        for event in core::mem::take(&mut self.unsaid) {
            if is_kept(&event) {
                self.unsaid.push_back(event);
            } else if matches!(event.kind, DATA | RUN) {
                // The program never had it.
                let _ = self.share(event.at as usize / BLOCK, false);
            }
        }
    }

    /// What [`Gate::set_waker`] takes.
    fn waker(&self) -> u64 {
        match self.wakers[..] {
            [] => 0,
            [waker] => waker,
            _ => SOMEBODY,
        }
    }

    fn add_waker(&mut self, waker: u64) {
        if !self.wakers.contains(&waker) {
            self.wakers.push(waker);
        }
    }

    /// Whether there is something left for the next turn.
    fn has_more(&self) -> bool {
        !(self.ready.is_empty() && self.events.is_empty() && self.unsaid.is_empty())
    }

    /// The program is done with `count` bytes of `handle`.
    fn give_credit(&mut self, handle: u32, count: usize) {
        let held = match self.served(handle).map(|served| &mut served.what) {
            Ok(What::Connection(connection)) => &mut connection.held,
            Ok(What::Datagrams(datagrams)) => &mut datagrams.held,
            // One that is closed needs none.
            _ => return,
        };
        let was_out = *held >= CREDIT;
        *held = held.saturating_sub(count);
        if was_out && *held < CREDIT {
            self.look_soon(handle & INDEX);
        }
    }

    /// Lends the program `bytes`, which are in `block` of the queue's.
    fn lend(&mut self, block: u32, bytes: Bytes) {
        let (share, _) = bytes.into_share();
        let block = block as usize;
        if block >= self.lent.len() {
            self.lent.resize_with(block + 1, Lent::default);
        }
        let lent = &mut self.lent[block];
        lent.count += 1;
        match lent.share {
            None => lent.share = Some(share),
            // The block counts it, and `count` says that it is there.
            Some(_) => core::mem::forget(share),
        }
    }

    /// The share of `block` that the program gives back, or a new one if it
    /// `keeps` its own.
    fn share(&mut self, block: usize, keeps: bool) -> Result<Share, Errno> {
        let lent = self.lent.get_mut(block).ok_or(Errno::EINVAL)?;
        let share = lent.share.as_ref().ok_or(Errno::EINVAL)?;
        if keeps {
            return Ok(share.clone());
        }
        lent.count -= 1;
        if lent.count == 0 {
            return Ok(lent.share.take().expect("checked above"));
        }
        // SAFETY: there is one share for each of `count`, and this is the one
        // that it has just lost.
        Ok(unsafe { share.another() })
    }
}

impl Queue {
    /// A queue whose `pool` the program sees at `base`.
    fn new(pool: Arc<Pool>, base: u64) -> Queue {
        Queue {
            pool,
            base,
            gate: Gate::new(),
            state: Mutex::new(State::default()),
        }
    }

    /// A queue without memory that serves `what` and has not looked at it yet,
    /// and its gate.
    #[cfg(feature = "ktest")]
    pub fn serving(what: What) -> Result<(Arc<Queue>, Weak<Gate>), Errno> {
        let queue = Queue::new(Pool::new(1), 0);
        queue.serve(&mut queue.state.lock(), what)?;
        let gate = Arc::downgrade(&queue.gate);
        Ok((Arc::new(queue), gate))
    }

    /// Serves `what` from now on and returns its handle.
    fn serve(&self, state: &mut State, what: What) -> Result<u32, Errno> {
        if state.is_full() {
            return Err(Errno::EMFILE);
        }
        let index = state.place();
        let slot = &mut state.slots[index as usize];
        match Served::new(index, &self.gate, &self.pool, what) {
            Ok(served) => slot.served = Some(served),
            Err(error) => {
                state.free.push_back(index);
                return Err(error);
            }
        }
        // No handle is zero.
        slot.uses = match slot.uses + 1 {
            uses if uses >> (u32::BITS - INDEX_BITS) == 0 => uses,
            _ => 1,
        };
        Ok(state.handle(index))
    }

    /// Carries out the `op_count` ops at `ops`, writes events and returns how
    /// many. Whatever it ends with, the next turn hears of what is left.
    fn step(&self, call: &mut Call, ops: u64, op_count: u64) -> Result<usize, Errno> {
        let mut state = self.state.lock();
        let state = &mut *state;
        let result = self
            .carry_out_all(state, call, ops, op_count)
            .and_then(|()| self.collect(state, call));
        if state.has_more() {
            // Whoever polls the queue hears of it too.
            self.gate.remind();
        }
        if !state.starved.is_empty() && state.pause.is_none() {
            let gate = self.gate.clone();
            state.pause = Some(timer::arm(crate::time::now() + PAUSE, gate));
        }
        self.pool.keep_up();
        if state.trim.is_none() && self.pool.is_large() {
            let gate = self.gate.clone();
            state.trim = Some(timer::arm(crate::time::now() + TRIM_EVERY, gate));
        }
        result
    }

    /// `call` ends, and the next one of its thread may take its `WAKE`.
    fn leave(&self, call: &Call) {
        if matches!(call.waker, 0 | SOMEBODY) {
            return;
        }
        let mut state = self.state.lock();
        if let Some(at) = state.wakers.iter().position(|&waker| waker == call.waker) {
            state.wakers.swap_remove(at);
            state.add_waker(SOMEBODY);
            self.gate.set_waker(state.waker());
        }
    }

    /// Fails only if it carried out none of them.
    fn carry_out_all(
        &self,
        state: &mut State,
        call: &mut Call,
        from: u64,
        count: u64,
    ) -> Result<(), Errno> {
        if count == 0 {
            return Ok(());
        }
        if count > MOST_OPS {
            return Err(Errno::EINVAL);
        }
        if state.events.len() as u64 > 4 * MOST_OPS {
            return Err(Errno::EBUSY);
        }
        let _held = (count > 1).then(doorbell::hold);
        let mut done = 0;
        while done < count {
            let part = (count - done).min(OPS as u64) as usize;
            let mut some = [Op::default(); OPS];
            let at = from + done * size_of::<Op>() as u64;
            match uaccess::read_all(at, &mut some[..part]) {
                Err(error) if done == 0 => return Err(error),
                Err(error) => {
                    state.events.push_back(refusal(0, done, error));
                    break;
                }
                Ok(_) => {}
            }
            for (op, index) in some[..part].iter().zip(done..) {
                if let Err(refused) = self.carry_out(state, call, op) {
                    let Refused {
                        error,
                        longest,
                        datagrams,
                    } = refused;
                    state.events.push_back(Event {
                        at: index | u64::from(datagrams) << 32,
                        len: longest,
                        ..refusal(op.handle, index, error)
                    });
                }
                if op.credit > 0 {
                    state.give_credit(op.from, op.credit as usize);
                }
                sched::reschedule_if_needed();
            }
            done += part as u64;
        }
        // The program may have given back what they wait for.
        state.look_at_starved();
        Ok(())
    }

    fn carry_out(&self, state: &mut State, call: &mut Call, op: &Op) -> Result<(), Refused> {
        match op.code & 0xff {
            SEND => {
                let lent = match op.lent_len {
                    0 => None,
                    len => {
                        let (block, range) = self.find_lent(op.lent, len)?;
                        let share = state.share(block, op.code & GIVES == 0)?;
                        // SAFETY: the kernel does not write where it has lent
                        // something. A program that names other bytes of the
                        // block sends whatever they are, as one does that
                        // writes to a mapped file as it sends that.
                        Some(unsafe { share.bytes(range) })
                    }
                };
                match state.datagrams(op.handle).is_some() {
                    true => self.send_run(state, op, lent)?,
                    false => self.send(state, op, lent)?,
                }
            }
            RELEASE => {
                let (block, _) = self.find_lent(op.lent, 1)?;
                drop(state.share(block, false)?);
            }
            FINISH => state.connection(op.handle)?.socket.shutdown(SHUT_WR)?,
            CLOSE => {
                state.served(op.handle)?;
                let index = op.handle & INDEX;
                let served = state.slots[index as usize].served.take();
                state.free.push_back(index);
                served.expect("looked up above").end();
                state.forget(op.handle);
                for listener in core::mem::take(&mut state.crowded) {
                    state.look_soon(listener);
                }
            }
            WAKE => {
                if call.waker == 0 {
                    call.waker = match call.most {
                        0 => SOMEBODY,
                        _ => {
                            state.last_waker += 1;
                            state.last_waker
                        }
                    };
                }
                state.add_waker(call.waker);
                self.gate.set_waker(state.waker());
                self.gate.head.echo(READABLE);
            }
            _ => return Err(Errno::EINVAL.into()),
        }
        Ok(())
    }

    /// The block that the `len` bytes at `address` are in, and where in that.
    fn find_lent(&self, address: u64, len: u32) -> Result<(usize, Range<u32>), Errno> {
        let at = address.checked_sub(self.base).ok_or(Errno::EFAULT)? as usize;
        let (block, start) = (at / BLOCK, at % BLOCK);
        let end = start + len as usize;
        if block >= self.pool.blocks() || end > BLOCK {
            return Err(Errno::EFAULT);
        }
        Ok((block, start as u32..end as u32))
    }

    fn send(&self, state: &mut State, op: &Op, mut lent: Option<Bytes>) -> Result<(), Errno> {
        let mut pieces = core::mem::take(&mut state.pieces);
        let connection = state.connection(op.handle)?;
        let copied = lent.take_if(|lent| lent.len() <= COPIED || self.pool.is_low());
        let result = copy_in(&connection.socket, op, copied, &mut pieces).and_then(|()| {
            pieces.extend(lent);
            connection.socket.send_all(&mut pieces)
        });
        pieces.clear();
        let is_behind = match result {
            Ok(has_room) => !has_room,
            Err(Errno::ENOBUFS) => !connection.socket.is_caught_up(),
            Err(_) => false,
        };
        let is_news = is_behind && !core::mem::replace(&mut connection.is_behind, is_behind);
        let of = |kind, value| Event {
            kind,
            handle: op.handle,
            value,
            ..Event::default()
        };
        let mut said = is_news.then(|| of(BEHIND, 0));
        let result = match result {
            Ok(_) => Ok(()),
            // What is wrong is the program's op, not the connection.
            Err(error @ (Errno::EFAULT | Errno::EMSGSIZE | Errno::ENOBUFS | Errno::ENOMEM)) => {
                Err(error)
            }
            Err(Errno::EPIPE) => {
                said = Some(of(ERROR, Errno::EPIPE as u32));
                Ok(())
            }
            // There may be bytes that arrived before, and nothing rings for
            // them again.
            Err(error) => {
                connection.unsaid = Some(error);
                state.look_soon(op.handle & INDEX);
                Ok(())
            }
        };
        state.pieces = pieces;
        state.events.extend(said);
        result
    }

    /// Sends a run of datagrams, or a single one, from the socket that `op` is
    /// for.
    fn send_run(&self, state: &mut State, op: &Op, lent: Option<Bytes>) -> Result<(), Refused> {
        let (mut from, mut own, mut label) = (op.data, op.data_len as usize, None);
        if op.code & LABELED != 0 {
            own = own.checked_sub(size_of::<Label>()).ok_or(Errno::EINVAL)?;
            label = Some(uaccess::read::<Label>(from)?);
            from += size_of::<Label>() as u64;
        }
        let len = own + lent.as_ref().map_or(0, |lent| lent.len());
        let run = Run::of(len, label.map(|label| label.each as usize));
        let mut to = None;
        let sent = self.send_as(state, op.handle, (label, run), (from, own), lent, &mut to);
        sent.map_err(|error| Refused {
            error,
            longest: match (error, state.datagrams(op.handle)) {
                (Errno::EMSGSIZE, Some(Datagrams { socket, .. })) => {
                    socket.longest_packet(to).map_or(0, |[_, own]| own as u32)
                }
                _ => 0,
            },
            datagrams: run.count.try_into().unwrap_or(u32::MAX),
        })
    }

    /// Sends `run`, which has `label`: the `own` bytes that the program has at
    /// `from` and then `lent`. Who gets it is in `to` then, unless that is the
    /// connected peer.
    fn send_as(
        &self,
        state: &mut State,
        handle: u32,
        (label, run): (Option<Label>, Run),
        (from, own): (u64, usize),
        lent: Option<Bytes>,
        to: &mut Option<SocketAddr>,
    ) -> Result<(), Errno> {
        let datagrams = state.datagrams(handle).ok_or(Errno::EBADF)?;
        let socket = &datagrams.socket;
        let mut asked = Asked {
            // Not what the socket has for others. No datagram is longer than
            // that can say.
            segment: Some(run.each.try_into().unwrap_or(0)),
            ..Asked::default()
        };
        if let Some(label) = label {
            if label.ecn > 3 {
                return Err(Errno::EINVAL);
            }
            asked.ecn = Some(label.ecn);
            if let Some((peer, local)) = label.names.ends() {
                asked.source = Some(local.ip()).filter(|ip| !ip.is_unspecified());
                if !socket.is_connected() {
                    *to = Some(send_from_queue(socket, peer, &mut asked)?);
                }
            }
        }
        if run.len > usize::from(u16::MAX) {
            return Err(Errno::EMSGSIZE);
        }
        let copied = lent.as_ref().filter(|_| self.pool.is_low());
        let mut data = Payload::new();
        if own > 0 || copied.is_some() {
            let room = own + copied.map_or(0, |lent| lent.len());
            let mut room = Buffer::try_new(room).ok_or(Errno::ENOMEM)?;
            if uaccess::append_from_user(&mut room, from, own) < own {
                return Err(Errno::EFAULT);
            }
            copied.inspect(|lent| room.extend(lent));
            data.push(room.freeze());
        }
        if copied.is_none() {
            data.push(lent.unwrap_or_default());
        }
        let result = socket.send_run(data, *to, &asked);
        let is_behind = match result {
            Ok(has_room) => !has_room,
            Err(Errno::ENOBUFS) => !socket.is_caught_up(),
            Err(_) => false,
        };
        if is_behind && !core::mem::replace(&mut datagrams.is_behind, true) {
            state.events.push_back(Event {
                kind: BEHIND,
                handle,
                ..Event::default()
            });
        }
        result.map(drop)
    }

    /// Writes the events that there are and returns how many.
    fn collect(&self, state: &mut State, call: &Call) -> Result<usize, Errno> {
        self.hear(state);
        if call.most == 0 {
            return Ok(0);
        }
        let mut batch = Batch::new(call.events, call.most);
        if state.wakers.iter().any(|&waker| waker != call.waker) {
            state.wakers.retain(|&waker| waker == call.waker);
            self.gate.set_waker(state.waker());
            batch.add(Event {
                kind: WOKEN,
                ..Event::default()
            });
        }
        let result = self.say_all(state, &mut batch);
        for &event in batch.unwritten().iter().rev() {
            state.unsaid.push_front(event);
        }
        match batch.written {
            0 => result.map(|()| 0),
            written => Ok(written),
        }
    }

    fn say_all(&self, state: &mut State, batch: &mut Batch) -> Result<(), Errno> {
        while batch.has_room(1) {
            batch.make_room(1)?;
            let event = state.unsaid.pop_front();
            let Some(event) = event.or_else(|| state.events.pop_front()) else {
                break;
            };
            batch.add(event);
        }
        while batch.has_room(MOST_EVENTS) {
            batch.make_room(MOST_EVENTS)?;
            let Some(index) = state.ready.pop_front() else {
                break;
            };
            self.look_at(state, index, batch);
        }
        batch.flush()
    }

    /// Takes in who called since the last time.
    fn hear(&self, state: &mut State) {
        if !self.gate.has_some(0) {
            return;
        }
        if self.gate.was_reminded() {
            state.look_at_starved();
            let now = crate::time::now();
            state.pause.take_if(|key| key.deadline() <= now);
            if state.trim.take_if(|key| key.deadline() <= now).is_some() {
                self.trim();
            }
        }
        let mut called = self.gate.take();
        while let Some(bell) = called.take_first() {
            bell.was_heard();
            state.look_soon(bell.index);
        }
    }

    fn trim(&self) {
        let object: Arc<dyn crate::mm::user::MemoryObject> = self.pool.clone();
        self.pool.trim(|ranges| {
            process::for_each_mm(|mm| {
                mm.with(|space| {
                    for pages in ranges {
                        space.punched(&object, pages.clone());
                    }
                });
            });
        });
    }

    /// Says what there is to say of what is at `index`, in up to
    /// [`MOST_EVENTS`] events.
    fn look_at(&self, state: &mut State, index: u32, batch: &mut Batch) {
        let handle = state.handle(index);
        let of = |kind| Event {
            kind,
            handle,
            ..Event::default()
        };
        let Some(served) = state.at(index) else {
            return;
        };
        served.is_ready = false;
        let connection = match &mut served.what {
            What::Connection(connection) => connection,
            What::Listener { socket, .. } => {
                let socket = socket.clone();
                return self.accept(state, index, &socket, batch);
            }
            What::Datagrams(_) => return self.look_at_datagrams(state, handle, batch),
            What::Watched { file, .. } => {
                let value = file.upgrade().map_or(0, |file| file.poll().0);
                if value != 0 {
                    batch.add(Event { value, ..of(READY) });
                }
                return;
            }
        };
        if connection.is_behind && connection.socket.is_caught_up() {
            connection.is_behind = false;
            batch.add(of(ROOM));
        }
        if connection.has_failed {
            return;
        }
        let failure = |error| Event {
            value: error as u32,
            ..of(ERROR)
        };
        if connection.has_ended {
            if let Some(error) = connection.failure() {
                batch.add(failure(error));
            }
            return;
        }
        if connection.held >= CREDIT {
            return;
        }
        let mut pieces: [Bytes; PIECES] = Default::default();
        let most = CREDIT - connection.held;
        let (count, has_more) = match connection.socket.take_pieces(most, &mut pieces) {
            Ok((Take::Data(count), has_more)) => (count, has_more),
            Ok((Take::Empty, _)) if connection.unsaid.is_none() => return,
            Ok((Take::Empty | Take::End, _)) => {
                // Without the error that a `SEND` took, a reset looks like an
                // end.
                if connection.unsaid.is_none() || connection.socket.has_end() {
                    connection.has_ended = true;
                    batch.add(of(END));
                }
                if let Some(error) = connection.failure() {
                    batch.add(failure(error));
                }
                return;
            }
            Err(error) => {
                connection.has_failed = true;
                batch.add(failure(connection.unsaid.take().unwrap_or(error)));
                return;
            }
        };
        let pieces = &mut pieces[..count];
        let told = self.lend_all(state, pieces, batch, of(DATA));
        let connection = state.connection(handle).expect("looked up above");
        connection.held += told.len;
        let is_whole = told.pieces == count;
        if !is_whole {
            let left = pieces[told.pieces..].iter_mut().map(core::mem::take);
            connection.socket.put_back(left);
        }
        if told.is_starved {
            state.look_later(index);
        } else if has_more || !is_whole {
            state.look_soon(index);
        }
    }

    /// Lends the program what it can of `pieces`, as up to [`PIECES`]
    /// `event`s. Those that are not in the queue's memory are copied there,
    /// several at once, or one in several blocks.
    fn lend_all(
        &self,
        state: &mut State,
        pieces: &mut [Bytes],
        batch: &mut Batch,
        event: Event,
    ) -> Told {
        let home = Arc::as_ptr(&self.pool).cast::<()>();
        let mut told = Told::default();
        for _ in 0..PIECES {
            let rest = &mut pieces[told.pieces..];
            if rest.is_empty() {
                break;
            }
            let (bytes, count) = match rest[0].place_in(home) {
                Some(_) => (core::mem::take(&mut rest[0]), 1),
                None => {
                    let elsewhere = rest
                        .iter()
                        .take_while(|piece| piece.place_in(home).is_none());
                    let mut total = 0;
                    let mut count = 0;
                    for piece in elsewhere {
                        total += piece.len();
                        count += 1;
                        if total >= BLOCK {
                            break;
                        }
                    }
                    let Some(mut room) = self.pool.buffer_in(&mut state.tail, total) else {
                        told.is_starved = true;
                        break;
                    };
                    for piece in &mut rest[..count] {
                        let part = piece.len().min(room.room());
                        room.extend(&piece[..part]);
                        piece.advance(part);
                    }
                    // One longer than the block goes on in the next.
                    let is_whole = rest[count - 1].is_empty();
                    (room.freeze(), count - usize::from(!is_whole))
                }
            };
            told.pieces += count;
            told.len += bytes.len();
            let (block, start) = bytes.place_in(home).expect("it is there");
            batch.add(Event {
                at: u64::from(block) * BLOCK as u64 + u64::from(start),
                len: bytes.len() as u32,
                ..event
            });
            state.lend(block, bytes);
        }
        told
    }

    /// Lends the program `bytes`, which are in the queue's memory, and returns
    /// where they are there.
    fn lend(&self, state: &mut State, bytes: Bytes) -> u64 {
        let home = Arc::as_ptr(&self.pool).cast::<()>();
        let (block, start) = bytes.place_in(home).expect("it is from there");
        state.lend(block, bytes);
        u64::from(block) * BLOCK as u64 + u64::from(start)
    }

    /// Lends the program the datagrams that came for `handle`, as many as there
    /// is room for. If others wait for their turn, it is a block of them.
    fn look_at_datagrams(&self, state: &mut State, handle: u32, batch: &mut Batch) {
        let index = handle & INDEX;
        let most = match state.ready.is_empty() {
            true => CREDIT,
            false => BLOCK,
        };
        let of = |kind, value| Event {
            kind,
            handle,
            value,
            ..Event::default()
        };
        let datagrams = state.datagrams(handle).expect("looked up by the caller");
        let socket = datagrams.socket.clone();
        if datagrams.is_behind && socket.is_caught_up() {
            datagrams.is_behind = false;
            batch.add(of(ROOM, 0));
        }
        let (mut held, mut lost) = (datagrams.held, datagrams.lost);
        let mut drops = datagrams.drops;
        if held >= CREDIT {
            return;
        }
        let mut taken = core::mem::take(&mut datagrams.taken);
        let mut has_more = socket.take_all(&mut taken);
        let mut is_starved = false;
        let mut told = 0;
        let mut own = None;
        while held < CREDIT && told < most && batch.takes(LAST_EVENTS) {
            let (next, too_long) = taken.next_run();
            lost += too_long;
            let Some(next) = next else {
                break;
            };
            let whole = size_of::<Label>() + next.run.len;
            let Some(mut room) = self.pool.buffer_in(&mut state.tail, whole) else {
                is_starved = true;
                break;
            };
            lost += next.drops.wrapping_sub(drops.unwrap_or(next.drops));
            drops = Some(next.drops);
            if lost != 0 {
                batch.add(of(LOST, core::mem::take(&mut lost)));
            }
            // Those to one address mostly follow each other.
            let local = match own {
                Some((to, local)) if to == next.to => local,
                _ => socket.own_end(next.to),
            };
            own = Some((next.to, local));
            let label = Label {
                names: Names::new(next.from, local),
                each: match next.run.count {
                    1 => 0,
                    _ => next.run.each as u32,
                },
                ecn: next.ecn,
                ..Label::default()
            };
            room.extend(label.as_bytes());
            socket.hand_out(&mut taken, &next, &mut room);
            held += whole;
            told += whole;
            batch.add(Event {
                at: self.lend(state, room.freeze()),
                len: next.run.len as u32,
                ..of(RUN, next.run.count as u32)
            });
        }
        if let Some(error) = taken.trouble() {
            let longest = match error {
                Errno::EMSGSIZE => socket
                    .longest_packet(None)
                    .map_or(0, |[path, _]| path as u64),
                _ => 0,
            };
            batch.add(Event {
                at: longest,
                ..of(TROUBLE, error as u32)
            });
        }
        if !taken.is_empty() {
            socket.put_back(&mut taken);
            has_more = true;
        }
        let datagrams = state.datagrams(handle).expect("as above");
        datagrams.taken = taken;
        (datagrams.held, datagrams.lost) = (held, lost);
        datagrams.drops = drops;
        if is_starved {
            state.look_later(index);
        } else if has_more && held < CREDIT {
            state.look_soon(index);
        }
    }

    fn accept(&self, state: &mut State, index: u32, listener: &Arc<TcpSocket>, batch: &mut Batch) {
        let handle = state.handle(index);
        for _ in 0..ACCEPTS {
            if state.is_full() {
                if !state.crowded.contains(&index) {
                    state.crowded.push(index);
                }
                return;
            }
            let room = self.pool.buffer_in(&mut state.tail, size_of::<Names>());
            let Some(mut room) = room else {
                return state.look_later(index);
            };
            let socket = match listener.accept(true) {
                Ok(socket) => socket,
                Err(Errno::EAGAIN) => return,
                Err(error) => {
                    return batch.add(Event {
                        kind: ERROR,
                        handle,
                        value: error as u32,
                        ..Event::default()
                    })
                }
            };
            let Ok(peer) = socket.peer_address() else {
                // It was reset while it waited.
                socket.release();
                continue;
            };
            room.extend(Names::new(peer, socket.local_address()).as_bytes());
            let new = What::Connection(Connection::new(socket.clone(), None));
            let Ok(value) = self.serve(state, new) else {
                socket.release();
                continue;
            };
            batch.add(Event {
                kind: ACCEPTED,
                handle,
                at: self.lend(state, room.freeze()),
                len: size_of::<Names>() as u32,
                value,
            });
        }
        // There may be more.
        state.look_soon(index);
    }
}

/// Why an op was not carried out.
struct Refused {
    error: Errno,
    /// The longest packet that the path of a datagram takes, if it was too long,
    /// or 0.
    longest: u32,
    /// How many there were, if they were datagrams.
    datagrams: u32,
}

impl From<Errno> for Refused {
    fn from(error: Errno) -> Refused {
        Refused {
            error,
            longest: 0,
            datagrams: 0,
        }
    }
}

/// Says that op number `index` was not carried out.
fn refusal(handle: u32, index: u64, error: Errno) -> Event {
    Event {
        kind: REFUSED,
        handle,
        at: index,
        len: 0,
        value: error as u32,
    }
}

/// What [`Queue::lend_all`] got to.
#[derive(Default)]
struct Told {
    pieces: usize,
    len: usize,
    /// There was no memory for the rest.
    is_starved: bool,
}

/// Copies what `op` sends of the program's and then `last` to `pieces`, in
/// memory that whoever reads it from `socket` wants it in.
fn copy_in(
    socket: &TcpSocket,
    op: &Op,
    mut last: Option<Bytes>,
    pieces: &mut Vec<Bytes>,
) -> Result<(), Errno> {
    if op.data_len > MOST_DATA {
        return Err(Errno::EMSGSIZE);
    }
    let (mut from, mut left) = (op.data, op.data_len as usize);
    while left > 0 || last.is_some() {
        let behind = last.as_ref().map_or(0, |last| last.len());
        let mut room = socket.room(left + behind).ok_or(Errno::ENOMEM)?;
        let count = left.min(room.room());
        if uaccess::append_from_user(&mut room, from, count) < count {
            return Err(Errno::EFAULT);
        }
        left -= count;
        from += count as u64;
        if left == 0 && room.room() >= behind {
            if let Some(last) = last.take() {
                room.extend(&last);
            }
        }
        pieces.push(room.freeze());
    }
    Ok(())
}

/// Events on their way to a program.
struct Batch {
    events: [Event; EVENTS],
    count: usize,
    to: u64,
    written: usize,
    most: usize,
}

impl Batch {
    fn new(to: u64, most: usize) -> Batch {
        Batch {
            events: [Event::default(); EVENTS],
            count: 0,
            to,
            written: 0,
            most,
        }
    }

    fn has_room(&self, count: usize) -> bool {
        self.written + self.count + count <= self.most
    }

    /// Whether `count` events can be added before any is written.
    fn takes(&self, count: usize) -> bool {
        self.has_room(count) && self.count + count <= EVENTS
    }

    /// Writes what there is, unless `count` events can be added before that.
    fn make_room(&mut self, count: usize) -> Result<(), Errno> {
        match self.count + count > EVENTS {
            true => self.flush(),
            false => Ok(()),
        }
    }

    fn add(&mut self, event: Event) {
        debug_assert!(self.has_room(1));
        self.events[self.count] = event;
        self.count += 1;
    }

    /// Those that are not where the program sees them.
    fn unwritten(&self) -> &[Event] {
        &self.events[..self.count]
    }

    fn flush(&mut self) -> Result<(), Errno> {
        let at = self.to + (self.written * size_of::<Event>()) as u64;
        uaccess::write_all(at, &self.events[..self.count])?;
        self.written += self.count;
        self.count = 0;
        Ok(())
    }
}

impl FileOps for Queue {
    fn read(&self, _file: &OpenFile, _buf: &mut [u8]) -> vfs::Result<usize> {
        Err(Errno::EINVAL)
    }

    fn write(&self, _file: &OpenFile, _buf: &[u8]) -> vfs::Result<usize> {
        Err(Errno::EINVAL)
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        match self.gate.has_some(0) {
            true => READABLE,
            false => PollEvents(0),
        }
    }

    fn poll_head(&self) -> Option<Arc<dyn PollHead>> {
        Some(self.gate.head.clone())
    }

    fn release(&self, _file: &OpenFile) {
        let mut state = core::mem::take(&mut *self.state.lock());
        for served in state.slots.drain(..).filter_map(|slot| slot.served) {
            served.end();
        }
        // Nobody calls any more. Those that did have the gate, and it has them.
        drop(self.gate.take());
        for lent in &mut state.lent {
            while lent.count > 0 {
                let Some(share) = &lent.share else { break };
                lent.count -= 1;
                if lent.count > 0 {
                    // SAFETY: as in `State::share`.
                    drop(unsafe { share.another() });
                }
            }
        }
        for key in [state.pause, state.trim].into_iter().flatten() {
            timer::cancel(key);
        }
        self.pool.close();
    }

    fn name(&self) -> Vec<u8> {
        b"anon_inode:[queue]".to_vec()
    }
}
