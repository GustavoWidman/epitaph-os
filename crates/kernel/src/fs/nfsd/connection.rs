//! A connection of a client, and the row of those on which something happened.

use alloc::{
    boxed::Box,
    collections::VecDeque,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use abi::Errno;
use buffer::Bytes;
use handover::{
    waiting::{Reader, Writer},
    Why,
};
use nfs::record::{Record, Records};
use nfsd::{
    address::Address,
    connections::ConnectionId,
    limits::{Limits, OVERHEAD, WINDOW},
};
use spin::Once;
use vfs::{FileOps, PollEvents, PollHead, WatchPlace, Watcher};

use super::traffic::{Load, Traffic, Wide};
use crate::{
    inet::{
        tcp::{Data, SendFlags, TcpSocket},
        BufferSize, Held,
    },
    kexec::memory::buffer_of,
    sched::WaitQueue,
    sync::{IrqSpinLock, Mutex},
};

const EVENTS: PollEvents =
    PollEvents(PollEvents::IN.0 | PollEvents::OUT.0 | PollEvents::ERR.0 | PollEvents::HUP.0);
/// Bytes that are taken from the socket at a time, and room for the pieces in
/// which they come.
const TAKEN: usize = 64 << 10;
const PIECES: usize = 32;
/// As much of a long request comes before a worker looks at it. At the slowest
/// that a request may come it is there long before the connection counts as
/// silent.
const WORTH_A_LOOK: usize = 128 << 10;

/// Connections that something happened to, in that order. Each is there once
/// at most.
#[derive(Default)]
pub struct Row {
    ends: IrqSpinLock<Ends>,
    /// Those who take care of them.
    pub workers: WaitQueue,
}

#[derive(Default)]
struct Ends {
    first: Option<Arc<Connection>>,
    last: Option<Arc<Connection>>,
}

impl Row {
    pub fn new() -> Row {
        Row {
            ends: IrqSpinLock::new(Ends::default()),
            workers: WaitQueue::new(),
        }
    }

    /// Adds a connection at the end. This takes no memory, as it may be called
    /// by an interrupt.
    fn push(&self, connection: Arc<Connection>) {
        if connection.is_in_row.swap(true, Ordering::AcqRel) {
            return;
        }
        {
            let mut ends = self.ends.lock();
            match ends.last.replace(connection.clone()) {
                Some(last) => *last.next.lock() = Some(connection),
                None => ends.first = Some(connection),
            }
        }
        self.workers.wake_one();
    }

    /// Takes out the first. What happens to it from here on brings it back.
    pub fn pop(&self) -> Option<Arc<Connection>> {
        let (first, last) = {
            let mut ends = self.ends.lock();
            let first = ends.first.take()?;
            ends.first = first.next.lock().take();
            let last = match ends.first {
                Some(_) => None,
                None => ends.last.take(),
            };
            (first, last)
        };
        drop(last);
        // Whoever finds that it is still in the row has already done what the
        // caller sees from here on.
        first.is_in_row.swap(false, Ordering::AcqRel);
        Some(first)
    }
}

/// What has arrived.
struct Incoming {
    records: Records,
    pieces: VecDeque<Bytes>,
    load: Load,
    /// With how many bytes the socket is to say so, once it was told.
    awaited: Option<usize>,
}

/// Answers.
struct Outgoing {
    /// What the socket has no room for.
    left: VecDeque<Bytes>,
    /// With what the socket has and the client has not.
    load: Load,
    /// When the client took something last, or had taken all.
    since: u64,
}

pub struct Connection {
    /// Set before anybody else has it.
    id: Once<ConnectionId>,
    socket: Arc<TcpSocket>,
    head: Arc<dyn PollHead>,
    place: Pin<Box<WatchPlace>>,
    pub address: Address,
    pub port: u16,
    row: Weak<Row>,
    next: IrqSpinLock<Option<Arc<Connection>>>,
    is_in_row: AtomicBool,
    is_closed: AtomicBool,
    /// It waits until there is less traffic.
    waits: AtomicBool,
    /// Its last request belonged to a session.
    has_session: AtomicBool,
    /// One of its requests did. Whoever closes the connection looks at this
    /// afterwards, and whoever sets it looks whether it is closed, so that one
    /// of them sees the other.
    had_session: AtomicBool,
    traffic: Arc<Traffic>,
    /// Its window for whole requests, as long as it belongs to a session.
    wide: Mutex<Option<Wide>>,
    incoming: Mutex<Incoming>,
    outgoing: Mutex<Outgoing>,
}

/// What a look at a connection comes to.
pub enum Arrived {
    /// A request, and what it takes of the traffic.
    Request(Record, Load),
    /// Nothing so far. Whether it is in the middle of a request.
    Nothing { is_amid: bool },
    /// It is over, or has to be.
    End,
}

/// The address of `socket`'s other end, as the server counts them.
pub fn address_of(address: IpAddr) -> Address {
    match address.to_canonical() {
        IpAddr::V4(address) => Address::v4(address.octets()),
        IpAddr::V6(address) => Address(address.octets()),
    }
}

/// How a socket is set up, one that listens and those that it accepts.
pub fn prepare(socket: &TcpSocket, limits: &Limits) {
    let lease = Duration::from_nanos(limits.lease).as_millis();
    socket.set_options(|options| {
        options.nodelay = true;
        options.common.receive_buffer = BufferSize::of(WINDOW as usize);
        options.common.send_buffer = BufferSize::of(2 * limits.message());
        options.user_timeout = u32::try_from(lease).unwrap_or(u32::MAX);
    });
}

impl Connection {
    pub fn new(
        socket: Arc<TcpSocket>,
        peer: SocketAddr,
        row: &Arc<Row>,
        traffic: &Arc<Traffic>,
        now: u64,
    ) -> Result<Arc<Connection>, Errno> {
        let head = FileOps::poll_head(&*socket).ok_or(Errno::EIO)?;
        Ok(Arc::new(Connection {
            id: Once::new(),
            socket,
            head,
            place: Box::pin(WatchPlace::new()),
            address: address_of(peer.ip()),
            port: peer.port(),
            row: Arc::downgrade(row),
            next: IrqSpinLock::new(None),
            is_in_row: AtomicBool::new(false),
            is_closed: AtomicBool::new(false),
            waits: AtomicBool::new(false),
            has_session: AtomicBool::new(false),
            had_session: AtomicBool::new(false),
            traffic: traffic.clone(),
            wide: Mutex::new(None),
            incoming: Mutex::new(Incoming {
                records: Records::new(),
                pieces: VecDeque::new(),
                load: Load::new(traffic),
                awaited: None,
            }),
            outgoing: Mutex::new(Outgoing {
                left: VecDeque::new(),
                load: Load::new(traffic),
                since: now,
            }),
        }))
    }

    /// Once, before it is among those of the server.
    pub fn set_id(&self, id: ConnectionId) {
        self.id.call_once(|| id);
    }

    /// Has it be looked at whenever something happens to it, from the start on.
    pub fn begin(self: &Arc<Self>) {
        self.head.watch(self.place.as_ref(), self.clone(), EVENTS);
        self.ring();
    }

    /// `None` as long as it is not among those of the server.
    pub fn id(&self) -> Option<ConnectionId> {
        self.id.get().copied()
    }

    /// Has a worker look at it.
    pub fn ring(self: &Arc<Self>) {
        if let Some(row) = self.row.upgrade() {
            row.push(self.clone());
        }
    }

    /// Has a worker look at it if it waits for less traffic.
    pub fn go_on(self: &Arc<Self>) {
        if self.waits.swap(false, Ordering::AcqRel) {
            self.ring();
        }
    }

    pub fn has_session(&self) -> bool {
        self.has_session.load(Ordering::Acquire)
    }

    pub fn had_session(&self) -> bool {
        self.had_session.load(Ordering::SeqCst)
    }

    /// With a session it gets a window for whole requests. One without has to
    /// wait for the server after each piece.
    pub fn set_has_session(&self, has: bool) {
        if has {
            self.had_session.store(true, Ordering::SeqCst);
        }
        if self.has_session() == has {
            return;
        }
        let mut wide = self.wide.lock();
        self.has_session.store(has, Ordering::Release);
        if wide.is_some() == has {
            return;
        }
        *wide = has.then(|| self.traffic.widen());
        let window = WINDOW as usize + wide.as_ref().map_or(0, Wide::bytes);
        // What the client was promised before stays good.
        self.socket
            .set_options(|options| options.common.receive_buffer = BufferSize::of(window));
    }

    pub fn is_closed(&self) -> bool {
        self.is_closed.load(Ordering::SeqCst)
    }

    /// Ends it, once. What the client has not taken by then is lost.
    pub fn close(&self) {
        if self.is_closed.swap(true, Ordering::SeqCst) {
            return;
        }
        self.head.unwatch(self.place.as_ref());
        let has_answers = self.socket.queued(Held::Sent).is_ok_and(|bytes| bytes > 0);
        if has_answers {
            // They would stay for as long as the client likes.
            self.socket
                .set_options(|options| options.common.linger = Some(0));
        }
        self.socket.release();
    }

    /// Takes the next request, of `most` bytes, if all of it is there.
    pub fn receive(&self, most: usize) -> Arrived {
        // Whoever is here waits for nothing.
        let incoming = &mut *self.incoming.lock();
        match self.take(incoming, most) {
            _ if self.is_closed() => Arrived::End,
            Ok(Some(record)) => {
                let load = incoming.load.split(record.len());
                // No other record has begun but in these.
                let left = incoming.pieces.iter().map(Bytes::len).sum();
                incoming.load.set(left);
                Arrived::Request(record, load)
            }
            Ok(None) => Arrived::Nothing {
                is_amid: incoming.records.is_amid(),
            },
            Err(_) => Arrived::End,
        }
    }

    fn take(&self, incoming: &mut Incoming, most: usize) -> Result<Option<Record>, Errno> {
        loop {
            while let Some(piece) = incoming.pieces.front_mut() {
                let taken = incoming.records.take(piece, most);
                if piece.is_empty() {
                    incoming.pieces.pop_front();
                }
                if let Some(record) = taken.map_err(|_| Errno::EIO)? {
                    return Ok(Some(record));
                }
            }
            if !self.may_take(incoming)? {
                return Ok(None);
            }
            let pieces = &mut incoming.pieces;
            pieces.try_reserve(PIECES).map_err(|_| Errno::ENOMEM)?;
            let taken = self
                .socket
                .take_arrived(TAKEN, &mut |piece| pieces.push_back(piece));
            match taken {
                Ok(0) => return Err(Errno::ECONNRESET),
                Ok(count) => incoming.load.set(incoming.load.bytes() + count),
                Err(Errno::EAGAIN) => {
                    self.wait_for(incoming);
                    return Ok(None);
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// Has the socket say when enough of the request under way is there.
    fn wait_for(&self, incoming: &mut Incoming) {
        let least = incoming.records.lacks().min(WORTH_A_LOOK);
        if incoming.awaited != Some(least) {
            incoming.awaited = Some(least);
            self.socket.set_low_water(least);
        }
    }

    /// Whether there is room for more of it. A small request always finds some.
    fn may_take(&self, incoming: &Incoming) -> Result<bool, Errno> {
        let (is_blocked, answers) = {
            let outgoing = self.outgoing.lock();
            (!outgoing.left.is_empty(), outgoing.load.bytes())
        };
        // The socket says when there is room again.
        if is_blocked {
            return Ok(false);
        }
        let is_large = incoming.load.bytes() > OVERHEAD;
        let has_to_wait =
            || (answers > 0 && self.traffic.is_heavy()) || (is_large && self.traffic.is_full());
        if !has_to_wait() {
            return Ok(true);
        }
        if !self.has_session() && is_large {
            return Err(Errno::ENOBUFS);
        }
        self.waits.store(true, Ordering::Release);
        self.traffic.wait();
        // It may have become less before that.
        Ok(!has_to_wait())
    }

    /// Sends an answer, or keeps what of it the socket has no room for.
    pub fn send(&self, answer: Vec<Bytes>, now: u64) -> Result<(), Errno> {
        let outgoing = &mut *self.outgoing.lock();
        let left = &mut outgoing.left;
        left.try_reserve(answer.len()).map_err(|_| Errno::ENOMEM)?;
        left.extend(answer);
        self.flush_some(outgoing, now)
    }

    /// Sends what is left. An error means that the connection is over.
    pub fn flush(&self, now: u64) -> Result<(), Errno> {
        self.flush_some(&mut self.outgoing.lock(), now)
    }

    fn flush_some(&self, outgoing: &mut Outgoing, now: u64) -> Result<(), Errno> {
        while !outgoing.left.is_empty() {
            let flags = SendFlags {
                more: outgoing.left.len() > 1,
                ..SendFlags::default()
            };
            let Some(piece) = outgoing.left.front_mut() else {
                break;
            };
            match self.socket.send(Data::Owned(piece.clone()), flags, true) {
                Ok(count) => piece.advance(count),
                Err(Errno::EAGAIN) => break,
                Err(error) => return Err(error),
            }
            if piece.is_empty() {
                outgoing.left.pop_front();
            }
        }
        self.settle(outgoing, now);
        Ok(())
    }

    pub fn socket(&self) -> &Arc<TcpSocket> {
        &self.socket
    }

    /// Adds what came of requests that were not carried out, as it came. There
    /// is no answer that the socket has not.
    pub fn leave_requests(&self, writer: &mut Writer<'_>) -> Result<(), Why> {
        let Incoming {
            records,
            pieces,
            // Is made again.
            load: _,
            awaited: _,
        } = &*self.incoming.lock();
        let mut done = Ok(());
        records.begun(|piece| {
            if done.is_ok() {
                done = writer.add(piece);
            }
        });
        done?;
        pieces.iter().try_for_each(|piece| writer.add(piece))
    }

    /// Has the next `count` bytes of `requests` before all that comes.
    pub fn go_on_with(&self, requests: &mut Reader<'_>, mut count: usize) -> Result<(), Why> {
        let incoming = &mut *self.incoming.lock();
        incoming.load.set(count);
        while count > 0 {
            let len = count.min(TAKEN);
            let room = incoming.pieces.try_reserve(1);
            room.map_err(|_| Why::NoMemory)?;
            incoming.pieces.push_back(buffer_of(requests, len)?);
            count -= len;
        }
        Ok(())
    }

    /// Whether the socket has no room for all of the answers.
    pub fn has_answers_left(&self) -> bool {
        !self.outgoing.lock().left.is_empty()
    }

    /// Counts what the client has yet to take.
    fn settle(&self, outgoing: &mut Outgoing, now: u64) {
        let left: usize = outgoing.left.iter().map(Bytes::len).sum();
        let sent = self.socket.queued(Held::Sent).unwrap_or(0);
        let bytes = left + usize::try_from(sent).unwrap_or(0);
        if bytes == 0 || bytes < outgoing.load.bytes() {
            outgoing.since = now;
        }
        outgoing.load.set(bytes);
    }

    /// How long the client has taken nothing of what there is for it.
    pub fn silence(&self, now: u64) -> u64 {
        let Some(mut outgoing) = self.outgoing.try_lock() else {
            return 0;
        };
        self.settle(&mut outgoing, now);
        now.saturating_sub(outgoing.since)
    }
}

impl Watcher for Connection {
    fn wake(self: Arc<Self>, _events: PollEvents) {
        self.ring();
    }
}
