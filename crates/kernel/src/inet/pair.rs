//! What two connected sockets of this machine send each other without
//! segments.
//!
//! A connection over `lo` begins and ends as any other does. In between, what
//! one end sends goes into the inbox of the other, which takes it in when
//! somebody next looks at that socket. So the sender builds no packet, keeps
//! nothing for a second try and waits for no acknowledgment, and it leaves
//! the state of the other socket to the CPUs that use it: the inbox is the
//! one line they share.
//!
//! Both connections count these bytes as sent and acknowledged. Segments can
//! therefore go before and after them, which they do when something has to see
//! them, such as a rule of the filter or a packet socket.

use alloc::{
    collections::VecDeque,
    sync::{Arc, Weak},
};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

use net::{
    tcp::{recv::kept, Connection, Seq},
    Bytes,
};
use order::store_first;
use spin::Once;

use super::{memory::Share, tcp::TcpSocket};
use crate::{mm::PAGE_SIZE, poll::Head, sync::IrqSpinLock};

/// How many pieces an inbox holds before the sender takes them in for the
/// receiver, which puts short ones together.
const CROWD: usize = 64;

/// What `call_below` holds while the sender goes by the window that segments
/// tell it.
const SEGMENTS: usize = usize::MAX;

/// Keeps what different CPUs write in different cache lines.
#[repr(align(128))]
struct Apart<T>(T);

/// Two connected sockets.
pub struct Pair {
    /// What goes to the end that connected, and to the one that accepted.
    ways: [Way; 2],
    /// The first sequence numbers of the same.
    begins: [Seq; 2],
}

/// The way to one end.
struct Way {
    inbox: Apart<Inbox>,
    reader: Apart<Reader>,
}

/// The pieces that the receiver has not taken in.
struct Inbox {
    /// How many there are. The sender changes it with the lock held.
    count: AtomicU32,
    pieces: IrqSpinLock<Pieces>,
}

struct Pieces {
    /// The oldest, apart from the others so that one alone is in this line.
    first: Bytes,
    others: VecDeque<Bytes>,
    /// The memory that they keep, and what of it counts for all sockets. A
    /// receiver that never looks at its socket has it here and not in its
    /// queues.
    kept: usize,
    share: Share,
    /// The receiver takes no more.
    is_closed: bool,
}

/// What the sender has to know of the receiver.
struct Reader {
    /// How far its program has read.
    next: AtomicU32,
    /// The sender wants to hear when fewer bytes than this are not read yet;
    /// zero if it does not, and [`SEGMENTS`] once it goes by segments.
    call_below: AtomicUsize,
    /// Its receive buffer.
    room: AtomicUsize,
    /// It takes no bytes without segments: it has not joined, or it has a
    /// filter to look at them with.
    wants_segments: AtomicBool,
    /// Set once it has joined.
    place: Once<Place>,
}

/// Where the receiver is.
struct Place {
    group: Arc<crate::cgroup::PacketFilters>,
    socket: Weak<TcpSocket>,
    head: Arc<Head>,
}

/// One end's share of a pair.
pub struct End {
    pair: Arc<Pair>,
    side: usize,
}

/// What a sender has to do for a piece it gave once it holds no lock.
pub struct Given {
    end: Arc<End>,
    is_first: bool,
    is_crowd: bool,
}

/// What a sender wants of the end whose program reads.
#[derive(Clone, Copy, PartialEq)]
pub enum Wish {
    Nothing,
    /// To hear that there is room.
    Call,
    /// A segment that tells the window.
    Window,
}

/// What one end is.
pub struct Socket<'a> {
    pub group: &'a Arc<crate::cgroup::PacketFilters>,
    pub socket: Weak<TcpSocket>,
    pub head: &'a Arc<Head>,
    /// Its receive buffer.
    pub room: usize,
    pub wants_segments: bool,
}

impl Pieces {
    /// Counts what they keep but for the first page, so that a short message
    /// goes through without a change of the count.
    #[inline]
    fn settle(&mut self) {
        self.share.settle(self.kept.saturating_sub(PAGE_SIZE));
    }
}

impl Way {
    fn new(begin: Seq) -> Way {
        Way {
            inbox: Apart(Inbox {
                count: AtomicU32::new(0),
                pieces: IrqSpinLock::new(Pieces {
                    first: Bytes::default(),
                    others: VecDeque::new(),
                    kept: 0,
                    share: Share::default(),
                    is_closed: false,
                }),
            }),
            reader: Apart(Reader {
                next: AtomicU32::new((begin + 1).0),
                call_below: AtomicUsize::new(0),
                room: AtomicUsize::new(0),
                wants_segments: AtomicBool::new(true),
                place: Once::new(),
            }),
        }
    }

    /// `socket` is what this leads to.
    fn join(&self, socket: Socket) {
        self.reader.0.place.call_once(|| Place {
            group: socket.group.clone(),
            socket: socket.socket,
            head: socket.head.clone(),
        });
        self.changed(socket.room, socket.wants_segments);
    }

    fn changed(&self, room: usize, wants_segments: bool) {
        let reader = &self.reader.0;
        reader.room.store(room, Ordering::Relaxed);
        let wants = &reader.wants_segments;
        wants.store(wants_segments, Ordering::Release);
    }
}

impl Pair {
    /// The pair of the connection that `accepting` makes of a SYN, and its end.
    /// `begins` are its first sequence number and that of the other end.
    pub fn new(accepting: Socket, begins: (Seq, Seq)) -> (Arc<Pair>, Arc<End>) {
        let (own, other) = begins;
        let pair = Arc::new(Pair {
            ways: [Way::new(own), Way::new(other)],
            begins: [other, own],
        });
        pair.ways[1].join(accepting);
        let end = Arc::new(End {
            pair: pair.clone(),
            side: 1,
        });
        (pair, end)
    }

    /// The other end, for the socket that connected. `None` if this is not the
    /// pair of its connection, which its first sequence numbers tell.
    pub fn join(self: Arc<Self>, connecting: Socket, begins: (Seq, Seq)) -> Option<Arc<End>> {
        let (own, other) = begins;
        if self.begins != [own, other] {
            return None;
        }
        self.ways[0].join(connecting);
        Some(Arc::new(End {
            pair: self,
            side: 0,
        }))
    }
}

impl End {
    /// The way to this end.
    fn inward(&self) -> &Way {
        &self.pair.ways[self.side]
    }

    /// The way to the other end.
    fn outward(&self) -> &Way {
        &self.pair.ways[1 - self.side]
    }

    /// Whether the other end is there and takes bytes without segments.
    #[inline]
    pub fn is_open(&self) -> bool {
        let reader = &self.outward().reader.0;
        !reader.wants_segments.load(Ordering::Acquire) && reader.place.get().is_some()
    }

    pub fn peer_group(&self) -> Option<&crate::cgroup::PacketFilters> {
        Some(&self.outward().reader.0.place.get()?.group)
    }

    /// The bytes before `written` that the program at the other end has not
    /// read.
    #[inline]
    pub fn unread(&self, written: Seq) -> usize {
        let next = self.outward().reader.0.next.load(Ordering::SeqCst);
        written.since(Seq(next))
    }

    /// The receive buffer of the other end.
    #[inline]
    pub fn room(&self) -> usize {
        self.outward().reader.0.room.load(Ordering::Relaxed)
    }

    /// Has the other end say so, once, when its program has fewer than `unread`
    /// bytes left to read. It may say so early, as it leaves out those in its
    /// inbox, and does not tell what it read before this: look again now and
    /// then.
    pub fn call_below(&self, unread: usize) {
        let call = &self.outward().reader.0.call_below;
        store_first(call, unread.max(1));
    }

    /// Has the other end tell its window in a segment when its program reads,
    /// as this one goes by segments. [`End::unread`] after this has what it
    /// read before.
    pub fn goes_by_segments(&self) {
        let call = &self.outward().reader.0.call_below;
        store_first(call, SEGMENTS);
    }

    /// Gives the other end its next bytes, which come back if it takes no more.
    /// The caller holds the lock of its socket, which keeps them in order.
    pub fn give(self: &Arc<Self>, bytes: Bytes) -> Result<Option<Given>, Bytes> {
        let inbox = &self.outward().inbox.0;
        let count = {
            let mut pieces = inbox.pieces.lock();
            if pieces.is_closed {
                return Err(bytes);
            }
            let count = inbox.count.load(Ordering::Relaxed);
            let last = match count {
                0 => None,
                1 => Some(&pieces.first),
                _ => pieces.others.back(),
            };
            let more = kept(last, &bytes, None);
            pieces.kept += more;
            pieces.settle();
            match count {
                0 => pieces.first = bytes,
                _ => pieces.others.push_back(bytes),
            }
            inbox.count.store(count + 1, Ordering::Release);
            count as usize
        };
        let (is_first, is_crowd) = (count == 0, count >= CROWD);
        Ok((is_first || is_crowd).then(|| Given {
            end: self.clone(),
            is_first,
            is_crowd,
        }))
    }

    /// Whether bytes wait to be taken in.
    #[inline]
    pub fn has_mail(&self) -> bool {
        self.inward().inbox.0.count.load(Ordering::Acquire) != 0
    }

    /// Takes in what the other end gave.
    pub fn take(&self, mut each: impl FnMut(Bytes)) {
        let inbox = &self.inward().inbox.0;
        let mut pieces = inbox.pieces.lock();
        if inbox.count.load(Ordering::Relaxed) == 0 {
            return;
        }
        each(core::mem::take(&mut pieces.first));
        pieces.others.drain(..).for_each(each);
        pieces.kept = 0;
        pieces.settle();
        inbox.count.store(0, Ordering::Relaxed);
    }

    /// Takes no more from the other end.
    pub fn close(&self) {
        self.inward().inbox.0.pieces.lock().is_closed = true;
    }

    /// The program here has read up to `next` and has `unread` bytes left.
    /// What the other end wants now.
    #[inline]
    pub fn read_to(&self, next: Seq, unread: usize) -> Wish {
        let reader = &self.inward().reader.0;
        store_first(&reader.next, next.0);
        let call = reader.call_below.load(Ordering::SeqCst);
        if call == 0 || unread >= call {
            return Wish::Nothing;
        }
        match reader.call_below.swap(0, Ordering::Relaxed) {
            0 => Wish::Nothing,
            SEGMENTS => Wish::Window,
            _ => Wish::Call,
        }
    }

    /// The pair is a new one for `connection`, which is that of this end and has
    /// been going on for a while.
    pub fn go_on_from(&self, connection: &Connection) {
        self.back_to(connection.read_to());
        if !connection.is_up_to_date() {
            self.goes_by_segments();
        }
    }

    /// The program here has read no further than `next` after all.
    pub fn back_to(&self, next: Seq) {
        let reader = &self.inward().reader.0;
        reader.next.store(next.0, Ordering::SeqCst);
    }

    pub fn other(&self) -> Option<Arc<TcpSocket>> {
        let place = self.outward().reader.0.place.get();
        place.and_then(|place| place.socket.upgrade())
    }

    /// The head of the other end.
    pub fn other_head(&self) -> Option<&Arc<Head>> {
        let place = self.outward().reader.0.place.get();
        place.map(|place| &place.head)
    }

    /// The receive buffer of this end changed, or whether it wants segments.
    pub fn changed(&self, room: usize, wants_segments: bool) {
        self.inward().changed(room, wants_segments);
    }
}

impl Given {
    /// What there is to do for a piece given before and then this one.
    pub fn after(mut self, before: Option<Given>) -> Given {
        if let Some(before) = before {
            self.is_first |= before.is_first;
            self.is_crowd |= before.is_crowd;
        }
        self
    }

    /// Tells whoever waits for the bytes.
    pub fn tell(self) {
        let Some(place) = self.end.outward().reader.0.place.get() else {
            return;
        };
        if self.is_first {
            place.head.notify(super::tcp::READABLE);
        }
        if self.is_crowd {
            if let Some(socket) = place.socket.upgrade() {
                socket.settle();
            }
        }
    }
}
