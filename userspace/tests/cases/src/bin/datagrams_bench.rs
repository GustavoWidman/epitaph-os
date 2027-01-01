// standalone: Carries an Epitaph ELF note.
//! What it costs to pass datagrams on, as a proxy does: all clients talk to one
//! socket, and each has a socket of its own to the origin. The forward has a CPU
//! for itself and works with `epoll` and calls for many messages at once, with a
//! ring, or with a queue of Epitaph's. The clients wait for each answer, wait
//! for many long ones, or are new ones all the time, or there is a single one.
//! Printed are the answers per second and the CPU time of the forward for each.
//! The numbers are not judged: the test passes whenever it runs to the end.

use std::collections::{HashMap, VecDeque};
use std::ffi::c_int;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr;
use std::thread;
use std::time::{Duration, Instant};

use cases::cputime::{clock, CLOCK_THREAD};
use cases::ev::{epoll_add, EpollEvent, EPOLLIN};
use cases::identity::{expect, must};
use cases::net::{raw, set_int, Addr, Iovec, MMsgHdr, MsgHdr, IPPROTO_IP, MSG_DONTWAIT};
use cases::raw::{at, call, text, Sys};
use cases::{bench, cpu, sys, turns};

epitaph::native!();

const IPPROTO_UDP: c_int = 17;
const UDP_SEGMENT: c_int = 103;
const UDP_GRO: c_int = 104;
const IP_PKTINFO: c_int = 8;
const PR_SET_NAME: u64 = 15;

/// How long is measured, and how long before that nothing is.
const WHILE: Duration = Duration::from_secs(1);
const BEFORE: Duration = Duration::from_millis(300);
/// Between two measurements, for who counts from outside.
const REST: Duration = Duration::from_millis(500);
const PORT: u16 = 7070;
/// What a client asks with.
const QUESTION: usize = 64;
/// How long a client that is new has a socket to the origin.
const LIFE: Duration = Duration::from_millis(250);
/// The most that one message holds.
const ROOM: usize = 1 << 16;

struct Load {
    name: &'static str,
    clients: usize,
    /// How many datagrams answer a question, and how long each is.
    answers: usize,
    bytes: usize,
    /// How many new clients there are each second, instead of those.
    fresh: Option<u32>,
}

/// Answers until it has measured how many a second, and at how many nanoseconds
/// of its CPU time each.
type Serve = fn(UdpSocket, Flows) -> (f64, f64);

struct Meter {
    start: Instant,
    answers: u64,
    looked: u64,
    from: Option<(Instant, Duration, u64)>,
}

impl Meter {
    fn new() -> Meter {
        Meter {
            start: Instant::now(),
            answers: 0,
            looked: 0,
            from: None,
        }
    }

    /// Answers per second and nanoseconds for each, once it is over.
    fn count(&mut self, more: usize) -> Option<(f64, f64)> {
        self.answers += more as u64;
        if self.answers - self.looked < 256 {
            return None;
        }
        self.looked = self.answers;
        let now = Instant::now();
        let Some((start, spent, before)) = self.from else {
            if now - self.start > BEFORE {
                self.from = Some((now, clock(CLOCK_THREAD), self.answers));
            }
            return None;
        };
        let elapsed = (now - start).as_secs_f64();
        let answers = (self.answers - before) as f64;
        (elapsed > WHILE.as_secs_f64()).then(|| {
            let spent = (clock(CLOCK_THREAD) - spent).as_secs_f64();
            (answers / elapsed, spent * 1e9 / answers)
        })
    }
}

/// A client, and the socket on which the origin talks to it.
struct Flow {
    socket: UdpSocket,
    peer: SocketAddr,
    /// The address that the client knows.
    own: Ipv4Addr,
    since: Instant,
    /// In a queue.
    handle: u32,
}

struct Flows {
    origin: SocketAddr,
    are_fleeting: bool,
    all: Vec<Option<Flow>>,
    free: Vec<usize>,
    of: HashMap<SocketAddr, usize>,
    order: VecDeque<usize>,
}

impl Flows {
    /// The number of the flow of `peer`, and whether that is new.
    fn find(&mut self, peer: SocketAddr, own: Ipv4Addr) -> (usize, bool) {
        if let Some(&at) = self.of.get(&peer) {
            return (at, false);
        }
        let socket = must(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)), "bind");
        must(socket.connect(self.origin), "connect");
        let at = self.free.pop().unwrap_or_else(|| {
            self.all.push(None);
            self.all.len() - 1
        });
        self.all[at] = Some(Flow {
            socket,
            peer,
            own,
            since: Instant::now(),
            handle: 0,
        });
        self.of.insert(peer, at);
        self.order.push_back(at);
        (at, true)
    }

    fn get(&mut self, at: usize) -> &mut Flow {
        self.all[at].as_mut().expect("a flow")
    }

    /// The next flow whose time is over, which nothing finds any more.
    fn over(&mut self) -> Option<usize> {
        let &at = self.order.front().filter(|_| self.are_fleeting)?;
        let flow = self.all[at].as_ref()?;
        if flow.since.elapsed() < LIFE {
            return None;
        }
        self.of.remove(&flow.peer);
        self.order.pop_front()
    }

    fn close(&mut self, at: usize) {
        self.all[at] = None;
        self.free.push(at);
    }
}

/// Room for what a message says beside its bytes.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Control([u64; 8]);

impl Control {
    /// That of a message from `own`, cut every `each` bytes. Returns how many
    /// bytes it has too.
    fn of(own: Option<Ipv4Addr>, each: usize) -> (Control, u32) {
        let mut control = Control::default();
        let mut at = 0;
        let head = |len: u64, level: c_int, kind: c_int| {
            [len, u64::from(level as u32) | u64::from(kind as u32) << 32]
        };
        if let Some(own) = own {
            control.0[..2].copy_from_slice(&head(28, IPPROTO_IP, IP_PKTINFO));
            // The interface, the address, and one that only arrivals have.
            control.0[2] = u64::from(u32::from_ne_bytes(own.octets())) << 32;
            at = 4;
        }
        if each != 0 {
            control.0[at..at + 2].copy_from_slice(&head(18, IPPROTO_UDP, UDP_SEGMENT));
            control.0[at + 2] = each as u64;
            at += 3;
        }
        (control, at as u32 * 8)
    }

    /// The address that a message went to and how long its datagrams are.
    fn read(words: &[u64]) -> (Ipv4Addr, usize) {
        let (mut own, mut each) = (Ipv4Addr::LOCALHOST, 0);
        let mut rest = words;
        while let [len, what, first, ..] = *rest {
            match (what as c_int, (what >> 32) as c_int) {
                (IPPROTO_IP, IP_PKTINFO) => {
                    own = Ipv4Addr::from(((first >> 32) as u32).to_ne_bytes());
                }
                (IPPROTO_UDP, UDP_GRO) => each = first as u32 as usize,
                _ => {}
            }
            rest = rest.get((len as usize).div_ceil(8)..).unwrap_or(&[]);
        }
        (own, each)
    }
}

/// Messages for one call.
struct Batch {
    bytes: Vec<u8>,
    names: Vec<Addr>,
    vectors: Vec<Iovec>,
    controls: Vec<Control>,
    headers: Vec<MMsgHdr>,
}

impl Batch {
    fn new(count: usize) -> Batch {
        let mut batch = Batch {
            bytes: vec![0; count * ROOM],
            names: vec![Addr::empty(); count],
            vectors: Vec::new(),
            controls: vec![Control::default(); count],
            headers: Vec::new(),
        };
        for bytes in batch.bytes.chunks_mut(ROOM) {
            batch.vectors.push(Iovec {
                base: bytes.as_mut_ptr().cast(),
                len: ROOM,
            });
        }
        for vector in &mut batch.vectors {
            let hdr = MsgHdr::new(vector, None);
            batch.headers.push(MMsgHdr { hdr, len: 0 });
        }
        (0..count).for_each(|at| batch.empty(at));
        batch
    }

    /// Has number `at` take what comes next.
    fn empty(&mut self, at: usize) {
        self.vectors[at].len = ROOM;
        self.names[at].len = 16;
        let hdr = &mut self.headers[at].hdr;
        hdr.name = self.names[at].as_mut_ptr();
        hdr.namelen = 16;
        hdr.control = (&raw mut self.controls[at]).cast();
        hdr.controllen = size_of::<Control>() as u32;
    }

    /// Has number `at` say where its `len` bytes go to and how.
    fn address(&mut self, at: usize, len: usize, to: Addr, own: Option<Ipv4Addr>, each: usize) {
        self.vectors[at].len = len;
        self.names[at] = to;
        let (control, len) = Control::of(own, each);
        self.controls[at] = control;
        self.headers[at].hdr.controllen = len;
    }

    fn receive(&mut self, socket: &UdpSocket, flags: c_int) -> io::Result<usize> {
        let (count, all) = (self.headers.len() as u32, self.headers.as_mut_ptr());
        let fd = socket.as_raw_fd();
        // SAFETY: the headers name room that the batch has.
        let count = unsafe { raw::recvmmsg(fd, all, count, flags, ptr::null_mut()) };
        count.try_into().map_err(|_| io::Error::last_os_error())
    }

    /// Sends the first `count`, whatever becomes of each.
    fn send(&mut self, socket: &UdpSocket, count: usize) {
        let mut at = 0;
        while at < count {
            let all = &mut self.headers[at..count];
            // SAFETY: as in `receive`.
            let sent =
                unsafe { raw::sendmmsg(socket.as_raw_fd(), all.as_mut_ptr(), all.len() as u32, 0) };
            at += usize::try_from(sent).unwrap_or(1).max(1);
        }
        (0..count).for_each(|at| self.empty(at));
    }

    /// Who sent number `at`, to where, its bytes and how long each datagram is.
    fn message(&self, at: usize) -> (SocketAddr, Ipv4Addr, &[u8], usize) {
        let MMsgHdr { hdr, len } = &self.headers[at];
        let words = &self.controls[at].0[..hdr.controllen as usize / 8];
        let (own, each) = Control::read(words);
        let peer = self.names[at].get().expect("a sender");
        let start = at * ROOM;
        (peer, own, &self.bytes[start..start + *len as usize], each)
    }
}

/// How many datagrams are in `len` bytes.
fn count_in(len: usize, each: usize) -> usize {
    match each {
        0 => 1,
        each => len.div_ceil(each),
    }
}

fn set(socket: &UdpSocket, level: c_int, name: c_int, value: usize) {
    must(set_int(socket, level, name, value as c_int), "an option");
}

mod epoll {
    use super::*;

    const FRONT: u64 = u64::MAX;

    pub fn serve(front: UdpSocket, mut flows: Flows) -> (f64, f64) {
        set(&front, IPPROTO_IP, IP_PKTINFO, 1);
        set(&front, IPPROTO_UDP, UDP_GRO, 1);
        let epoll = must(call(Sys::epoll_create1, [0]), "epoll_create1");
        // SAFETY: the descriptor is new.
        let epoll = unsafe { OwnedFd::from_raw_fd(epoll as RawFd) };
        let watch = |socket: &UdpSocket, data| {
            epoll_add(epoll.as_raw_fd(), socket.as_raw_fd(), EPOLLIN, data);
        };
        watch(&front, FRONT);
        let (mut asked, mut answers) = (Batch::new(32), Batch::new(64));
        let mut events = [EpollEvent::default(); 256];
        let mut meter = Meter::new();
        loop {
            let (all, count) = (events.as_mut_ptr() as u64, events.len() as u64);
            let args = [epoll.as_raw_fd() as u64, all, count, u64::MAX, 0, 0];
            let count = must(call(Sys::epoll_pwait, args), "epoll_pwait") as usize;
            let (mut waiting, mut passed) = (0, 0);
            for event in &events[..count] {
                if event.data == FRONT {
                    let count = asked.receive(&front, MSG_DONTWAIT).unwrap_or(0);
                    for at in 0..count {
                        let (peer, own, bytes, each) = asked.message(at);
                        let (flow, is_new) = flows.find(peer, own);
                        let socket = &flows.get(flow).socket;
                        if is_new {
                            set(socket, IPPROTO_UDP, UDP_GRO, 1);
                            watch(socket, flow as u64);
                        }
                        pass(socket, bytes, each);
                        asked.empty(at);
                    }
                    continue;
                }
                let flow = flows.get(event.data as usize);
                let fd = flow.socket.as_raw_fd();
                let into = &mut answers.headers[waiting].hdr;
                // SAFETY: the header names room that the batch has.
                let len = unsafe { raw::recvmsg(fd, into, MSG_DONTWAIT) };
                let Ok(len) = usize::try_from(len) else {
                    continue;
                };
                let words = &answers.controls[waiting].0[..into.controllen as usize / 8];
                let (_, each) = Control::read(words);
                let to = Addr::new(flow.peer);
                answers.address(waiting, len, to, Some(flow.own), each);
                passed += count_in(len, each);
                waiting += 1;
                if waiting == answers.headers.len() {
                    answers.send(&front, waiting);
                    waiting = 0;
                }
            }
            answers.send(&front, waiting);
            while let Some(flow) = flows.over() {
                flows.close(flow);
            }
            if let Some(measured) = meter.count(passed) {
                return measured;
            }
        }
    }

    /// Sends `bytes` to the peer of `socket`.
    fn pass(socket: &UdpSocket, bytes: &[u8], each: usize) {
        if each == 0 || each >= bytes.len() {
            let _ = socket.send(bytes);
            return;
        }
        let mut vector = Iovec {
            base: bytes.as_ptr().cast_mut().cast(),
            len: bytes.len(),
        };
        let mut header = MsgHdr::new(&mut vector, None);
        let (mut control, len) = Control::of(None, each);
        header.control = (&raw mut control).cast();
        header.controllen = len;
        // SAFETY: the header names what lives here.
        unsafe { raw::sendmsg(socket.as_raw_fd(), &header, 0) };
    }
}

mod ring {
    use std::sync::atomic::{AtomicU16, Ordering};

    use cases::memory::{Region, MAP_PRIVATE, PAGE};
    use cases::uring::{enter, register, setup, BufferRing, Op, Ring, Sqe};

    use super::*;

    const GROUP: u16 = 1;
    const COUNT: u16 = 256;
    const MULTISHOT_RECV: u16 = 1 << 1;
    const ECANCELED: i32 = 125;

    /// What a result is of, in the upper byte of its number.
    const ASKED: u64 = 1;
    const ANSWERED: u64 = 2;
    const SENT: u64 = 3;
    const CANCELED: u64 = 4;

    fn name(kind: u64, buffer: u16, flow: usize) -> u64 {
        kind << 56 | u64::from(buffer) << 32 | flow as u64
    }

    /// A ring of provided buffers, their memory behind it, and for each the
    /// message that it is sent on as.
    struct Buffers {
        memory: Region,
        tail: u16,
        messages: Vec<(MsgHdr, Iovec, Addr, Control)>,
    }

    impl Buffers {
        fn new(ring: &Ring) -> Buffers {
            let pages = (usize::from(COUNT) * 16).div_ceil(PAGE);
            let memory = Region::anonymous(pages + usize::from(COUNT) * ROOM / PAGE, MAP_PRIVATE);
            let about = BufferRing {
                ring_addr: memory.at as u64,
                ring_entries: COUNT.into(),
                bgid: GROUP,
                ..BufferRing::default()
            };
            let registered = ring.register(register::PBUF_RING, &raw const about as u64, 1);
            must(registered, "register a buffer ring");
            let nothing = Iovec {
                base: ptr::null_mut(),
                len: 0,
            };
            let message = (
                MsgHdr::new(ptr::null_mut(), None),
                nothing,
                Addr::empty(),
                Control::default(),
            );
            let mut buffers = Buffers {
                memory,
                tail: 0,
                messages: vec![message; COUNT.into()],
            };
            (0..COUNT).for_each(|id| buffers.give(id));
            buffers.show();
            buffers
        }

        fn at(&self, id: u16) -> u64 {
            let ring = (usize::from(COUNT) * 16).next_multiple_of(PAGE);
            self.memory.at as u64 + (ring + usize::from(id) * ROOM) as u64
        }

        fn give(&mut self, id: u16) {
            let entry = self.memory.at as u64 + u64::from(self.tail % COUNT) * 16;
            // SAFETY: the entry is in the ring, and not the kernel's yet. Its
            // last field is the tail, in the first entry.
            unsafe {
                (entry as *mut u64).write_volatile(self.at(id));
                ((entry + 8) as *mut u32).write_volatile(ROOM as u32);
                ((entry + 12) as *mut u16).write_volatile(id);
            }
            self.tail = self.tail.wrapping_add(1);
        }

        fn show(&self) {
            // SAFETY: the tail is an aligned half word of the ring.
            let tail = unsafe { &*((self.memory.at as u64 + 14) as *const AtomicU16) };
            tail.store(self.tail, Ordering::Release);
        }

        /// What came into buffer `id` with a header that was `asked` for: the
        /// sender, what else it says, and where how many bytes are.
        fn message(&self, id: u16, asked: &MsgHdr) -> (Option<SocketAddr>, Ipv4Addr, usize, Iovec) {
            let at = self.at(id);
            // SAFETY: the kernel wrote this there: `struct io_uring_recvmsg_out`,
            // and room for the name and the rest as asked for.
            let (peer, words, len) = unsafe {
                let [name, control, len, _] = *(at as *const [u32; 4]);
                let mut peer = Addr::empty();
                peer.len = name.min(asked.namelen);
                let from = (at + 16) as *const u8;
                from.copy_to_nonoverlapping(peer.as_mut_ptr().cast(), peer.len as usize);
                let words = (at + 16 + u64::from(asked.namelen)) as *const u64;
                let words = std::slice::from_raw_parts(words, control as usize / 8);
                (peer, words, len)
            };
            let (own, each) = Control::read(words);
            let data = Iovec {
                base: (at + 16 + u64::from(asked.namelen + asked.controllen)) as *mut _,
                len: len as usize,
            };
            (peer.get(), own, each, data)
        }

        /// Sends `data`, which is in buffer `id`, on to `fd`.
        fn pass(
            &mut self,
            id: u16,
            fd: RawFd,
            data: Iovec,
            to: Option<(SocketAddr, Ipv4Addr)>,
            each: usize,
        ) -> Sqe {
            let name = name(SENT, id, 0);
            if to.is_none() && each == 0 {
                return Sqe::new(Op::SEND, name)
                    .fd(fd)
                    .at(data.base as u64, data.len as u32);
            }
            let (header, vector, peer, control) = &mut self.messages[usize::from(id)];
            *vector = data;
            *header = MsgHdr::new(vector, None);
            if let Some((to, _)) = to {
                *peer = Addr::new(to);
                (header.name, header.namelen) = (peer.as_mut_ptr(), peer.len);
            }
            (*control, header.controllen) = Control::of(to.map(|(_, own)| own), each);
            header.control = (&raw mut *control).cast();
            Sqe::new(Op::SENDMSG, name)
                .fd(fd)
                .at(&raw const *header as u64, 1)
        }
    }

    fn header(name: u32, control: u32) -> MsgHdr {
        let mut header = MsgHdr::new(ptr::null_mut(), None);
        (header.iovlen, header.namelen, header.controllen) = (0, name, control);
        header
    }

    pub fn serve(front: UdpSocket, mut flows: Flows) -> (f64, f64) {
        set(&front, IPPROTO_IP, IP_PKTINFO, 1);
        set(&front, IPPROTO_UDP, UDP_GRO, 1);
        let ring = Ring::with(2048, setup::SINGLE_ISSUER | setup::DEFER_TASKRUN);
        let mut buffers = Buffers::new(&ring);
        let (from_client, from_origin) = (header(16, 64), header(0, 32));
        let receive = |fd: RawFd, kind, flow, header: &MsgHdr| {
            let receive = Sqe::new(Op::RECVMSG, name(kind, 0, flow)).fd(fd);
            let receive = receive.at(&raw const *header as u64, 1);
            receive.ioprio(MULTISHOT_RECV).select(GROUP)
        };
        let ask = receive(front.as_raw_fd(), ASKED, 0, &from_client);
        ring.push(ask);
        let mut meter = Meter::new();
        // Those that are over with the next call, beside which it waits for one.
        let mut sends = 0;
        loop {
            let entered = ring.enter(ring.unsubmitted(), sends + 1, enter::GETEVENTS);
            must(entered, "io_uring_enter");
            let mut passed = 0;
            sends = 0;
            while let Some(end) = ring.peek() {
                let flow = end.user_data as u32 as usize;
                match end.user_data >> 56 {
                    ASKED => {
                        if let Some(id) = end.buffer() {
                            let (peer, own, each, data) = buffers.message(id, &from_client);
                            let (flow, is_new) = flows.find(peer.expect("a sender"), own);
                            let socket = &flows.get(flow).socket;
                            let fd = socket.as_raw_fd();
                            if is_new {
                                set(socket, IPPROTO_UDP, UDP_GRO, 1);
                                ring.push(receive(fd, ANSWERED, flow, &from_origin));
                            }
                            ring.push(buffers.pass(id, fd, data, None, each));
                            sends += 1;
                        }
                        if !end.has_more() {
                            ring.push(ask);
                        }
                    }
                    ANSWERED => {
                        if let Some(id) = end.buffer() {
                            let (_, _, each, data) = buffers.message(id, &from_origin);
                            let Flow { peer, own, .. } = *flows.get(flow);
                            passed += count_in(data.len, each);
                            let fd = front.as_raw_fd();
                            ring.push(buffers.pass(id, fd, data, Some((peer, own)), each));
                            sends += 1;
                        }
                        if end.res == -ECANCELED {
                            flows.close(flow);
                        } else if !end.has_more() {
                            let fd = flows.get(flow).socket.as_raw_fd();
                            ring.push(receive(fd, ANSWERED, flow, &from_origin));
                        }
                    }
                    SENT => buffers.give((end.user_data >> 32) as u16),
                    _ => {}
                }
            }
            buffers.show();
            while let Some(flow) = flows.over() {
                let cancel = Sqe::new(Op::ASYNC_CANCEL, name(CANCELED, 0, flow));
                ring.push(cancel.at(name(ANSWERED, 0, flow), 0));
            }
            if let Some(measured) = meter.count(passed) {
                return measured;
            }
        }
    }
}

mod queue {
    use epitaph::*;

    use super::*;

    const LABEL: u32 = size_of::<Label>() as u32;

    pub fn serve(front: UdpSocket, mut flows: Flows) -> (f64, f64) {
        let queue = must(Queue::new(16 << 20), "a queue");
        let attach = |socket: &UdpSocket| {
            must(
                queue.attach_datagrams(socket.as_raw_fd()),
                "attach a socket",
            )
        };
        let front = attach(&front);
        let mut events = [Event::default(); 256];
        let mut ops = Vec::new();
        // One for each event at the most, so they stay where they are.
        let mut labels: Vec<Label> = Vec::with_capacity(events.len());
        // The flow of a handle.
        let mut flow_of: Vec<usize> = Vec::new();
        let mut meter = Meter::new();
        loop {
            // SAFETY: the ops name only what was lent, each once, and labels
            // that stay until the turn is over.
            let count = must(unsafe { queue.turn(&ops, &mut events, None) }, "a turn");
            ops.clear();
            labels.clear();
            let mut passed = 0;
            for event in &events[..count] {
                if event.kind != RUN {
                    continue;
                }
                // SAFETY: it is lent until the next turn.
                let label = unsafe { queue.label(event) };
                let mut op = Op {
                    code: SEND | GIVES,
                    lent: queue.address(event) + u64::from(LABEL),
                    lent_len: event.len,
                    from: event.handle,
                    credit: event.credit(),
                    ..Op::default()
                };
                let mut with = Label {
                    each: label.each,
                    ecn: label.ecn,
                    ..Label::default()
                };
                if event.handle == front {
                    let (peer, own) = label.names.ends().expect("two ends");
                    let SocketAddr::V4(own) = own else {
                        unreachable!("the socket is of IPv4");
                    };
                    let (at, is_new) = flows.find(peer, *own.ip());
                    let flow = flows.get(at);
                    if is_new {
                        flow.handle = attach(&flow.socket);
                        let index = (flow.handle & INDEX) as usize;
                        flow_of.resize(flow_of.len().max(index + 1), 0);
                        flow_of[index] = at;
                    }
                    op.handle = flow.handle;
                } else {
                    let flow = flows.get(flow_of[(event.handle & INDEX) as usize]);
                    with.names = Names::new(flow.peer, (flow.own, PORT).into());
                    op.handle = front;
                    passed += event.value as usize;
                }
                if with != Label::default() {
                    labels.push(with);
                    op.code |= LABELED;
                    op.data = labels.last().expect("just pushed") as *const Label as u64;
                    op.data_len = LABEL;
                }
                ops.push(op);
            }
            while let Some(at) = flows.over() {
                ops.push(Op {
                    code: CLOSE,
                    handle: flows.get(at).handle,
                    ..Op::default()
                });
                flows.close(at);
            }
            if let Some(measured) = meter.count(passed) {
                return measured;
            }
        }
    }
}

/// Answers what comes to `socket` until that is empty.
fn answer(socket: &UdpSocket, load: &Load) -> i32 {
    let long = vec![7; load.answers * load.bytes];
    if load.answers > 1 {
        set(socket, IPPROTO_UDP, UDP_SEGMENT, load.bytes);
    }
    let mut batch = Batch::new(64);
    loop {
        // `MSG_WAITFORONE`
        let count = must(batch.receive(socket, 0x10000), "questions");
        let mut is_over = false;
        for at in 0..count {
            let (peer, _, bytes, _) = batch.message(at);
            let len = bytes.len();
            is_over |= len == 0;
            if load.answers > 1 {
                let _ = socket.send_to(&long, peer);
                batch.empty(at);
            } else {
                batch.address(at, len, Addr::new(peer), None, 0);
            }
        }
        if is_over {
            return 0;
        }
        if load.answers == 1 {
            batch.send(socket, count);
        }
    }
}

/// A new client of `to`.
fn client(to: SocketAddr) -> UdpSocket {
    let socket = must(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)), "bind");
    must(socket.connect(to), "connect");
    must(socket.set_nonblocking(true), "O_NONBLOCK");
    // As a card would, one takes many datagrams at once.
    set(&socket, IPPROTO_UDP, UDP_GRO, 1);
    socket
}

fn is_gone(result: &io::Result<usize>) -> bool {
    matches!(result, Err(error) if error.kind() == ErrorKind::ConnectionRefused)
}

/// Asks with `count` clients until the forward is gone. Each waits for all of
/// its answers.
fn ask(to: SocketAddr, count: usize, load: &Load) -> i32 {
    let clients: Vec<_> = (0..count).map(|_| client(to)).collect();
    let mut got = vec![0; count];
    let epoll = must(call(Sys::epoll_create1, [0]), "epoll_create1");
    for (at, client) in clients.iter().enumerate() {
        epoll_add(epoll as RawFd, client.as_raw_fd(), EPOLLIN, at as u64);
    }
    let question = [1; QUESTION];
    let mut bytes = vec![0; ROOM];
    let mut events = [EpollEvent::default(); 64];
    let mut is_stuck = true;
    loop {
        if is_stuck {
            got.fill(0);
            if clients
                .iter()
                .any(|client| is_gone(&client.send(&question)))
            {
                return 0;
            }
        }
        let args = [epoll, events.as_mut_ptr() as u64, 64, 300, 0, 0];
        let count = must(call(Sys::epoll_pwait, args), "epoll_pwait") as usize;
        is_stuck = count == 0;
        for event in &events[..count] {
            let at = event.data as usize;
            let read = clients[at].recv(&mut bytes);
            if is_gone(&read) {
                return 0;
            }
            got[at] += read.unwrap_or(0);
            if got[at] >= load.answers * load.bytes {
                got[at] = 0;
                if is_gone(&clients[at].send(&question)) {
                    return 0;
                }
            }
        }
    }
}

/// Asks with `rate` new clients each second until the forward is gone.
fn ask_and_leave(to: SocketAddr, rate: u32) -> i32 {
    let step = Duration::from_secs(1) / rate;
    let mut asked = VecDeque::new();
    let mut next = Instant::now();
    let mut bytes = [0; 2048];
    loop {
        while Instant::now() < next {
            std::hint::spin_loop();
        }
        next += step;
        let client = client(to);
        let _ = client.send(&[1; QUESTION]);
        asked.push_back(client);
        if asked.len() > rate as usize / 20 {
            let client = asked.pop_front().expect("some asked");
            if is_gone(&client.recv(&mut bytes)) {
                return 0;
            }
        }
    }
}

/// What `serve` measures under `load`, on a CPU of its own. The process has the
/// `name`, for a profile.
fn under(load: &Load, serve: Serve, name: &str) -> (f64, f64) {
    let cpus = cpu::usable();
    let front = must(UdpSocket::bind((Ipv4Addr::UNSPECIFIED, PORT)), "bind");
    let behind = must(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)), "bind");
    let to = SocketAddr::from((Ipv4Addr::LOCALHOST, PORT));
    let origin = must(behind.local_addr(), "an address");
    let (mut says, said) = must(io::pipe(), "pipe");
    let mut children = vec![sys::spawn(|| {
        cpu::pin(cpus[2]);
        answer(&behind, load)
    })];
    // Its end closes every socket.
    children.push(sys::spawn(|| {
        cpu::pin(cpus[0]);
        let name = text(name);
        must(call(Sys::prctl, [PR_SET_NAME, at(&name)]), "a name");
        let flows = Flows {
            origin,
            are_fleeting: load.fresh.is_some(),
            all: Vec::new(),
            free: Vec::new(),
            of: HashMap::new(),
            order: VecDeque::new(),
        };
        let (rate, cost) = serve(must(front.try_clone(), "dup"), flows);
        let bytes = [rate.to_le_bytes(), cost.to_le_bytes()].concat();
        i32::from((&said).write_all(&bytes).is_err())
    }));
    let fd = front.as_raw_fd();
    for (at, cpu) in [cpus[1], cpus[3]].into_iter().enumerate() {
        let clients = (load.clients + 1 - at) / 2;
        if clients == 0 {
            continue;
        }
        children.push(sys::spawn(move || {
            cpu::pin(cpu);
            must(call(Sys::close, [fd as u64]), "close");
            match load.fresh {
                Some(rate) => ask_and_leave(to, rate / 2),
                None => ask(to, clients, load),
            }
        }));
    }
    drop(front);
    let mut measured = [0; 16];
    must(says.read_exact(&mut measured), "read");
    // An empty one ends the origin.
    must(behind.send_to(&[], origin), "send");
    for child in children {
        expect(sys::wait(child), 0, "a process of the test");
    }
    let number = |at: usize| measured[at..at + 8].try_into().map(f64::from_le_bytes);
    (must(number(0), "a rate"), must(number(8), "a cost"))
}

fn main() {
    if cpu::usable().len() < 4 {
        cases::skip("the forward, the origin and the clients need four CPUs");
    }
    // A forward that is late has more sockets than the thousand of its flows.
    const RLIMIT_NOFILE: u64 = 7;
    let limit = [1u64 << 14; 2];
    let args = [0, RLIMIT_NOFILE, limit.as_ptr() as u64, 0];
    must(call(Sys::prlimit64, args), "RLIMIT_NOFILE");
    let mut report = bench::report();
    let mut ways: Vec<(&str, Serve)> = vec![("epoll", epoll::serve), ("ring", ring::serve)];
    if turns::is_epitaph() {
        ways.push(("queue", queue::serve));
    }
    let long = Load {
        name: "long",
        clients: 8,
        answers: 45,
        bytes: 1400,
        fresh: None,
    };
    let many = Load {
        name: "many",
        clients: 64,
        answers: 1,
        bytes: QUESTION,
        ..long
    };
    let new = Load {
        name: "new",
        fresh: Some(4000),
        ..many
    };
    let one = Load {
        name: "one",
        clients: 1,
        ..many
    };
    for load in [one, many, long, new] {
        for (name, serve) in &ways {
            thread::sleep(REST);
            let name = format!("{name}_{}", load.name);
            let (rate, cost) = under(&load, *serve, &name);
            report(&format!("forward_{name}_rate"), rate, "answers/s");
            report(&format!("forward_{name}_cpu"), cost, "ns");
        }
    }
}
