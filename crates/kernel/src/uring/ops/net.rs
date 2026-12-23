//! Sockets: what is sent and received, and the calls that make and connect
//! them.

use alloc::{boxed::Box, sync::Arc};

use abi::{socket::*, uring::*, Errno, Iovec, Msghdr, Pod, SocketOption};
use vfs::{OpenFile, PollEvents};

use super::{
    plain, transfer::ROUNDS, without_memory, Action, Context, Flow, How, Memory, Operation,
    Outcome, Stage,
};
use crate::{
    inet::Held,
    process::workers::Class,
    syscall::{
        inet::Source,
        net::{open_socket, AnySocket, Control, Name, OptionLength, OptionRoom},
        rw::{self, Vectors},
    },
    uaccess,
    uring::{resources::Place, Result},
};

const READABLE: PollEvents =
    PollEvents(PollEvents::IN.0 | PollEvents::RDNORM.0 | PollEvents::RDHUP.0);
const WRITABLE: PollEvents = PollEvents(PollEvents::OUT.0 | PollEvents::WRNORM.0);

/// What a send and a receive have in common.
struct Exchange {
    memory: Memory,
    /// The `MSG_*` flags.
    flags: u32,
    /// `IORING_RECVSEND_*` and the like.
    modes: u16,
    wanted: u64,
    done: u64,
}

impl Exchange {
    fn has(&self, mode: u16) -> bool {
        self.modes & mode != 0
    }

    /// Whether it goes on until everything has been moved.
    fn is_whole(&self, socket: &AnySocket) -> bool {
        self.flags & MSG_WAITALL != 0 && socket.is_stream()
    }

    /// The flags for the socket, which is never to wait here.
    fn raw_flags(&self) -> u32 {
        self.flags & !MSG_WAITALL
    }

    fn prepare(&mut self, context: &Context) -> Result<()> {
        self.memory.prepare(context.ring)?;
        if self.done == 0 {
            self.wanted = rw::total(&self.memory.vectors);
        }
        Ok(())
    }

    /// Waits for `events`, unless the request is not to.
    fn wait(&mut self, events: PollEvents) -> Flow {
        if self.done == 0 {
            self.memory.give_back();
        }
        match self.flags & MSG_DONTWAIT {
            0 => Flow::Ready(events),
            _ if self.done == 0 => Flow::Done(Outcome::error(Errno::EAGAIN)),
            _ => Flow::Done(self.outcome(Ok(()))),
        }
    }

    /// What it moved, or the error of `result` if that is nothing.
    fn outcome(&mut self, result: Result<()>) -> Outcome {
        match result {
            Err(err) if self.done == 0 => {
                self.memory.give_back();
                Outcome::error(err)
            }
            _ => {
                let flags = match self.done {
                    0 => {
                        self.memory.give_back();
                        0
                    }
                    done => self.memory.used(done),
                };
                Outcome {
                    flags,
                    has_failed: result.is_err()
                        || self.flags & MSG_WAITALL != 0 && self.done < self.wanted,
                    ..Outcome::ok(self.done)
                }
            }
        }
    }
}

pub(in crate::uring) struct Send {
    exchange: Exchange,
    to: Option<Box<Name>>,
    control: Control,
}

impl Send {
    /// How many bytes it holds besides itself.
    pub fn weight(&self) -> u64 {
        let to = self.to.as_ref().map_or(0, |_| size_of::<Name>());
        self.exchange.memory.weight() + to as u64
    }

    pub fn read(op: Op, sqe: &Sqe) -> Result<Send> {
        let is_zero_copy = matches!(op, Op::SEND_ZC | Op::SENDMSG_ZC);
        let is_message = matches!(op, Op::SENDMSG | Op::SENDMSG_ZC);
        let modes = sqe.ioprio;
        let known = match is_zero_copy {
            true => {
                IORING_RECVSEND_POLL_FIRST
                    | IORING_RECVSEND_FIXED_BUF
                    | IORING_SEND_ZC_REPORT_USAGE
                    | IORING_SEND_VECTORIZED
            }
            false => IORING_RECVSEND_POLL_FIRST | IORING_RECVSEND_BUNDLE | IORING_SEND_VECTORIZED,
        };
        let selects = sqe.flags & IOSQE_BUFFER_SELECT != 0;
        let is_bundle = modes & IORING_RECVSEND_BUNDLE != 0;
        let is_vectorized = modes & IORING_SEND_VECTORIZED != 0;
        let wrong = modes & !known != 0
            || is_zero_copy && sqe.flags & IOSQE_CQE_SKIP_SUCCESS != 0
            || is_message && (is_bundle || selects || sqe.off != 0 || sqe.file_index != 0)
            || is_bundle && !selects
            || is_vectorized && selects
            || sqe.file_index >> 16 != 0;
        if wrong {
            return Err(Errno::EINVAL);
        }
        let is_fixed = modes & IORING_RECVSEND_FIXED_BUF != 0;
        let memory = |vectors| match is_fixed {
            true => Memory::registered(sqe.buf_index, vectors),
            false => Memory::own(vectors),
        };
        let mut flags = sqe.op_flags | MSG_NOSIGNAL;
        if is_bundle {
            flags |= MSG_WAITALL;
        }
        let len = u64::from(sqe.len);
        let mut to = None;
        let mut control = Control::default();
        let memory = if is_message {
            let header: Msghdr = uaccess::read(sqe.addr)?;
            to = Name::read_some(header.msg_name, header.msg_namelen)?;
            control = Control {
                address: header.msg_control,
                length: header.msg_controllen,
            };
            memory(Vectors::read(header.msg_iov, header.msg_iovlen)?)
        } else {
            to = Name::read_some(sqe.off, sqe.file_index).map(|name| name.or(to))?;
            match () {
                () if selects => Memory::group(sqe.buf_index, len, is_bundle),
                () if is_vectorized => memory(Vectors::read(sqe.addr, len)?),
                () => memory(Vectors::one(sqe.addr, len)),
            }
        };
        Ok(Send {
            exchange: Exchange {
                memory,
                flags,
                modes,
                wanted: 0,
                done: 0,
            },
            to: to.map(Box::new),
            control,
        })
    }

    pub fn run(&mut self, context: &Context) -> Flow {
        let mut flow = self.make(context);
        if let Flow::Done(outcome) = &mut flow {
            if self.exchange.has(IORING_SEND_ZC_REPORT_USAGE) {
                // The bytes were copied after all.
                outcome.notice = IORING_NOTIF_USAGE_ZC_COPIED as i32;
            }
        }
        flow
    }

    fn make(&mut self, context: &Context) -> Flow {
        let file = context.file();
        let socket = match AnySocket::of(file) {
            Ok(socket) => socket,
            Err(err) => return Flow::Done(Outcome::error(err)),
        };
        let exchange = &mut self.exchange;
        if context.stage == Stage::First && exchange.has(IORING_RECVSEND_POLL_FIRST) {
            return exchange.wait(WRITABLE);
        }
        loop {
            if let Err(err) = exchange.prepare(context) {
                return Flow::Done(Outcome::error(err));
            }
            let vectors = &exchange.memory.vectors;
            let source = match &vectors[..] {
                [one] => Source::Buffer(one.iov_base, one.iov_len as usize),
                several => Source::Vectors(several),
            };
            let flags = exchange.raw_flags();
            match socket.send(file, source, self.to.as_deref(), self.control, flags) {
                Ok(sent) => {
                    exchange.done += sent;
                    let goes_on = exchange.is_whole(&socket) && exchange.done < exchange.wanted;
                    if sent == 0 || !goes_on {
                        return Flow::Done(exchange.outcome(Ok(())));
                    }
                    exchange.memory.vectors.advance(sent);
                    // It went with the first bytes.
                    self.control = Control::default();
                }
                Err(Errno::EAGAIN) => return exchange.wait(WRITABLE),
                Err(err) => return Flow::Done(exchange.outcome(Err(err))),
            }
        }
    }
}

/// A `struct msghdr` that a receive fills in.
struct Message {
    address: u64,
    header: Msghdr,
}

pub(in crate::uring) struct Receive {
    exchange: Exchange,
    message: Option<Box<Message>>,
    /// How many bytes one that repeats receives before it lets others have
    /// their turn.
    turn: u64,
    /// How many bytes one that repeats has left to receive before it is over.
    left: u64,
}

impl Receive {
    /// How many bytes it holds besides itself.
    pub fn weight(&self) -> u64 {
        let message = self.message.as_ref().map_or(0, |_| size_of::<Message>());
        self.exchange.memory.weight() + message as u64
    }

    pub fn read(op: Op, sqe: &Sqe) -> Result<Receive> {
        let modes = sqe.ioprio;
        let known = IORING_RECVSEND_POLL_FIRST | IORING_RECV_MULTISHOT | IORING_RECVSEND_BUNDLE;
        let selects = sqe.flags & IOSQE_BUFFER_SELECT != 0;
        let repeats = modes & IORING_RECV_MULTISHOT != 0;
        let is_bundle = modes & IORING_RECVSEND_BUNDLE != 0;
        let is_message = op == Op::RECVMSG;
        let wrong = modes & !known != 0
            || repeats && (!selects || sqe.op_flags & MSG_WAITALL != 0)
            || is_bundle && (is_message || !selects)
            || !repeats && sqe.file_index != 0;
        if wrong {
            return Err(Errno::EINVAL);
        }
        let len = u64::from(sqe.len);
        let or_all = |count: u64| if count == 0 { u64::MAX } else { count };
        let (memory, message) = match is_message {
            false if selects => (Memory::group(sqe.buf_index, len, is_bundle), None),
            false => (Memory::own(Vectors::one(sqe.addr, len)), None),
            true => {
                let header: Msghdr = uaccess::read(sqe.addr)?;
                let memory = match selects {
                    false => Memory::own(Vectors::read(header.msg_iov, header.msg_iovlen)?),
                    true => {
                        let most = match header.msg_iovlen {
                            _ if repeats => 0,
                            0 => 0,
                            1 => uaccess::read::<Iovec>(header.msg_iov)?.iov_len,
                            _ => return Err(Errno::EINVAL),
                        };
                        Memory::group(sqe.buf_index, most, false)
                    }
                };
                let message = Message {
                    address: sqe.addr,
                    header,
                };
                (memory, Some(Box::new(message)))
            }
        };
        Ok(Receive {
            exchange: Exchange {
                memory,
                flags: sqe.op_flags,
                modes,
                wanted: 0,
                done: 0,
            },
            message,
            turn: or_all(len),
            left: or_all(sqe.file_index.into()),
        })
    }

    pub fn run(&mut self, context: &Context) -> Flow {
        let file = context.file();
        let socket = match AnySocket::of(file) {
            Ok(socket) => socket,
            Err(err) => return Flow::Done(Outcome::error(err)),
        };
        if context.stage == Stage::First && self.exchange.has(IORING_RECVSEND_POLL_FIRST) {
            return self.exchange.wait(READABLE);
        }
        let repeats = self.exchange.has(IORING_RECV_MULTISHOT);
        let mut left = self.turn;
        for _ in 0..ROUNDS {
            // Only a bundle stops short for it: another receive fills the
            // buffer it has.
            if self.exchange.has(IORING_RECVSEND_BUNDLE) {
                self.exchange.memory.limit(self.left);
            }
            let mut outcome = match self.receive(context, file, &socket) {
                Ok(outcome) => outcome,
                Err(flow) => return flow,
            };
            if outcome.res > 0 && file.poll().intersects(PollEvents::IN) {
                outcome.flags |= IORING_CQE_F_SOCK_NONEMPTY;
            }
            self.left = self.left.saturating_sub(outcome.res.max(0) as u64);
            let goes_on = repeats
                && outcome.res > 0
                && self.left > 0
                && !outcome.has_failed
                && context.post_more(outcome.res, outcome.flags);
            if !goes_on {
                return Flow::Done(outcome);
            }
            self.exchange.done = 0;
            left = left.saturating_sub(outcome.res as u64);
            if left == 0 {
                break;
            }
        }
        Flow::Yield
    }

    /// Receives one message, or as many bytes as it is to wait for. What to
    /// wait for if that is not there.
    fn receive(
        &mut self,
        context: &Context,
        file: &Arc<OpenFile>,
        socket: &AnySocket,
    ) -> core::result::Result<Outcome, Flow> {
        loop {
            let exchange = &mut self.exchange;
            if let Err(err) = exchange.prepare(context) {
                return Err(without_memory(context, file, err));
            }
            let flags = exchange.raw_flags();
            let vectors = &exchange.memory.vectors;
            let received = match &mut self.message {
                Some(message) if exchange.modes & IORING_RECV_MULTISHOT != 0 => {
                    message.receive_whole(file, socket, vectors[0], flags)
                }
                Some(message) => message.receive(file, socket, vectors, flags),
                None => match &vectors[..] {
                    [one] => socket.receive(file, (one.iov_base, one.iov_len), flags, (0, 0)),
                    several => socket.receive_message(file, several, &mut Msghdr::zeroed(), flags),
                },
            };
            match received {
                Ok(received) => {
                    exchange.done += received;
                    let goes_on = exchange.is_whole(socket) && exchange.done < exchange.wanted;
                    if received == 0 || !goes_on {
                        return Ok(exchange.outcome(Ok(())));
                    }
                    exchange.memory.vectors.advance(received);
                }
                Err(Errno::EAGAIN) => return Err(exchange.wait(READABLE)),
                Err(err) => return Ok(exchange.outcome(Err(err))),
            }
        }
    }
}

impl Message {
    /// Receives as `recvmsg` does, and fills in the program's header.
    fn receive(
        &self,
        file: &Arc<OpenFile>,
        socket: &AnySocket,
        vectors: &[Iovec],
        flags: u32,
    ) -> Result {
        let mut header = self.header;
        let received = socket.receive_message(file, vectors, &mut header, flags)?;
        // The rest of it is the program's to change meanwhile.
        let at = |offset: usize| self.address.wrapping_add(offset as u64);
        uaccess::write(
            at(core::mem::offset_of!(Msghdr, msg_namelen)),
            &header.msg_namelen,
        )?;
        uaccess::write(
            at(core::mem::offset_of!(Msghdr, msg_controllen)),
            &header.msg_controllen,
        )?;
        uaccess::write(
            at(core::mem::offset_of!(Msghdr, msg_flags)),
            &header.msg_flags,
        )?;
        Ok(received)
    }

    /// Receives a message with its name and its control data into one
    /// `buffer`, behind a header of their lengths.
    fn receive_whole(
        &self,
        file: &Arc<OpenFile>,
        socket: &AnySocket,
        buffer: Iovec,
        flags: u32,
    ) -> Result {
        const HEADER: u64 = size_of::<RecvmsgOut>() as u64;
        let name_room = u64::from(self.header.msg_namelen);
        let control_room = self.header.msg_controllen;
        let before = name_room
            .checked_add(control_room)
            .and_then(|room| room.checked_add(HEADER))
            .filter(|&before| before <= buffer.iov_len)
            .filter(|&before| buffer.iov_base.checked_add(before).is_some())
            .ok_or(Errno::EFAULT)?;
        let some = |room: u64, at: u64| if room == 0 { 0 } else { at };
        let mut header = Msghdr {
            msg_name: some(name_room, buffer.iov_base + HEADER),
            msg_control: some(control_room, buffer.iov_base + HEADER + name_room),
            ..self.header
        };
        let payload = Iovec {
            iov_base: buffer.iov_base + before,
            iov_len: buffer.iov_len - before,
        };
        let received = socket.receive_message(file, &[payload], &mut header, flags)?;
        let out = RecvmsgOut {
            namelen: if name_room == 0 {
                0
            } else {
                header.msg_namelen
            },
            controllen: if control_room == 0 {
                0
            } else {
                header.msg_controllen as u32
            },
            payloadlen: received as u32,
            flags: header.msg_flags,
        };
        uaccess::write(buffer.iov_base, &out)?;
        Ok(before + received.min(payload.iov_len))
    }
}

/// The flags and the place that a new socket is asked for with.
fn check_new(flags: u32, place: Place) -> Result<()> {
    let wrong = flags & !(SOCK_NONBLOCK | SOCK_CLOEXEC) != 0
        || place != Place::Descriptor && flags & SOCK_CLOEXEC != 0;
    match wrong {
        true => Err(Errno::EINVAL),
        false => Ok(()),
    }
}

struct Accept {
    address: u64,
    length: u64,
    flags: u32,
    modes: u16,
    place: Place,
}

pub(super) fn accept(sqe: &Sqe) -> Result<Action> {
    let accept = Accept {
        address: sqe.addr,
        length: sqe.off,
        flags: sqe.op_flags,
        modes: sqe.ioprio,
        place: Place::from_raw(sqe.file_index),
    };
    let known = IORING_ACCEPT_MULTISHOT | IORING_ACCEPT_DONTWAIT | IORING_ACCEPT_POLL_FIRST;
    let repeats = accept.modes & IORING_ACCEPT_MULTISHOT != 0;
    if accept.modes & !known != 0 || repeats && matches!(accept.place, Place::At(_)) {
        return Err(Errno::EINVAL);
    }
    check_new(accept.flags, accept.place)?;
    Ok(Action::Other(Box::new(accept)))
}

impl Accept {
    fn accept(&self, context: &Context, socket: &AnySocket) -> Result {
        let accept = || socket.accept(context.file(), self.address, self.length, self.flags);
        let closes_on_exec = self.flags & SOCK_CLOEXEC != 0;
        let ring = context.ring;
        ring.install_with(self.place, closes_on_exec, accept)
    }
}

impl Operation for Accept {
    fn run(&mut self, context: &Context) -> Flow {
        let socket = match AnySocket::of(context.file()) {
            Ok(socket) => socket,
            Err(err) => return Flow::Done(Outcome::error(err)),
        };
        if context.stage == Stage::First && self.modes & IORING_ACCEPT_POLL_FIRST != 0 {
            return Flow::Ready(READABLE);
        }
        for _ in 0..ROUNDS {
            let mut outcome = match self.accept(context, &socket) {
                Err(Errno::EAGAIN) if self.modes & IORING_ACCEPT_DONTWAIT == 0 => {
                    return Flow::Ready(READABLE);
                }
                result => Outcome::from(result),
            };
            if !outcome.has_failed && context.file().poll().intersects(PollEvents::IN) {
                outcome.flags |= IORING_CQE_F_SOCK_NONEMPTY;
            }
            let goes_on = self.modes & IORING_ACCEPT_MULTISHOT != 0
                && !outcome.has_failed
                && context.post_more(outcome.res, outcome.flags);
            if !goes_on {
                return Flow::Done(outcome);
            }
        }
        Flow::Yield
    }
}

struct Connect {
    name: Name,
    /// The connection is on its way.
    has_begun: bool,
}

pub(super) fn connect(sqe: &Sqe) -> Result<Action> {
    let length = u32::try_from(sqe.off).map_err(|_| Errno::EINVAL)?;
    Ok(Action::Other(Box::new(Connect {
        name: Name::read(sqe.addr, length)?,
        has_begun: false,
    })))
}

impl Operation for Connect {
    fn run(&mut self, context: &Context) -> Flow {
        let file = context.file();
        let result = AnySocket::of(file).and_then(|socket| match self.has_begun {
            true => socket.connected().map(|()| 0),
            false => socket.connect(file, &self.name),
        });
        let is_connecting = matches!(AnySocket::of(file), Ok(AnySocket::Inet(_)));
        match result {
            Err(Errno::EAGAIN | Errno::EINPROGRESS) if is_connecting => {
                self.has_begun = true;
                Flow::Ready(WRITABLE)
            }
            // The other side has no room for it, and tells nobody once it
            // has.
            Err(Errno::EAGAIN) if context.stage != Stage::Worker => Flow::Worker(Class::Unbounded),
            result => Flow::Done(result.into()),
        }
    }
}

pub(super) fn socket(sqe: &Sqe) -> Result<Action> {
    let (domain, raw_type, protocol) = (sqe.fd as u32, sqe.off as u32, sqe.len);
    let place = Place::from_raw(sqe.file_index);
    check_new(raw_type & !SOCK_TYPE_MASK, place)?;
    plain(How::Here, move |context| {
        let open = || open_socket(domain, raw_type, protocol);
        let closes_on_exec = raw_type & SOCK_CLOEXEC != 0;
        context.ring.install_with(place, closes_on_exec, open)
    })
}

/// `URING_CMD`, which for a socket is about its options and names: a
/// registered one has no descriptor to make the calls with.
pub(super) fn command(sqe: &Sqe) -> Result<Action> {
    let (command, beyond) = (sqe.off as u32, sqe.off >> 32);
    if beyond != 0 || sqe.op_flags != 0 {
        return Err(Errno::EINVAL);
    }
    let Sqe {
        addr,
        addr3,
        file_index: length,
        ..
    } = *sqe;
    let (level, name) = (addr as u32, (addr >> 32) as u32);
    plain(How::Here, move |context| {
        let socket = AnySocket::of(context.file()).map_err(|_| Errno::EOPNOTSUPP)?;
        match command {
            SOCKET_URING_OP_SIOCINQ => socket.queued(Held::Received),
            SOCKET_URING_OP_SIOCOUTQ => socket.queued(Held::Sent),
            SOCKET_URING_OP_GETSOCKOPT if level != SocketOption::SOL_SOCKET.0 => {
                Err(Errno::EOPNOTSUPP)
            }
            SOCKET_URING_OP_GETSOCKOPT => {
                let room = OptionRoom {
                    address: addr3,
                    length: OptionLength::Given(length),
                };
                socket.option(level, name, room)
            }
            SOCKET_URING_OP_SETSOCKOPT => socket.set_option(level, name, addr3, length),
            SOCKET_URING_OP_GETSOCKNAME => match length {
                0 => socket.name(addr, addr3),
                1 => socket.peer_name(addr, addr3),
                _ => Err(Errno::EINVAL),
            },
            _ => Err(Errno::EOPNOTSUPP),
        }
    })
}

/// `BIND`, `LISTEN` and `SHUTDOWN`.
pub(super) fn control(op: Op, sqe: &Sqe) -> Result<Action> {
    if op == Op::BIND {
        let length = u32::try_from(sqe.off).map_err(|_| Errno::EINVAL)?;
        let name = Box::new(Name::read(sqe.addr, length)?);
        return plain(How::Here, move |context| {
            AnySocket::of(context.file())?.bind(&name)
        });
    }
    let len = sqe.len;
    plain(How::Here, move |context| {
        let socket = AnySocket::of(context.file())?;
        match op {
            Op::LISTEN => socket.listen(len as i32),
            _ => socket.shutdown(len),
        }
    })
}
