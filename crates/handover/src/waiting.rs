//! Bytes that wait between programs: in a pipe, or in the queues of a socket or of
//! messages.
//! They can be many, so they have sections of their own, of one length each. No
//! kernel needs a large piece of memory for them, and the sum of a record is over
//! all of them.

use alloc::vec::Vec;

use crate::{
    order::sort_by_key,
    parts::{
        Attribute, Datagrams, FrameMarks, Frames, FurtherOptions, Holder, MessageQueue,
        NetlinkSocket, NfsServerConnection, Notices, PacketRing, PacketSocket, Payload, Pipe,
        PosixQueue, RawSocket, SentDatagram, SocketFilter, SocketProgram, TcpConnection, TcpSocket,
        TunQueue, UdpSocket, UnixSocket, Waiting,
    },
    section::Section,
    Error, Record, Why,
};

/// How long each part is, but for the last of a holder.
pub const PART: usize = 64 << 10;

/// Adds the bytes of one holder to the parts of a record.
pub struct Writer<'a> {
    parts: &'a mut Vec<Waiting>,
    holder: Holder,
    /// Where the parts of the holder begin.
    first: usize,
}

impl<'a> Writer<'a> {
    /// The holder has no part among `parts` yet.
    pub fn new(parts: &'a mut Vec<Waiting>, holder: Holder) -> Self {
        let first = parts.len();
        Self {
            parts,
            holder,
            first,
        }
    }

    /// Adds the next bytes, of any length. If there is no memory, some of them
    /// may be there.
    pub fn add(&mut self, mut piece: &[u8]) -> Result<(), Why> {
        while !piece.is_empty() {
            let has_room = |part: &Waiting| part.data.0.len() < PART;
            if !self.parts[self.first..].last().is_some_and(has_room) {
                self.parts.try_reserve(1).map_err(|_| Why::NoMemory)?;
                self.parts.push(Waiting {
                    holder: self.holder.clone(),
                    part: (self.parts.len() - self.first) as u32,
                    data: Payload::default(),
                });
            }
            let last = self.parts.len() - 1;
            let data = &mut self.parts[last].data;
            let (next, rest) = piece.split_at(piece.len().min(PART - data.0.len()));
            // Twice as much each time, but no more than the part may need.
            let wanted = (2 * data.0.len()).max(data.0.len() + next.len()).min(PART);
            if wanted > data.0.capacity() {
                data.grow(wanted)?;
            }
            data.0.extend_from_slice(next);
            piece = rest;
        }
        Ok(())
    }

    /// How many bytes the holder has.
    pub fn len(&self) -> u64 {
        let own = &self.parts[self.first..];
        own.iter().map(|part| part.data.0.len() as u64).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The bytes of one holder, from the first on.
pub struct Reader<'a> {
    parts: &'a [Waiting],
    /// How much of the first of them is taken.
    taken: usize,
}

impl Reader<'_> {
    /// Fills `out` with the next bytes.
    pub fn take(&mut self, out: &mut [u8]) -> Result<(), Why> {
        let mut filled = 0;
        self.each(out.len(), |piece| {
            out[filled..filled + piece.len()].copy_from_slice(piece);
            filled += piece.len();
        })
    }

    /// Hands out the next `count` bytes, piece by piece.
    pub fn each(&mut self, mut count: usize, mut take: impl FnMut(&[u8])) -> Result<(), Why> {
        while count != 0 {
            let (first, rest) = (self.parts.split_first())
                .ok_or(Why::Value("fewer bytes than their holder has"))?;
            let left = &first.data.0[self.taken..];
            let piece = &left[..left.len().min(count)];
            take(piece);
            count -= piece.len();
            self.taken += piece.len();
            if self.taken == first.data.0.len() {
                (self.parts, self.taken) = (rest, 0);
            }
        }
        Ok(())
    }

    /// How many bytes nobody took yet.
    pub fn left(&self) -> u64 {
        let all = self.parts.iter().map(|part| part.data.0.len() as u64);
        all.sum::<u64>() - self.taken as u64
    }
}

impl Holder {
    pub fn pipe(number: u32) -> Self {
        Self {
            kind: Pipe::KIND,
            number,
        }
    }

    /// The connection of the socket with this number.
    pub fn connection(socket: u32) -> Self {
        Self {
            kind: TcpConnection::KIND,
            number: socket,
        }
    }

    /// The requests that a server of NFS took from the socket with this number.
    pub fn nfs_requests(socket: u32) -> Self {
        Self {
            kind: NfsServerConnection::KIND,
            number: socket,
        }
    }

    pub fn tcp(number: u32) -> Self {
        Self {
            kind: TcpSocket::KIND,
            number,
        }
    }

    pub fn udp(number: u32) -> Self {
        Self {
            kind: UdpSocket::KIND,
            number,
        }
    }

    pub fn raw(number: u32) -> Self {
        Self {
            kind: RawSocket::KIND,
            number,
        }
    }

    pub fn packet(number: u32) -> Self {
        Self {
            kind: PacketSocket::KIND,
            number,
        }
    }

    pub fn tun(number: u32) -> Self {
        Self {
            kind: TunQueue::KIND,
            number,
        }
    }

    pub fn netlink(number: u32) -> Self {
        Self {
            kind: NetlinkSocket::KIND,
            number,
        }
    }

    pub fn unix(number: u32) -> Self {
        Self {
            kind: UnixSocket::KIND,
            number,
        }
    }

    /// All messages of a queue of `msgget`.
    pub fn messages(number: u32) -> Self {
        Self {
            kind: MessageQueue::KIND,
            number,
        }
    }

    /// All messages of a queue of `mq_open`.
    pub fn posix_messages(number: u32) -> Self {
        Self {
            kind: PosixQueue::KIND,
            number,
        }
    }

    pub(crate) fn key(&self) -> (u32, u32) {
        (self.kind, self.number)
    }
}

/// Those of `all`, which is in the order of their keys, that have this `key`.
fn run_of<T, K: Ord>(all: &[T], key_of: impl Fn(&T) -> K, key: K) -> &[T] {
    let first = all.partition_point(|one| key_of(one) < key);
    let count = all[first..].partition_point(|one| key_of(one) == key);
    &all[first..first + count]
}

impl Record {
    /// The bytes of `holder`, none if it has no part. The parts have to be in
    /// order, as [`Record::check`] sees to.
    pub fn waiting_in(&self, holder: &Holder) -> Reader<'_> {
        Reader {
            parts: run_of(&self.waiting, |part| part.holder.key(), holder.key()),
            taken: 0,
        }
    }

    /// The datagrams that wait in the socket `holder`, in sections of which there
    /// may be none.
    pub fn datagrams_in(&self, holder: &Holder) -> &[Datagrams] {
        run_of(&self.datagrams, |some| some.socket.key(), holder.key())
    }

    /// The frames that wait in the socket or queue `holder`, in sections of which there
    /// may be none.
    pub fn frames_in(&self, holder: &Holder) -> &[Frames] {
        run_of(&self.frames, |some| some.socket.key(), holder.key())
    }

    /// The messages that wait in the socket of netlink `holder`, in sections of
    /// which there may be none.
    pub fn notices_in(&self, holder: &Holder) -> &[Notices] {
        run_of(&self.notices, |some| some.socket.key(), holder.key())
    }

    /// What the socket `holder` is told of the datagrams that it sent.
    pub fn sent_by(&self, holder: &Holder) -> &[SentDatagram] {
        run_of(&self.sent_datagrams, |sent| sent.socket.key(), holder.key())
    }

    /// The filter of the socket `holder`, if it has one.
    pub fn filter_of(&self, holder: &Holder) -> Option<&SocketFilter> {
        run_of(&self.socket_filters, |own| own.socket.key(), holder.key()).first()
    }

    /// The extended program that filters for the socket `holder`, if one does.
    pub fn program_of(&self, holder: &Holder) -> Option<&SocketProgram> {
        run_of(&self.socket_programs, |own| own.socket.key(), holder.key()).first()
    }

    /// The attributes of the socket `holder`, which is no UNIX socket.
    pub fn attributes_of(&self, holder: &Holder) -> &[Attribute] {
        let own = run_of(
            &self.socket_attributes,
            |own| own.socket.key(),
            holder.key(),
        );
        own.first().map_or(&[], |own| &own.attributes)
    }

    /// The further options of the socket `holder`, if it has some.
    pub fn further_options_of(&self, holder: &Holder) -> Option<&FurtherOptions> {
        run_of(&self.further_options, |own| own.socket.key(), holder.key()).first()
    }

    /// What the packet socket with this number has for a ring, if it has some.
    pub fn packet_ring_of(&self, socket: u32) -> Option<&PacketRing> {
        run_of(&self.packet_rings, |own| own.socket, socket).first()
    }

    /// What else is told of the frames of the socket `holder`, in sections of
    /// which there may be none.
    pub fn marks_in(&self, holder: &Holder) -> &[FrameMarks] {
        run_of(&self.frame_marks, |some| some.socket.key(), holder.key())
    }

    /// Puts the parts in the order of their holders, in which everybody looks
    /// for them.
    pub fn sort_waiting(&mut self) {
        sort_by_key(&mut self.waiting, |part| (part.holder.key(), part.part));
    }

    /// The sockets that take datagrams, with how many bytes those have, in the
    /// order of their keys.
    pub(crate) fn takers_of_datagrams(&self) -> impl Iterator<Item = (Holder, u64)> + '_ {
        let of_udp = |socket: &UdpSocket| (Holder::udp(socket.number), socket.waiting);
        let of_raw = |socket: &RawSocket| (Holder::raw(socket.number), socket.waiting);
        let raw = self.raw_sockets.iter().map(of_raw);
        self.udp_sockets.iter().map(of_udp).chain(raw)
    }

    /// The same of the sockets and of the queues of TUN devices that take frames.
    pub(crate) fn takers_of_frames(&self) -> impl Iterator<Item = (Holder, u64)> + '_ {
        let of_one = |socket: &PacketSocket| (Holder::packet(socket.number), socket.waiting);
        let of_tun = |queue: &TunQueue| (Holder::tun(queue.number), queue.waiting);
        let of_tun = self.tun_queues.iter().map(of_tun);
        self.packet_sockets.iter().map(of_one).chain(of_tun)
    }

    /// The sockets of netlink, with how many bytes wait in each.
    pub(crate) fn takers_of_notices(&self) -> impl Iterator<Item = (Holder, u64)> + '_ {
        let of_one = |socket: &NetlinkSocket| (Holder::netlink(socket.number), socket.waiting);
        self.netlink_sockets.iter().map(of_one)
    }

    /// Everybody who may have bytes that wait, with how many.
    fn holders(&self) -> impl Iterator<Item = (Holder, u64)> + '_ {
        let of_pipe = |pipe: &Pipe| (Holder::pipe(pipe.number), pipe.waiting);
        let of_socket = |socket: &UnixSocket| (Holder::unix(socket.number), socket.waiting);
        let of_connection = |connection: &TcpConnection| {
            let bytes = connection.queues().map(u64::from).sum();
            (Holder::connection(connection.socket), bytes)
        };
        let pipes = self.pipes.iter().map(of_pipe);
        let sockets = self.unix_sockets.iter().map(of_socket);
        let connections = self.tcp_connections.iter().map(of_connection);
        let of_server =
            |own: &NfsServerConnection| (Holder::nfs_requests(own.socket), own.waiting.into());
        let servers = self.nfs_server_connections.iter().map(of_server);
        let of_queue = |queue: &MessageQueue| (Holder::messages(queue.number), queue.waiting());
        let queues = self.message_queues.iter().map(of_queue);
        let of_queue = |queue: &PosixQueue| {
            let holder = Holder::posix_messages(queue.number);
            (holder, queue.waiting())
        };
        let posix = self.posix_queues.iter().map(of_queue);
        pipes
            .chain(sockets)
            .chain(connections)
            .chain(servers)
            .chain(self.takers_of_datagrams())
            .chain(self.takers_of_frames())
            .chain(self.takers_of_notices())
            .chain(queues)
            .chain(posix)
    }

    /// Each holder has the bytes that it says, in parts of which none is missing
    /// or there twice, and nobody else has any.
    pub(crate) fn check_waiting(&self) -> Result<(), Error> {
        let mut holders = Vec::new();
        for holder in self.holders() {
            let room = holders.try_reserve(1);
            room.map_err(|_| Why::NoMemory.of(Waiting::NAME))?;
            holders.push(holder);
        }
        sort_by_key(&mut holders, |(holder, _)| holder.key());
        let mut parts = self.waiting.iter().peekable();
        for (holder, mut left) in holders {
            let mut number = 0;
            while let Some(part) = parts.next_if(|part| part.holder == holder) {
                let len = part.data.0.len() as u64;
                if part.part != number || len != left.min(PART as u64) || len == 0 {
                    return Err(Why::Value("a part out of place").of(Waiting::NAME));
                }
                number += 1;
                left -= len;
            }
            if left != 0 {
                return Err(Why::Value("a part is missing").of(Waiting::NAME));
            }
        }
        match parts.next() {
            Some(_) => Err(Why::Value("bytes that nobody has").of(Waiting::NAME)),
            None => Ok(()),
        }
    }
}
