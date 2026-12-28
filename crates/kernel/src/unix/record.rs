//! UNIX sockets in the record of the programs that the next kernel goes on
//! with. Files lead to sockets, those to other sockets, and the messages in them
//! to files. Those who wait at a socket make their calls again there.
//!
//! All programs rest meanwhile, and none gives any memory back, so whatever
//! takes some says if there is none. The locks of sockets keep interrupts out,
//! under which the machine cannot look for any: nothing takes memory there.

mod reached;

use alloc::{
    collections::{btree_map::Entry, VecDeque},
    sync::Arc,
    vec::Vec,
};
use core::{
    mem,
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};

use abi::Errno;
use handover::{
    parts::{self, Holder, Listening, Messages, Nameless, SocketKind, UnixOptions},
    sort_by_key,
    waiting::{Reader, Writer},
    Record, Why,
};
use landlock::Domain;
use vfs::{FileType, OpenFile, OwnedInode, Path, SetAttr, SocketXattrs};

pub use self::reached::{Reached, Seen};
use super::{
    inode_key, Address, Charge, InFlight, Kind, Message, Passes, Peer, Role, Sender, Settings,
    Socket, State, INODES, IN_FLIGHT,
};
use crate::{
    fs::{nameless::kept_socket_inode, places::Places},
    inet::errors::record::error_again,
    kexec::{
        memory::{buffer_of, bytes_of, gather, list_of, push},
        programs::refused,
    },
    namespace::NetNs,
    pidfd::{record::Targets, Known, Target},
    process::leave::{confine::Domains, shared::Shared, views::Views},
    sched::reschedule_if_needed,
};

/// The numbers of what sockets and messages name.
pub struct Numbers<'a> {
    pub files: &'a Shared<OpenFile>,
    pub sockets: &'a Shared<Socket>,
    pub domains: &'a Domains,
    pub views: &'a Views,
    /// Those of the sockets, by the address of what counts the datagrams that
    /// they sent, in the order of the addresses.
    senders: Vec<(usize, u32)>,
    /// Whether a file leads to each socket.
    has_file: Vec<bool>,
}

impl<'a> Numbers<'a> {
    pub fn of(
        files: &'a Shared<OpenFile>,
        sockets: &'a Shared<Socket>,
        domains: &'a Domains,
        views: &'a Views,
    ) -> Result<Self, Errno> {
        let mut has_file = list_of(sockets.len())?;
        has_file.resize(sockets.len(), false);
        for socket in files.all().filter_map(|(_, file)| file.ops_as::<Socket>()) {
            has_file[sockets.number_of(&socket)? as usize - 1] = true;
        }
        let mut senders = list_of(sockets.len())?;
        for (number, socket) in sockets.all() {
            senders.push((address(&socket.outstanding), number));
        }
        sort_by_key(&mut senders, |(address, _)| *address);
        Ok(Self {
            files,
            sockets,
            domains,
            views,
            senders,
            has_file,
        })
    }

    /// The socket whose datagrams count at `address`, or 0 if that is gone.
    fn sender_at(&self, address: usize) -> u32 {
        let place = self.senders.binary_search_by_key(&address, |(at, _)| *at);
        place.map_or(0, |place| self.senders[place].1)
    }
}

fn address(outstanding: &Arc<AtomicUsize>) -> usize {
    Arc::as_ptr(outstanding).addr()
}

/// Adds all `numbers` to `record`, with their messages and with `places` for
/// the files that they are bound to.
pub fn add(
    numbers: &Numbers<'_>,
    places: &mut Places<'_>,
    record: &mut Record,
) -> Result<(), Errno> {
    for (number, socket) in numbers.sockets.all() {
        let recorded = socket.recorded(number, numbers, places, record)?;
        push(&mut record.unix_sockets, recorded)?;
        reschedule_if_needed();
    }
    Ok(())
}

/// Everybody whom one of `sockets` or a message in one names.
pub fn senders<'a>(sockets: impl Iterator<Item = &'a Arc<Socket>>) -> Result<Vec<Known>, Errno> {
    let mut all = Vec::new();
    for socket in sockets {
        let known = |sender: &Sender| sender.process.clone();
        let peer = socket.state.lock().peer.clone();
        let mut next = peer.map(|peer| known(&peer.cred));
        for place in 0.. {
            if let Some(process) = next {
                // Most often all are of one process.
                if all.last() != Some(&process) {
                    push(&mut all, process)?;
                }
            }
            let state = socket.state.lock();
            let Some(message) = state.queue.get(place) else {
                break;
            };
            next = message.sender.as_ref().map(known);
        }
    }
    Ok(all)
}

impl Socket {
    pub fn domain(&self) -> Option<&Domain> {
        self.domain.as_ref()
    }

    /// The file at which others find it, if it has one.
    pub fn found_at(&self) -> Option<Path> {
        let bound = self.state.lock().bound.clone()?;
        let inodes = INODES.lock();
        let found = inodes.get(&inode_key(&bound))?;
        core::ptr::eq(found.as_ptr(), self).then_some(bound)
    }

    /// The socket, whose messages it adds to `record`.
    fn recorded(
        &self,
        number: u32,
        numbers: &Numbers<'_>,
        places: &mut Places<'_>,
        record: &mut Record,
    ) -> Result<parts::UnixSocket, Errno> {
        // Without `..`, as whoever adds a field has to see to it here.
        let Self {
            me: _,
            kind,
            net,
            domain,
            address,
            state,
            // The messages that count there say so.
            outstanding: _,
            // For those that wait.
            head: _,
            inode,
        } = self;
        let bound = self.found_at().map(|path| places.place(&path));
        let bound = bound.transpose()?;
        let is_found = match address.get() {
            Some(Address::Abstract(name)) => {
                let names = self.names().lock();
                let found = names.get(name);
                found.is_some_and(|found| core::ptr::eq(found.as_ptr(), self))
            }
            _ => bound.is_some(),
        };
        let messages = self.record_messages(number, numbers, record)?;
        let mut servers = Vec::new();
        gather(&mut servers, |take| {
            if let Role::Listening { pending, .. } = &self.state.lock().role {
                pending.iter().for_each(take);
            }
        })?;
        let mut pending = list_of(servers.len())?;
        for server in &servers {
            pending.push(numbers.sockets.number_of(server)?);
        }
        // Each is out of the lock before memory is taken.
        let gone = match &state.lock().role {
            Role::Disconnected(address) => address.clone(),
            _ => Address::Unnamed,
        };
        let mut gone = gone.recorded()?;
        let peer = state.lock().peer.clone();
        let peer = peer.map(|peer| peer.recorded()).transpose()?;
        let own_address = self.address().recorded()?;
        let attributes = attributes(inode)?;
        let state = state.lock();
        let State {
            role,
            // One that is closed keeps it, and nobody finds that.
            bound: _,
            // Those are in parts of their own.
            queue,
            queued: _,
            // Whoever waits looks again, and is there again.
            shut_out: _,
            settings,
            read_shut,
            write_shut,
            peer: _,
            error,
            waiting,
            closed,
        } = &*state;
        if queue.len() != messages.count {
            return Err(Errno::EAGAIN);
        }
        let has_file = numbers.has_file[number as usize - 1];
        if !has_file && !closed && !waiting {
            return Err(refused(&"a socket that the kernel uses itself"));
        }
        let role = match role {
            Role::Unconnected => parts::Role::Unconnected,
            Role::Listening { backlog, .. } => parts::Role::Listening(Listening {
                backlog: *backlog as u64,
                pending: mem::take(&mut pending),
            }),
            Role::Connected(peer) => parts::Role::Connected(numbers.sockets.number_of(peer)?),
            Role::Disconnected(_) => {
                parts::Role::Disconnected(mem::replace(&mut gone, parts::UnixAddress::Unnamed))
            }
        };
        Ok(parts::UnixSocket {
            number,
            file: nameless(inode),
            attributes,
            kind: match kind {
                Kind::Stream => SocketKind::Stream,
                Kind::Datagram => SocketKind::Datagram,
                Kind::SeqPacket => SocketKind::Packets,
            },
            address: own_address,
            is_found,
            bound,
            role,
            is_unaccepted: *waiting,
            is_closed: *closed,
            is_read_shut: *read_shut,
            is_write_shut: *write_shut,
            error: error.map_or(0, |error| error as u32),
            peer,
            options: settings.recorded(),
            waiting: messages.bytes,
            domain: numbers.domains.number_of(domain.as_ref())?,
            net: numbers.views.number_of_net(net)?,
        })
    }

    fn record_messages(
        &self,
        number: u32,
        numbers: &Numbers<'_>,
        record: &mut Record,
    ) -> Result<Counted, Errno> {
        let mut writer = Writer::new(&mut record.waiting, Holder::unix(number));
        let mut counted = Counted::default();
        let mut rights = Vec::new();
        loop {
            gather(&mut rights, |take| {
                if let Some(message) = self.state.lock().queue.get(counted.count) {
                    message.rights.iter().for_each(take);
                }
            })?;
            let (mut recorded, data, from) = {
                // For one at a time, as interrupts wait for the lock.
                let state = self.state.lock();
                let Some(message) = state.queue.get(counted.count) else {
                    return Ok(counted);
                };
                let recorded = message.recorded(numbers)?;
                (recorded, message.data.clone(), message.from.clone())
            };
            recorded.from = from.recorded()?;
            recorded.files = list_of(rights.len())?;
            for file in rights.drain(..) {
                recorded.files.push(numbers.files.number_of(&file)?);
            }
            for piece in data.chunks(handover::waiting::PART) {
                writer.add(piece).map_err(|_| Errno::ENOMEM)?;
                reschedule_if_needed();
            }
            if counted.count.is_multiple_of(Messages::MOST) {
                let some = Messages {
                    socket: number,
                    messages: Vec::new(),
                };
                push(&mut record.messages, some)?;
            }
            let some = record.messages.last_mut().expect("it has just been added");
            push(&mut some.messages, recorded)?;
            counted.count += 1;
            counted.bytes += data.len() as u64;
        }
    }
}

/// What the messages of a socket come to.
#[derive(Default)]
struct Counted {
    count: usize,
    bytes: u64,
}

fn nameless(inode: &OwnedInode) -> Nameless {
    let meta = inode.metadata();
    Nameless {
        inode: inode.ino,
        user: meta.uid,
        group: meta.gid,
        mode: inode.perm(),
    }
}

fn attributes(inode: &OwnedInode) -> Result<Vec<parts::Attribute>, Errno> {
    let mut all = Vec::new();
    if let Some(attributes) = inode.socket_xattrs() {
        for (name, value) in attributes.all()? {
            let attribute = parts::Attribute {
                name: handover::Bytes(name),
                value: handover::Bytes(value),
            };
            push(&mut all, attribute)?;
        }
    }
    Ok(all)
}

impl Address {
    fn recorded(&self) -> Result<parts::UnixAddress, Errno> {
        Ok(match self {
            Self::Unnamed => parts::UnixAddress::Unnamed,
            Self::Path(path) => parts::UnixAddress::Path(bytes_of(path)?),
            Self::Abstract(name) => parts::UnixAddress::Abstract(bytes_of(name)?),
        })
    }

    fn arrived(left: &parts::UnixAddress) -> Self {
        match left {
            parts::UnixAddress::Unnamed => Self::Unnamed,
            parts::UnixAddress::Path(path) => Self::Path(path.0.as_slice().into()),
            parts::UnixAddress::Abstract(name) => Self::Abstract(name.0.as_slice().into()),
        }
    }
}

impl Peer {
    fn recorded(&self) -> Result<parts::Peer, Errno> {
        let Self { cred, groups } = self;
        let mut all = list_of(groups.len())?;
        all.extend_from_slice(groups);
        Ok(parts::Peer {
            sender: cred.recorded(),
            groups: all,
        })
    }
}

impl Sender {
    pub fn recorded(&self) -> parts::Sender {
        let Self { process, uid, gid } = self;
        parts::Sender {
            process: Target::from(process.clone()).serial(),
            user: *uid,
            group: *gid,
        }
    }

    pub fn arrived(left: &parts::Sender, targets: &Targets) -> Result<Self, Why> {
        // Without `..`, as whoever adds a field has to see to it here.
        let parts::Sender {
            process,
            user,
            group,
        } = *left;
        Ok(Self {
            process: targets.known(process)?,
            uid: user,
            gid: group,
        })
    }
}

impl Message {
    /// The message without its files and the address that it is from, which take
    /// memory.
    fn recorded(&self, numbers: &Numbers<'_>) -> Result<parts::Message, Errno> {
        // Without `..`, as whoever adds a field has to see to it here.
        let Self {
            data,
            taken,
            peeked,
            rights: _,
            _in_flight: InFlight { uid, count },
            _charge,
            sender,
            from: _,
            at,
        } = self;
        let sent_by = _charge.as_ref().map(|charge| address(&charge.total));
        Ok(parts::Message {
            len: u32::try_from(data.len()).map_err(|_| Errno::EFBIG)?,
            taken: *taken as u32,
            is_peeked: *peeked,
            files: Vec::new(),
            counts_for: *uid,
            counts: *count as u32,
            sender: sender.as_ref().map(Sender::recorded),
            from: parts::UnixAddress::Unnamed,
            at: at.map(|at| at.as_nanos() as u64),
            sent_by: sent_by.map_or(0, |sent_by| numbers.sender_at(sent_by)),
        })
    }
}

impl InFlight {
    /// Counts `count` files for `uid`, who had them in flight before, whatever
    /// the limit.
    fn arrived(uid: u32, count: u32) -> Self {
        let count = count as usize;
        if count == 0 {
            return Self::default();
        }
        *IN_FLIGHT.lock().entry(uid).or_insert(0) += count;
        Self { uid, count }
    }
}

impl Settings {
    fn recorded(&self) -> UnixOptions {
        // Without `..`, as whoever adds a field has to see to it here.
        let Self {
            send_buffer,
            receive_buffer,
            passes:
                Passes {
                    cred,
                    pidfd,
                    rights,
                },
            kept,
            stamps,
            peek_offset,
            inq,
            low_water,
            receive_timeout,
            send_timeout,
        } = *self;
        UnixOptions {
            send_buffer,
            receive_buffer,
            passes: [cred, pidfd, rights],
            kept: kept.into(),
            stamps: stamps.into(),
            peek_offset,
            tells_what_is_left: inq,
            low_water,
            receive_timeout: receive_timeout.map(nanos),
            send_timeout: send_timeout.map(nanos),
        }
    }

    fn arrived(left: &UnixOptions) -> Result<Self, Why> {
        // Without `..`, as whoever adds a field has to see to it here.
        let UnixOptions {
            send_buffer,
            receive_buffer,
            passes: [cred, pidfd, rights],
            kept,
            stamps,
            peek_offset,
            tells_what_is_left,
            low_water,
            receive_timeout,
            send_timeout,
        } = left;
        Ok(Self {
            send_buffer: *send_buffer,
            receive_buffer: *receive_buffer,
            passes: Passes {
                cred: *cred,
                pidfd: *pidfd,
                rights: *rights,
            },
            kept: kept.into(),
            stamps: stamps.try_into()?,
            peek_offset: *peek_offset,
            inq: *tells_what_is_left,
            low_water: *low_water,
            receive_timeout: receive_timeout.map(Duration::from_nanos),
            send_timeout: send_timeout.map(Duration::from_nanos),
        })
    }
}

/// The longest that there is, for one of centuries.
fn nanos(timeout: Duration) -> u64 {
    timeout.as_nanos().try_into().unwrap_or(u64::MAX)
}

impl Socket {
    /// The socket `left` in `net`, whose maker was in `domain`. It has no peer
    /// and no messages yet.
    pub fn arrived(
        left: &parts::UnixSocket,
        domain: Option<Domain>,
        net: NetNs,
    ) -> Result<Arc<Self>, Why> {
        // Without `..`, as whoever adds a field has to see to it here.
        let parts::UnixSocket {
            number: _,
            file,
            attributes,
            kind,
            address,
            is_found,
            // What `go_on_at` gives it, once there are files.
            bound: _,
            // What `go_on_as` gives it, for which all others have to be there.
            role: _,
            is_unaccepted,
            is_closed,
            is_read_shut,
            is_write_shut,
            error,
            peer: _,
            options,
            waiting: _,
            // The caller has found them.
            domain: _,
            net: _,
        } = left;
        let kind = match kind {
            SocketKind::Stream => Kind::Stream,
            SocketKind::Datagram => Kind::Datagram,
            SocketKind::Packets => Kind::SeqPacket,
        };
        let inode = kept_socket_inode(file.inode, kind.protocol());
        own(&inode, file, attributes).map_err(|_| Why::Value(NO_FILE))?;
        let socket = Self::made(kind, net, domain, inode);
        {
            let mut state = socket.state.lock();
            state.settings = Settings::arrived(options)?;
            state.read_shut = *is_read_shut;
            state.write_shut = *is_write_shut;
            state.error = error_again(*error)?;
            state.waiting = *is_unaccepted;
            state.closed = *is_closed;
        }
        match Address::arrived(address) {
            Address::Unnamed => {}
            Address::Abstract(name) if *is_found => socket
                .claim(socket.names(), name.clone(), Address::Abstract(name), None)
                .map_err(|_| Why::Value("a name that another has"))?,
            address => {
                socket.address.call_once(|| address);
            }
        }
        Ok(socket)
    }

    /// Has others find it at the file at `path`, which its address was.
    pub fn go_on_at(&self, path: Path) -> Result<(), Why> {
        if path.file_type() != FileType::Socket {
            return Err(Why::Value("a file that is no socket"));
        }
        let mut state = self.state.lock();
        match INODES.lock().entry(inode_key(&path)) {
            Entry::Occupied(_) => return Err(Why::Value("a file that another has")),
            Entry::Vacant(place) => place.insert(self.me.clone()),
        };
        state.bound = Some(path);
        Ok(())
    }

    /// Gives the socket the role and the peer that `left` has, which `socket`
    /// and `targets` find.
    pub fn go_on_as(
        &self,
        left: &parts::UnixSocket,
        socket: impl Fn(u32) -> Result<Arc<Self>, Why>,
        targets: &Targets,
    ) -> Result<(), Why> {
        let role = match &left.role {
            parts::Role::Unconnected => Role::Unconnected,
            parts::Role::Listening(Listening { backlog, pending }) => {
                let pending = pending.iter().map(|&number| socket(number));
                Role::Listening {
                    backlog: *backlog as usize,
                    pending: pending.collect::<Result<VecDeque<_>, _>>()?,
                }
            }
            parts::Role::Connected(peer) => Role::Connected(socket(*peer)?),
            parts::Role::Disconnected(address) => Role::Disconnected(Address::arrived(address)),
        };
        let peer = match &left.peer {
            Some(parts::Peer { sender, groups }) => Some(Arc::new(Peer {
                cred: Sender::arrived(sender, targets)?,
                groups: groups.as_slice().into(),
            })),
            None => None,
        };
        let mut state = self.state.lock();
        (state.role, state.peer) = (role, peer);
        Ok(())
    }
}

/// Whether this kernel has what the socket `left` says of itself. This takes no
/// memory.
pub fn check(left: &parts::UnixSocket) -> Result<(), Why> {
    Settings::arrived(&left.options)?;
    error_again(left.error)?;
    let attributes = left.attributes.iter();
    let attributes = attributes.map(|own| (&own.name.0[..], &own.value.0[..]));
    SocketXattrs::check(attributes).map_err(|_| Why::Value(NO_FILE))
}

const NO_FILE: &str = "a file that no socket has";

/// Makes `inode` what `file` says, with these `attributes`.
fn own(inode: &OwnedInode, file: &Nameless, attributes: &[parts::Attribute]) -> Result<(), Errno> {
    let Nameless {
        inode: _,
        user,
        group,
        mode,
    } = *file;
    inode.setattr(&SetAttr {
        uid: Some(user),
        gid: Some(group),
        perm: Some(mode),
        ..SetAttr::default()
    })?;
    let own = inode.socket_xattrs().ok_or(Errno::EOPNOTSUPP)?;
    for parts::Attribute { name, value } in attributes {
        own.set(&name.0, &value.0, 0)?;
    }
    Ok(())
}

/// Gives the sockets the messages of `record`, with the files that go with
/// them.
pub fn fill(
    record: &Record,
    socket: impl Fn(u32) -> Result<Arc<Socket>, Why>,
    file: impl Fn(u32) -> Result<Arc<OpenFile>, Why>,
    targets: &Targets,
) -> Result<(), Why> {
    let mut last = None;
    for Messages {
        socket: number,
        messages,
    } in &record.messages
    {
        let mut bytes = match last.take() {
            Some((before, bytes)) if before == *number => bytes,
            _ => record.waiting_in(&Holder::unix(*number)),
        };
        let own = socket(*number)?;
        // Out of the socket, so that it does not grow under the lock.
        let mut queue = mem::take(&mut own.state.lock().queue);
        let room = queue.try_reserve(messages.len());
        room.map_err(|_| Why::NoMemory)?;
        let mut cost = 0;
        for left in messages {
            let message = Message::arrived(left, &mut bytes, &socket, &file, targets)?;
            cost += message.cost();
            queue.push_back(message);
            reschedule_if_needed();
        }
        let mut state = own.state.lock();
        state.queued += cost;
        state.queue = queue;
        drop(state);
        last = Some((*number, bytes));
    }
    Ok(())
}

impl Message {
    fn arrived(
        left: &parts::Message,
        bytes: &mut Reader<'_>,
        socket: impl Fn(u32) -> Result<Arc<Socket>, Why>,
        file: impl Fn(u32) -> Result<Arc<OpenFile>, Why>,
        targets: &Targets,
    ) -> Result<Self, Why> {
        // Without `..`, as whoever adds a field has to see to it here.
        let parts::Message {
            len,
            taken,
            is_peeked,
            files,
            counts_for,
            counts,
            sender,
            from,
            at,
            sent_by,
        } = left;
        let mut message = Self {
            data: buffer_of(bytes, *len as usize)?,
            taken: *taken as usize,
            peeked: *is_peeked,
            rights: files
                .iter()
                .map(|&number| file(number))
                .collect::<Result<_, _>>()?,
            _in_flight: InFlight::arrived(*counts_for, *counts),
            _charge: None,
            sender: match sender {
                Some(sender) => Some(Sender::arrived(sender, targets)?),
                None => None,
            },
            from: Address::arrived(from),
            at: at.map(Duration::from_nanos),
        };
        if *sent_by != 0 {
            let charge = message.cost();
            let total = socket(*sent_by)?.outstanding.clone();
            total.fetch_add(charge, Ordering::Relaxed);
            message._charge = Some(Charge {
                total,
                bytes: charge,
            });
        }
        Ok(message)
    }
}
