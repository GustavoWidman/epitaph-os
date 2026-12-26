//! Sockets of TCP in the record of the programs that the next kernel goes on
//! with. Those who wait at one make their calls again there.
//!
//! The patterns here name every field and have no `..`: whoever adds one has
//! to say whether it goes on or stands in the way.

pub mod connection;

use alloc::{format, string::String, sync::Arc, vec::Vec};
use core::{net::SocketAddr, sync::atomic::Ordering};

use abi::Errno;
use handover::{
    parts::{
        HoldMarks, Nameless, PortHold, PortRights, PortShare, TcpConnection, TcpEnds, TcpHandshake,
        TcpLife, TcpListener, TcpMarks, TcpOptions, TcpStage,
    },
    waiting::Writer,
    Record, Why,
};
use net::{
    tcp::{parts::Parts, Room, State as TcpState},
    Instant,
};
use vfs::SetAttr;

pub(super) use self::connection::{clock, clock_again};
use self::connection::{Around, Queues};
use super::{
    now, orphans::Orphan, table::Key, Choice, Connection, Listen, Locked, Options, Parent, Phase,
    State, TcpSocket,
};
use crate::{
    cgroup::PacketFilters,
    fs::nameless::kept_socket_inode,
    inet::{
        pair::Pair,
        ports::{Held, Hold, Holder, Place, Places, Rights},
        record::{address, address_again, is_there_anew},
        Common, Family, Queue,
    },
    kexec::{
        memory::{ask, gather, list_of, push},
        programs::refused,
    },
    namespace::{Net, NetNs},
    sched::reschedule_if_needed,
    time::nanos,
};

/// A generation before that of any configuration of a kernel. What was found
/// with it is looked for again.
const NO_GENERATION: u64 = 0;

/// Lines for the connections that no program has and that the record has no
/// place for.
pub fn in_the_way() -> Result<Vec<String>, Errno> {
    let mut lines = Vec::new();
    for socket in Net::INITIAL.inet.connections.open()? {
        if !socket.state.lock().released {
            continue;
        }
        if let (Some(why), Some((local, remote))) =
            (socket.why_not_kept(), socket.connection_addresses())
        {
            push(
                &mut lines,
                format!("one from {local} to {remote}, of no program, {why}"),
            )?;
        }
    }
    Ok(lines)
}

/// Who has a number in a record.
pub trait Numbers {
    fn number_of(&self, socket: &Arc<TcpSocket>) -> Result<u32, Errno>;
}

impl TcpSocket {
    /// What the record has no place for in the socket.
    pub fn why_not_kept(&self) -> Option<&'static str> {
        if !self.net.is_initial() {
            return Some("is of another network namespace");
        }
        if self.inode.socket_xattrs().is_some_and(|all| all.has_more()) {
            return Some("has attributes that a program set");
        }
        let is_served = self.is_served.load(Ordering::Relaxed);
        if is_served || self.destination.is_set() {
            return Some("is served by a program that makes calls of Epitaph's own");
        }
        let state = self.state.lock();
        if state.parent.as_ref().is_some_and(|own| !own.listens()) {
            return Some("begins at one that does not listen any more");
        }
        if let Some((_, SocketAddr::V6(remote))) = state.hashed {
            if !is_there_anew(remote.scope_id()) {
                return Some("has its peer on another interface than lo");
            }
        }
        if state.filter.is_set() || state.filter.locked() {
            return Some("has a filter");
        }
        state.options.common.why_not_kept()
    }

    /// The connections in its accept queue.
    pub fn accept_queue(&self) -> Result<Vec<Arc<Self>>, Errno> {
        let mut queue = Vec::new();
        gather(&mut queue, |take| {
            if let Phase::Listening(listen) = &self.state.lock().phase {
                listen.queue.iter().for_each(take);
            }
        })?;
        Ok(queue)
    }

    /// Adds the socket to `record`, with its connection and the bytes of that.
    /// Its place at its port is among `places`, and those that it names have a
    /// number among `numbers`.
    pub fn record(
        &self,
        number: u32,
        places: &Places<Self>,
        numbers: &impl Numbers,
        record: &mut Record,
    ) -> Result<(), Errno> {
        if let Some(why) = self.why_not_kept() {
            return Err(refused(&format_args!("a socket {why}")));
        }
        let sockets = &mut record.tcp_sockets;
        leave(
            self.record_socket(number, places, numbers, sockets)?,
            record,
        )
    }

    /// Adds the socket to `sockets`, and returns its connection if it has one.
    #[inline(never)]
    fn record_socket(
        &self,
        number: u32,
        places: &Places<Self>,
        numbers: &impl Numbers,
        sockets: &mut Vec<handover::parts::TcpSocket>,
    ) -> Result<Vec<(Parts, Around)>, Errno> {
        let Self {
            family,
            state: _,
            inode,
            // What somebody delivers now is lost, as on any network that is
            // quiet.
            order: _,
            // Nobody waits.
            head: _,
            // It is the first one.
            net: _,
            me: _,
            // Those of one that it has would stand in the way.
            is_served: _,
            destination: _,
            // The next kernel makes a pair of the two ends again.
            offer: _,
            // Nothing is on its way out.
            memory: _,
        } = self;
        let meta = inode.metadata();
        let file = Nameless {
            inode: inode.ino,
            user: meta.uid,
            group: meta.gid,
            mode: inode.perm(),
        };
        let group = self.state.lock().group.clone();
        let place = places.of(self);
        let mut waiting = Vec::new();
        for child in &self.accept_queue()? {
            push(&mut waiting, numbers.number_of(child)?)?;
        }
        // From here on nothing may ask for memory, as interrupts wait for the
        // lock: the timers of connections go on.
        let (state, parts) = self.taken_apart()?;
        let State {
            groups,
            phase,
            local,
            port,
            chosen,
            options,
            hashed,
            group: _,
            // The file has neither a notice nor a filter.
            notice: _,
            filter: _,
            // A socket with a file has it until that is closed.
            hold: _,
            // The connection has these.
            is_connecting: _,
            orphan: _,
            read_shut: _,
            no_space: _,
            parent: _,
            released: _,
            pair: _,
            local_path: _,
            defer_until: _,
            deferrals: _,
            // They follow from the connection.
            timer: _,
            counted: _,
            direct: _,
            cpu: _,
            share: _,
            // As for `order`.
            waiting: _,
        } = &*state;
        let life = match phase {
            Phase::Connected(_) => TcpLife::Connected,
            _ if state.has_left_over() => {
                return Err(refused(&"a socket with something left of a connection"));
            }
            Phase::Idle => TcpLife::New,
            Phase::Listening(listen) => TcpLife::Listens(listen.recorded(waiting)?),
        };
        let hold = match (port, place, state.address()) {
            (None, None, _) => None,
            (Some(Held::Own), Some(place), Some(own)) => {
                let Place {
                    number,
                    port,
                    hold,
                    is_connected,
                } = *place;
                let fits = port == own.port()
                    && hold.addr == own.ip()
                    && is_connected == matches!(life, TcpLife::Connected)
                    && hold.listening == matches!(life, TcpLife::Listens(_));
                if !fits {
                    return Err(refused(&"a socket that has its port in another way"));
                }
                let rights = rights_of(&hold);
                Some(PortShare::Own(PortHold {
                    place: number,
                    rights,
                }))
            }
            (Some(Held::Counted(rights, user)), None, _) if rights.family == *family => {
                Some(PortShare::Counted(port_rights(*rights, *user)))
            }
            _ => return Err(refused(&"a socket that is not among those at its port")),
        };
        let around = Around {
            socket: number,
            stage: state.stage(numbers)?,
            marks: state.marks(),
            found_at: hashed.map(ends),
        };
        let groups = groups.clone();
        let mut socket = handover::parts::TcpSocket {
            number,
            file,
            is_v6: *family == Family::V6,
            options: options.common.recorded(),
            own_options: options.recorded(),
            groups: Vec::new(),
            local: local.map(address),
            hold,
            has_chosen_port: *chosen,
            life,
            control_group: group.number(),
        };
        drop(state);
        let groups = groups.as_deref().unwrap_or_default();
        socket.groups = list_of(groups.len())?;
        socket.groups.extend_from_slice(groups);
        push(sockets, socket)?;
        let mut connection = Vec::new();
        if let Some(parts) = parts {
            push(&mut connection, (parts, around))?;
        }
        Ok(connection)
    }

    /// Its state, with what came without segments taken in, and the parts of its
    /// connection as it is then.
    fn taken_apart(&self) -> Result<(Locked<'_>, Option<Parts>), Errno> {
        let mut room = Room::default();
        loop {
            let state = self.look();
            let Phase::Connected(connection) = &state.phase else {
                return Ok((state, None));
            };
            if let Some(parts) = connection.parts(now(), &mut room) {
                return Ok((state, Some(parts)));
            }
            drop(state);
            ask(|| room.grow())?;
        }
    }

    /// The socket `left`, whose connection is `connection` if it has one, with
    /// the bytes in `record`. Nothing finds it yet, which [`enter`] sees to.
    pub fn arrived(left: &handover::parts::TcpSocket, record: &Record) -> Result<Arc<Self>, Why> {
        let handover::parts::TcpSocket {
            number,
            file,
            is_v6,
            options,
            own_options,
            groups,
            local,
            // It takes these in `enter`.
            hold: _,
            has_chosen_port,
            life,
            control_group,
        } = left;
        let family = match is_v6 {
            true => Family::V6,
            false => Family::V4,
        };
        let options = Options::arrived(own_options, Common::arrived(options)?);
        let groups = (!groups.is_empty()).then(|| Arc::from(&groups[..]));
        let net = NetNs::INITIAL;
        let inode = kept_socket_inode(file.inode, family.protocol_name());
        let owner = SetAttr {
            uid: Some(file.user),
            gid: Some(file.group),
            perm: Some(file.mode),
            ..SetAttr::default()
        };
        let set = inode.setattr(&owner);
        set.map_err(|_| Why::Value("an owner that no socket has"))?;
        let group = PacketFilters::of_group(*control_group);
        let socket = Self::with_inode(family, &net, options, group, groups, inode);
        {
            let mut state = socket.state.lock();
            state.local = local.as_ref().map(address_again);
            state.chosen = *has_chosen_port;
            match life {
                TcpLife::New => {}
                TcpLife::Listens(TcpListener {
                    backlog,
                    // They come once all are there.
                    queue: _,
                }) => state.phase = Phase::Listening(Listen::new(*backlog as usize)),
                TcpLife::Connected => {
                    let left = connection_of(record, *number)?;
                    state.phase = Phase::Connected(made_again(left, record)?);
                    state.go_on_as(left);
                }
            }
            if !state.released {
                state.hold = Some(net);
            }
        }
        Ok(socket)
    }

    /// Goes on after the network was quiet since `quiet`.
    fn go_on(&self, quiet: Instant) {
        let mut out = Queue::new(&self.net);
        {
            let mut state = self.state.lock();
            if state.hashed.is_none() {
                return;
            }
            let at = now();
            // As long as the peer could say nothing, nobody waited for it.
            let pause = at.since(quiet);
            state.defer_until = state.defer_until.map(|until| until + pause);
            let sender = state.sender();
            if let Some((connection, waiting)) = state.connected() {
                connection.resume(quiet, at, &mut self.ordered(waiting, &mut out, sender));
            }
            self.arm(&mut state);
        }
        out.flush();
    }
}

/// Adds the connections that consist of `parts` to `record`, with their bytes.
/// The next kernel has to be able to make one of that, so this one does so
/// first.
///
/// A connection is large and the stack is not, so they are in a list, and each
/// step has one for itself alone.
fn leave(mut parts: Vec<(Parts, Around)>, record: &mut Record) -> Result<(), Errno> {
    let errno = |why| match why {
        Why::NoMemory => Errno::ENOMEM,
        why => refused(&handover::Error {
            part: "a TCP connection",
            why,
        }),
    };
    let connections = &mut record.tcp_connections;
    while let Some(queues) = add(&mut parts, connections).map_err(errno)? {
        let left = connections.last().ok_or(Errno::EINVAL)?;
        let holder = handover::parts::Holder::connection(left.socket);
        let mut writer = Writer::new(&mut record.waiting, holder);
        for piece in queues.pieces() {
            writer.add(piece.as_slice()).map_err(errno)?;
            reschedule_if_needed();
        }
        can_be_made(left, queues).map_err(errno)?;
    }
    Ok(())
}

/// Adds the last connection of `parts` to `all`, and returns its bytes.
#[inline(never)]
fn add(
    parts: &mut Vec<(Parts, Around)>,
    all: &mut Vec<TcpConnection>,
) -> Result<Option<Queues>, Why> {
    let Some((parts, around)) = parts.pop() else {
        return Ok(None);
    };
    let (left, queues) = connection::recorded(parts, around)?;
    push(all, left).map_err(|_| Why::NoMemory)?;
    Ok(Some(queues))
}

#[inline(never)]
fn can_be_made(left: &TcpConnection, queues: Queues) -> Result<(), Why> {
    again(left, queues).map(drop)
}

/// The connection `left`, with the bytes in `record`.
#[inline(never)]
fn made_again(left: &TcpConnection, record: &Record) -> Result<Connection, Why> {
    let mut bytes = record.waiting_in(&handover::parts::Holder::connection(left.socket));
    again(left, Queues::arrived(left, &mut bytes)?)
}

fn again(left: &TcpConnection, queues: Queues) -> Result<Connection, Why> {
    let parts = connection::parts_again(left, queues)?;
    Connection::from_parts(parts).map_err(|wrong| Why::Value(wrong.0))
}

fn connection_of(record: &Record, socket: u32) -> Result<&TcpConnection, Why> {
    let all = &record.tcp_connections;
    let at = all.binary_search_by_key(&socket, |connection| connection.socket);
    let at = at.map_err(|_| Why::Value("one without its connection"))?;
    Ok(&all[at])
}

fn ends((local, remote): Key) -> TcpEnds {
    TcpEnds {
        local: address(local),
        remote: address(remote),
    }
}

pub(super) fn key_again(left: &TcpEnds) -> Key {
    let TcpEnds { local, remote } = left;
    (address_again(local), address_again(remote))
}

impl State {
    /// Whether one without a connection has something that only those with one
    /// have.
    fn has_left_over(&self) -> bool {
        self.released
            || self.is_connecting
            || self.counted
            || self.read_shut
            || self.orphan.is_some()
            || self.hashed.is_some()
            || self.timer.is_some()
            || self.parent.is_some()
            || self.pair.is_some()
            || self.waiting.is_some()
    }

    /// Who has the connection.
    fn stage(&self, numbers: &impl Numbers) -> Result<TcpStage, Errno> {
        if !self.released {
            return Ok(TcpStage::Open);
        }
        if self.orphan.is_some() {
            return Ok(TcpStage::Orphan);
        }
        let Some(parent) = &self.parent else {
            // The record has to have it in the queue of a listener.
            return Ok(TcpStage::Waits);
        };
        let Parent {
            listener,
            // The listener has them.
            gate: _,
            group: _,
        } = parent;
        let listener = listener.upgrade().ok_or(Errno::EAGAIN)?;
        Ok(TcpStage::Begins(TcpHandshake {
            listener: numbers.number_of(&listener)?,
            deferred_until: self.defer_until.map(Instant::nanos),
            deferrals: self.deferrals,
        }))
    }

    fn marks(&self) -> TcpMarks {
        let marks = [
            (self.is_connecting, TcpMarks::IS_CONNECTING),
            (self.read_shut, TcpMarks::IS_READ_SHUT),
            (self.no_space, TcpMarks::LACKS_ROOM),
            (self.local_path.is_some(), TcpMarks::IS_LOCAL),
            (self.pair.is_some(), TcpMarks::IS_PAIRED),
        ];
        let on = marks.into_iter().filter(|(is_on, _)| *is_on);
        on.fold(TcpMarks::default(), |all, (_, mark)| all.with(mark))
    }

    /// Takes over what the last kernel knew of the connection `left` besides.
    fn go_on_as(&mut self, left: &TcpConnection) {
        let is_on = |mark| left.marks.contains(mark);
        self.is_connecting = is_on(TcpMarks::IS_CONNECTING);
        self.read_shut = is_on(TcpMarks::IS_READ_SHUT);
        self.no_space = is_on(TcpMarks::LACKS_ROOM);
        self.local_path = is_on(TcpMarks::IS_LOCAL).then_some(NO_GENERATION);
        self.released = left.stage != TcpStage::Open;
        match &left.stage {
            TcpStage::Open | TcpStage::Waits => {}
            TcpStage::Orphan => self.orphan = Some(Orphan::begin()),
            TcpStage::Begins(TcpHandshake {
                // It comes once all are there.
                listener: _,
                deferred_until,
                deferrals,
            }) => {
                self.defer_until = deferred_until.map(Instant);
                self.deferrals = *deferrals;
            }
        }
    }
}

/// The sockets of a record with their numbers, in the order of those.
type Numbered = [(u32, Arc<TcpSocket>)];

/// Has everybody find the sockets that `record` has, which are `sockets`: at
/// their ports, by the addresses of their connections, and in the queues of
/// those that listen.
pub fn enter(record: &Record, sockets: &Numbered) -> Result<(), Why> {
    let get = |number: u32| {
        let at = sockets.binary_search_by_key(&number, |(number, _)| *number);
        let at = at.map_err(|_| Why::Value("no such socket"))?;
        Ok(&sockets[at].1)
    };
    take_ports(record, sockets)?;
    let net = &Net::INITIAL;
    let connections = &net.inet.connections;
    for left in &record.tcp_connections {
        let socket = get(left.socket)?;
        if let Some(found_at) = &left.found_at {
            let key = key_again(found_at);
            let added = connections.add(net, key, socket.clone(), Choice::Automatic);
            added.map_err(|_| Why::Value("two with the same addresses"))?;
            socket.state.lock().hashed = Some(key);
        }
        if let TcpStage::Begins(handshake) = &left.stage {
            get(handshake.listener)?.takes_half_open(socket)?;
        }
        reschedule_if_needed();
    }
    for left in &record.tcp_sockets {
        let TcpLife::Listens(TcpListener { backlog: _, queue }) = &left.life else {
            continue;
        };
        let listener = get(left.number)?;
        for number in queue {
            let child = get(*number)?.clone();
            if let Phase::Listening(listen) = &mut listener.state.lock().phase {
                listen.push(child);
            }
        }
    }
    for left in &record.tcp_closed {
        connections.close_again(net, left)?;
        reschedule_if_needed();
    }
    for left in &record.tcp_connections {
        if left.marks.contains(TcpMarks::IS_PAIRED) {
            get(left.socket)?.pair_again();
        }
    }
    Ok(())
}

/// Has the connections in `record`, which are those of `sockets`, go on after
/// the network was quiet since `quiet`.
pub fn go_on(sockets: &Numbered, quiet: Instant) {
    for (_, socket) in sockets {
        socket.go_on(quiet);
        reschedule_if_needed();
    }
    Net::INITIAL.inet.connections.go_on(&Net::INITIAL);
}

impl TcpSocket {
    /// `child` is in its handshake with this one, which listens.
    fn takes_half_open(&self, child: &Self) -> Result<(), Why> {
        let parent = {
            let mut state = self.state.lock();
            let group = self.reuseport_group(&state);
            let Phase::Listening(listen) = &mut state.phase else {
                return Err(Why::Value("one that nobody listens for"));
            };
            listen.half_open += 1;
            Parent {
                listener: self.me.clone(),
                gate: listen.gate.clone(),
                group,
            }
        };
        child.state.lock().parent = Some(parent);
        Ok(())
    }

    /// Makes a pair of the connection and the one of its peer on this machine,
    /// if neither has one. The bytes that one had are in the queues.
    fn pair_again(&self) {
        let mut state = self.state.lock();
        let (Phase::Connected(connection), None) = (&state.phase, &state.pair) else {
            return;
        };
        let begins = connection.state() == TcpState::SynReceived;
        let (pair, end) = Pair::new(self.as_end(&state), connection.begins());
        end.go_on_from(connection);
        let other = self.other_end(&state, connection);
        state.pair = Some(end);
        drop(state);
        if other.is_some_and(|other| other.join_again(&pair)) {
            return;
        }
        match begins {
            // The one that connects has not heard of it yet.
            true => *self.offer.lock() = Some(pair),
            false => self.state.lock().pair = None,
        }
    }

    /// Joins `pair` if that is of the peer of its connection.
    fn join_again(&self, pair: &Arc<Pair>) -> bool {
        let mut state = self.state.lock();
        let Phase::Connected(connection) = &state.phase else {
            return false;
        };
        if state.pair.is_some() || !connection.state().synchronized() {
            return false;
        }
        let end = pair.clone().join(self.as_end(&state), connection.begins());
        let Some(end) = end else {
            return false;
        };
        end.go_on_from(connection);
        state.pair = Some(end);
        true
    }
}

/// Puts the `sockets` of `record` at their ports, each at the place that it had
/// there, as that says who of several gets a connection.
fn take_ports(record: &Record, sockets: &Numbered) -> Result<(), Why> {
    let ports = &Net::INITIAL.inet.tcp;
    let mut own = list_of(sockets.len()).map_err(|_| Why::NoMemory)?;
    for (left, (_, socket)) in record.tcp_sockets.iter().zip(sockets) {
        let (Some(hold), Some(local)) = (&left.hold, &left.local) else {
            continue;
        };
        let connection = match left.life {
            TcpLife::Connected => Some(connection_of(record, left.number)?),
            TcpLife::Listens(_) | TcpLife::New => None,
        };
        // A connection has the port with its own address, not a wildcard.
        let found_at = connection.and_then(|own| own.found_at.as_ref());
        let addr = found_at.map_or(local, |ends| &ends.local);
        let addr = address_again(addr).ip();
        match hold {
            PortShare::Own(PortHold { place, rights }) => {
                let (rights, user) = rights_again(rights, socket.family);
                let holder = Holder {
                    hold: Hold {
                        listening: matches!(left.life, TcpLife::Listens(_)),
                        ..rights.hold(addr, Some(user))
                    },
                    remote: connection.map(|own| address_again(&own.ends.remote)),
                    socket: Arc::downgrade(socket),
                };
                own.push((local.port, *place, holder, socket));
            }
            PortShare::Counted(rights) => {
                let (rights, user) = rights_again(rights, socket.family);
                ports.count(local.port, rights.hold(addr, Some(user)));
                socket.state.lock().port = Some(Held::Counted(rights, user));
            }
        }
    }
    handover::sort_by_key(&mut own, |(port, place, ..)| (*port, *place));
    for (port, _, holder, socket) in own {
        let added = ports.add_as_before(port, holder);
        added.map_err(|_| Why::NoMemory)?;
        socket.state.lock().port = Some(Held::Own);
    }
    Ok(())
}

fn rights_of(hold: &Hold) -> PortRights {
    let Hold {
        // The socket has these.
        addr: _,
        v6,
        listening: _,
        device,
        uid,
        v6only,
        reuseaddr,
        reuseport,
    } = *hold;
    let rights = Rights {
        family: match v6 {
            true => Family::V6,
            false => Family::V4,
        },
        v6only,
        reuseaddr,
        reuseport,
        device,
    };
    // Only a closed connection is nobody's.
    port_rights(rights, uid.unwrap_or(0))
}

pub(super) fn port_rights(rights: Rights, user: u32) -> PortRights {
    let Rights {
        // That of the socket.
        family: _,
        v6only,
        reuseaddr,
        reuseport,
        device,
    } = rights;
    let mut marks = HoldMarks::default();
    for (is_on, mark) in [
        (v6only, HoldMarks::V6_ONLY),
        (reuseaddr, HoldMarks::REUSE_ADDRESS),
        (reuseport, HoldMarks::REUSE_PORT),
    ] {
        if is_on {
            marks = marks.with(mark);
        }
    }
    PortRights {
        user,
        device,
        marks,
    }
}

/// What a socket of `family` has of its port, and the user whose it is.
pub(super) fn rights_again(left: &PortRights, family: Family) -> (Rights, u32) {
    let PortRights {
        user,
        device,
        marks,
    } = *left;
    let rights = Rights {
        family,
        v6only: marks.contains(HoldMarks::V6_ONLY),
        reuseaddr: marks.contains(HoldMarks::REUSE_ADDRESS),
        reuseport: marks.contains(HoldMarks::REUSE_PORT),
        device,
    };
    (rights, user)
}

impl Listen {
    /// What it is, with the numbers of those in its queue, which are `waiting`.
    fn recorded(&self, waiting: Vec<u32>) -> Result<TcpListener, Errno> {
        let Self {
            backlog,
            queue,
            // Those say it themselves.
            half_open: _,
            // It follows from the others.
            gate: _,
        } = self;
        if waiting.len() != queue.len() {
            return Err(Errno::EAGAIN);
        }
        Ok(TcpListener {
            backlog: u32::try_from(*backlog).unwrap_or(u32::MAX),
            queue: waiting,
        })
    }
}

impl Options {
    fn recorded(&self) -> TcpOptions {
        let Self {
            // They have a section of their own.
            common: _,
            nodelay,
            cork,
            keep_idle,
            keep_interval,
            keep_count,
            defer_accept,
            syn_count,
            max_segment,
            user_timeout,
            fastopen,
            linger2,
            window_clamp,
            quickack,
            notsent_lowat,
            arrived_tos,
        } = *self;
        TcpOptions {
            has_no_delay: nodelay,
            is_corked: cork,
            has_quick_ack: quickack,
            keep_times: [keep_idle, keep_interval].map(|time| time.map(nanos)),
            keep_count,
            defer_accept,
            syn_count,
            max_segment,
            user_timeout,
            fast_open: fastopen,
            linger2,
            window_clamp,
            unsent_low_water: notsent_lowat,
            arrived_type_of_service: arrived_tos,
        }
    }

    fn arrived(left: &TcpOptions, common: Common) -> Self {
        let TcpOptions {
            has_no_delay,
            is_corked,
            has_quick_ack,
            keep_times,
            keep_count,
            defer_accept,
            syn_count,
            max_segment,
            user_timeout,
            fast_open,
            linger2,
            window_clamp,
            unsent_low_water,
            arrived_type_of_service,
        } = *left;
        let [keep_idle, keep_interval] =
            keep_times.map(|time| time.map(core::time::Duration::from_nanos));
        Self {
            common,
            nodelay: has_no_delay,
            cork: is_corked,
            keep_idle,
            keep_interval,
            keep_count,
            defer_accept,
            syn_count,
            max_segment,
            user_timeout,
            fastopen: fast_open,
            linger2,
            window_clamp,
            quickack: has_quick_ack,
            notsent_lowat: unsent_low_water,
            arrived_tos: arrived_type_of_service,
        }
    }
}
