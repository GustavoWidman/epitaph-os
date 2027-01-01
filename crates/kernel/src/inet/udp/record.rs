//! Sockets of UDP in the record of the programs that the next kernel goes on
//! with. Those who wait at one make their calls again there.
//!
//! The patterns here name every field and have no `..`: whoever adds one has
//! to say whether it goes on or stands in the way.

use alloc::{sync::Arc, vec::Vec};
use core::mem;

use abi::Errno;
use handover::{
    parts::{self, Datagram, Datagrams, PortHold, UdpHold},
    waiting::{Reader, Writer},
    Record, Why,
};
use net::Payload;

use super::{protocol_name, Inbox, Message, State, UdpSocket};
use crate::{
    cgroup::PacketFilters,
    inet::{
        errors::Errors,
        filter::Filter,
        ports::{Holder, Place, Places},
        record::{
            address, address_again, file, host, host_again, inode_again, record_attributes,
            rights_again, rights_of,
        },
        Arrival, Common, Family, Owner,
    },
    kexec::{
        memory::{buffer_of, list_of, push},
        programs::refused,
    },
    namespace::{Net, NetNs},
    sched::reschedule_if_needed,
    stamp::Last,
};

impl UdpSocket {
    /// What the record has no place for in the socket.
    pub fn why_not_kept(&self) -> Option<&'static str> {
        if self.group.is_lost() {
            return Some("keeps to the BPF programs of a control group that is gone");
        }
        let state = self.state.lock();
        let is_begun = state.pending.is_some();
        is_begun.then_some("has a datagram that waits for the rest of it")
    }

    /// Adds the socket to `record`, with its queues. It is in the namespace
    /// with the number `net`, and its place at its port is among `places`.
    pub fn record(
        &self,
        number: u32,
        net: u32,
        places: &Places<Self>,
        record: &mut Record,
    ) -> Result<(), Errno> {
        if let Some(why) = self.why_not_kept() {
            return Err(refused(&format_args!("a socket {why}")));
        }
        // Under the lock nothing may take memory. Nobody looks at the queues
        // meanwhile and nothing comes, as the programs and the network are quiet.
        let (inbox, errors) = {
            let mut state = self.state.lock();
            (mem::take(&mut state.inbox), mem::take(&mut state.errors))
        };
        let holder = parts::Holder::udp(number);
        let filter = self.filter().record(&holder, record);
        let left = filter
            .and_then(|()| record_attributes(&self.inode, &holder, record))
            .and_then(|()| self.record_with((number, net), places, (&inbox, &errors), record));
        let mut state = self.state.lock();
        (state.inbox, state.errors) = (inbox, errors);
        drop(state);
        left
    }

    fn record_with(
        &self,
        (number, net): (u32, u32),
        places: &Places<Self>,
        (inbox, errors): (&Inbox, &Errors),
        record: &mut Record,
    ) -> Result<(), Errno> {
        let Self {
            me: _,
            family,
            // No file is of the socket of a tunnel.
            tunnel: _,
            // The caller has its number.
            net: _,
            _hold: _,
            // The next kernel knows it by its number, and has its programs.
            group,
            groups,
            state: _,
            // Nobody waits.
            head: _,
            inode,
            // Nothing is on its way out.
            buffer: _,
            // The queue says so again.
            is_served: _,
        } = self;
        let holder = parts::Holder::udp(number);
        // A program that did not ask for batches reads each datagram by itself.
        let together = self.state.lock().batches;
        let waiting = inbox.record(&holder, together, record)?;
        let (error, path) = errors.record(&holder, record)?;
        let joined = self.net.inet.groups.recorded(inode.ino)?;
        let mut other_groups = list_of(groups.as_deref().map_or(0, <[u32]>::len))?;
        other_groups.extend(groups.iter().flat_map(|groups| groups.iter()));
        let control_group = group.number();
        let state = self.state.lock();
        let hold = self.recorded_hold(&state, places)?;
        let State {
            local,
            remote,
            // It is looked for again.
            local_path: _,
            // They follow from the group.
            ingress: _,
            egress: _,
            options,
            // These two are in sections of their own.
            inbox: _,
            errors: _,
            last,
            read_shut,
            write_shut,
            drops,
            // The same.
            filter: _,
            // It stands in the way.
            pending: _,
            wildcard,
            picked,
            segment,
            batches,
            cork,
            next_id,
        } = &*state;
        let socket = parts::UdpSocket {
            number,
            net,
            file: file(inode),
            is_v6: *family == Family::V6,
            options: options.recorded(),
            groups: other_groups,
            control_group,
            local: local.map(address),
            hold,
            has_chosen_port: !*picked,
            remote: remote.map(address),
            wildcard: wildcard.map(host),
            is_read_shut: *read_shut,
            is_write_shut: *write_shut,
            drops: *drops,
            segment: *segment,
            takes_batches: *batches,
            is_corked: *cork,
            next_sent: *next_id,
            last_read: last.recorded(),
            error,
            path,
            joined,
            waiting,
        };
        drop(state);
        push(&mut record.udp_sockets, socket)
    }

    /// What it has of its port, if it has one.
    fn recorded_hold(
        &self,
        state: &State,
        places: &Places<Self>,
    ) -> Result<Option<UdpHold>, Errno> {
        let port = state.local.map_or(0, |local| local.port());
        let place = match (port, places.of(self)) {
            (0, None) => return Ok(None),
            (1.., Some(place)) => place,
            _ => return Err(refused(&"a socket that is not among those at its port")),
        };
        let Place {
            number,
            port: held,
            hold,
            is_connected,
        } = *place;
        if held != port || is_connected != state.remote.is_some() || hold.listening {
            return Err(refused(&"a socket that has its port in another way"));
        }
        Ok(Some(UdpHold {
            host: host(hold.addr),
            port: PortHold {
                place: number,
                rights: rights_of(&hold),
            },
        }))
    }

    /// The socket `left` in `net`, with its queues out of `record`. Nothing
    /// finds it yet, which [`enter`] sees to.
    pub fn arrived(left: &parts::UdpSocket, net: NetNs, record: &Record) -> Result<Arc<Self>, Why> {
        let parts::UdpSocket {
            number,
            net: _,
            file,
            is_v6,
            options,
            groups,
            control_group,
            local,
            // It takes this in `enter`, and is in its groups in `go_on`.
            hold: _,
            joined: _,
            has_chosen_port,
            remote,
            wildcard,
            is_read_shut,
            is_write_shut,
            drops,
            segment,
            takes_batches,
            is_corked,
            next_sent,
            last_read,
            error,
            path,
            // The inbox counts them.
            waiting: _,
        } = left;
        let family = match is_v6 {
            true => Family::V6,
            false => Family::V4,
        };
        let holder = parts::Holder::udp(*number);
        let options = Common::arrived(options)?;
        let inbox = Inbox::arrived(&holder, record)?;
        let errors = Errors::arrived(record.sent_by(&holder), *error, path.as_ref())?;
        let filter = Filter::arrived(&holder, record)?;
        let inode = inode_again(file, protocol_name(family), record.attributes_of(&holder))?;
        let socket = Arc::new_cyclic(|me| Self {
            groups: (!groups.is_empty()).then(|| Arc::from(&groups[..])),
            ..Self::bare(
                me,
                family,
                Owner::default(),
                (Net::clone(&net), Some(net)),
                PacketFilters::of_group(*control_group),
                inode,
            )
        });
        {
            let mut state = socket.state.lock();
            state.options = options;
            state.filter = filter;
            (state.inbox, state.errors) = (inbox, errors);
            state.local = local.as_ref().map(address_again);
            state.remote = remote.as_ref().map(address_again);
            state.wildcard = wildcard.as_ref().map(host_again);
            state.picked = !has_chosen_port;
            state.read_shut = *is_read_shut;
            state.write_shut = *is_write_shut;
            state.drops = *drops;
            state.segment = *segment;
            state.batches = *takes_batches;
            state.cork = *is_corked;
            state.next_id = *next_sent;
            state.last = Last::arrived(*last_read);
        }
        Ok(socket)
    }
}

/// The sockets of a record with their numbers, in the order of those.
type Numbered = [(u32, Arc<UdpSocket>)];

/// Puts the `sockets` of `record` at their ports, each at the place that it had
/// there, as that says who of several gets a datagram.
pub fn enter(record: &Record, sockets: &Numbered) -> Result<(), Why> {
    let mut own = list_of(sockets.len()).map_err(|_| Why::NoMemory)?;
    for (left, (_, socket)) in record.udp_sockets.iter().zip(sockets) {
        let (Some(UdpHold { host, port }), Some(local)) = (&left.hold, &left.local) else {
            continue;
        };
        let PortHold { place, rights } = port;
        let (rights, user) = rights_again(rights, socket.family);
        let holder = Holder {
            hold: rights.hold(host_again(host), Some(user)),
            remote: left.remote.as_ref().map(address_again),
            socket: Arc::downgrade(socket),
        };
        own.push((local.port, *place, holder, socket));
    }
    // Those of one namespace need not be together, as each has ports of its
    // own.
    handover::sort_by_key(&mut own, |(port, place, ..)| (*port, *place));
    for (port, _, holder, socket) in own {
        let ports = &socket.net.inet.udp;
        let added = match holder.remote {
            Some(peer) => ports.add_connected_as_before(port, peer, holder),
            None => ports.add_as_before(port, holder),
        };
        added.map_err(|_| Why::NoMemory)?;
    }
    Ok(())
}

/// Has the `sockets` of `record` be in their multicast groups, once the
/// interfaces are there. Routers hear of it again, which does no harm.
pub fn go_on(record: &Record, sockets: &Numbered) {
    for (left, (_, socket)) in record.udp_sockets.iter().zip(sockets) {
        let net = &socket.net;
        for joined in &left.joined {
            net.inet.groups.join_again(net, socket.inode.ino, joined);
            reschedule_if_needed();
        }
    }
}

impl Inbox {
    /// Adds the datagrams to `record` as those of `holder`, and returns how many
    /// bytes they have. Several that came as one stay one if they are to stay
    /// `together`.
    pub fn record(
        &self,
        holder: &parts::Holder,
        together: bool,
        record: &mut Record,
    ) -> Result<u64, Errno> {
        // The next kernel has all of them in one row.
        let Self {
            first: _,
            others: _,
        } = self;
        let mut writer = Writer::new(&mut record.waiting, holder.clone());
        let messages = self.messages().flat_map(|all| all.parts(together));
        for (at, message) in messages.enumerate() {
            let Message {
                from,
                arrival,
                data,
            } = message;
            for piece in data.pieces() {
                writer.add(piece).map_err(|_| Errno::ENOMEM)?;
            }
            if at.is_multiple_of(Datagrams::MOST) {
                let some = Datagrams {
                    socket: holder.clone(),
                    datagrams: Vec::new(),
                };
                push(&mut record.datagrams, some)?;
            }
            let some = record.datagrams.last_mut().expect("it has just been added");
            let datagram = Datagram {
                len: data.len() as u32,
                from: address(from),
                arrival: arrival.recorded(),
            };
            push(&mut some.datagrams, datagram)?;
            reschedule_if_needed();
        }
        Ok(writer.len())
    }

    /// The datagrams that `record` has of `holder`.
    pub fn arrived(holder: &parts::Holder, record: &Record) -> Result<Self, Why> {
        let mut inbox = Self::default();
        let mut bytes = record.waiting_in(holder);
        for some in record.datagrams_in(holder) {
            let room = inbox.others.messages.try_reserve(some.datagrams.len());
            room.map_err(|_| Why::NoMemory)?;
            for left in &some.datagrams {
                let message = Message::arrived(left, &mut bytes)?;
                inbox.others.push(message);
                reschedule_if_needed();
            }
        }
        Ok(inbox)
    }
}

impl Message {
    /// All of its datagrams, each by itself, or as the one message that they are
    /// if they stay `together`.
    fn parts(&self, together: bool) -> impl Iterator<Item = Message> + '_ {
        let Self { data, arrival, .. } = self;
        let each = match together {
            true => data.len(),
            false => self.run().each,
        };
        // An empty one is a datagram too.
        let starts = (0..data.len().max(1)).step_by(each.max(1));
        starts.map(move |start| Self {
            data: data.part(start..start + each),
            arrival: Arrival {
                segment: arrival.segment.filter(|_| together),
                ..*arrival
            },
            ..*self
        })
    }

    fn arrived(left: &Datagram, bytes: &mut Reader<'_>) -> Result<Self, Why> {
        let Datagram { len, from, arrival } = left;
        Ok(Self {
            from: address_again(from),
            arrival: Arrival::arrived(arrival),
            data: Payload::from_bytes(buffer_of(bytes, *len as usize)?),
        })
    }
}
