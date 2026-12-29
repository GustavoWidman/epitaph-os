//! Sockets of netlink in the record of the programs that the next kernel goes on
//! with. Those who wait at one make their calls again there.
//!
//! What the next kernel does to interfaces, addresses and routes to have them
//! as they were is told to nobody, as the sockets come to be among the others
//! only after that. If there are other interfaces than before, those who listen
//! find an error that has them read everything again. A program that is in the
//! middle of a list stands in the way, as the place it got to is one of this
//! kernel.
//!
//! The patterns here name every field and have no `..`: whoever adds one has
//! to say whether it goes on or stands in the way.

use alloc::{collections::VecDeque, sync::Arc, vec::Vec};
use core::time::Duration;

use abi::{
    socket::{SOCK_DGRAM, SOCK_RAW},
    Errno,
};
use cred::Cred;
use handover::{
    parts::{self, of_net, Holder, NetlinkMessage, NetlinkPeer, Notices},
    waiting::{Reader, Writer},
    Record, Why,
};

use super::{
    data::{Counted, Data},
    netfilter, uevent, Dumping, NetlinkSocket, Protocol, Queued, State,
};
use crate::{
    inet::{
        errors::record::{error_again, number_of},
        filter::Filter,
        record::{file, inode_again, record_attributes},
    },
    kexec::{
        memory::{gather, list_of, make_room_behind, push},
        programs::refused,
    },
    namespace::{Net, NetNs},
    netdev::{
        socket::{Extra, Settings},
        LOOPBACK,
    },
    pidfd::{record::Targets, Known},
    poll::Head,
    sched::{
        reschedule_if_needed,
        timer::{self, Expiry, TimerKey},
    },
    sync::IrqSpinLock,
    time,
    unix::Sender,
};

impl NetlinkSocket {
    /// What the record has no place for in the socket.
    pub fn why_not_kept(&self) -> Option<&'static str> {
        if self.state.lock().dump.is_some() {
            return Some("has more of a list than its program has read");
        }
        if self.net.netfilter.logs.is_bound(self) {
            return Some("gets what a packet filter logs");
        }
        let decides = self.net.netfilter.queues.is_bound(self);
        decides.then_some("decides about packets of a packet filter")
    }

    /// Who opened the socket.
    pub fn opener(&self) -> &Arc<Cred> {
        &self.opener
    }

    /// The programs that sent what waits in the socket.
    pub fn senders(&self, all: &mut Vec<Known>) -> Result<(), Errno> {
        let mut own = Vec::new();
        gather(&mut own, |give| {
            let state = self.state.lock();
            let senders = state.queue.iter().flat_map(|message| &message.from);
            senders.for_each(|(_, sender)| give(&sender.process));
        })?;
        own.into_iter().try_for_each(|process| push(all, process))
    }

    /// Adds the socket to `record`, with its messages. It is in the namespace
    /// with the number `net`, and its opener has the number `opener`.
    pub fn record(
        &self,
        number: u32,
        net: u32,
        opener: u32,
        record: &mut Record,
    ) -> Result<(), Errno> {
        if let Some(why) = self.why_not_kept() {
            return Err(refused(&format_args!("a socket {why}")));
        }
        let Self {
            // The caller has its number.
            net: _,
            kind,
            protocol,
            // By its number.
            opener: _,
            state: _,
            // Nobody waits.
            head: _,
            room: _,
            inode,
        } = self;
        let holder = Holder::netlink(number);
        let filter = self.state.lock().filter.clone();
        filter.record(&holder, record)?;
        record_attributes(inode, &holder, record)?;
        let mut messages = Vec::new();
        gather(&mut messages, |give| {
            self.state.lock().queue.iter().for_each(give);
        })?;
        let waiting = record_messages(&messages, &holder, record)?;
        let state = self.state.lock();
        let State {
            port,
            groups,
            peer,
            // These are in sections of their own.
            queue: _,
            filter: _,
            // It follows from them.
            bytes: _,
            congested,
            error,
            // There is none.
            dump: _,
            room,
            settings,
            pktinfo,
            broadcast_error,
            no_enobufs,
            cap_ack,
            ext_ack,
            strict,
            closed: _,
        } = &*state;
        let peer = peer.map(|(port, group)| NetlinkPeer {
            port,
            group: group.unwrap_or(0),
        });
        let socket = parts::NetlinkSocket {
            number,
            net,
            file: file(inode),
            is_raw: *kind == SOCK_RAW,
            protocol: *protocol as u32,
            opener,
            port: *port,
            groups: *groups,
            peer,
            options: settings.recorded(),
            tells_groups: *pktinfo,
            fails_senders: *broadcast_error,
            hides_losses: *no_enobufs,
            has_short_answers: *cap_ack,
            explains_errors: *ext_ack,
            is_strict: *strict,
            room: *room as u32,
            is_congested: *congested,
            error: number_of(*error),
            last_event: uevent::last(),
            waiting,
        };
        let is_plain = settings.extra == Extra::default();
        let further = (!is_plain).then(|| settings.extra.recorded(holder, 0));
        drop(state);
        if let Some(further) = further {
            push(&mut record.further_options, further)?;
        }
        push(&mut record.netlink_sockets, socket)
    }

    /// The socket `left` in `net`, with its messages out of `record`, whom
    /// `opener` opened. No message gets to it yet, which [`go_on`] sees to.
    pub fn arrived(
        left: &parts::NetlinkSocket,
        net: NetNs,
        opener: Arc<Cred>,
        record: &Record,
        targets: &Targets,
    ) -> Result<Arc<Self>, Why> {
        let parts::NetlinkSocket {
            number,
            net: _,
            file,
            is_raw,
            protocol,
            opener: _,
            port,
            groups,
            peer,
            options,
            tells_groups,
            fails_senders,
            hides_losses,
            has_short_answers,
            explains_errors,
            is_strict,
            room,
            is_congested,
            error,
            // All of them have the same, which `go_on` sees to.
            last_event: _,
            // Its messages say it.
            waiting: _,
        } = left;
        let holder = Holder::netlink(*number);
        let protocol = protocol_again(*protocol)?;
        let queue = messages_again(&holder, protocol, record, targets)?;
        let peer = peer.as_ref().map(|NetlinkPeer { port, group }| {
            let group = Some(*group).filter(|&group| group != 0);
            (*port, group)
        });
        Ok(Arc::new(Self {
            net,
            kind: if *is_raw { SOCK_RAW } else { SOCK_DGRAM },
            protocol,
            opener: opener.into(),
            state: IrqSpinLock::new(State {
                port: *port,
                groups: *groups,
                peer,
                bytes: queue.iter().map(Queued::cost).sum(),
                queue,
                congested: *is_congested,
                error: error_again(*error)?,
                dump: Dumping::Nothing,
                room: *room as usize,
                settings: Settings::arrived(options, record.further_options_of(&holder))?,
                filter: Filter::arrived(&holder, record)?,
                pktinfo: *tells_groups,
                broadcast_error: *fails_senders,
                no_enobufs: *hides_losses,
                cap_ack: *has_short_answers,
                ext_ack: *explains_errors,
                strict: *is_strict,
                closed: false,
            }),
            head: Arc::new(Head::new()),
            room: Head::new(),
            inode: inode_again(file, c"NETLINK", record.attributes_of(&holder))?,
        }))
    }
}

/// Whether this kernel has what the socket `left` says of itself. This takes no
/// memory.
pub fn check(left: &parts::NetlinkSocket) -> Result<(), Why> {
    protocol_again(left.protocol)?;
    Settings::arrived(&left.options, None)?;
    error_again(left.error).map(drop)
}

fn protocol_again(number: u32) -> Result<Protocol, Why> {
    Protocol::from_raw(number).ok_or(Why::Value("no such protocol"))
}

fn record_messages(
    messages: &[Queued],
    holder: &Holder,
    record: &mut Record,
) -> Result<u64, Errno> {
    let mut writer = Writer::new(&mut record.waiting, holder.clone());
    for (at, Queued { data, group, from }) in messages.iter().enumerate() {
        writer.add(data.as_slice()).map_err(|_| Errno::ENOMEM)?;
        if at.is_multiple_of(Notices::MOST) {
            let some = Notices {
                socket: holder.clone(),
                notices: Vec::new(),
            };
            push(&mut record.notices, some)?;
        }
        let some = record.notices.last_mut().expect("it has just been added");
        let (port, sender) = from.as_ref().map(|(port, sender)| (*port, sender)).unzip();
        let message = NetlinkMessage {
            len: data.len() as u32,
            group: *group,
            port: port.unwrap_or(0),
            sender: sender.map(Sender::recorded),
        };
        push(&mut some.notices, message)?;
        reschedule_if_needed();
    }
    Ok(writer.len())
}

fn messages_again(
    holder: &Holder,
    protocol: Protocol,
    record: &Record,
    targets: &Targets,
) -> Result<VecDeque<Queued>, Why> {
    let mut queue = VecDeque::new();
    let mut bytes = record.waiting_in(holder);
    for some in record.notices_in(holder) {
        let room = queue.try_reserve(some.notices.len());
        room.map_err(|_| Why::NoMemory)?;
        for left in &some.notices {
            queue.push_back(Queued::arrived(left, protocol, &mut bytes, targets)?);
            reschedule_if_needed();
        }
    }
    Ok(queue)
}

impl Queued {
    fn arrived(
        left: &NetlinkMessage,
        protocol: Protocol,
        bytes: &mut Reader<'_>,
        targets: &Targets,
    ) -> Result<Self, Why> {
        let NetlinkMessage {
            len,
            group,
            port,
            sender,
        } = left;
        let counted = Counted::new(protocol);
        let mut data = list_of(*len as usize).map_err(|_| Why::NoMemory)?;
        bytes.each(*len as usize, |piece| data.extend_from_slice(piece))?;
        let sender = sender.as_ref().map(|left| Sender::arrived(left, targets));
        Ok(Self {
            data: Data::new(data, counted),
            group: *group,
            from: sender.transpose()?.map(|sender| (*port, sender)),
        })
    }
}

/// The sockets of a record with their numbers, in the order of those.
type Numbered = [(u32, Arc<NetlinkSocket>)];

/// Has the `sockets` of `record` be among all others, once the network is as the
/// last kernel had it.
pub fn go_on(record: &Record, sockets: &Numbered) -> Result<(), Errno> {
    let Some(first) = record.netlink_sockets.first() else {
        return Ok(());
    };
    uevent::go_on_after(first.last_event);
    let mut own = list_of(sockets.len())?;
    let nets = record.netlink_sockets.iter().map(|left| left.net);
    own.extend(nets.zip(sockets.iter().map(|(_, socket)| socket)));
    handover::sort_by_key(&mut own, |(net, _)| *net);
    for own in own.chunk_by(|(one, _), (next, _)| one == next) {
        let (number, first) = own[0];
        let (net, all) = (&first.net, own.iter().map(|(_, socket)| *socket));
        {
            make_room_behind(&net.netlink, own.len())?;
            let mut listed = net.netlink.lock();
            listed.extend(all.clone().cloned());
            handover::sort_by_key(&mut listed, |socket| socket.inode.ino);
        }
        let of_events = |socket: &&Arc<NetlinkSocket>| socket.protocol == Protocol::Uevent;
        all.clone().filter(of_events).for_each(uevent::listen);
        netfilter::groups_changed(net);
        if has_other_links(of_net(&record.interfaces, number), net) {
            all.for_each(|socket| socket.lose_track());
        }
        let tell = TellOfCut(Net::clone(net));
        timer::arm(time::now() + CARRIER_COMES, Arc::new(tell));
    }
    Ok(())
}

/// Whether an interface of those that are `left` is gone from `net`, or there
/// is one that they lack. Both are in the order of their numbers.
fn has_other_links(left: &[parts::Interface], net: &Net) -> bool {
    let config = net.config();
    let there = config.links.iter().map(|link| link.index());
    !there.eq(left.iter().map(|left| left.number))
}

impl NetlinkSocket {
    /// Has a program that hears of interfaces read everything again, as if it
    /// had missed something.
    fn lose_track(&self) {
        if self.protocol != Protocol::Route {
            return;
        }
        let mut state = self.state.lock();
        if state.groups != 0 && !state.no_enobufs {
            state.error = Some(Errno::ENOBUFS);
        }
    }
}

/// How long a card has to find its link again before anybody hears that it has
/// none.
const CARRIER_COMES: Duration = Duration::from_secs(10);

/// Tells of the interfaces of a namespace that are up and still without a
/// carrier. Whoever listened to the last kernel may take it that they have one.
struct TellOfCut(Net);

impl Expiry for TellOfCut {
    fn expire(self: Arc<Self>, _: TimerKey) {
        let config = self.0.config();
        for link in config.links.iter() {
            let interface = &link.interface;
            if link.index() != LOOPBACK && link.is_up() && !interface.carrier() {
                interface.port.announce();
            }
        }
    }
}
