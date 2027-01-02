//! Raw sockets, and those for echo requests, in the record of the programs that
//! the next kernel goes on with. Those who wait at one make their calls again
//! there.
//!
//! The patterns here name every field and have no `..`: whoever adds one has
//! to say whether it goes on or stands in the way.

use alloc::sync::Arc;
use core::{
    mem,
    sync::atomic::{AtomicU16, Ordering},
};

use abi::Errno;
use handover::{
    parts::{self, Holder},
    Record, Why,
};

use super::{protocol_name, RawSocket, State};
use crate::{
    cgroup::PacketFilters,
    inet::{
        errors::Errors,
        filter::Filter,
        ports::{Holder as PortHolder, Place, Places},
        record::{file, host, host_again, inode_again, record_attributes},
        udp::Inbox,
        Common, Family,
    },
    kexec::{
        memory::{list_of, push},
        programs::refused,
    },
    namespace::NetNs,
    netdev::send_buffer::SendBuffer,
    poll::Head,
    sched::reschedule_if_needed,
    stamp::Last,
    sync::IrqSpinLock,
};

impl RawSocket {
    /// What the record has no place for in the socket.
    pub fn why_not_kept(&self) -> Option<&'static str> {
        let is_lost = self.group.is_lost();
        is_lost.then_some("keeps to the BPF programs of a control group that is gone")
    }

    /// Adds the socket to `record`, with its queues. It is in the namespace
    /// with the number `net`, and the place of a ping socket is among `places`.
    pub fn record(
        &self,
        number: u32,
        net: u32,
        places: &Places<RawSocket>,
        record: &mut Record,
    ) -> Result<(), Errno> {
        if let Some(why) = self.why_not_kept() {
            return Err(refused(&format_args!("a socket {why}")));
        }
        // Those with one ident keep their order. Any other only has a place of
        // its own, by its inode.
        let place = places.of(self).map_or(
            1 << 31 | self.inode.ino as u32,
            |Place { port, number, .. }| u32::from(*port) << 15 | number,
        );
        // Under the lock nothing may take memory. Nobody looks at the queues
        // meanwhile and nothing comes, as the programs and the network are quiet.
        let (inbox, errors) = {
            let mut state = self.state.lock();
            (mem::take(&mut state.inbox), mem::take(&mut state.errors))
        };
        let holder = Holder::raw(number);
        let filter = self.filter().record(&holder, record);
        let left = filter
            .and_then(|()| record_attributes(&self.inode, &holder, record))
            .and_then(|()| self.record_with((number, net, place), (&inbox, &errors), record));
        let mut state = self.state.lock();
        (state.inbox, state.errors) = (inbox, errors);
        drop(state);
        left
    }

    fn record_with(
        &self,
        (number, net, place): (u32, u32, u32),
        (inbox, errors): (&Inbox, &Errors),
        record: &mut Record,
    ) -> Result<(), Errno> {
        let Self {
            me: _,
            family,
            protocol,
            ping,
            ident,
            // The caller has its number.
            net: _,
            // The next kernel knows it by its number, and has its programs.
            group,
            groups,
            state: _,
            // Nobody waits.
            head: _,
            inode,
            // Nothing is on its way out.
            buffer: _,
        } = self;
        let holder = Holder::raw(number);
        let waiting = inbox.record(&holder, true, record)?;
        let (error, path) = errors.record(&holder, record)?;
        let joined = self.net.inet.groups.recorded(inode.ino)?;
        let mut other_groups = list_of(groups.as_deref().map_or(0, <[u32]>::len))?;
        other_groups.extend(groups.iter().flat_map(|groups| groups.iter()));
        let control_group = group.number();
        let state = self.state.lock();
        let State {
            local,
            bound,
            remote,
            options,
            // These two are in sections of their own.
            inbox: _,
            errors: _,
            last,
            hdrincl,
            checksum_at,
            icmp_filter,
            // The same.
            filter: _,
        } = &*state;
        let socket = parts::RawSocket {
            number,
            net,
            file: file(inode),
            is_v6: *family == Family::V6,
            protocol: *protocol,
            is_ping: *ping,
            place,
            options: options.recorded(),
            groups: other_groups,
            control_group,
            local: local.map(host),
            has_chosen_address: *bound,
            remote: remote.map(host),
            ident: ident.load(Ordering::Relaxed),
            brings_header: *hdrincl,
            checksum_at: *checksum_at,
            blocked_types: *icmp_filter,
            last_read: last.recorded(),
            error,
            path,
            joined,
            waiting,
        };
        drop(state);
        push(&mut record.raw_sockets, socket)
    }

    /// The socket `left` in `net`, with its queues out of `record`. Nothing
    /// finds it yet, which [`enter`] sees to.
    pub fn arrived(left: &parts::RawSocket, net: NetNs, record: &Record) -> Result<Arc<Self>, Why> {
        let parts::RawSocket {
            number,
            net: _,
            file,
            is_v6,
            protocol,
            is_ping,
            // It takes this in `enter`, and is in its groups in `go_on`.
            place: _,
            joined: _,
            options,
            groups,
            control_group,
            local,
            has_chosen_address,
            remote,
            ident,
            brings_header,
            checksum_at,
            blocked_types,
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
        let holder = Holder::raw(*number);
        let head = Arc::new(Head::new());
        let state = State {
            local: local.as_ref().map(host_again),
            bound: *has_chosen_address,
            remote: remote.as_ref().map(host_again),
            options: Common::arrived(options)?,
            inbox: Inbox::arrived(&holder, record)?,
            last: Last::arrived(*last_read),
            hdrincl: *brings_header,
            checksum_at: *checksum_at,
            icmp_filter: *blocked_types,
            filter: Filter::arrived(&holder, record)?,
            errors: Errors::arrived(record.sent_by(&holder), *error, path.as_ref())?,
        };
        let name = protocol_name(family, *is_ping);
        let inode = inode_again(file, name, record.attributes_of(&holder))?;
        Ok(Arc::new_cyclic(|me| Self {
            me: me.clone(),
            family,
            protocol: *protocol,
            ping: *is_ping,
            ident: AtomicU16::new(*ident),
            net,
            group: PacketFilters::of_group(*control_group),
            groups: (!groups.is_empty()).then(|| Arc::from(&groups[..])),
            state: IrqSpinLock::new(state),
            inode,
            buffer: SendBuffer::new(&head),
            head,
        }))
    }
}

/// The sockets of a record with their numbers, in the order of those.
type Numbered = [(u32, Arc<RawSocket>)];

/// Has the `sockets` of `record` be found, in the order that they had, as that
/// says who of several gets a reply.
pub fn enter(record: &Record, sockets: &Numbered) -> Result<(), Why> {
    let mut own = list_of(sockets.len()).map_err(|_| Why::NoMemory)?;
    let left = record.raw_sockets.iter();
    let places = left.map(|left| (left.net, left.place));
    own.extend(places.zip(sockets));
    handover::sort_by_key(&mut own, |(place, _)| *place);
    for (_, (_, socket)) in own {
        let inet = &socket.net.inet;
        if !socket.ping {
            inet.raw.add(socket);
        } else if socket.ident() != 0 {
            let holder = PortHolder {
                hold: RawSocket::hold(&socket.options()),
                remote: None,
                socket: Arc::downgrade(socket),
            };
            let added = inet.ping.add_as_before(socket.ident(), holder);
            added.map_err(|_| Why::NoMemory)?;
        }
    }
    Ok(())
}

/// Has the `sockets` of `record` be in their multicast groups, once the
/// interfaces are there. Routers hear of it again, which does no harm.
pub fn go_on(record: &Record, sockets: &Numbered) {
    for (left, (_, socket)) in record.raw_sockets.iter().zip(sockets) {
        let net = &socket.net;
        for joined in &left.joined {
            net.inet.groups.join_again(net, socket.inode.ino, joined);
            reschedule_if_needed();
        }
    }
}
