//! `NETLINK_NETFILTER`: the ruleset of `nf_tables`, the connections of
//! `ctnetlink` and what there is of iptables' extensions. The messages are
//! the `filter` crate's; here they find the namespace they are about, and
//! what changed is published and told.

use alloc::{collections::LinkedList, sync::Arc, vec::Vec};

use abi::Errno;
use filter::{
    compat, conntrack, ipset, queue,
    ruleset::{self, run_batch, Ack, Ruleset},
    wire,
};
use handover::parts;
use net::{
    netlink::{messages, Header, Message, Writer},
    Bytes,
};

use super::{
    broadcast,
    data::Data,
    group_bit,
    request::{Answer, Dump, Refused, Result},
    NetlinkSocket, Protocol, Queued, Rights, READABLE,
};
use crate::{
    cgroup::memory::{self, Holds},
    inet::{
        self,
        netfilter::{limits, tell, Machine},
        Queue,
    },
    namespace::Net,
    process::current,
    sched,
};

/// `NFNLGRP_MAX`
pub(super) const LAST_GROUP: u32 = 9;

impl From<wire::Refused> for Refused {
    fn from(refused: wire::Refused) -> Refused {
        Refused {
            errno: refused.errno,
            why: refused.why,
            offset: None,
        }
    }
}

fn asker(port: u32) -> wire::Asker {
    let task = current();
    wire::Asker {
        port,
        pid: task.process().identity().own() as u32,
        name: task.thread().padded_comm(),
    }
}

/// The groups that the sockets of `net` are in.
fn groups(net: &Net) -> u64 {
    let sockets = net.netlink.lock();
    sockets
        .iter()
        .filter(|socket| socket.protocol == Protocol::Netfilter)
        .fold(0, |groups, socket| groups | socket.state.lock().groups)
}

/// Says to the connections who listens, as the sockets of `net` changed.
pub(super) fn groups_changed(net: &Net) {
    net.netfilter.space.listen(events_of(groups(net)));
}

/// Bit `n - 1` is for group `n`, and the events have bit `n`.
fn events_of(groups: u64) -> u32 {
    (groups << 1) as u32
}

/// The events of connections that some of the `sockets` of a record hear of.
pub fn listening<'a>(sockets: impl Iterator<Item = &'a parts::NetlinkSocket>) -> u32 {
    let of_filter = sockets.filter(|socket| socket.protocol == Protocol::Netfilter as u32);
    events_of(of_filter.fold(0, |groups, socket| groups | socket.groups))
}

impl NetlinkSocket {
    /// Runs the messages in `data`, all at once if they are a batch.
    pub(super) fn filter_requests(&self, port: u32, rights: &Rights, data: &mut [u8]) {
        let Some(first) = messages(data).next() else {
            return;
        };
        if !rights.over(&self.net) {
            return self.acknowledge(port, &first, Err(Errno::EPERM.into()));
        }
        match ruleset::is_batch(data) {
            true => self.batch(port, data),
            false => self.requests_of(port, rights, data),
        }
        tell(&self.net);
    }

    /// Runs a batch, and once more if there was no memory for it, which it may
    /// wait for only without the lock of the rules.
    fn batch(&self, port: u32, data: &[u8]) {
        let first = self.try_batch(port, data, true);
        let acks = first.or_else(|| {
            memory::wait_for_some(Holds::Nothing);
            self.try_batch(port, data, false)
        });
        for ack in acks.into_iter().flatten() {
            let Some(message) = messages(&data[ack.at..ack.at + ack.length]).next() else {
                continue;
            };
            let result = match ack.error {
                None => Ok(()),
                Some(errno) => Err(Refused {
                    errno,
                    why: ack.why,
                    offset: ack.offset,
                }),
            };
            self.acknowledge(port, &message, result);
        }
    }

    /// What answers the messages of a batch. Nothing if it found no memory,
    /// has changed nothing and `may_wait` for some.
    fn try_batch(&self, port: u32, data: &[u8], may_wait: bool) -> Option<LinkedList<Ack>> {
        let net = &*self.net;
        let filter = &net.netfilter;
        let listening = groups(net) & group_bit(ruleset::GROUP) != 0;
        let _writer = filter.writer();
        let config = net.config();
        let machine = Machine::of(net, &config);
        let old = filter.ruleset();
        let outcome = run_batch(&old, data, &asker(port), &machine, limits(net), listening);
        match outcome.ruleset {
            Some(ruleset) => {
                filter.publish(net, old, ruleset);
                outcome.leaving.leave();
            }
            None if may_wait && machine.is_short() => return None,
            None => {}
        }
        announce(net, outcome.events, port);
        Some(outcome.acks)
    }
}

fn announce(net: &Net, events: LinkedList<(Vec<u8>, bool)>, port: u32) {
    if events.is_empty() {
        return;
    }
    let sockets = net.netlink.lock();
    for (message, echo) in events {
        let port = echo.then_some(port);
        let message = Queued::new(message, ruleset::GROUP);
        broadcast(&sockets, Protocol::Netfilter, message, port);
    }
}

/// Sends `message` about a connection to the sockets of `net` in `group`.
pub fn filter_event(net: &Net, message: Vec<u8>, group: u32) {
    let sockets = net.netlink.lock();
    let message = Queued::new(message, group);
    broadcast(&sockets, Protocol::Netfilter, message, None);
}

/// Delivers a record to the socket that bound the log group.
pub fn filter_log(socket: &NetlinkSocket, message: Vec<u8>) {
    socket.deliver(Queued::new(message, 0));
}

impl queue::Listener for NetlinkSocket {
    fn shared(&self) -> Option<Arc<NetlinkSocket>> {
        let sockets = self.net.netlink.lock();
        let mut sockets = sockets.iter();
        let own = sockets.find(|candidate| core::ptr::eq(&***candidate, self));
        own.cloned()
    }

    fn take(&self, message: Bytes) -> bool {
        self.state.lock().push(Queued {
            data: Data::plain(message),
            group: 0,
            from: None,
        })
    }

    fn wake(&self) {
        self.head.notify(READABLE);
    }
}

/// Does what a message says about a queue of packets, and takes those on that
/// it lets go.
fn decide(socket: &NetlinkSocket, port: u32, message: &Message) -> wire::Result<wire::Answer> {
    /// How many go on before others get to run.
    const AT_ONCE: usize = 64;
    let net = &*socket.net;
    let mut out = Queue::new(net);
    let mut release = |released| {
        out.let_go(released);
        if out.waiting() >= AT_ONCE {
            core::mem::replace(&mut out, Queue::new(net)).flush();
            sched::reschedule_if_needed();
        }
    };
    // As on Linux, a user's own namespace is no way to bytes that the code
    // behind the hooks would not see otherwise.
    let may_write = net.origin.owner.is_initial();
    let (queues, now) = (&net.netfilter.queues, inet::now());
    let answer = queues.request(socket, port, message, now, may_write, &mut release);
    out.flush();
    answer
}

/// Takes the tables with a socket that they belong to, and the queues.
pub(super) fn closed(socket: &NetlinkSocket, port: u32) {
    let net = &*socket.net;
    groups_changed(net);
    net.netfilter.logs.closed(socket);
    net.netfilter.queues.close(Some(socket));
    let filter = &net.netfilter;
    if port == 0 || !filter.ruleset().has_owner(port) {
        return;
    }
    let listening = groups(net) & group_bit(ruleset::GROUP) != 0;
    let _writer = filter.writer();
    let config = net.config();
    let machine = Machine::of(net, &config);
    let old = filter.ruleset();
    let (ruleset, events): (Ruleset, _) = old.without_owner(port, &machine, listening);
    filter.publish(net, old, ruleset);
    announce(net, events, port);
}

/// Answers one message that is in no batch.
#[inline(never)]
pub(super) fn request(socket: &NetlinkSocket, port: u32, message: &Message) -> Result<Answer> {
    /// `NFNL_SUBSYS_CTNETLINK_EXP`
    const EXPECTATIONS: u8 = conntrack::netlink::EXPECTATIONS;
    let net = &*socket.net;
    let filter = &net.netfilter;
    let asker = &asker(port);
    let blamed = |refused: wire::Refused| Refused {
        offset: refused.offset(message.whole),
        ..refused.into()
    };
    let answer = match (message.header.kind >> 8) as u8 {
        ruleset::SUBSYSTEM => {
            let answer = ruleset::request(&filter.ruleset(), asker, message).map_err(blamed)?;
            return Ok(own(answer, |net, fill, writer, header| {
                fill(&net.netfilter.ruleset(), writer, header)
            }));
        }
        conntrack::netlink::SUBSYSTEM | EXPECTATIONS => {
            let config = net.config();
            let machine = Machine::of(net, &config);
            let answer = conntrack::netlink::request(&filter.space, asker, message, &machine);
            if filter.space.count() != 0 {
                filter.sweep(net);
            }
            return Ok(own(answer.map_err(blamed)?, |net, fill, writer, header| {
                fill(&net.netfilter.space, writer, header)
            }));
        }
        filter::nflog::SUBSYSTEM => {
            let sockets = net.netlink.lock();
            let listener = sockets
                .iter()
                .find(|candidate| core::ptr::eq(&***candidate, socket))
                .ok_or(Errno::EBADF)?;
            filter.logs.configure(listener, message)
        }
        queue::SUBSYSTEM => decide(socket, port, message),
        compat::SUBSYSTEM => compat::request(asker, message),
        ipset::SUBSYSTEM => {
            let _writer = filter.writer();
            let config = net.config();
            let machine = Machine::of(net, &config);
            let reply = filter.ipsets.request(port, message, &machine, limits(net));
            if filter.ipsets.timed() != 0 {
                filter.sweep(net);
            }
            if matches!(reply, ipset::Reply::Done | ipset::Reply::Error(_)) {
                filter.changed();
            }
            return Ok(match reply {
                ipset::Reply::Done => Answer::Done,
                ipset::Reply::Message(data) => Answer::Reply(data),
                ipset::Reply::Error(data) => Answer::Error(data),
                ipset::Reply::Dump(mut dump) => {
                    Answer::Dump(Dump::streaming(dump.header, move |_, writer, _| {
                        dump.fill(writer)
                    }))
                }
            });
        }
        _ => Err(Errno::EINVAL.into()),
    };
    Ok(own(answer.map_err(blamed)?, |_, fill, writer, header| {
        fill(&(), writer, header)
    }))
}

/// An answer of the `filter` crate as one of a socket. For each part of a
/// dump, `write` finds the state of the namespace that the dump is of.
fn own<S: 'static>(
    answer: wire::Answer<S>,
    write: impl Fn(&Net, &mut wire::Fill<S>, &mut Writer, Header) -> core::result::Result<bool, Errno>
        + Send
        + 'static,
) -> Answer {
    match answer {
        wire::Answer::Done => Answer::Done,
        wire::Answer::Reply(data) => Answer::Reply(data),
        wire::Answer::Dump(header, mut fill) => {
            Answer::Dump(Dump::of_one(header, move |net, writer, header| {
                write(net, &mut fill, writer, header)
            }))
        }
    }
}
