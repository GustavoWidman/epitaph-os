//! `NETLINK_KOBJECT_UEVENT`: tells programs such as udev of devices that
//! appear, change and go. The events are numbered, and each listener gets
//! them in that order.

use alloc::{format, string::String, sync::Arc, vec::Vec};

use abi::Errno;
use cred::Capability;
use net::netlink::Message;
use uevent::{Action, Event, MESSAGE_MAX};

use super::{
    request::{refuse, Answer, Asker, Result},
    NetlinkSocket, Protocol, Queued,
};
use crate::{
    namespace::Net,
    netdev::{
        config::{Change, Config},
        Interface,
    },
    sync::IrqSpinLock,
    unix::Sender,
};

/// The group that hears of every event.
const GROUP: u32 = 1;

struct Events {
    /// The number of the last one.
    last: u64,
    /// Every open socket of the protocol, whatever its namespace.
    sockets: Vec<Arc<NetlinkSocket>>,
}

/// Its lock keeps the events in order.
static EVENTS: IrqSpinLock<Events> = IrqSpinLock::new(Events {
    last: 0,
    sockets: Vec::new(),
});

impl Events {
    /// Sends what `write` makes of the number of the next event to the
    /// sockets `hears` picks, from `sender` if a program has it sent.
    fn send(
        &mut self,
        sender: Option<Sender>,
        write: impl FnOnce(u64) -> core::result::Result<Vec<u8>, Errno>,
        hears: impl Fn(&NetlinkSocket) -> bool,
    ) -> core::result::Result<(), Errno> {
        let number = self.last + 1;
        let data = write(number)?;
        self.last = number;
        let heard: Vec<_> = self.sockets.iter().filter(|s| hears(s)).cloned().collect();
        let event = Queued {
            from: sender.map(|sender| (0, sender)),
            ..Queued::new(data, GROUP)
        };
        super::broadcast(&heard, Protocol::Uevent, event, None);
        Ok(())
    }
}

/// The number of the last event.
pub fn last() -> u64 {
    EVENTS.lock().last
}

/// Has the next event get a number after `last` as well.
pub(super) fn go_on_after(last: u64) {
    let mut events = EVENTS.lock();
    events.last = events.last.max(last);
}

pub(super) fn listen(socket: &Arc<NetlinkSocket>) {
    EVENTS.lock().sockets.push(socket.clone());
}

pub(super) fn closed(socket: &NetlinkSocket) {
    let mut events = EVENTS.lock();
    events.sockets.retain(|s| !core::ptr::eq(&**s, socket));
}

/// Tells of `event`: the network `net`, if it is about an interface of that,
/// and otherwise each network that the first user namespace owns. `ENOMEM`
/// if it is too long.
pub fn announce(event: &Event, net: Option<&Net>) -> core::result::Result<(), Errno> {
    EVENTS.lock().send(
        None,
        |number| event.message(number),
        |socket| match net {
            Some(net) => *socket.net == *net,
            None => socket.net.origin.owner.is_initial(),
        },
    )
}

/// Tells of what happened to `interface`, with the keys `first` before its
/// own.
pub fn announce_link(
    interface: &Interface,
    action: Action,
    first: &[String],
) -> core::result::Result<(), Errno> {
    let event = Event {
        action,
        path: interface.path(),
        subsystem: "net",
        first,
        keys: &interface.keys(),
    };
    announce(&event, Some(&interface.net))
}

/// Tells of the interface that a `change` brought, renamed or took, which
/// made `config`.
pub(in crate::netdev) fn link_changed(config: &Config, change: &Change) {
    let interface = |index: &u32| config.link(*index).map(|link| &link.interface);
    // The keys are too few for an event to be refused.
    let _ = match change {
        Change::DelLink(link) => announce_link(&link.interface, Action::Remove, &[]),
        Change::Appeared(index) => interface(index).map_or(Ok(()), |interface| {
            announce_link(interface, Action::Add, &[])
        }),
        Change::Renamed(index, old) => interface(index).map_or(Ok(()), |interface| {
            let old = format!("DEVPATH_OLD=/{}", interface.path_as(old));
            announce_link(interface, Action::Move, &[old])
        }),
        _ => Ok(()),
    };
}

/// Sends the event that a program wrote to the listeners in its network with
/// its number after it. It comes from the kernel's port, but with the
/// credentials of the program.
#[inline(never)]
pub(super) fn request(net: &Net, asker: &Asker, request: &Message) -> Result<Answer> {
    if !asker.rights.have(Capability::SysAdmin, net) {
        return refuse(Errno::EPERM, "missing CAP_SYS_ADMIN capability");
    }
    let event = request.body();
    let write = |number: u64| {
        let number = format!("SEQNUM={number}\0");
        match request.whole.len() + number.len() > MESSAGE_MAX {
            true => Err(Errno::EINVAL),
            false => Ok([event, number.as_bytes()].concat()),
        }
    };
    let sender = Some(Sender::sending());
    match EVENTS
        .lock()
        .send(sender, write, |socket| *socket.net == *net)
    {
        Ok(()) => Ok(Answer::Done),
        Err(errno) => refuse(errno, "uevent message too big"),
    }
}
