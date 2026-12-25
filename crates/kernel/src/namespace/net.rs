//! Network namespaces: interfaces with their addresses, routes and
//! neighbors, and the ports and names sockets hold.
//!
//! Everything the network stack keeps is in a [`Stack`], which a [`Net`]
//! points to; the one the system starts with needs no counting. A
//! [`NetNs`] is the hold of a thread, a file or an open socket. When the
//! last one goes the namespace ends, though closed connections may still
//! point to it: they are reset, and its interfaces go.

use alloc::{
    collections::BTreeMap,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    ops::Deref,
    sync::atomic::{AtomicUsize, Ordering},
};

use abi::Errno;
use cred::{Capability, Cred, NsKind};
use spin::Once;

use super::Origin;
use crate::{
    inet::{
        self, multicast,
        netfilter::{self, Netfilter},
        tcp,
    },
    netdev::{self, config, neighbor, netlink, packet},
    process::{cred, current, work},
    sched::timer::{self, Expiry, Slot, TimerKey},
    sync::IrqSpinLock,
    time::Instant,
    unix,
};

/// The number Linux keeps for the initial one.
const INITIAL: u64 = 0xeffffff9;

/// What a network namespace has.
pub struct Stack {
    /// A timer or an old configuration can keep the stack past teardown
    /// and return its namespace quota from an interrupt.
    pub origin: work::DropInTask<Origin>,
    /// The [`NetNs`] there are. Those with a number for it read this too.
    holds: Arc<AtomicUsize>,
    /// The numbers by which programs here know namespaces.
    numbers: IrqSpinLock<BTreeMap<u32, Other>>,
    pub config: config::Current,
    /// Made when the first neighbor is: `lo` has none.
    pub neighbors: Once<neighbor::Neighbors>,
    pub packets: packet::Hooks,
    pub netlink: netlink::Sockets,
    pub inet: inet::Tables,
    pub netfilter: Netfilter,
    pub unix: unix::Sockets,
}

/// What a stack has a timer for. One that is armed keeps the stack.
#[derive(Clone, Copy)]
pub enum Timer {
    /// Addresses and routes with an end.
    Config,
    /// The reports of multicast groups.
    Groups,
    /// What the filter remembers.
    Netfilter,
    /// A shard of the neighbors, of which there are some by then.
    Neighbors(usize),
    /// The closed connections of a part of the table.
    Closed(usize),
}

impl Timer {
    /// Where the number of the part starts in a tag.
    const PART: u32 = 3;

    fn tag(self) -> u32 {
        let (kind, part) = match self {
            Timer::Config => (0, 0),
            Timer::Groups => (1, 0),
            Timer::Netfilter => (2, 0),
            Timer::Neighbors(shard) => (3, shard),
            Timer::Closed(part) => (4, part),
        };
        kind | (part as u32) << Timer::PART
    }

    /// The one with a `tag`.
    fn of(tag: u32) -> Timer {
        let part = (tag >> Timer::PART) as usize;
        match tag & ((1 << Timer::PART) - 1) {
            0 => Timer::Config,
            1 => Timer::Groups,
            2 => Timer::Netfilter,
            3 => Timer::Neighbors(part),
            _ => Timer::Closed(part),
        }
    }

    fn slot(self, stack: &Stack) -> &Slot {
        match self {
            Timer::Config => stack.config.slot(),
            Timer::Groups => stack.inet.groups.slot(),
            Timer::Netfilter => stack.netfilter.slot(),
            Timer::Neighbors(shard) => {
                let neighbors = stack.neighbors.get();
                neighbors.expect("a timer without neighbors").slot(shard)
            }
            Timer::Closed(part) => stack.inet.connections.slot(part),
        }
    }
}

impl Expiry for Stack {
    fn expire(self: Arc<Self>, key: TimerKey) {
        let net = Net::of(self);
        match Timer::of(key.tag()) {
            Timer::Config => config::expire(&net, key),
            Timer::Groups => multicast::expire(&net, key),
            Timer::Netfilter => netfilter::expire(&net),
            Timer::Neighbors(shard) => neighbor::expire(&net, shard, key),
            Timer::Closed(part) => tcp::expire(&net, part, key),
        }
    }
}

impl Stack {
    fn new(origin: Origin) -> Stack {
        Stack {
            origin: origin.into(),
            holds: Arc::new(AtomicUsize::new(1)),
            numbers: IrqSpinLock::default(),
            config: config::Current::default(),
            neighbors: Once::new(),
            packets: packet::Hooks::default(),
            netlink: netlink::Sockets::default(),
            inet: inet::Tables::default(),
            netfilter: Netfilter::default(),
            unix: unix::Sockets::default(),
        }
    }

    /// One on the heap. It is never inlined, so that the stack is not in the
    /// frame of the caller.
    #[inline(never)]
    fn shared(origin: Origin) -> Arc<Stack> {
        Arc::new(Stack::new(origin))
    }

    /// The one the system starts with.
    #[inline(never)]
    fn first() -> Arc<Stack> {
        Arc::new(Stack {
            inet: inet::Tables::of_first(),
            ..Stack::new(Origin::initial(INITIAL))
        })
    }
}

/// A namespace that has a number in another one, or in itself.
#[derive(Clone)]
struct Other {
    inode: u64,
    /// `None` for the initial one.
    stack: Option<Weak<Stack>>,
    /// The holds of the stack.
    holds: Option<Arc<AtomicUsize>>,
}

impl Other {
    fn new(net: &Net) -> Other {
        Other {
            inode: net.origin.inode,
            stack: net.0.as_ref().map(Arc::downgrade),
            holds: net.0.as_ref().map(|stack| stack.holds.clone()),
        }
    }

    /// Whether it ended. Its stack may still be there.
    fn is_gone(&self) -> bool {
        let holds = self.holds.as_ref();
        holds.is_some_and(|holds| holds.load(Ordering::Acquire) == 0)
    }

    /// `None` once it is gone. The last hold of it may go with this one, so
    /// not under a lock.
    fn hold(&self) -> Option<NetNs> {
        match &self.stack {
            None => Some(NetNs::INITIAL),
            Some(stack) => Net(Some(stack.upgrade()?)).try_hold(),
        }
    }
}

/// A network namespace: `None` is the initial one.
#[derive(Clone)]
pub struct Net(Option<Arc<Stack>>);

impl Net {
    pub const INITIAL: Net = Net(None);

    fn of(stack: Arc<Stack>) -> Net {
        Net((stack.origin.inode != INITIAL).then_some(stack))
    }

    #[inline]
    fn stack(&self) -> &Arc<Stack> {
        static STACK: Once<Arc<Stack>> = Once::new();
        match &self.0 {
            Some(stack) => stack,
            None => STACK.call_once(Stack::first),
        }
    }

    /// Arms `timer`, which may be armed already, for `at`.
    pub fn arm(&self, at: Instant, timer: Timer) -> TimerKey {
        timer::arm_as(at, self.stack(), timer.tag(), |stack| timer.slot(stack))
    }

    /// Takes `timer` back if it is armed.
    pub fn disarm(&self, timer: Timer) {
        timer.slot(self).cancel();
    }

    /// Whether it is the one that the system starts with.
    pub fn is_initial(&self) -> bool {
        self.0.is_none()
    }

    /// The calling thread's.
    pub fn current() -> NetNs {
        current().thread().namespaces().net.clone()
    }

    /// The number by which messages here name `other`, which gets the first
    /// free one if it has none.
    pub fn number_of(&self, other: &Net) -> u32 {
        match self.give_number(other, None) {
            Ok(number) | Err(Taken::Has(number)) => number,
            Err(Taken::Used) => unreachable!("no number was asked for"),
        }
    }

    /// The number of `other` here, if it has one.
    pub fn known_number(&self, other: &Net) -> Option<u32> {
        number_in(&self.numbers.lock(), other)
    }

    /// Has messages here name `other` by `number`, or by the first free one.
    pub fn give_number(&self, other: &Net, number: Option<u32>) -> Result<u32, Taken> {
        if let Some(number) = self.known_number(other) {
            return Err(Taken::Has(number));
        }
        let mut numbers = self.numbers.lock();
        numbers.retain(|_, other| !other.is_gone());
        if let Some(number) = number_in(&numbers, other) {
            return Err(Taken::Has(number));
        }
        let is_free = |number: &u32| !numbers.contains_key(number);
        let number = match number {
            Some(number) => Some(number).filter(is_free),
            None => (0..).find(is_free),
        };
        let number = number.ok_or(Taken::Used)?;
        numbers.insert(number, Other::new(other));
        Ok(number)
    }

    fn others(&self) -> Vec<(u32, Other)> {
        let numbers = self.numbers.lock();
        let others = numbers.iter();
        others.map(|(&n, other)| (n, other.clone())).collect()
    }

    /// The namespaces with a number here, in the order of these.
    pub fn numbered(&self) -> Vec<(u32, NetNs)> {
        let held = |(number, other): (u32, Other)| Some((number, other.hold()?));
        self.others().into_iter().filter_map(held).collect()
    }

    /// Whether the calling thread has `capability` over it.
    pub fn allows(&self, capability: Capability) -> bool {
        cred().capable_in(&self.origin.owner, capability)
    }

    /// `EPERM` unless [`Net::allows`] holds.
    pub fn require(&self, capability: Capability) -> Result<(), Errno> {
        cred().require_in(&self.origin.owner, capability)
    }

    /// One more hold of a namespace the caller knows is held.
    pub fn hold(&self) -> NetNs {
        if let Some(stack) = &self.0 {
            stack.holds.fetch_add(1, Ordering::Relaxed);
        }
        NetNs(self.clone())
    }

    /// One more hold, unless the last one went.
    pub fn try_hold(&self) -> Option<NetNs> {
        if let Some(stack) = &self.0 {
            let more = |holds: usize| (holds > 0).then(|| holds + 1);
            stack
                .holds
                .try_update(Ordering::Relaxed, Ordering::Relaxed, more)
                .ok()?;
        }
        Some(NetNs(self.clone()))
    }
}

/// Why a namespace does not get a number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Taken {
    /// It has this one.
    Has(u32),
    /// Another one has the number.
    Used,
}

fn number_in(numbers: &BTreeMap<u32, Other>, net: &Net) -> Option<u32> {
    let mut numbers = numbers.iter();
    let inode = net.origin.inode;
    numbers.find_map(|(&number, other)| (other.inode == inode).then_some(number))
}

impl PartialEq for Net {
    fn eq(&self, other: &Net) -> bool {
        self.origin.inode == other.origin.inode
    }
}

impl Deref for Net {
    type Target = Stack;

    #[inline]
    fn deref(&self) -> &Stack {
        self.stack()
    }
}

/// A hold that keeps a network namespace going.
pub struct NetNs(Net);

impl NetNs {
    pub const INITIAL: NetNs = NetNs(Net::INITIAL);

    /// A new one for a thread with `cred`, with `lo` alone, down.
    pub fn new(cred: &Cred) -> Result<NetNs, Errno> {
        let stack = Stack::shared(Origin::new(NsKind::Net, cred)?);
        let net = NetNs(Net(Some(stack)));
        netdev::add_loopback(&net);
        Ok(net)
    }
}

impl Clone for NetNs {
    fn clone(&self) -> NetNs {
        self.0.hold()
    }
}

impl Deref for NetNs {
    type Target = Net;

    #[inline]
    fn deref(&self) -> &Net {
        &self.0
    }
}

impl Drop for NetNs {
    fn drop(&mut self) {
        let Some(stack) = self.0 .0.take() else {
            return;
        };
        if stack.holds.fetch_sub(1, Ordering::AcqRel) == 1 {
            // No new hold can be taken. The last one may have gone in an
            // interrupt, so let a thread take the interfaces and sockets down.
            work::orphan(stack);
        }
    }
}

impl work::Work for Stack {
    fn run(self: Arc<Self>, _: work::By) {
        let net = Net(Some(self.clone()));
        if inet::end_some(&net) {
            // There can be very many connections, and others wait for the
            // same thread.
            return work::orphan(self);
        }
        inet::end(&net);
        netdev::end(&net);
    }
}
