//! Network namespaces: interfaces with their addresses, routes and
//! neighbors, and the ports and names sockets hold.
//!
//! Everything the network stack keeps is in a [`Stack`], which a [`Net`]
//! points to; the one the system starts with needs no counting. A
//! [`NetNs`] is the hold of a thread, a file or an open socket. When the
//! last one goes the namespace ends, though closed connections may still
//! point to it: they are reset, and its interfaces go.

use alloc::{sync::Arc, vec::Vec};
use core::{
    ops::Deref,
    sync::atomic::{AtomicUsize, Ordering},
};

use abi::Errno;
use cred::{Capability, Cred, NsKind};
use spin::Once;

use super::Origin;
use crate::{
    inet::{self, netfilter::Netfilter},
    netdev::{self, config, neighbor, netlink, packet},
    process::{cred, current, work},
    sync::IrqSpinLock,
    unix,
};

/// The number Linux keeps for the initial one.
const INITIAL: u64 = 0xeffffff9;

/// What a network namespace has.
pub struct Stack {
    /// A timer or an old configuration can keep the stack past teardown
    /// and return its namespace quota from an interrupt.
    pub origin: work::DropInTask<Origin>,
    /// The [`NetNs`] there are.
    holds: AtomicUsize,
    /// The inodes of the others that programs here were shown, each at the
    /// number they know it by.
    others: IrqSpinLock<Vec<u64>>,
    pub config: config::Current,
    /// Made when the first neighbor is: `lo` has none.
    pub neighbors: Once<neighbor::Neighbors>,
    pub packets: packet::Hooks,
    pub netlink: netlink::Sockets,
    pub inet: inet::Tables,
    pub netfilter: Netfilter,
    pub unix: unix::Sockets,
}

impl Stack {
    fn new(origin: Origin) -> Stack {
        Stack {
            origin: origin.into(),
            holds: AtomicUsize::new(1),
            others: IrqSpinLock::new(Vec::new()),
            config: config::Current::default(),
            neighbors: Once::new(),
            packets: packet::Hooks::default(),
            netlink: netlink::Sockets::default(),
            inet: inet::Tables::default(),
            netfilter: Netfilter::default(),
            unix: unix::Sockets::default(),
        }
    }
}

/// A network namespace: `None` is the initial one.
#[derive(Clone)]
pub struct Net(Option<Arc<Stack>>);

impl Net {
    pub const INITIAL: Net = Net(None);

    /// The calling thread's.
    pub fn current() -> NetNs {
        current().thread().namespaces().net.clone()
    }

    /// The number by which messages here name `other`.
    pub fn number_of(&self, other: &Net) -> u32 {
        let mut others = self.others.lock();
        let inode = other.origin.inode;
        let known = others.iter().position(|&known| known == inode);
        known.unwrap_or_else(|| {
            others.push(inode);
            others.len() - 1
        }) as u32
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

impl PartialEq for Net {
    fn eq(&self, other: &Net) -> bool {
        self.origin.inode == other.origin.inode
    }
}

impl Deref for Net {
    type Target = Stack;

    #[inline]
    fn deref(&self) -> &Stack {
        static STACK: Once<Stack> = Once::new();
        match &self.0 {
            Some(stack) => stack,
            None => STACK.call_once(|| Stack::new(Origin::initial(INITIAL))),
        }
    }
}

/// A hold that keeps a network namespace going.
pub struct NetNs(Net);

impl NetNs {
    pub const INITIAL: NetNs = NetNs(Net::INITIAL);

    /// A new one for a thread with `cred`, with `lo` alone, down.
    pub fn new(cred: &Cred) -> Result<NetNs, Errno> {
        let stack = Stack::new(Origin::new(NsKind::Net, cred)?);
        let net = NetNs(Net(Some(Arc::new(stack))));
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
        let net = Net(Some(self));
        inet::end(&net);
        netdev::end(&net);
    }
}
