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
    mem::{self, MaybeUninit},
    ops::Deref,
    pin::Pin,
    sync::atomic::{AtomicUsize, Ordering},
};

use abi::Errno;
use cred::{Capability, Cred, NsKind, UserNs};
use handover::parts;
use spin::Once;

use super::Origin;
use crate::{
    fs::nfsd::{self, Nfsd},
    inet::{self, netfilter::Netfilter},
    kexec::memory::{gather, list_of},
    mm::PAGE_SIZE,
    netdev::{self, config, neighbor, netlink, packet},
    process::{cred, current, work},
    procfs::settings,
    sync::{IrqSpinLock, Mutex},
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
    /// What the files of its settings held before somebody changed them.
    pub settings: settings::Before,
    /// Made when somebody looks for it.
    pub nfsd: Once<Arc<Nfsd>>,
    /// Where it is while a thread is to take it down.
    work_place: work::Place,
}

/// Writes what `make` returns to `at`. Never inlined, so that the values that go
/// to one place after the other are not all in the frame of the caller.
///
/// # Safety
///
/// `at` is valid for a write, and nothing is lost there.
#[inline(never)]
unsafe fn put<T>(at: *mut T, make: impl FnOnce() -> T) {
    // SAFETY: the caller promises it.
    unsafe { at.write(make()) }
}

/// Makes a `Stack` in `$place`, one field after the other. It has to name each.
macro_rules! make_in {
    ($place:ident, $($field:ident: $value:expr,)*) => {{
        let _names_every_field = |Stack { $($field: _),* }: &Stack| ();
        let at: *mut Stack = $place.as_mut_ptr();
        // SAFETY: the place is there for a `Stack`, and has nothing yet.
        $(unsafe { put(&raw mut (*at).$field, || $value) };)*
    }};
}

impl Stack {
    /// The one that the system starts with.
    fn first() -> Stack {
        let mut stack = MaybeUninit::uninit();
        let origin = Origin::initial(INITIAL);
        Stack::make(&mut stack, origin, inet::Tables::of_first);
        // SAFETY: it is made.
        unsafe { stack.assume_init() }
    }

    /// Makes one in `place`, as it is too large for the stack of a thread.
    fn make(place: &mut MaybeUninit<Stack>, origin: Origin, inet: fn() -> inet::Tables) {
        make_in! {
            place,
            origin: origin.into(),
            holds: Arc::new(AtomicUsize::new(1)),
            numbers: IrqSpinLock::default(),
            config: config::Current::default(),
            neighbors: Once::new(),
            packets: packet::Hooks::default(),
            netlink: netlink::Sockets::default(),
            inet: inet(),
            netfilter: Netfilter::default(),
            unix: unix::Sockets::default(),
            settings: settings::Before::default(),
            nfsd: Once::new(),
            work_place: work::Place::new(),
        }
    }

    /// One on the heap.
    fn shared(origin: Origin) -> Arc<Stack> {
        let mut stack = Arc::new_uninit();
        let place = Arc::get_mut(&mut stack).expect("nobody else has it");
        Stack::make(place, origin, inet::Tables::default);
        // SAFETY: it is made.
        unsafe { stack.assume_init() }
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

    /// The same for a record.
    pub fn try_numbered(&self) -> Result<Vec<(u32, NetNs)>, Errno> {
        let mut others = Vec::new();
        gather(&mut others, |give| {
            let numbers = self.numbers.lock();
            numbers
                .iter()
                .for_each(|(&n, other)| give(&(n, other.clone())));
        })?;
        let mut held = list_of(others.len())?;
        held.extend(
            others
                .into_iter()
                .filter_map(|(n, other)| Some((n, other.hold()?))),
        );
        Ok(held)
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
        static STACK: Once<Stack> = Once::new();
        match &self.0 {
            Some(stack) => stack,
            None => STACK.call_once(Stack::first),
        }
    }
}

/// All but the initial one by their inodes, so the oldest first, each until its
/// interfaces are gone.
static LATER: Mutex<BTreeMap<u64, Weak<Stack>>> = Mutex::new(BTreeMap::new());

/// All network namespaces that something holds, the initial one first and then
/// the oldest.
pub fn all() -> Result<Vec<NetNs>, Errno> {
    let later = LATER.lock();
    let mut all = list_of(later.len() + 1)?;
    all.push(NetNs::INITIAL);
    let held = |stack: &Weak<Stack>| Net(Some(stack.upgrade()?)).try_hold();
    all.extend(later.values().filter_map(held));
    Ok(all)
}

/// Whether one that nobody holds any more still has interfaces, of which a card
/// goes back to the initial one.
pub fn is_any_ending() -> bool {
    let is_held = |stack: Arc<Stack>| stack.holds.load(Ordering::Acquire) > 0;
    let later = LATER.lock();
    !later.values().filter_map(Weak::upgrade).all(is_held)
}

/// A hold that keeps a network namespace going.
pub struct NetNs(Net);

impl NetNs {
    pub const INITIAL: NetNs = NetNs(Net::INITIAL);
    /// What one without interfaces and sockets takes at most, in a block that
    /// may be twice as long, and with the empty configuration that it points
    /// to.
    pub const BYTES: usize = 2 * mem::size_of::<Stack>() + PAGE_SIZE;

    /// A new one for a thread with `cred`, with `lo` alone, down.
    pub fn new(cred: &Cred) -> Result<NetNs, Errno> {
        let net = NetNs::with(Origin::new(NsKind::Net, cred)?);
        netdev::add_loopback(&net);
        Ok(net)
    }

    /// The one that the last kernel `left`, which belongs to `owner` and has
    /// nothing yet, not even `lo`.
    pub fn arrived(left: &parts::Namespace, owner: UserNs) -> NetNs {
        NetNs::with(Origin::arrived(NsKind::Net, left, owner))
    }

    fn with(origin: Origin) -> NetNs {
        let inode = origin.inode;
        let stack = Stack::shared(origin);
        LATER.lock().insert(inode, Arc::downgrade(&stack));
        NetNs(Net(Some(stack)))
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
        nfsd::end(&net);
        if inet::end_some(&net) {
            // There can be very many connections, and others wait for the
            // same thread.
            return work::orphan(self);
        }
        inet::end(&net);
        netdev::end(&net);
        LATER.lock().remove(&self.origin.inode);
    }

    fn place(&self) -> Pin<&work::Place> {
        // SAFETY: only one in an `Arc` is left, and it never leaves that.
        unsafe { Pin::new_unchecked(&self.work_place) }
    }
}
