//! AIO contexts: the requests of `io_submit` under way and the ring their
//! events go to, which is mapped in the address space the context belongs
//! to. `syscall::aio` has the requests themselves.
//!
//! The program may write to the ring at any time. The kernel keeps the tail
//! to itself and only writes it there; the head is the program's, and
//! whatever it says only decides which events the program gets to see.

pub mod record;

use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicU32, Ordering};

use abi::{
    aio::{AioRing, IoEvent},
    Errno,
};
use uring::aio::Events;
use vfs::PollEvents;

use self::record::Waiting;
use crate::{
    eventfd::EventFd,
    mm::{
        user::{Backing, KernelPages, Placement, Protection, Sharing, VmaName},
        VirtAddr, PAGE_SIZE,
    },
    percpu,
    poll::Head,
    process::{current, signal, work},
    sync::IrqSpinLock,
    uring::{Room, User},
};

/// `/proc/sys/fs/aio-max-nr`: how many requests all contexts together may
/// be made for.
pub static MAX_REQUESTS: AtomicU32 = AtomicU32::new(65536);
static REQUESTS: AtomicU32 = AtomicU32::new(0);

/// `/proc/sys/fs/aio-nr`: how many they are made for.
pub fn requests() -> u32 {
    REQUESTS.load(Ordering::Relaxed)
}

/// What a context counts in [`REQUESTS`].
struct Share(u32);

impl Share {
    fn take(wanted: u32) -> Result<Share, Errno> {
        let most = MAX_REQUESTS.load(Ordering::Relaxed);
        REQUESTS
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |all| {
                all.checked_add(wanted).filter(|&all| all <= most)
            })
            .map(|_| Share(wanted))
            .map_err(|_| Errno::EAGAIN)
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        REQUESTS.fetch_sub(self.0, Ordering::Relaxed);
    }
}

/// A request that can be called off.
pub trait Cancel: Send + Sync {
    /// The address of its `iocb`.
    fn name(&self) -> u64;

    /// Ends it with no result; `false` if it is ending already.
    fn cancel(self: Arc<Self>) -> bool;

    /// What it waits for, or `None` if it is over.
    fn waiting(&self) -> Option<Waiting>;
}

fn key(request: &Arc<dyn Cancel>) -> (u64, usize) {
    (request.name(), Arc::as_ptr(request).cast::<()>() as usize)
}

/// The contexts of one address space.
pub struct Contexts(IrqSpinLock<Names>);

#[derive(Default)]
struct Names {
    /// By the address of their ring, which is what a program calls them.
    known: BTreeMap<u64, Arc<Context>>,
    /// Those whose ring the program unmapped and where another one is. Their
    /// requests go on, but nobody can ask for them.
    lost: Vec<Arc<Context>>,
}

impl Names {
    fn insert(&mut self, id: u64, context: Arc<Context>) {
        self.lost.extend(self.known.insert(id, context));
    }
}

impl Contexts {
    pub(crate) const fn new() -> Contexts {
        Contexts(IrqSpinLock::new(Names {
            known: BTreeMap::new(),
            lost: Vec::new(),
        }))
    }

    /// Those that lost their ring count, as their requests go on.
    pub fn is_empty(&self) -> bool {
        let names = self.0.lock();
        names.known.is_empty() && names.lost.is_empty()
    }

    pub fn get(&self, id: u64) -> Result<Arc<Context>, Errno> {
        let names = self.0.lock();
        names.known.get(&id).cloned().ok_or(Errno::EINVAL)
    }

    /// Takes the context out, so that nobody else finds it.
    pub fn remove(&self, id: u64) -> Result<Arc<Context>, Errno> {
        self.0.lock().known.remove(&id).ok_or(Errno::EINVAL)
    }

    /// What was mapped at `from` is at `to`, and a context whose ring that is
    /// goes by its new address.
    pub fn moved(&self, from: u64, to: u64) {
        let mut names = self.0.lock();
        if let Some(context) = names.known.remove(&from) {
            names.insert(to, context);
        }
    }
}

/// The address space is gone: what may never end by itself does.
impl Drop for Contexts {
    fn drop(&mut self) {
        let names = core::mem::take(&mut *self.0.lock());
        let contexts = names.known.into_values().chain(names.lost);
        contexts.for_each(|context| context.call_off());
    }
}

pub struct Context {
    pages: Arc<KernelPages>,
    /// Who made it, who has the memory of the requests that wait.
    user: Arc<User>,
    state: IrqSpinLock<State>,
    /// Announces `IN` for every event, and when the context is destroyed.
    head: Head,
}

struct State {
    events: Events,
    /// Requests whose events are to come.
    under_way: u32,
    /// By the address of the `iocb` and by their own.
    cancellable: BTreeMap<(u64, usize), Arc<dyn Cancel>>,
    /// `None` once the context is destroyed.
    share: Option<Share>,
}

impl Context {
    /// Makes a context for `wanted` requests at once in the caller's address
    /// space and returns its address.
    pub fn create(wanted: u32) -> Result<u64, Errno> {
        let cpus = percpu::online().iter().count() as u32;
        let events = Events::sized(wanted, cpus)?;
        let share = Share::take(wanted)?;
        let pages = Arc::new(KernelPages::new_ring(events.pages()).ok_or(Errno::ENOMEM)?);
        let current = current();
        let mm = current.thread().mm();
        let start = mm.with(|space| {
            if !current
                .process()
                .may_map(space, events.pages() as u64, false)
            {
                return Err(Errno::ENOMEM);
            }
            space.map(
                Placement::Anywhere,
                events.pages() * PAGE_SIZE,
                Protection::READ.union(Protection::WRITE),
                Sharing::Shared,
                Backing::Object {
                    object: pages.clone(),
                    first_page: 0,
                },
                VmaName::Path(b"/[aio] (deleted)"[..].into()),
            )
        })?;
        let context = Arc::new(Context {
            pages,
            user: User::of_caller(),
            head: Head::new(),
            state: IrqSpinLock::new(State {
                events,
                under_way: 0,
                cancellable: BTreeMap::new(),
                share: Some(share),
            }),
        });
        context.write_header();
        let start = start.as_u64();
        mm.aio.0.lock().insert(start, context);
        Ok(start)
    }

    fn write_header(&self) {
        let header = AioRing {
            id: 0,
            nr: self.state.lock().events.slots(),
            head: 0,
            tail: 0,
            magic: AioRing::MAGIC,
            compat_features: AioRing::COMPAT_FEATURES,
            incompat_features: 0,
            header_length: size_of::<AioRing>() as u32,
        };
        // SAFETY: page 0 is the context's, and holds the header at its start.
        unsafe { self.at(0, 0).cast::<AioRing>().write_volatile(header) };
    }

    /// `offset` bytes into page `page` of the ring.
    fn at(&self, page: usize, offset: usize) -> *mut u8 {
        let page = self.pages.frame(page).to_virt().as_ptr::<u8>();
        // SAFETY: the caller stays in the page, which lives as long as
        // `self.pages`.
        unsafe { page.add(offset) }
    }

    /// The index `offset` bytes into the header.
    fn index(&self, offset: usize) -> &AtomicU32 {
        // SAFETY: the header's fields are aligned, the page lives as long as
        // `self`, and everybody stores to it as to an atomic.
        unsafe { &*self.at(0, offset).cast::<AtomicU32>() }
    }

    fn ring_head(&self) -> &AtomicU32 {
        self.index(core::mem::offset_of!(AioRing, head))
    }

    /// Sets `bytes` aside for what a request keeps while it waits.
    pub(crate) fn room(&self, bytes: u64) -> Result<Room, Errno> {
        Room::take(&self.user, bytes)
    }

    /// [`Context::room`] for a request that waited before.
    pub(crate) fn room_insisted(&self, bytes: u64) -> Room {
        Room::insisted(&self.user, bytes)
    }

    /// The most requests that one call submits.
    pub fn slots(&self) -> u32 {
        self.state.lock().events.slots()
    }

    /// Counts one more request, whose event [`Context::post`] brings.
    /// `EAGAIN` if the ring might have no room for it.
    pub fn begin(&self) -> Result<(), Errno> {
        let mut state = self.state.lock();
        if state.share.is_none() {
            return Err(Errno::EINVAL);
        }
        let head = self.ring_head().load(Ordering::Relaxed);
        if !state.events.has_room(head, state.under_way) {
            return Err(Errno::EAGAIN);
        }
        state.under_way += 1;
        Ok(())
    }

    /// [`Context::begin`] for a request that was under way before, whatever the
    /// program says of its events.
    pub fn begin_again(&self) {
        self.state.lock().under_way += 1;
    }

    /// A request that [`Context::begin`] counted comes to nothing.
    pub fn forget(&self) {
        self.state.lock().under_way -= 1;
        self.head.notify(PollEvents::IN);
    }

    /// Ends a request with `event`, and tells `signal` of it.
    pub fn post(&self, event: &IoEvent, signal: Option<&EventFd>) {
        {
            let mut state = self.state.lock();
            let (page, offset) = {
                let at = state.events.push();
                state.events.place(at)
            };
            // SAFETY: the event lies in a page of the ring, aligned.
            unsafe {
                self.at(page, offset)
                    .cast::<IoEvent>()
                    .write_volatile(*event)
            };
            let tail = state.events.tail();
            self.index(core::mem::offset_of!(AioRing, tail))
                .store(tail, Ordering::Release);
            state.under_way -= 1;
        }
        if let Some(signal) = signal {
            signal.signal(PollEvents(0));
        }
        self.head.notify(PollEvents::IN);
    }

    /// Has `request` end with the context, unless it was destroyed.
    pub fn allow_cancel(&self, request: Arc<dyn Cancel>) -> bool {
        let mut state = self.state.lock();
        let alive = state.share.is_some();
        if alive {
            state.cancellable.insert(key(&request), request);
        }
        alive
    }

    /// `request` has ended.
    pub fn disallow_cancel(&self, request: &Arc<dyn Cancel>) {
        self.state.lock().cancellable.remove(&key(request));
    }

    /// Calls off the request whose `iocb` is at `name`; `false` if there is
    /// none that can be.
    pub fn cancel(&self, name: u64) -> bool {
        let found = {
            let state = self.state.lock();
            let mut named = state.cancellable.range((name, 0)..=(name, usize::MAX));
            named.next().map(|(_, request)| request.clone())
        };
        found.is_some_and(|request| request.cancel())
    }

    /// Calls off everything that may never end by itself, and takes no more.
    fn call_off(&self) {
        let cancellable = {
            let mut state = self.state.lock();
            state.share = None;
            core::mem::take(&mut state.cancellable)
        };
        for request in cancellable.into_values() {
            request.cancel();
        }
        self.head.notify(PollEvents::IN);
    }

    /// Ends the context, which was mapped at `id`, and waits for its
    /// requests.
    pub fn destroy(&self, id: u64) {
        self.call_off();
        let current = current();
        work::attend(&self.head, || {
            let over = self.state.lock().under_way == 0;
            (over || signal::is_ending(current.process())).then_some(())
        });
        let len = self.pages.len() * PAGE_SIZE;
        let mm = current.thread().mm();
        // The program may have unmapped it itself.
        let _ = mm.with(|space| space.unmap(VirtAddr::new(id), len));
    }

    pub fn head(&self) -> &Head {
        &self.head
    }

    pub fn is_destroyed(&self) -> bool {
        self.state.lock().share.is_none()
    }

    /// How many events there are to take.
    pub fn unread(&self) -> u32 {
        let state = self.state.lock();
        let head = self.ring_head().load(Ordering::Relaxed);
        state.events.unread(head)
    }

    /// Takes events into `out`, as many as there are and it has room for, and
    /// returns how many and where the first was.
    pub fn take(&self, out: &mut [IoEvent]) -> (usize, u32) {
        let state = self.state.lock();
        let head = state
            .events
            .after(self.ring_head().load(Ordering::Relaxed), 0);
        let count = (state.events.unread(head) as usize).min(out.len());
        for (at, event) in out[..count].iter_mut().enumerate() {
            let (page, offset) = state.events.place(state.events.after(head, at as u32));
            // SAFETY: as in `post`; any bytes are an event.
            *event = unsafe { self.at(page, offset).cast::<IoEvent>().read_volatile() };
        }
        let next = state.events.after(head, count as u32);
        self.ring_head().store(next, Ordering::Release);
        (count, head)
    }

    /// Gives `count` events back that [`Context::take`] took from `head` on,
    /// unless somebody has taken more since.
    pub fn give_back(&self, head: u32, count: usize) {
        let state = self.state.lock();
        let next = state.events.after(head, count as u32);
        let _ = self
            .ring_head()
            .compare_exchange(next, head, Ordering::Relaxed, Ordering::Relaxed);
    }
}
