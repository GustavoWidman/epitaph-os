//! `epoll`: an interest list of open files and a ready list that the
//! files' heads fill.
//!
//! Each interest is a watcher on its file's head. When the file announces
//! an event the interest asked about, the interest puts itself on the
//! ready list, unless it is there already, and the epoll announces `IN` on
//! its own head, where `epoll_wait` callers and outer pollers watch. So a
//! wait costs the ready interests, not the watched ones. `epoll_wait`
//! checks each ready interest's file again: a level-triggered one that is
//! still ready goes back to the end of the list, an edge-triggered one
//! waits for the next event, and a one-shot one is disabled until
//! `EPOLL_CTL_MOD`.
//!
//! An interest is known by its descriptor and open file, as on Linux. It
//! holds neither strongly; when the open file goes away, its release hook
//! takes the interest out of every list it is on.

use alloc::{
    collections::{BTreeMap, VecDeque},
    sync::{Arc, Weak},
    vec::Vec,
};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use abi::{EpollEvent, EpollFlags, Errno};
use vfs::{FileOps, OpenFile, PollEvents, PollHead, Watcher};

use crate::{
    poll::{Head, BY_RING},
    sync::IrqSpinLock,
};

/// Flags that change how an interest reports rather than what it waits for.
const PRIVATE: u32 = EpollFlags::EPOLLWAKEUP.0
    | EpollFlags::EPOLLONESHOT.0
    | EpollFlags::EPOLLET.0
    | EpollFlags::EPOLLEXCLUSIVE.0;
/// What an interest with `EPOLLEXCLUSIVE` may also ask for.
const EXCLUSIVE_OK: u32 = EpollFlags::EPOLLIN.0
    | EpollFlags::EPOLLOUT.0
    | EpollFlags::EPOLLERR.0
    | EpollFlags::EPOLLHUP.0
    | EpollFlags::EPOLLWAKEUP.0
    | EpollFlags::EPOLLET.0
    | EpollFlags::EPOLLEXCLUSIVE.0;
/// How deep epolls may nest, as Linux's `EP_MAX_NESTS`.
const MAX_NESTING: usize = 4;
/// The `IN` an epoll announces when an interest becomes ready.
const READY: PollEvents = PollEvents(PollEvents::IN.0 | PollEvents::RDNORM.0);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    fd: i32,
    /// The open file's address, which its interest's weak reference keeps
    /// from being reused.
    file: usize,
}

pub struct Epoll {
    state: IrqSpinLock<State>,
    /// `epoll_wait` callers, `poll` on the epoll and outer epolls watch it.
    head: Arc<Head>,
}

struct State {
    interest: BTreeMap<Key, Arc<Interest>>,
    /// Each interest is here at most once, and the list keeps room for all
    /// of them, so a wakeup never allocates.
    ready: VecDeque<Arc<Interest>>,
}

struct Interest {
    me: Weak<Interest>,
    epoll: Weak<Epoll>,
    file: Weak<OpenFile>,
    key: Key,
    head: Arc<dyn PollHead>,
    /// The requested events with `ERR` and `HUP`, and the flags. A one-shot
    /// interest that fired keeps only the flags. Changed under the epoll's
    /// state lock.
    events: AtomicU32,
    data: AtomicU64,
    /// Whether it is on the ready list; changed under the state lock.
    queued: AtomicBool,
}

impl Interest {
    fn watcher(&self) -> Arc<dyn Watcher> {
        self.me
            .upgrade()
            .expect("an interest is alive while in use")
    }

    /// The events it waits for now, without the flags.
    fn wanted(&self) -> PollEvents {
        PollEvents(self.events.load(Ordering::Relaxed) & !PRIVATE)
    }

    fn flag(&self, flag: EpollFlags) -> bool {
        self.events.load(Ordering::Relaxed) & flag.0 != 0
    }

    /// Puts it on the ready list unless it is there; the caller holds the
    /// state lock.
    fn enqueue(self: &Arc<Self>, state: &mut State) {
        if !self.queued.swap(true, Ordering::Relaxed) {
            state.ready.push_back(self.clone());
        }
    }
}

impl Watcher for Interest {
    fn wake(self: Arc<Self>, events: PollEvents) {
        let Some(epoll) = self.epoll.upgrade() else {
            return;
        };
        {
            let mut state = epoll.state.lock();
            if !self.wanted().intersects(events) {
                return;
            }
            self.enqueue(&mut state);
        }
        epoll.head.notify(READY | events & BY_RING);
    }

    fn released(self: Arc<Self>) {
        if let Some(epoll) = self.epoll.upgrade() {
            epoll.forget(&self);
        }
        self.head.unwatch(&self.watcher());
    }
}

/// What `epoll_ctl` asks for.
#[derive(Clone, Copy, Debug)]
pub enum Control {
    Add(EpollEvent),
    Modify(EpollEvent),
    Delete,
}

impl Epoll {
    pub fn new() -> Arc<Epoll> {
        Arc::new(Epoll {
            state: IrqSpinLock::new(State {
                interest: BTreeMap::new(),
                ready: VecDeque::new(),
            }),
            head: Arc::new(Head::new()),
        })
    }

    pub fn head(&self) -> &Arc<Head> {
        &self.head
    }

    /// `epoll_ctl` on descriptor `fd`, which is `file`; `me` is the epoll's
    /// own open file.
    pub fn control(
        self: &Arc<Self>,
        me: &Arc<OpenFile>,
        fd: i32,
        file: &Arc<OpenFile>,
        control: Control,
    ) -> Result<(), Errno> {
        if Arc::ptr_eq(me, file) {
            return Err(Errno::EINVAL);
        }
        let key = Key {
            fd,
            file: Arc::as_ptr(file) as usize,
        };
        match control {
            Control::Add(event) => self.add(key, file, event),
            Control::Modify(event) => self.modify(key, file, event),
            Control::Delete => {
                let interest = {
                    let mut state = self.state.lock();
                    let interest = state.interest.remove(&key).ok_or(Errno::ENOENT)?;
                    remove_ready(&mut state, &interest);
                    interest
                };
                let watcher = interest.watcher();
                interest.head.unwatch(&watcher);
                file.forget_release(&watcher);
                Ok(())
            }
        }
    }

    fn add(
        self: &Arc<Self>,
        key: Key,
        file: &Arc<OpenFile>,
        event: EpollEvent,
    ) -> Result<(), Errno> {
        let head = file.poll_head().ok_or(Errno::EPERM)?;
        let inner = file.ops_as::<Epoll>();
        if event.events & EpollFlags::EPOLLEXCLUSIVE.0 != 0
            && (inner.is_some() || event.events & !EXCLUSIVE_OK != 0)
        {
            return Err(Errno::EINVAL);
        }
        if let Some(inner) = &inner {
            if inner.reaches(self, MAX_NESTING)? {
                return Err(Errno::ELOOP);
            }
        }
        let events = event.events | PollEvents::ERR.0 | PollEvents::HUP.0;
        let interest = Arc::new_cyclic(|me| Interest {
            me: me.clone(),
            epoll: Arc::downgrade(self),
            file: Arc::downgrade(file),
            key,
            head: head.clone(),
            events: AtomicU32::new(events),
            data: AtomicU64::new(event.data),
            queued: AtomicBool::new(false),
        });
        {
            let mut state = self.state.lock();
            if state.interest.contains_key(&key) {
                return Err(Errno::EEXIST);
            }
            state.interest.insert(key, interest.clone());
            let room = state.interest.len() - state.ready.len();
            state.ready.reserve(room);
        }
        let watcher: Arc<dyn Watcher> = interest.clone();
        file.on_release(watcher.clone());
        head.watch(watcher, PollEvents(events & !PRIVATE));
        self.check_now(&interest, file);
        Ok(())
    }

    fn modify(&self, key: Key, file: &Arc<OpenFile>, event: EpollEvent) -> Result<(), Errno> {
        if event.events & EpollFlags::EPOLLEXCLUSIVE.0 != 0 {
            return Err(Errno::EINVAL);
        }
        let interest = {
            let state = self.state.lock();
            let interest = state.interest.get(&key).ok_or(Errno::ENOENT)?.clone();
            if interest.flag(EpollFlags::EPOLLEXCLUSIVE) {
                return Err(Errno::EINVAL);
            }
            let events = event.events | PollEvents::ERR.0 | PollEvents::HUP.0;
            interest.events.store(events, Ordering::Relaxed);
            interest.data.store(event.data, Ordering::Relaxed);
            interest
        };
        // The head filters by what was asked at `ADD`; watch again for the
        // new events.
        let watcher = interest.watcher();
        interest.head.unwatch(&watcher);
        interest.head.watch(watcher, interest.wanted());
        self.check_now(&interest, file);
        Ok(())
    }

    /// Queues `interest` if its file is ready now.
    fn check_now(&self, interest: &Arc<Interest>, file: &OpenFile) {
        if !file.poll().intersects(interest.wanted()) {
            return;
        }
        interest.enqueue(&mut self.state.lock());
        self.head.notify(READY);
    }

    /// Takes a released interest out of both lists.
    fn forget(&self, interest: &Arc<Interest>) {
        let mut state = self.state.lock();
        if state
            .interest
            .get(&interest.key)
            .is_some_and(|current| Arc::ptr_eq(current, interest))
        {
            state.interest.remove(&interest.key);
        }
        remove_ready(&mut state, interest);
    }

    /// Whether `target` is this epoll or one nested in it, at most `depth`
    /// levels down; `ELOOP` past that depth.
    fn reaches(&self, target: &Epoll, depth: usize) -> Result<bool, Errno> {
        if core::ptr::eq(self, target) {
            return Ok(true);
        }
        let nested: Vec<Arc<Epoll>> = self
            .state
            .lock()
            .interest
            .values()
            .filter_map(|interest| interest.file.upgrade()?.ops_as::<Epoll>())
            .collect();
        if nested.is_empty() {
            return Ok(false);
        }
        if depth == 0 {
            return Err(Errno::ELOOP);
        }
        for inner in nested {
            if inner.reaches(target, depth - 1)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Hands up to `max` ready interests' events to `emit` and returns
    /// how many. Only the interests on the list when it starts are
    /// checked, so a level-triggered one that goes back on it is reported
    /// again by the next call, not this one. An interest whose event `emit`
    /// refuses goes back on the list.
    pub fn collect(
        &self,
        max: usize,
        mut emit: impl FnMut(EpollEvent) -> Result<(), Errno>,
    ) -> Result<usize, Errno> {
        let pending = self.state.lock().ready.len();
        let mut count = 0;
        for _ in 0..pending {
            if count == max {
                break;
            }
            let Some(interest) = self.pop() else {
                break;
            };
            let Some(file) = interest.file.upgrade() else {
                continue;
            };
            let revents = file.poll() & interest.wanted();
            if revents.0 == 0 {
                continue;
            }
            let event = EpollEvent {
                events: revents.0,
                data: interest.data.load(Ordering::Relaxed),
            };
            if let Err(err) = emit(event) {
                interest.enqueue(&mut self.state.lock());
                return Err(err);
            }
            count += 1;
            let mut state = self.state.lock();
            if interest.flag(EpollFlags::EPOLLONESHOT) {
                interest.events.fetch_and(PRIVATE, Ordering::Relaxed);
            } else if !interest.flag(EpollFlags::EPOLLET) {
                interest.enqueue(&mut state);
            }
        }
        Ok(count)
    }

    fn pop(&self) -> Option<Arc<Interest>> {
        let interest = self.state.lock().ready.pop_front()?;
        interest.queued.store(false, Ordering::Relaxed);
        Some(interest)
    }

    /// Whether some interest on the ready list is ready now. Interests
    /// found not ready leave the list.
    fn any_ready(&self) -> bool {
        let mut state = self.state.lock();
        let mut ready = false;
        state.ready.retain(|interest| {
            let now = interest
                .file
                .upgrade()
                .is_some_and(|file| file.poll().intersects(interest.wanted()));
            if !now {
                interest.queued.store(false, Ordering::Relaxed);
            }
            ready |= now;
            now
        });
        ready
    }
}

fn remove_ready(state: &mut State, interest: &Arc<Interest>) {
    if interest.queued.swap(false, Ordering::Relaxed) {
        state.ready.retain(|other| !Arc::ptr_eq(other, interest));
    }
}

impl FileOps for Epoll {
    fn read(&self, _file: &OpenFile, _buf: &mut [u8]) -> vfs::Result<usize> {
        Err(Errno::EINVAL)
    }

    fn write(&self, _file: &OpenFile, _buf: &[u8]) -> vfs::Result<usize> {
        Err(Errno::EINVAL)
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        if self.any_ready() {
            READY
        } else {
            PollEvents(0)
        }
    }

    fn poll_head(&self) -> Option<Arc<dyn PollHead>> {
        Some(self.head.clone())
    }

    fn release(&self, _file: &OpenFile) {
        let interests = {
            let mut state = self.state.lock();
            state.ready.clear();
            core::mem::take(&mut state.interest)
        };
        for interest in interests.into_values() {
            let watcher = interest.watcher();
            interest.head.unwatch(&watcher);
            if let Some(file) = interest.file.upgrade() {
                file.forget_release(&watcher);
            }
        }
    }

    fn name(&self) -> Vec<u8> {
        b"anon_inode:[eventpoll]".to_vec()
    }
}
